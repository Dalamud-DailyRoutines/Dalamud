using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

using CheapLoc;

using Dalamud.Configuration.Internal;
using Dalamud.Game.Player;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;

using FFXIVClientStructs.FFXIV.Client.UI.Agent;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// Read-only cached summary of how profiles reference a plugin.
/// </summary>
internal sealed record ProfilePluginSummary(
    bool IsWanted,
    int ProfileCount,
    bool IsInDefault,
    string? DisabledReason,
    IReadOnlyList<Guid> MemberProfileGuids);

/// <summary>
/// Class responsible for managing plugin profiles.
/// </summary>
[ServiceManager.BlockingEarlyLoadedService($"Data provider for {nameof(PluginManager)}.")]
internal partial class ProfileManager : IServiceType
{
    private static readonly ModuleLog Log = ModuleLog.Create<ProfileManager>();
    private static readonly ProfilePluginSummary EmptySummary = new(false, 0, false, null, []);

    private readonly DalamudConfiguration config;

    private readonly List<Profile> profiles = [];
    private readonly Lock profilesLock = new();
    private readonly Lock summaryLock = new();

    private int isBusyFlag;
    private long summaryGeneration;
    private SummarySnapshot summarySnapshot = new(0, -1, []);

    private sealed record SummarySnapshot(ulong ContentId, long Generation, Dictionary<Guid, ProfilePluginSummary> Data);

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileManager"/> class.
    /// </summary>
    /// <param name="config">Dalamud config.</param>
    [ServiceManager.ServiceConstructor]
    public ProfileManager(DalamudConfiguration config)
    {
        this.config = config;

        this.LoadProfilesFromConfigInitially();
    }

    /// <summary>
    /// Raised when profile definitions, states, or plugin memberships change.
    /// </summary>
    public event Action? OnProfilesChanged;

    /// <summary>
    /// Gets the default profile.
    /// </summary>
    public Profile DefaultProfile
    {
        get
        {
            using (this.profilesLock.EnterScope())
                return this.profiles.First(x => x.IsDefaultProfile);
        }
    }

    /// <summary>
    /// Gets all profiles, including the default profile.
    /// </summary>
    public IEnumerable<Profile> Profiles => this.profiles;

    /// <summary>
    /// Gets a value indicating whether the profile manager is busy enabling/disabling plugins.
    /// </summary>
    public bool IsBusy => Volatile.Read(ref this.isBusyFlag) != 0;

    /// <summary>
    /// Get a disposable that will lock the profile list while it is not disposed.
    /// You must NEVER use this in async code.
    /// </summary>
    /// <returns>The aforementioned disposable.</returns>
    public Lock.Scope GetSyncScope() => this.profilesLock.EnterScope();

    /// <summary>
    /// Marks the cached profile plugin summary as dirty and raises <see cref="OnProfilesChanged"/>.
    /// </summary>
    public void NotifyProfileDataChanged()
    {
        Interlocked.Increment(ref this.summaryGeneration);
        this.OnProfilesChanged?.InvokeSafely();
    }

    /// <summary>
    /// Fast, lock-free read of whether any enabled and active profile wants the plugin enabled.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID.</param>
    /// <returns><see langword="true"/> if wanted; otherwise <see langword="false"/>.</returns>
    public bool GetWantStateFast(Guid workingPluginId) =>
        this.GetOrRebuildSummaryCache().TryGetValue(workingPluginId, out var summary) && summary.IsWanted;

    /// <summary>
    /// Gets the cached profile summary for a plugin.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID.</param>
    /// <returns>The summary snapshot.</returns>
    public ProfilePluginSummary GetPluginProfileSummary(Guid workingPluginId) =>
        this.GetOrRebuildSummaryCache().TryGetValue(workingPluginId, out var summary) ? summary : EmptySummary;

    /// <summary>
    /// Check if any enabled profile wants a specific plugin enabled.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <param name="internalName">The internal name of the plugin, if available.</param>
    /// <param name="defaultState">The state the plugin shall be in, if it needs to be added.</param>
    /// <param name="addIfNotDeclared">Whether the plugin should be added to the default preset, if it's not present in any preset.</param>
    /// <returns>Whether the plugin shall be enabled.</returns>
    public async Task<bool> GetWantStateAsync(Guid workingPluginId, string? internalName, bool defaultState, bool addIfNotDeclared = true)
    {
        var want = false;
        var wasInAnyProfile = false;

        var currentCharacterContentId = FindApplicableContentIdFromGameState() ?? 0;

        using (this.profilesLock.EnterScope())
        {
            foreach (var profile in this.profiles)
            {
                var profileWantsActive
                    = profile.IsEnabled && profile.CheckWantsActiveFromGameState(currentCharacterContentId);

                var pluginStateInProfile = profile.WantsPlugin(workingPluginId);
                if (pluginStateInProfile.HasValue)
                {
                    want = want || (profileWantsActive && pluginStateInProfile.Value);
                    wasInAnyProfile = true;
                }
            }
        }

        if (!wasInAnyProfile && addIfNotDeclared)
        {
            Log.Warning("{Guid}({InternalName}) was not in any profile, adding to default with {Default}", workingPluginId, internalName, defaultState);
            await this.DefaultProfile.AddOrUpdateAsync(workingPluginId, internalName, defaultState, false);

            return defaultState;
        }

        return want;
    }

    /// <summary>
    /// Check whether a plugin is declared in any profile.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <returns>Whether the plugin is in any profile.</returns>
    public bool IsInAnyProfile(Guid workingPluginId)
    {
        using (this.profilesLock.EnterScope())
            return this.profiles.Any(x => x.WantsPlugin(workingPluginId) != null);
    }

    /// <summary>
    /// Check whether a plugin is only in the default profile.
    /// A plugin can never be in the default profile if it is in any other profile.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <returns>Whether the plugin is in the default profile.</returns>
    public bool IsInDefaultProfile(Guid workingPluginId)
        => this.DefaultProfile.WantsPlugin(workingPluginId) != null;

    /// <summary>
    /// Add a new profile.
    /// </summary>
    /// <returns>The added profile.</returns>
    public Profile AddNewProfile()
    {
        Profile profile;
        using (this.profilesLock.EnterScope())
        {
            var model = new ProfileModelV1
            {
                Guid = Guid.NewGuid(),
                Name = this.GenerateUniqueProfileName(Loc.Localize("PluginProfilesNewProfile", "New Collection")),
                IsEnabled = true,
            };

            this.config.SavedProfiles!.Add(model);
            this.config.QueueSave();

            profile = new Profile(this, model, false, false);
            this.profiles.Add(profile);
        }

        this.NotifyProfileDataChanged();
        return profile;
    }

    /// <summary>
    /// Clone a specified profile.
    /// </summary>
    /// <param name="toClone">The profile to clone.</param>
    /// <returns>The newly cloned profile.</returns>
    public Profile CloneProfile(Profile toClone)
    {
        return this.ImportProfile(toClone.Model.SerializeForShare()) ?? throw new Exception("New profile was null while cloning");
    }

    /// <summary>
    /// Import a profile with a sharing string.
    /// </summary>
    /// <param name="data">The sharing string to import.</param>
    /// <returns>The imported profile, or null, if the string was invalid.</returns>
    public Profile? ImportProfile(string data)
    {
        var newModel = ProfileModel.Deserialize(data);
        if (newModel == null)
            return null;

        newModel.Guid = Guid.NewGuid();
        if (newModel is ProfileModelV1 modelV1)
        {
            // Disable it
            modelV1.IsEnabled = false;

            // Try to find matching plugins for all plugins in the profile
            var pm = Service<PluginManager>.Get();
            foreach (var plugin in modelV1.Plugins)
            {
                var installedPlugin = pm.InstalledPlugins.FirstOrDefault(x => x.Manifest.InternalName == plugin.InternalName);
                if (installedPlugin != null)
                {
                    Log.Information("Satisfying plugin {InternalName} for profile {Name} with {Guid}", plugin.InternalName, newModel.Name, installedPlugin.EffectiveWorkingPluginId);
                    plugin.WorkingPluginId = installedPlugin.EffectiveWorkingPluginId;
                }
                else
                {
                    Log.Warning("Couldn't find plugin {InternalName} for profile {Name}", plugin.InternalName, newModel.Name);
                    plugin.WorkingPluginId = Guid.Empty;
                }
            }
        }
        else
        {
            throw new InvalidOperationException("Unsupported profile model version");
        }

        Profile profile;
        using (this.profilesLock.EnterScope())
        {
            newModel.Guid = Guid.NewGuid();
            newModel.Name = this.GenerateUniqueProfileName(newModel.Name.IsNullOrEmpty() ? "Unknown Collection" : newModel.Name);
            this.config.SavedProfiles!.Add(newModel);
            this.config.QueueSave();

            profile = new Profile(this, newModel, false, false);
            this.profiles.Add(profile);
        }

        this.NotifyProfileDataChanged();
        return profile;
    }

    /// <summary>
    /// Go through all profiles and plugins, and enable/disable plugins they want active.
    /// This will block until all plugins have been loaded/reloaded.
    /// </summary>
    /// <param name="reason">The reason for why we are applying states.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task ApplyAllWantStatesAsync(string reason)
    {
        if (Interlocked.CompareExchange(ref this.isBusyFlag, 1, 0) != 0)
            throw new Exception("Already busy, this must not run in parallel. Check before starting another apply!");

        try
        {
            var currentCharacterContentId = FindApplicableContentIdFromGameState();

            Log.Information("Getting want states... (reason={Reason}, cid={ContentId})", reason, currentCharacterContentId);

            List<ProfilePluginEntry> wantActive;
            using (this.profilesLock.EnterScope())
            {
                wantActive = this.profiles
                                 .Where(x => x.IsEnabled && x.CheckWantsActiveFromGameState(currentCharacterContentId ?? 0))
                                 .SelectMany(profile => profile.Plugins.Where(plugin => profile.WantsPlugin(plugin.WorkingPluginId) == true))
                                 .Distinct().ToList();
            }

            foreach (var profilePluginEntry in wantActive)
            {
                Log.Information("\t=> Want {Name}({WorkingPluginId})", profilePluginEntry.InternalName, profilePluginEntry.WorkingPluginId);
            }

            Log.Information("Applying want states... (reason={Reason})", reason);

            var tasks = new List<Task>();
            var batchId = Guid.NewGuid();
            var wantedPluginIds = wantActive.Select(x => x.WorkingPluginId).ToHashSet();

            var pm = Service<PluginManager>.Get();
            foreach (var installedPlugin in pm.InstalledPlugins)
            {
                var wantThis = wantedPluginIds.Contains(installedPlugin.EffectiveWorkingPluginId);
                if (wantThis && !installedPlugin.IsLoaded)
                {
                    if (!installedPlugin.ApplicableForAutomaticLoads)
                    {
                        Log.Warning("\t=> {Name} wanted active, but not applicable", installedPlugin.Manifest.InternalName);
                        continue;
                    }
                }
                else if (!wantThis && installedPlugin.IsLoaded)
                {
                    // Proceed to unload below.
                }
                else
                {
                    continue;
                }

                var applyTask = pm.ApplyPluginRunningStateAsync(installedPlugin, wantThis, PluginLoadReason.Installer, batchId: batchId);
                if (applyTask.IsCompletedSuccessfully && !applyTask.Result)
                {
                    var kind = wantThis ? PluginOperationKind.Enable : PluginOperationKind.Disable;
                    Log.Information("\t=> Skipping {Kind} for {Name} because another operation is in progress", kind, installedPlugin.Manifest.InternalName);
                    continue;
                }

                Log.Information("\t=> {Action} {Name}", wantThis ? "Enabling" : "Disabling", installedPlugin.Manifest.InternalName);
                tasks.Add(applyTask);
            }

            // This is probably not ideal... Might need to rethink the error handling strategy for this.
            try
            {
                await Task.WhenAll(tasks.ToArray());
            }
            catch (Exception e)
            {
                Log.Error(e, "Couldn't apply state for one or more plugins");
            }

            Log.Information("Applied! (reason={Reason})", reason);
        }
        finally
        {
            Interlocked.Exchange(ref this.isBusyFlag, 0);
            this.NotifyProfileDataChanged();
        }
    }

    /// <summary>
    /// Delete a profile.
    /// </summary>
    /// <remarks>
    /// You should definitely apply states after this. It doesn't do it for you.
    /// </remarks>
    /// <param name="profile">The profile to delete.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task DeleteProfileAsync(Profile profile)
    {
        // We need to remove all plugins from the profile first, so that they are re-added to the default profile if needed
        foreach (var plugin in profile.Plugins.ToArray())
        {
            await profile.RemoveAsync(plugin.WorkingPluginId, false);
        }

        using (this.profilesLock.EnterScope())
        {
            if (!this.config.SavedProfiles!.Remove(profile.Model))
                throw new Exception("Couldn't remove profile from models");

            if (!this.profiles.Remove(profile))
                throw new Exception("Couldn't remove runtime profile");
        }

        this.config.QueueSave();
        this.NotifyProfileDataChanged();
    }

    /// <summary>
    /// This function tries to migrate all plugins with this internalName which do not have
    /// a GUID to the specified GUID.
    /// This is best-effort and will probably work well for anyone that only uses regular plugins.
    /// </summary>
    /// <param name="internalName">InternalName of the plugin to migrate.</param>
    /// <param name="newGuid">Guid to use.</param>
    public void MigrateProfilesToGuidsForPlugin(string internalName, Guid newGuid)
    {
        using (this.profilesLock.EnterScope())
        {
            foreach (var profile in this.profiles)
                profile.MigrateProfilesToGuidsForPlugin(internalName, newGuid);
        }
    }

    /// <summary>
    /// Validate profiles for errors.
    /// </summary>
    /// <exception cref="Exception">Thrown when a profile is not sane.</exception>
    public void ParanoiaValidateProfiles()
    {
        foreach (var profile in this.profiles)
        {
            var seenIds = new List<Guid>();

            foreach (var pluginEntry in profile.Plugins)
            {
                if (seenIds.Contains(pluginEntry.WorkingPluginId))
                    throw new Exception($"Plugin '{pluginEntry.WorkingPluginId}'('{pluginEntry.InternalName}') is twice in profile '{profile.Guid}'('{profile.Name}')");

                seenIds.Add(pluginEntry.WorkingPluginId);
            }
        }
    }

    // Find either the content ID of the currently logged in character, or the content ID of the character that is selected on the lobby screen
    private static unsafe ulong? FindApplicableContentIdFromGameState()
    {
        var cid = Service<PlayerState>.GetNullable()?.ContentId;

        if (cid != null && cid != 0)
            return cid;

        var agentLobby = AgentLobby.Instance();
        if (agentLobby == null)
            return null;

        if (agentLobby->HoveredCharacterContentId != 0)
            return agentLobby->HoveredCharacterContentId;

        return null;
    }

    [GeneratedRegex(@" \(.* Mix\)")]
    private static partial Regex MixRegex();

    private string GenerateUniqueProfileName(string startingWith)
    {
        if (this.profiles.All(x => x.Name != startingWith))
            return startingWith;

        startingWith = MixRegex().Replace(startingWith, string.Empty);

        while (true)
        {
            var newName = $"{startingWith} ({CultureInfo.InvariantCulture.TextInfo.ToTitleCase(Util.GetRandomName())} Mix)";

            if (this.profiles.All(x => x.Name != newName))
                return newName;
        }
    }

    private Dictionary<Guid, ProfilePluginSummary> GetOrRebuildSummaryCache()
    {
        var currentContentId = FindApplicableContentIdFromGameState() ?? 0;
        var currentGeneration = Volatile.Read(ref this.summaryGeneration);
        var current = Volatile.Read(ref this.summarySnapshot);

        if (current.Generation == currentGeneration && current.ContentId == currentContentId)
            return current.Data;

        using (this.summaryLock.EnterScope())
        {
            currentGeneration = Volatile.Read(ref this.summaryGeneration);
            current = Volatile.Read(ref this.summarySnapshot);
            if (current.Generation == currentGeneration && current.ContentId == currentContentId)
                return current.Data;

            var byPlugin = new Dictionary<Guid, List<(Guid Guid, string Name, bool IsDefault, bool IsEnabled, bool WantsActive, bool WantsPlugin)>>();

            using (this.profilesLock.EnterScope())
            {
                foreach (var profile in this.profiles)
                {
                    var isDefault = profile.IsDefaultProfile;
                    var isEnabled = profile.IsEnabled;
                    var wantsActive = profile.CheckWantsActiveFromGameState(currentContentId);
                    var name = profile.Name;
                    var guid = profile.Guid;

                    foreach (var entry in profile.Plugins)
                    {
                        var wantsPlugin = profile.WantsPlugin(entry.WorkingPluginId);
                        if (!wantsPlugin.HasValue)
                            continue;

                        if (!byPlugin.TryGetValue(entry.WorkingPluginId, out var members))
                        {
                            members = [];
                            byPlugin[entry.WorkingPluginId] = members;
                        }

                        members.Add((guid, name, isDefault, isEnabled, wantsActive, wantsPlugin.Value));
                    }
                }
            }

            var newCache = new Dictionary<Guid, ProfilePluginSummary>(byPlugin.Count);
            foreach (var (workingPluginId, members) in byPlugin)
            {
                var isWanted = members.Any(m => m.IsEnabled && m.WantsActive && m.WantsPlugin);
                var profileCount = members.Count;
                var isInDefault = members.Any(m => m.IsDefault);
                var memberGuids = members.Select(m => m.Guid).ToArray();

                string? disabledReason = null;
                if (!isInDefault && profileCount > 1)
                {
                    disabledReason = "此插件已加入多个合集，如需启用或禁用，请通过启用或禁用对应合集来操作\n如需在此处管理，请确保它只属于一个合集";
                }
                else if (profileCount == 1 && !members[0].IsEnabled)
                {
                    disabledReason = $"包含此插件的合集“{members[0].Name}”已被禁用\n请在合集管理器中启用该合集，以单独切换此插件";
                }
                else if (profileCount == 1 && !members[0].WantsActive)
                {
                    disabledReason = $"包含此插件的合集“{members[0].Name}”已激活，但未设置在当前角色上激活\n请修改该合集的设置，或将插件从该合集中移除，以单独切换此插件";
                }

                newCache[workingPluginId] = new ProfilePluginSummary(
                    isWanted,
                    profileCount,
                    isInDefault,
                    disabledReason,
                    memberGuids);
            }

            var nextSnapshot = new SummarySnapshot(currentContentId, currentGeneration, newCache);
            Volatile.Write(ref this.summarySnapshot, nextSnapshot);
            return newCache;
        }
    }

    private void LoadProfilesFromConfigInitially()
    {
        this.config.DefaultProfile ??= new ProfileModelV1();
        this.profiles.Add(new Profile(this, this.config.DefaultProfile, true, true));

        this.config.SavedProfiles ??= [];
        foreach (var profileModel in this.config.SavedProfiles)
        {
            this.profiles.Add(new Profile(this, profileModel, false, true));
        }

        this.config.QueueSave();
        Interlocked.Increment(ref this.summaryGeneration);
    }
}
