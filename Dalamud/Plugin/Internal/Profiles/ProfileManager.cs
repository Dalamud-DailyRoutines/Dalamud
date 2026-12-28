using System.Collections.Generic;
using System.Diagnostics;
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
using Dalamud.Utility.Internal;
using FFXIVClientStructs.FFXIV.Client.UI.Agent;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// Read-only cached summary of a plugin's enabled state and custom preset memberships.
/// </summary>
internal sealed record ProfilePluginSummary
(
    bool                IsWanted,
    int                 ProfileCount,
    IReadOnlyList<Guid> MemberProfileGuids
);

/// <summary>
/// Class responsible for managing plugin enabled states and user-created plugin presets (collections).
/// </summary>
[ServiceManager.BlockingEarlyLoadedService($"Data provider for {nameof(PluginManager)}.")]
internal partial class ProfileManager : IServiceType
{
    private static readonly ModuleLog            Log          = ModuleLog.Create<ProfileManager>();
    private static readonly ProfilePluginSummary EmptySummary = new(false, 0, []);

    private readonly DalamudConfiguration config;
    private readonly ProfileModelV1       pluginStatesStore;

    private readonly List<Profile> profiles       = [];
    private readonly Lock          profilesLock   = new();
    private readonly Lock          statesLock     = new();
    private readonly Lock          summaryLock    = new();
    private readonly SemaphoreSlim applySemaphore = new(1, 1);

    private long            summaryGeneration;
    private SummarySnapshot summarySnapshot = new(-1, []);

    private sealed record SummarySnapshot
    (
        long                                   Generation,
        Dictionary<Guid, ProfilePluginSummary> Data
    );

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileManager"/> class.
    /// </summary>
    /// <param name="config">Dalamud config.</param>
    [ServiceManager.ServiceConstructor]
    public ProfileManager(DalamudConfiguration config)
    {
        this.config            = config;
        this.pluginStatesStore = this.LoadProfilesFromConfigInitially();
    }

    /// <summary>
    /// Raised when profile definitions, plugin states, or plugin memberships change.
    /// </summary>
    public event Action? OnProfilesChanged;

    /// <summary>
    /// Gets a snapshot of all user-created presets (collections).
    /// </summary>
    public IReadOnlyList<Profile> Profiles
    {
        get
        {
            using (this.profilesLock.EnterScope())
                return this.profiles.ToArray();
        }
    }

    /// <summary>
    /// Gets a value indicating whether the profile manager is busy enabling/disabling plugins.
    /// </summary>
    public bool IsBusy => this.applySemaphore.CurrentCount == 0;

    /// <summary>
    /// Finds either the content ID of the currently logged in character, or the content ID of the character selected on the lobby screen.
    /// </summary>
    /// <returns>The character content ID if available; otherwise <see langword="null"/>.</returns>
    public static unsafe ulong? FindApplicableContentIdFromGameState()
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

    /// <summary>
    /// Builds lookup dictionaries for installed plugins keyed by working plugin ID and internal name.
    /// </summary>
    /// <param name="installed">The installed plugins snapshot.</param>
    /// <returns>Lookup dictionaries by working plugin ID and case-insensitive internal name.</returns>
    public static (Dictionary<Guid, LocalPlugin> ById, Dictionary<string, List<LocalPlugin>> ByInternalName) BuildInstalledLookups
        (IEnumerable<LocalPlugin> installed)
    {
        var byId           = new Dictionary<Guid, LocalPlugin>();
        var byInternalName = new Dictionary<string, List<LocalPlugin>>(StringComparer.OrdinalIgnoreCase);

        foreach (var plugin in installed)
        {
            var id = plugin.EffectiveWorkingPluginId;
            if (id != Guid.Empty)
                byId.TryAdd(id, plugin);

            var name = plugin.Manifest.InternalName;

            if (!string.IsNullOrEmpty(name))
            {
                if (!byInternalName.TryGetValue(name, out var candidates))
                {
                    candidates           = [];
                    byInternalName[name] = candidates;
                }

                candidates.Add(plugin);
            }
        }

        return (byId, byInternalName);
    }

    /// <summary>
    /// Resolves a collection entry to an installed plugin, falling back to internal name matching when the stored GUID is not installed.
    /// </summary>
    /// <param name="entry">The collection plugin entry.</param>
    /// <param name="installedById">Installed plugins keyed by working plugin ID.</param>
    /// <param name="installedByInternalName">Installed plugins grouped by case-insensitive internal name.</param>
    /// <returns>The resolved <see cref="LocalPlugin"/>, or <see langword="null"/> if not matched.</returns>
    public static LocalPlugin? ResolveInstalledPlugin
    (
        ProfilePluginEntry                             entry,
        IReadOnlyDictionary<Guid, LocalPlugin>         installedById,
        IReadOnlyDictionary<string, List<LocalPlugin>> installedByInternalName
    )
    {
        if (entry.WorkingPluginId != Guid.Empty && installedById.TryGetValue(entry.WorkingPluginId, out var exact))
            return exact;

        if (!string.IsNullOrEmpty(entry.InternalName) && installedByInternalName.TryGetValue(entry.InternalName, out var candidates))
        {
            var regular = candidates.FirstOrDefault(p => !p.IsDev);
            if (regular != null)
                return regular;

            if (candidates.Count == 1)
                return candidates[0];
        }

        return null;
    }

    /// <summary>
    /// Marks the cached profile plugin summary as dirty and raises <see cref="OnProfilesChanged"/>.
    /// </summary>
    public void NotifyProfileDataChanged()
    {
        Interlocked.Increment(ref this.summaryGeneration);
        this.OnProfilesChanged?.InvokeSafely();
    }

    /// <summary>
    /// Fast, lock-free read of whether a plugin is enabled in the plugin state store.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID.</param>
    /// <returns><see langword="true"/> if enabled; otherwise <see langword="false"/>.</returns>
    public bool GetWantStateFast(Guid workingPluginId) =>
        this.GetOrRebuildSummaryCache().TryGetValue(workingPluginId, out var summary) && summary.IsWanted;

    /// <summary>
    /// Tries to read the stored enabled state for a plugin from the plugin state store.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID.</param>
    /// <returns>The stored state, or <see langword="null"/> if not yet recorded.</returns>
    public bool? TryGetPluginEnabledState(Guid workingPluginId)
    {
        using (this.statesLock.EnterScope())
        {
            var entry = this.pluginStatesStore.Plugins.FirstOrDefault(x => x.WorkingPluginId == workingPluginId);
            return entry?.IsEnabled;
        }
    }

    /// <summary>
    /// Gets a snapshot of all working plugin IDs currently stored in the plugin state store.
    /// </summary>
    /// <returns>An array of working plugin IDs.</returns>
    public IReadOnlyList<Guid> GetStoredPluginStateIds()
    {
        using (this.statesLock.EnterScope())
            return this.pluginStatesStore.Plugins.Select(x => x.WorkingPluginId).ToArray();
    }

    /// <summary>
    /// Gets the cached profile summary for a plugin.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID.</param>
    /// <returns>The summary snapshot.</returns>
    public ProfilePluginSummary GetPluginProfileSummary(Guid workingPluginId) =>
        this.GetOrRebuildSummaryCache().TryGetValue(workingPluginId, out var summary) ?
            summary :
            EmptySummary;

    /// <summary>
    /// Reads the stored enabled state for a plugin, optionally initializing it with <paramref name="defaultState"/>.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <param name="internalName">The internal name of the plugin, if available.</param>
    /// <param name="defaultState">The default state to store if the plugin is not yet declared.</param>
    /// <param name="addIfNotDeclared">Whether to persist <paramref name="defaultState"/> when missing.</param>
    /// <returns>Whether the plugin shall be enabled.</returns>
    public Task<bool> GetWantStateAsync(Guid workingPluginId, string? internalName, bool defaultState, bool addIfNotDeclared = true)
    {
        bool? stored;
        var   added = false;

        using (this.statesLock.EnterScope())
        {
            var existing = this.pluginStatesStore.Plugins.FirstOrDefault(x => x.WorkingPluginId == workingPluginId);

            if (existing != null)
            {
                stored = existing.IsEnabled;
            }
            else if (addIfNotDeclared && workingPluginId != Guid.Empty)
            {
                this.pluginStatesStore.Plugins.Add
                (
                    new ProfileModelV1.ProfileModelV1Plugin
                    {
                        InternalName    = internalName,
                        WorkingPluginId = workingPluginId,
                        IsEnabled       = defaultState,
                    }
                );
                stored = defaultState;
                added  = true;
            }
            else
            {
                stored = null;
            }
        }

        if (added)
        {
            Log.Verbose("{Guid}({InternalName}) was not in plugin state store, adding with {Default}", workingPluginId, internalName, defaultState);
            this.config.QueueSave();
            this.NotifyProfileDataChanged();
        }

        return Task.FromResult(stored ?? false);
    }

    /// <summary>
    /// Persists the enabled state for a plugin in the plugin state store, and optionally applies its running state.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID.</param>
    /// <param name="internalName">The internal name of the plugin, if available.</param>
    /// <param name="enabled">The desired enabled state.</param>
    /// <param name="apply">Whether to immediately load or unload the installed plugin.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task SetPluginEnabledStateAsync(Guid workingPluginId, string? internalName, bool enabled, bool apply = false)
    {
        Debug.Assert(workingPluginId != Guid.Empty, "Trying to set state for empty guid");

        var changed = false;

        using (this.statesLock.EnterScope())
        {
            var existing = this.pluginStatesStore.Plugins.FirstOrDefault(x => x.WorkingPluginId == workingPluginId);

            if (existing != null)
            {
                if (existing.IsEnabled != enabled)
                {
                    existing.IsEnabled = enabled;
                    changed            = true;
                }

                if (!internalName.IsNullOrEmpty() && existing.InternalName != internalName)
                {
                    existing.InternalName = internalName;
                    changed               = true;
                }
            }
            else
            {
                this.pluginStatesStore.Plugins.Add
                (
                    new ProfileModelV1.ProfileModelV1Plugin
                    {
                        InternalName    = internalName,
                        WorkingPluginId = workingPluginId,
                        IsEnabled       = enabled,
                    }
                );
                changed = true;
            }
        }

        if (changed)
        {
            this.config.QueueSave();
            this.NotifyProfileDataChanged();
        }

        if (apply)
        {
            var pm              = Service<PluginManager>.Get();
            var installedPlugin = pm.InstalledPlugins.FirstOrDefault(x => x.EffectiveWorkingPluginId == workingPluginId);

            if (installedPlugin != null)
            {
                await pm.ApplyPluginRunningStateAsync(installedPlugin, enabled, PluginLoadReason.Installer);
            }
        }
    }

    /// <summary>
    /// Removes a plugin's persisted enabled state from the plugin state store.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID.</param>
    public void RemovePluginEnabledState(Guid workingPluginId)
    {
        int removed;

        using (this.statesLock.EnterScope())
        {
            removed = this.pluginStatesStore.Plugins.RemoveAll(x => x.WorkingPluginId == workingPluginId);
        }

        if (removed > 0)
        {
            this.config.QueueSave();
            this.NotifyProfileDataChanged();
        }
    }

    /// <summary>
    /// Check whether a plugin is declared in any user-created collection.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <returns>Whether the plugin is in any custom collection.</returns>
    public bool IsInAnyCustomProfile(Guid workingPluginId) =>
        this.GetPluginProfileSummary(workingPluginId).ProfileCount > 0;

    /// <summary>
    /// Add a new empty preset.
    /// </summary>
    /// <param name="name">Optional preset name.</param>
    /// <returns>The added profile.</returns>
    public Profile AddNewProfile(string? name = null)
    {
        Profile profile;

        using (this.profilesLock.EnterScope())
        {
            var baseName = name.IsNullOrWhitespace() ?
                               Loc.Localize("PluginProfilesNewProfile", "New Collection") :
                               name.Trim();

            var model = new ProfileModelV1
            {
                Guid          = Guid.NewGuid(),
                Name          = this.GenerateUniqueProfileName(baseName),
                IsEnabled     = false,
                StartupPolicy = ProfileModelV1.ProfileStartupPolicy.RememberState,
            };

            this.config.SavedProfiles!.Add(model);
            this.config.QueueSave();

            profile = new Profile(this, model);
            this.profiles.Add(profile);
        }

        this.NotifyProfileDataChanged();
        return profile;
    }

    /// <summary>
    /// Creates a new preset initialized with the specified plugin entries.
    /// </summary>
    /// <param name="name">Optional preset name.</param>
    /// <param name="plugins">Initial plugin entries.</param>
    /// <returns>The created profile.</returns>
    public Profile CreateProfileFromPlugins
    (
        string?                                                                     name,
        IReadOnlyList<(Guid WorkingPluginId, string? InternalName, bool IsEnabled)> plugins
    )
    {
        Profile profile;

        using (this.profilesLock.EnterScope())
        {
            var baseName = name.IsNullOrWhitespace() ?
                               Loc.Localize("PluginProfilesNewProfile", "New Collection") :
                               name.Trim();

            var model = new ProfileModelV1
            {
                Guid          = Guid.NewGuid(),
                Name          = this.GenerateUniqueProfileName(baseName),
                IsEnabled     = false,
                StartupPolicy = ProfileModelV1.ProfileStartupPolicy.RememberState,
            };

            var seenIds = new HashSet<Guid>();

            foreach (var (workingPluginId, internalName, isEnabled) in plugins)
            {
                if (workingPluginId != Guid.Empty && !seenIds.Add(workingPluginId))
                    continue;

                model.Plugins.Add
                (
                    new ProfileModelV1.ProfileModelV1Plugin
                    {
                        InternalName    = internalName,
                        WorkingPluginId = workingPluginId,
                        IsEnabled       = isEnabled,
                    }
                );
            }

            this.config.SavedProfiles!.Add(model);
            this.config.QueueSave();

            profile = new Profile(this, model);
            this.profiles.Add(profile);
        }

        this.NotifyProfileDataChanged();
        return profile;
    }

    /// <summary>
    /// Clone a specified profile.
    /// </summary>
    /// <param name="toClone">The profile to clone.</param>
    /// <returns>The cloned profile, or <see langword="null"/> if the profile data is invalid.</returns>
    public Profile CloneProfile(Profile toClone)
    {
        // Don't go through the share string here. It drops the plugin IDs, which are needed to tell apart
        // a regular plugin and a dev plugin with the same internal name.
        return this.CreateProfileFromPlugins
        (
            toClone.Name,
            toClone.Plugins.Select(x => (x.WorkingPluginId, (string?)x.InternalName, x.IsEnabled)).ToList()
        );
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
            if (modelV1.Plugins == null ||
                modelV1.Plugins.Any(p => p == null || string.IsNullOrWhiteSpace(p.InternalName)))
                return null;

            // Keep legacy activation fields normalized and character auto-apply disabled after import
            modelV1.IsEnabled           = false;
            modelV1.StartupPolicy       = ProfileModelV1.ProfileStartupPolicy.RememberState;
            modelV1.EnableForCharacters = false;
            modelV1.EnabledCharacters   = [];

            // Try to find matching plugins for all plugins in the profile
            var pm = Service<PluginManager>.Get();
            var (installedById, installedByInternalName) = BuildInstalledLookups(pm.InstalledPlugins);

            foreach (var plugin in modelV1.Plugins)
            {
                var entry           = new ProfilePluginEntry(plugin.InternalName, plugin.WorkingPluginId, plugin.IsEnabled);
                var installedPlugin = ResolveInstalledPlugin(entry, installedById, installedByInternalName);

                if (installedPlugin != null)
                {
                    Log.Information
                    (
                        "Satisfying plugin {InternalName} for profile {Name} with {Guid}",
                        plugin.InternalName,
                        newModel.Name,
                        installedPlugin.EffectiveWorkingPluginId
                    );
                    plugin.WorkingPluginId = installedPlugin.EffectiveWorkingPluginId;
                }
                else
                {
                    Log.Warning("Couldn't find plugin {InternalName} for profile {Name}", plugin.InternalName, newModel.Name);
                    plugin.WorkingPluginId = Guid.Empty;
                }
            }

            // Share strings only carry internal names, so entries that were distinct when exporting
            // (e.g. a regular and a dev version of the same plugin) may resolve to the same plugin here.
            modelV1.Plugins = modelV1.Plugins
                                     .GroupBy(x => x.InternalName, StringComparer.OrdinalIgnoreCase)
                                     .Select
                                     (group =>
                                         {
                                             var merged = group.First();
                                             merged.IsEnabled = group.Any(x => x.IsEnabled);
                                             return merged;
                                         }
                                     )
                                     .ToList();
        }
        else
        {
            throw new InvalidOperationException("Unsupported profile model version");
        }

        Profile profile;

        using (this.profilesLock.EnterScope())
        {
            newModel.Guid = Guid.NewGuid();
            newModel.Name = this.GenerateUniqueProfileName
            (
                newModel.Name.IsNullOrEmpty() ?
                    "Unknown Collection" :
                    newModel.Name
            );
            this.config.SavedProfiles!.Add(newModel);
            this.config.QueueSave();

            profile = new Profile(this, newModel);
            this.profiles.Add(profile);
        }

        this.NotifyProfileDataChanged();
        return profile;
    }

    /// <summary>
    /// Summary of a collection apply or deactivation execution.
    /// </summary>
    /// <param name="Succeeded">Number of plugins whose running state changed as requested.</param>
    /// <param name="Skipped">Number of plugins skipped because busy or not applicable for automatic load.</param>
    /// <param name="Failed">Number of plugins that failed to change running state.</param>
    internal readonly record struct PresetApplyResult
    (
        int Succeeded,
        int Skipped,
        int Failed
    );

    /// <summary>
    /// Applies a collection's plugin states to the plugin state store and applies running states.
    /// </summary>
    /// <param name="profile">The collection to apply.</param>
    /// <param name="exclusive">When <see langword="true"/>, disables all other plugins not declared enabled by this collection.</param>
    /// <param name="reason">The reason for applying states.</param>
    /// <returns>The execution summary.</returns>
    public async Task<PresetApplyResult> ApplyProfileAsync(Profile profile, bool exclusive = false, string reason = "ApplyProfile")
    {
        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            var entries   = profile.Plugins.ToArray();
            var installed = Service<PluginManager>.GetNullable()?.InstalledPlugins ?? [];
            var (installedById, installedByInternalName) = BuildInstalledLookups(installed);

            var resolvedEntries             = new List<(Guid WorkingPluginId, string? InternalName, bool IsEnabled)>(entries.Length);
            var resolvedEnabledInstalledIds = new HashSet<Guid>();
            var targetIds                   = new HashSet<Guid>();
            var missingEnabledCount         = 0;

            foreach (var entry in entries)
            {
                var resolved = ResolveInstalledPlugin(entry, installedById, installedByInternalName);

                if (resolved != null)
                {
                    var targetId = resolved.EffectiveWorkingPluginId;
                    resolvedEntries.Add((targetId, resolved.Manifest.InternalName, entry.IsEnabled));
                    targetIds.Add(targetId);
                    if (entry.IsEnabled)
                        resolvedEnabledInstalledIds.Add(targetId);
                }
                else
                {
                    if (entry.IsEnabled)
                        missingEnabledCount++;

                    if (entry.WorkingPluginId != Guid.Empty)
                        resolvedEntries.Add((entry.WorkingPluginId, entry.InternalName, entry.IsEnabled));
                }
            }

            if (exclusive && resolvedEnabledInstalledIds.Count == 0)
                throw new InvalidOperationException("该合集没有可启用的已安装插件，无法独占应用");

            using (this.statesLock.EnterScope())
            {
                this.UpsertPluginStatesLocked
                (
                    resolvedEntries,
                    exclusive ?
                        resolvedEnabledInstalledIds :
                        null
                );
            }

            this.config.QueueSave();
            this.NotifyProfileDataChanged();

            var applyResult = await this.ApplyAllWantStatesCoreAsync
                              (
                                  reason,
                                  exclusive ?
                                      null :
                                      targetIds
                              ).ConfigureAwait(false);
            return missingEnabledCount > 0 ?
                       applyResult with
                       {
                           Skipped = applyResult.Skipped + missingEnabledCount
                       } :
                       applyResult;
        }
        finally
        {
            this.applySemaphore.Release();
        }
    }

    /// <summary>
    /// Disables all plugins declared enabled by the specified collection and applies running states.
    /// </summary>
    /// <param name="profile">The collection to deactivate.</param>
    /// <param name="reason">The reason for applying states.</param>
    /// <returns>The execution summary.</returns>
    public async Task<PresetApplyResult> DeactivateProfileAsync(Profile profile, string reason = "DeactivateProfile")
    {
        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            var entries   = profile.Plugins.ToArray();
            var installed = Service<PluginManager>.GetNullable()?.InstalledPlugins ?? [];
            var (installedById, installedByInternalName) = BuildInstalledLookups(installed);

            var disableEntries = new List<(Guid WorkingPluginId, string? InternalName, bool IsEnabled)>();
            var targetIds      = new HashSet<Guid>();

            foreach (var entry in entries)
            {
                if (!entry.IsEnabled)
                    continue;

                var resolved = ResolveInstalledPlugin(entry, installedById, installedByInternalName);

                if (resolved != null)
                {
                    var targetId = resolved.EffectiveWorkingPluginId;
                    disableEntries.Add((targetId, resolved.Manifest.InternalName, false));
                    targetIds.Add(targetId);
                }
                else if (entry.WorkingPluginId != Guid.Empty)
                {
                    disableEntries.Add((entry.WorkingPluginId, entry.InternalName, false));
                }
            }

            using (this.statesLock.EnterScope())
            {
                this.UpsertPluginStatesLocked(disableEntries);
            }

            this.config.QueueSave();
            this.NotifyProfileDataChanged();

            return await this.ApplyAllWantStatesCoreAsync(reason, targetIds).ConfigureAwait(false);
        }
        finally
        {
            this.applySemaphore.Release();
        }
    }

    /// <summary>
    /// Applies all auto-apply collections targeting the specified character content ID,
    /// disabling plugins exclusively enabled in non-matching character-bound collections.
    /// </summary>
    /// <param name="characterContentId">The character content ID.</param>
    /// <param name="reason">The reason for applying states.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task ApplyCharacterLoginProfilesAsync(ulong characterContentId, string reason = "Login start")
    {
        if (characterContentId == 0)
            return;

        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            var charBound = this.Profiles
                                .Where(p => p.EnableForCharacters && p.GetEnabledCharactersSnapshot().Count > 0)
                                .ToArray();
            if (charBound.Length == 0)
                return;

            var installed = Service<PluginManager>.GetNullable()?.InstalledPlugins ?? [];
            var (installedById, installedByInternalName) = BuildInstalledLookups(installed);

            var desiredStates   = new Dictionary<Guid, (string? InternalName, bool IsEnabled)>();
            var matchedProfiles = new List<Profile>();

            // Pass 1: disable enabled entries from non-matching character-bound collections.
            foreach (var profile in charBound)
            {
                if (profile.CheckWantsActiveFromGameState(characterContentId))
                {
                    matchedProfiles.Add(profile);
                    continue;
                }

                foreach (var entry in profile.Plugins)
                {
                    if (!entry.IsEnabled)
                        continue;

                    var (targetId, internalName) = ResolveTarget(entry, installedById, installedByInternalName);
                    if (targetId == Guid.Empty)
                        continue;

                    desiredStates[targetId] = (internalName, false);
                }
            }

            // Pass 2: aggregate matching collections (OR on IsEnabled) and override Pass 1.
            var matchedDesired = new Dictionary<Guid, (string? InternalName, bool IsEnabled)>();

            foreach (var profile in matchedProfiles)
            {
                foreach (var entry in profile.Plugins)
                {
                    var (targetId, internalName) = ResolveTarget(entry, installedById, installedByInternalName);
                    if (targetId == Guid.Empty)
                        continue;

                    if (matchedDesired.TryGetValue(targetId, out var current))
                    {
                        matchedDesired[targetId] = (
                                                       !current.InternalName.IsNullOrEmpty() ?
                                                           current.InternalName :
                                                           internalName,
                                                       current.IsEnabled || entry.IsEnabled);
                    }
                    else
                    {
                        matchedDesired[targetId] = (internalName, entry.IsEnabled);
                    }
                }
            }

            foreach (var (targetId, state) in matchedDesired)
            {
                desiredStates[targetId] = state;
            }

            if (desiredStates.Count == 0)
                return;

            using (this.statesLock.EnterScope())
            {
                this.UpsertPluginStatesLocked(desiredStates.Select(kvp => (kvp.Key, kvp.Value.InternalName, kvp.Value.IsEnabled)));
            }

            this.config.QueueSave();
            this.NotifyProfileDataChanged();

            _ = await this.ApplyAllWantStatesCoreAsync(reason, desiredStates.Keys.ToHashSet()).ConfigureAwait(false);
        }
        finally
        {
            this.applySemaphore.Release();
        }
    }

    /// <summary>
    /// Applies the persisted plugin state store to all installed plugins.
    /// This will block until all plugins have been loaded/unloaded.
    /// </summary>
    /// <param name="reason">The reason for why we are applying states.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task ApplyAllWantStatesAsync(string reason)
    {
        await this.applySemaphore.WaitAsync().ConfigureAwait(false);

        try
        {
            await this.ApplyAllWantStatesCoreAsync(reason).ConfigureAwait(false);
        }
        finally
        {
            this.applySemaphore.Release();
        }
    }

    /// <summary>
    /// Deletes a preset without modifying plugin enabled states or unloading running plugins.
    /// </summary>
    /// <param name="profile">The profile to delete.</param>
    public void DeleteProfile(Profile profile)
    {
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
    /// Migrates empty-GUID entries matching <paramref name="internalName"/> to <paramref name="newGuid"/>
    /// in both the plugin state store and all collections, removing duplicates.
    /// </summary>
    /// <param name="internalName">InternalName of the plugin to migrate.</param>
    /// <param name="newGuid">Guid to use.</param>
    public void MigrateProfilesToGuidsForPlugin(string internalName, Guid newGuid)
    {
        if (internalName.IsNullOrEmpty() || newGuid == Guid.Empty)
            return;

        var storeMigrated = false;

        using (this.statesLock.EnterScope())
        {
            var emptyMatches = this.pluginStatesStore.Plugins
                                   .Where
                                   (plugin =>
                                        plugin.WorkingPluginId == Guid.Empty &&
                                        string.Equals(plugin.InternalName, internalName, StringComparison.OrdinalIgnoreCase)
                                   )
                                   .ToList();

            if (emptyMatches.Count > 0)
            {
                var hasExact = this.pluginStatesStore.Plugins.Any(x => x.WorkingPluginId == newGuid);

                if (hasExact)
                {
                    foreach (var empty in emptyMatches)
                        this.pluginStatesStore.Plugins.Remove(empty);

                    storeMigrated = true;
                    Log.Information("Removed {Count} duplicate empty-GUID plugin state store entry/entries for {Name}", emptyMatches.Count, internalName);
                }
                else
                {
                    emptyMatches[0].WorkingPluginId = newGuid;
                    for (var i = 1; i < emptyMatches.Count; i++)
                        this.pluginStatesStore.Plugins.Remove(emptyMatches[i]);

                    storeMigrated = true;
                    Log.Information("Migrated plugin state store entry {Name} to guid {Guid}", internalName, newGuid);
                }
            }
        }

        if (storeMigrated)
        {
            this.config.QueueSave();
            this.NotifyProfileDataChanged();
        }

        foreach (var profile in this.Profiles)
            profile.MigrateProfilesToGuidsForPlugin(internalName, newGuid);
    }

    /// <summary>
    /// Validate profiles for errors.
    /// </summary>
    /// <exception cref="Exception">Thrown when a profile is not sane.</exception>
    public void ParanoiaValidateProfiles()
    {
        foreach (var profile in this.Profiles)
        {
            var seenIds = new List<Guid>();

            foreach (var pluginEntry in profile.Plugins)
            {
                if (pluginEntry.WorkingPluginId != Guid.Empty && seenIds.Contains(pluginEntry.WorkingPluginId))
                    throw new Exception
                        ($"Plugin '{pluginEntry.WorkingPluginId}'('{pluginEntry.InternalName}') is twice in profile '{profile.Guid}'('{profile.Name}')");

                if (pluginEntry.WorkingPluginId != Guid.Empty)
                    seenIds.Add(pluginEntry.WorkingPluginId);
            }
        }
    }

    [GeneratedRegex(@" \(.* Mix\)")]
    private static partial Regex MixRegex();

    private static (Guid WorkingPluginId, string? InternalName) ResolveTarget
    (
        ProfilePluginEntry                             entry,
        IReadOnlyDictionary<Guid, LocalPlugin>         installedById,
        IReadOnlyDictionary<string, List<LocalPlugin>> installedByInternalName
    )
    {
        var resolved = ResolveInstalledPlugin(entry, installedById, installedByInternalName);
        if (resolved != null)
            return (resolved.EffectiveWorkingPluginId, resolved.Manifest.InternalName);

        return (entry.WorkingPluginId, entry.InternalName);
    }

    private void UpsertPluginStatesLocked
    (
        IEnumerable<(Guid WorkingPluginId, string? InternalName, bool IsEnabled)> entries,
        HashSet<Guid>?                                                            exclusiveKeepEnabledIds = null
    )
    {
        var byId = new Dictionary<Guid, ProfileModelV1.ProfileModelV1Plugin>(this.pluginStatesStore.Plugins.Count);

        foreach (var item in this.pluginStatesStore.Plugins)
        {
            if (item.WorkingPluginId != Guid.Empty)
                byId.TryAdd(item.WorkingPluginId, item);
        }

        foreach (var (workingPluginId, internalName, isEnabled) in entries)
        {
            if (workingPluginId == Guid.Empty)
                continue;

            if (byId.TryGetValue(workingPluginId, out var existing))
            {
                existing.IsEnabled = isEnabled;
                if (!internalName.IsNullOrEmpty())
                    existing.InternalName = internalName;
            }
            else
            {
                var created = new ProfileModelV1.ProfileModelV1Plugin
                {
                    InternalName    = internalName,
                    WorkingPluginId = workingPluginId,
                    IsEnabled       = isEnabled,
                };
                this.pluginStatesStore.Plugins.Add(created);
                byId[workingPluginId] = created;
            }
        }

        if (exclusiveKeepEnabledIds != null)
        {
            foreach (var item in this.pluginStatesStore.Plugins)
            {
                if (item.WorkingPluginId != Guid.Empty && !exclusiveKeepEnabledIds.Contains(item.WorkingPluginId))
                    item.IsEnabled = false;
            }
        }
    }

    private async Task<PresetApplyResult> ApplyAllWantStatesCoreAsync(string reason, IReadOnlySet<Guid>? targetPluginIds = null)
    {
        var succeeded = 0;
        var skipped   = 0;
        var failed    = 0;

        try
        {
            Log.Information("Getting want states... (reason={Reason})", reason);

            HashSet<Guid> wantedPluginIds;

            using (this.statesLock.EnterScope())
            {
                wantedPluginIds = this.pluginStatesStore.Plugins
                                      .Where(x => x.WorkingPluginId != Guid.Empty && x.IsEnabled)
                                      .Select(x => x.WorkingPluginId)
                                      .ToHashSet();
            }

            Log.Information
            (
                "Applying want states... (reason={Reason}, wantedCount={Count}, scoped={Scoped})",
                reason,
                wantedPluginIds.Count,
                targetPluginIds != null
            );

            var pending = new List<(LocalPlugin Plugin, bool WantThis, Task<bool> ApplyTask)>();
            var batchId = Guid.NewGuid();

            var pm = Service<PluginManager>.Get();

            foreach (var installedPlugin in pm.InstalledPlugins)
            {
                var pluginId = installedPlugin.EffectiveWorkingPluginId;
                if (targetPluginIds != null && !targetPluginIds.Contains(pluginId))
                    continue;

                var wantThis = wantedPluginIds.Contains(pluginId);

                if (wantThis && !installedPlugin.IsLoaded)
                {
                    if (!installedPlugin.ApplicableForAutomaticLoads)
                    {
                        Log.Warning("\t=> {Name} wanted active, but not applicable", installedPlugin.Manifest.InternalName);
                        skipped++;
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
                    var kind = wantThis ?
                                   PluginOperationKind.Enable :
                                   PluginOperationKind.Disable;
                    Log.Information("\t=> Skipping {Kind} for {Name} because another operation is in progress", kind, installedPlugin.Manifest.InternalName);
                    skipped++;
                    continue;
                }

                Log.Information
                (
                    "\t=> {Action} {Name}",
                    wantThis ?
                        "Enabling" :
                        "Disabling",
                    installedPlugin.Manifest.InternalName
                );
                pending.Add((installedPlugin, wantThis, applyTask));
            }

            foreach (var (installedPlugin, wantThis, applyTask) in pending)
            {
                try
                {
                    var ran = await applyTask.ConfigureAwait(false);

                    if (!ran)
                    {
                        skipped++;
                        continue;
                    }

                    var matchedTarget = wantThis ?
                                            installedPlugin.IsLoaded :
                                            !installedPlugin.IsLoaded;
                    if (matchedTarget)
                        succeeded++;
                    else
                        failed++;
                }
                catch (Exception e)
                {
                    failed++;
                    Log.Error(e, "Couldn't apply state for plugin {Name}", installedPlugin.Manifest.InternalName);
                }
            }

            Log.Information("Applied! (reason={Reason}, succeeded={Succeeded}, skipped={Skipped}, failed={Failed})", reason, succeeded, skipped, failed);
            return new PresetApplyResult(succeeded, skipped, failed);
        }
        finally
        {
            this.NotifyProfileDataChanged();
        }
    }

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
        var currentGeneration = Volatile.Read(ref this.summaryGeneration);
        var current           = Volatile.Read(ref this.summarySnapshot);

        if (current.Generation == currentGeneration)
            return current.Data;

        using (this.summaryLock.EnterScope())
        {
            currentGeneration = Volatile.Read(ref this.summaryGeneration);
            current           = Volatile.Read(ref this.summarySnapshot);
            if (current.Generation == currentGeneration)
                return current.Data;

            var                                    pm                      = Service<PluginManager>.GetNullable();
            Dictionary<Guid, LocalPlugin>?         installedById           = null;
            Dictionary<string, List<LocalPlugin>>? installedByInternalName = null;
            if (pm != null)
                (installedById, installedByInternalName) = BuildInstalledLookups(pm.InstalledPlugins);

            var stateByPlugin = new Dictionary<Guid, bool>();

            using (this.statesLock.EnterScope())
            {
                foreach (var entry in this.pluginStatesStore.Plugins)
                {
                    if (entry.WorkingPluginId != Guid.Empty)
                        stateByPlugin[entry.WorkingPluginId] = entry.IsEnabled;
                }
            }

            var       membersByPlugin = new Dictionary<Guid, List<Guid>>();
            Profile[] snapshot;
            using (this.profilesLock.EnterScope())
                snapshot = this.profiles.ToArray();

            foreach (var profile in snapshot)
            {
                var guid = profile.Guid;

                foreach (var entry in profile.Plugins)
                {
                    var targetId = installedById != null && installedByInternalName != null ?
                                       ResolveInstalledPlugin(entry, installedById, installedByInternalName)?.EffectiveWorkingPluginId ?? entry.WorkingPluginId :
                                       entry.WorkingPluginId;

                    if (targetId == Guid.Empty)
                        continue;

                    if (!membersByPlugin.TryGetValue(targetId, out var members))
                    {
                        members                   = [];
                        membersByPlugin[targetId] = members;
                    }

                    if (!members.Contains(guid))
                        members.Add(guid);
                }
            }

            var newCache = new Dictionary<Guid, ProfilePluginSummary>(stateByPlugin.Count + membersByPlugin.Count);

            foreach (var (workingPluginId, isWanted) in stateByPlugin)
            {
                if (membersByPlugin.TryGetValue(workingPluginId, out var members))
                {
                    newCache[workingPluginId] = new ProfilePluginSummary(isWanted, members.Count, members.ToArray());
                }
                else
                {
                    newCache[workingPluginId] = new ProfilePluginSummary(isWanted, 0, []);
                }
            }

            foreach (var (workingPluginId, members) in membersByPlugin)
            {
                if (!newCache.ContainsKey(workingPluginId))
                {
                    newCache[workingPluginId] = new ProfilePluginSummary(false, members.Count, members.ToArray());
                }
            }

            var nextSnapshot = new SummarySnapshot(currentGeneration, newCache);
            Volatile.Write(ref this.summarySnapshot, nextSnapshot);
            return newCache;
        }
    }

    private ProfileModelV1 LoadProfilesFromConfigInitially()
    {
        if (this.config.DefaultProfile is not ProfileModelV1 store)
        {
            store                      = new ProfileModelV1();
            this.config.DefaultProfile = store;
        }

        this.config.SavedProfiles ??= [];

        foreach (var profileModel in this.config.SavedProfiles)
        {
            this.profiles.Add(new Profile(this, profileModel));
        }

        var existingById = new Dictionary<Guid, ProfileModelV1.ProfileModelV1Plugin>();

        foreach (var entry in store.Plugins)
        {
            if (entry.WorkingPluginId != Guid.Empty)
                existingById.TryAdd(entry.WorkingPluginId, entry);
        }

        var changed              = false;
        var migratedCount        = 0;
        var characterBoundModels = new List<ProfileModelV1>();

        foreach (var profile in this.profiles)
        {
            if (profile.Model is not ProfileModelV1 modelV1)
                continue;

            var policy = modelV1.StartupPolicy ?? ProfileModelV1.ProfileStartupPolicy.RememberState;
            var legacyEnabled = policy switch
            {
                ProfileModelV1.ProfileStartupPolicy.AlwaysEnable  => true,
                ProfileModelV1.ProfileStartupPolicy.AlwaysDisable => false,
                _                                                 => modelV1.IsEnabled,
            };

            if (!modelV1.EnableForCharacters)
            {
                foreach (var entry in modelV1.Plugins)
                {
                    if (entry.WorkingPluginId == Guid.Empty)
                        continue;

                    var wantsActive = legacyEnabled && entry.IsEnabled;

                    if (existingById.TryGetValue(entry.WorkingPluginId, out var existing))
                    {
                        if (wantsActive && !existing.IsEnabled)
                        {
                            existing.IsEnabled = true;
                            migratedCount++;
                            changed = true;
                        }
                    }
                    else
                    {
                        var added = new ProfileModelV1.ProfileModelV1Plugin
                        {
                            InternalName    = entry.InternalName,
                            WorkingPluginId = entry.WorkingPluginId,
                            IsEnabled       = wantsActive,
                        };
                        store.Plugins.Add(added);
                        existingById[entry.WorkingPluginId] = added;
                        migratedCount++;
                        changed = true;
                    }
                }
            }
            else
            {
                characterBoundModels.Add(modelV1);

                // Collections that were turned off must not start applying themselves on login.
                // IsEnabled is always reset below, so RememberState can only be evaluated on the first migration.
                if (policy == ProfileModelV1.ProfileStartupPolicy.AlwaysDisable ||
                    (!legacyEnabled && !this.config.LegacyCollectionStateMigrated))
                {
                    modelV1.EnableForCharacters = false;
                    changed                     = true;
                }
            }

            if (modelV1.IsEnabled)
            {
                modelV1.IsEnabled = false;
                changed           = true;
            }

            if (modelV1.StartupPolicy is not (null or ProfileModelV1.ProfileStartupPolicy.RememberState))
            {
                modelV1.StartupPolicy = ProfileModelV1.ProfileStartupPolicy.RememberState;
                changed               = true;
            }
        }

        // Initialize plugins that only belong to character-bound collections as disabled,
        // without overriding entries already present in the store or enabled by non-character collections.
        foreach (var modelV1 in characterBoundModels)
        {
            foreach (var entry in modelV1.Plugins)
            {
                if (entry.WorkingPluginId == Guid.Empty || existingById.ContainsKey(entry.WorkingPluginId))
                    continue;

                var added = new ProfileModelV1.ProfileModelV1Plugin
                {
                    InternalName    = entry.InternalName,
                    WorkingPluginId = entry.WorkingPluginId,
                    IsEnabled       = false,
                };
                store.Plugins.Add(added);
                existingById[entry.WorkingPluginId] = added;
                migratedCount++;
                changed = true;
            }
        }

        if (!this.config.LegacyCollectionStateMigrated)
        {
            this.config.LegacyCollectionStateMigrated = true;
            changed                                   = true;
        }

        if (changed)
        {
            Log.Information("Migrated/normalized legacy collections into plugin state store ({Count} plugin state update(s))", migratedCount);
            this.config.QueueSave();
        }

        Interlocked.Increment(ref this.summaryGeneration);
        return store;
    }
}
