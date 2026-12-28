using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;

using Dalamud.Configuration.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Utility;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// Class representing a single user-created plugin collection.
/// </summary>
internal class Profile
{
    private static readonly ModuleLog Log = ModuleLog.Create<Profile>();

    private readonly ProfileManager manager;
    private readonly ProfileModelV1 modelV1;
    private readonly Lock profileLock = new();

    /// <summary>
    /// Initializes a new instance of the <see cref="Profile"/> class.
    /// </summary>
    /// <param name="manager">The manager this profile belongs to.</param>
    /// <param name="model">The model this profile is tied to.</param>
    public Profile(ProfileManager manager, ProfileModel model)
    {
        this.manager = manager;
        this.modelV1 = model as ProfileModelV1 ??
                       throw new ArgumentException("Model was null or unhandled version");

        Log.Verbose("Init profile {Guid} ({Name}) autoApply:{Enabled} policy:{Policy} plugins:{NumPlugins} with character filter:{EnableForCharacters} enabled characters:{NumEnabledCharacters}",
                    this.modelV1.Guid,
                    this.modelV1.Name,
                    this.modelV1.IsEnabled,
                    this.modelV1.StartupPolicy,
                    this.modelV1.Plugins.Count,
                    this.modelV1.EnableForCharacters,
                    this.modelV1.EnabledCharacters?.Count ?? 0);
    }

    /// <summary>
    /// Gets or sets this profile's name.
    /// </summary>
    public string Name
    {
        get
        {
            using (this.profileLock.EnterScope())
                return this.modelV1.Name;
        }
        set
        {
            using (this.profileLock.EnterScope())
                this.modelV1.Name = value;

            Service<DalamudConfiguration>.Get().QueueSave();
            this.manager.NotifyProfileDataChanged();
        }
    }

    /// <summary>
    /// Gets a value indicating whether this profile shall always be enabled at boot.
    /// </summary>
    public ProfileModelV1.ProfileStartupPolicy StartupPolicy
    {
        get
        {
            using (this.profileLock.EnterScope())
                return this.modelV1.StartupPolicy ?? ProfileModelV1.ProfileStartupPolicy.RememberState;
        }
    }

    /// <summary>
    /// Gets this profile's guid.
    /// </summary>
    public Guid Guid => this.modelV1.Guid;

    /// <summary>
    /// Gets a value indicating whether automatic application is enabled for this collection.
    /// </summary>
    public bool IsEnabled
    {
        get
        {
            using (this.profileLock.EnterScope())
                return this.modelV1.IsEnabled;
        }
    }

    /// <summary>
    /// Gets a value indicating whether this collection is filtered by specific characters.
    /// </summary>
    public bool EnableForCharacters
    {
        get
        {
            using (this.profileLock.EnterScope())
                return this.modelV1.EnableForCharacters;
        }
    }

    /// <summary>
    /// Gets all plugins declared in this profile.
    /// </summary>
    public IEnumerable<ProfilePluginEntry> Plugins
    {
        get
        {
            using (this.profileLock.EnterScope())
                return this.modelV1.Plugins.Select(x => new ProfilePluginEntry(x.InternalName, x.WorkingPluginId, x.IsEnabled)).ToList();
        }
    }

    /// <summary>
    /// Gets this profile's underlying model.
    /// </summary>
    public ProfileModel Model => this.modelV1;

    /// <summary>
    /// Updates <see cref="EnableForCharacters"/> while keeping legacy activation fields normalized for downgrade safety.
    /// </summary>
    /// <param name="enabled">Whether character-scoped auto-apply is enabled.</param>
    public void SetCharacterAutoApply(bool enabled)
    {
        using (this.profileLock.EnterScope())
        {
            this.modelV1.IsEnabled = false;
            this.modelV1.StartupPolicy = ProfileModelV1.ProfileStartupPolicy.RememberState;
            this.modelV1.EnableForCharacters = enabled;
        }

        Log.Verbose("Set character auto-apply state {State} for {Guid}", enabled, this.modelV1.Guid);

        Service<DalamudConfiguration>.Get().QueueSave();
        this.manager.NotifyProfileDataChanged();
    }

    /// <summary>
    /// Adds a character to this collection's enabled character list if not already present.
    /// </summary>
    /// <param name="displayName">The character display name.</param>
    /// <param name="contentId">The character content ID.</param>
    /// <param name="serverName">The character home world name.</param>
    /// <returns><see langword="true"/> if the character was added; otherwise <see langword="false"/>.</returns>
    public bool AddEnabledCharacter(string displayName, ulong contentId, string serverName)
    {
        var added = false;
        using (this.profileLock.EnterScope())
        {
            this.modelV1.EnabledCharacters ??= [];
            if (this.modelV1.EnabledCharacters.All(x => x.ContentId != contentId))
            {
                this.modelV1.EnabledCharacters.Add(new ProfileModelV1.ProfileModelV1Character(displayName, contentId, serverName));
                added = true;
            }
        }

        if (added)
        {
            Service<DalamudConfiguration>.Get().QueueSave();
            this.manager.NotifyProfileDataChanged();
        }

        return added;
    }

    /// <summary>
    /// Removes a character from this collection's enabled character list.
    /// </summary>
    /// <param name="contentId">The character content ID to remove.</param>
    /// <returns><see langword="true"/> if a character was removed; otherwise <see langword="false"/>.</returns>
    public bool RemoveEnabledCharacter(ulong contentId)
    {
        var removed = false;
        using (this.profileLock.EnterScope())
        {
            if (this.modelV1.EnabledCharacters != null)
                removed = this.modelV1.EnabledCharacters.RemoveAll(x => x.ContentId == contentId) > 0;
        }

        if (removed)
        {
            Service<DalamudConfiguration>.Get().QueueSave();
            this.manager.NotifyProfileDataChanged();
        }

        return removed;
    }

    /// <summary>
    /// Returns a snapshot of characters bound to this collection.
    /// </summary>
    /// <returns>A read-only list of character tuples.</returns>
    public IReadOnlyList<(ulong ContentId, string DisplayName, string ServerName)> GetEnabledCharactersSnapshot()
    {
        using (this.profileLock.EnterScope())
        {
            if (this.modelV1.EnabledCharacters == null || this.modelV1.EnabledCharacters.Count == 0)
                return [];

            return this.modelV1.EnabledCharacters
                       .Select(x => (x.ContentId, x.DisplayName, x.ServerName))
                       .ToArray();
        }
    }

    /// <summary>
    /// Check if this profile contains a specific plugin, and if it is enabled.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <returns>Null if this profile does not declare the plugin, true if the profile declares the plugin and wants it enabled, false if the profile declares the plugin and does not want it enabled.</returns>
    public bool? WantsPlugin(Guid workingPluginId)
    {
        using (this.profileLock.EnterScope())
        {
            var entry = this.modelV1.Plugins.FirstOrDefault(x => x.WorkingPluginId == workingPluginId);
            return entry?.IsEnabled;
        }
    }

    /// <summary>
    /// Adds a plugin to this collection or updates its desired state without affecting global plugin states or running plugins.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <param name="internalName">The internal name of the plugin, if available.</param>
    /// <param name="state">Whether the plugin should be enabled when this collection is applied.</param>
    /// <param name="currentlyInstalledIds">Optional set of currently installed plugin IDs used to match and deduplicate stale entries.</param>
    public void AddOrUpdatePlugin(Guid workingPluginId, string? internalName, bool state, IReadOnlySet<Guid>? currentlyInstalledIds = null)
    {
        Debug.Assert(workingPluginId != Guid.Empty, "Trying to add plugin with empty guid");

        using (this.profileLock.EnterScope())
        {
            var existing = this.modelV1.Plugins.FirstOrDefault(x => x.WorkingPluginId == workingPluginId);
            if (existing != null)
            {
                existing.IsEnabled = state;
                if (!internalName.IsNullOrEmpty())
                {
                    existing.InternalName = internalName;
                    this.modelV1.Plugins.RemoveAll(x => !ReferenceEquals(x, existing) && IsStaleMatch(x, internalName, currentlyInstalledIds));
                }
            }
            else if (!internalName.IsNullOrEmpty())
            {
                var staleMatches = this.modelV1.Plugins.Where(x => IsStaleMatch(x, internalName, currentlyInstalledIds)).ToList();
                if (staleMatches.Count > 0)
                {
                    var target = staleMatches[0];
                    target.WorkingPluginId = workingPluginId;
                    target.IsEnabled = state;
                    target.InternalName = internalName;

                    for (var i = 1; i < staleMatches.Count; i++)
                        this.modelV1.Plugins.Remove(staleMatches[i]);
                }
                else
                {
                    this.modelV1.Plugins.Add(new ProfileModelV1.ProfileModelV1Plugin
                    {
                        InternalName = internalName,
                        WorkingPluginId = workingPluginId,
                        IsEnabled = state,
                    });
                }
            }
            else
            {
                this.modelV1.Plugins.Add(new ProfileModelV1.ProfileModelV1Plugin
                {
                    InternalName = internalName,
                    WorkingPluginId = workingPluginId,
                    IsEnabled = state,
                });
            }
        }

        Log.Information("Updated plugin {Plugin}({Guid}) in profile {Profile} with state {State}", internalName, workingPluginId, this.Guid, state);
        Service<DalamudConfiguration>.Get().QueueSave();
        this.manager.NotifyProfileDataChanged();
    }

    /// <summary>
    /// Removes a plugin from this collection without affecting global plugin states or running plugins.
    /// </summary>
    /// <param name="workingPluginId">The ID of the plugin.</param>
    /// <param name="internalName">Optional internal name used to remove stale entries when the ID is not found.</param>
    /// <param name="currentlyInstalledIds">Optional set of currently installed plugin IDs used to identify stale entries.</param>
    public void RemovePlugin(Guid workingPluginId, string? internalName = null, IReadOnlySet<Guid>? currentlyInstalledIds = null)
    {
        var removed = 0;
        using (this.profileLock.EnterScope())
        {
            if (workingPluginId != Guid.Empty)
                removed = this.modelV1.Plugins.RemoveAll(x => x.WorkingPluginId == workingPluginId);

            if (removed == 0 && !internalName.IsNullOrEmpty())
                removed = this.modelV1.Plugins.RemoveAll(x => IsStaleMatch(x, internalName, currentlyInstalledIds));
        }

        if (removed == 0)
            return;

        Log.Information("Removed {Count} entry/entries for plugin {Plugin}({Guid}) from profile {Profile}", removed, internalName, workingPluginId, this.Guid);
        Service<DalamudConfiguration>.Get().QueueSave();
        this.manager.NotifyProfileDataChanged();
    }

    /// <summary>
    /// Check if this profile wants to be active based on the current game state and its policy.
    /// Separate from <see cref="IsEnabled"/> - a profile may be enabled, but not want to be active in the current game state.
    /// </summary>
    /// <param name="currentCharacterContentId">The content ID of the character we are logged in with, or about to log in with.</param>
    /// <returns>Whether the profile wants to be active.</returns>
    public bool CheckWantsActiveFromGameState(ulong currentCharacterContentId)
    {
        using (this.profileLock.EnterScope())
        {
            if (!this.modelV1.EnableForCharacters)
                return true;

            return this.modelV1.EnabledCharacters?.Any(x => x.ContentId == currentCharacterContentId) == true;
        }
    }

    /// <summary>
    /// Migrates empty-GUID entries matching <paramref name="internalName"/> to <paramref name="newGuid"/> and removes duplicates.
    /// </summary>
    /// <param name="internalName">InternalName of the plugin to migrate.</param>
    /// <param name="newGuid">Guid to use.</param>
    public void MigrateProfilesToGuidsForPlugin(string internalName, Guid newGuid)
    {
        if (internalName.IsNullOrEmpty() || newGuid == Guid.Empty)
            return;

        var migrated = false;
        using (this.profileLock.EnterScope())
        {
            var emptyMatches = this.modelV1.Plugins
                                   .Where(x => x.WorkingPluginId == Guid.Empty &&
                                               string.Equals(x.InternalName, internalName, StringComparison.OrdinalIgnoreCase))
                                   .ToList();
            if (emptyMatches.Count == 0)
                return;

            var hasExact = this.modelV1.Plugins.Any(x => x.WorkingPluginId == newGuid);
            if (hasExact)
            {
                foreach (var empty in emptyMatches)
                    this.modelV1.Plugins.Remove(empty);

                migrated = true;
                Log.Information("Removed {Count} duplicate empty-GUID entry/entries for plugin {Name} in profile {Profile}", emptyMatches.Count, internalName, this);
            }
            else
            {
                emptyMatches[0].WorkingPluginId = newGuid;
                for (var i = 1; i < emptyMatches.Count; i++)
                    this.modelV1.Plugins.Remove(emptyMatches[i]);

                migrated = true;
                Log.Information("Migrated profile {Profile} plugin {Name} to guid {Guid}", this, internalName, newGuid);
            }
        }

        if (migrated)
        {
            Service<DalamudConfiguration>.Get().QueueSave();
            this.manager.NotifyProfileDataChanged();
        }
    }

    /// <inheritdoc/>
    public override string ToString() => $"{this.Guid} ({this.Name})";

    private static bool IsStaleMatch(
        ProfileModelV1.ProfileModelV1Plugin entry,
        string internalName,
        IReadOnlySet<Guid>? currentlyInstalledIds) =>
        string.Equals(entry.InternalName, internalName, StringComparison.OrdinalIgnoreCase) &&
        (entry.WorkingPluginId == Guid.Empty ||
         (currentlyInstalledIds != null && !currentlyInstalledIds.Contains(entry.WorkingPluginId)));
}
