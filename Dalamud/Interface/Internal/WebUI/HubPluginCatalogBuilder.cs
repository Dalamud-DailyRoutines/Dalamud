using System;
using System.Collections.Generic;
using System.Linq;

using Dalamud.Configuration.Internal;
using Dalamud.Game.Player;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Builds plugin catalog, profile, and toggle-eligibility snapshots for the unified Hub window.
/// </summary>
internal sealed class HubPluginCatalogBuilder
{
    private readonly DalamudConfiguration configuration;

    public HubPluginCatalogBuilder(DalamudConfiguration configuration) =>
        this.configuration = configuration;

    public HubContracts.HubPluginsSnapshot BuildSnapshot()
    {
        var pluginManager  = Service<PluginManager>.GetNullable();
        var profileManager = Service<ProfileManager>.GetNullable();
        if (pluginManager is null)
        {
            return new HubContracts.HubPluginsSnapshot(
                false,
                false,
                false,
                PluginManager.DalamudApiLevel,
                0,
                Array.Empty<string>(),
                Array.Empty<HubContracts.InstalledPluginDto>(),
                Array.Empty<HubContracts.AvailablePluginDto>(),
                Array.Empty<HubContracts.ProfileDto>());
        }

        var catalog = CollectCatalogSnapshot(pluginManager);
        var installedNames = new HashSet<string>(
            catalog.InstalledRaw.Select(p => p.InternalName).Where(n => !string.IsNullOrEmpty(n)),
            StringComparer.OrdinalIgnoreCase);

        var installedDtos = new List<HubContracts.InstalledPluginDto>(catalog.InstalledRaw.Count);
        foreach (var plugin in catalog.InstalledRaw)
            installedDtos.Add(this.BuildInstalledPluginDto(plugin, pluginManager, profileManager, catalog));

        var availableDtos = new List<HubContracts.AvailablePluginDto>(catalog.AvailableRaw.Count);
        foreach (var manifest in catalog.AvailableRaw)
            availableDtos.Add(BuildAvailablePluginDto(manifest, pluginManager, installedNames));

        var profiles = BuildProfileDtos(profileManager, catalog.InstalledRaw);

        return new HubContracts.HubPluginsSnapshot(
            PluginsReady: catalog.PluginsReady,
            ReposReady: catalog.ReposReady,
            SafeMode: catalog.SafeMode,
            ApiLevel: PluginManager.DalamudApiLevel,
            UpdatableCount: catalog.UpdatesByInternal.Count,
            FailedRepos: catalog.FailedRepos,
            Installed: installedDtos,
            Available: availableDtos,
            Profiles: profiles);
    }

    public bool ComputeCanToggle
    (
        LocalPlugin     plugin,
        PluginManager   pluginManager,
        ProfileManager? profileManager,
        out string?     reason
    )
    {
        reason = null;

        if (pluginManager.SafeMode)
        {
            reason = "Safe Mode active";
            return false;
        }

        if (plugin.IsBanned)
        {
            reason = string.IsNullOrEmpty(plugin.BanReason) ? "Plugin is banned" : plugin.BanReason;
            return false;
        }

        if (plugin.IsOutdated)
        {
            reason = $"Outdated API level ({plugin.Manifest.DalamudApiLevel} != {PluginManager.DalamudApiLevel})";
            return false;
        }

        if (profileManager is not null && this.configuration.ProfilesEnabled)
        {
            List<Profile> matched;
            using (profileManager.GetSyncScope())
            {
                matched = profileManager.Profiles
                                        .Where(p => p.WantsPlugin(plugin.EffectiveWorkingPluginId) is not null)
                                        .ToList();
            }

            if (matched.Count > 1)
            {
                reason = "Managed by multiple profiles";
                return false;
            }

            if (matched.Count == 1 && !matched[0].IsDefaultProfile)
            {
                if (!matched[0].IsEnabled)
                {
                    reason = $"Profile '{matched[0].Name}' is disabled";
                    return false;
                }

                var contentId = Service<PlayerState>.GetNullable()?.ContentId ?? 0;
                if (!matched[0].CheckWantsActiveFromGameState(contentId))
                {
                    reason = $"Profile '{matched[0].Name}' inactive for character";
                    return false;
                }
            }
        }

        return true;
    }

    internal static LocalPlugin? FindInstalledByWorkingId(PluginManager pluginManager, Guid workingId)
    {
        using (pluginManager.GetSyncScope())
        {
            return pluginManager.InstalledPlugins.FirstOrDefault(p => p.EffectiveWorkingPluginId == workingId);
        }
    }

    internal static Profile ResolveTargetProfile(ProfileManager profileManager, LocalPlugin plugin)
    {
        using (profileManager.GetSyncScope())
        {
            var matched = profileManager.Profiles
                                        .Where(p => p.WantsPlugin(plugin.EffectiveWorkingPluginId) is not null)
                                        .ToList();
            return matched.Count == 1 ? matched[0] : profileManager.DefaultProfile;
        }
    }

    private static CatalogSnapshot CollectCatalogSnapshot(PluginManager pluginManager)
    {
        using (pluginManager.GetSyncScope())
        {
            var pluginsReady = pluginManager.PluginsReady;
            var reposReady   = pluginManager.HasLoadedRepos ||
                               (pluginManager.Repos.Count > 0 &&
                                pluginManager.Repos.All(
                                    r => r.State is PluginRepositoryState.Success or PluginRepositoryState.Fail));
            var safeMode     = pluginManager.SafeMode;

            var installedRaw = new List<LocalPlugin>(pluginManager.InstalledPlugins);
            var availableRaw = new List<RemotePluginManifest>(pluginManager.AvailablePlugins);

            var updatesByWorkingId = new Dictionary<Guid, AvailablePluginUpdate>();
            var updatesByInternal  = new Dictionary<string, AvailablePluginUpdate>(StringComparer.OrdinalIgnoreCase);
            foreach (var upd in pluginManager.UpdatablePlugins)
            {
                updatesByWorkingId.TryAdd(upd.InstalledPlugin.EffectiveWorkingPluginId, upd);
                if (!string.IsNullOrEmpty(upd.InstalledPlugin.InternalName))
                    updatesByInternal.TryAdd(upd.InstalledPlugin.InternalName, upd);
            }

            var remoteByRepoAndName = new Dictionary<(string Repo, string Name), RemotePluginManifest>();
            var remoteByKey         = new Dictionary<string, RemotePluginManifest>(StringComparer.OrdinalIgnoreCase);
            foreach (var rm in availableRaw)
            {
                if (string.IsNullOrEmpty(rm.InternalName))
                    continue;

                var repoKey = NormalizeRepoKey(rm.SourceRepo?.PluginMasterUrl);
                remoteByRepoAndName.TryAdd((repoKey, rm.InternalName.ToLowerInvariant()), rm);
                remoteByKey.TryAdd(rm.InternalName, rm);
            }

            var failedRepos = pluginManager.Repos
                                           .Where(r => r.IsEnabled && r.State == PluginRepositoryState.Fail)
                                           .Select(r => r.PluginMasterUrl)
                                           .ToList();

            return new CatalogSnapshot(
                pluginsReady,
                reposReady,
                safeMode,
                installedRaw,
                availableRaw,
                updatesByWorkingId,
                updatesByInternal,
                remoteByRepoAndName,
                remoteByKey,
                failedRepos);
        }
    }

    private HubContracts.InstalledPluginDto BuildInstalledPluginDto
    (
        LocalPlugin     plugin,
        PluginManager   pluginManager,
        ProfileManager? profileManager,
        CatalogSnapshot catalog
    )
    {
        var manifest     = plugin.Manifest;
        var internalName = manifest?.InternalName ?? plugin.InternalName ?? string.Empty;
        var displayName  = string.IsNullOrEmpty(plugin.Name) ? internalName : plugin.Name;
        var repoKey      = NormalizeRepoKey(manifest?.InstalledFromUrl);

        if (!catalog.RemoteByRepoAndName.TryGetValue((repoKey, internalName.ToLowerInvariant()), out var remote) &&
            !string.IsNullOrEmpty(internalName))
            catalog.RemoteByKey.TryGetValue(internalName, out remote);

        var wid = plugin.EffectiveWorkingPluginId;
        if (!catalog.UpdatesByWorkingId.TryGetValue(wid, out var update) &&
            !string.IsNullOrEmpty(internalName))
            catalog.UpdatesByInternal.TryGetValue(internalName, out update);

        var isFav      = this.configuration.FavoritePluginInternalName.Contains(internalName);
        var isPinned   = this.configuration.PinnedPluginInternalName.Contains(internalName);
        var hasOptIn   = this.configuration.PluginTestingOptIns.Any(
            x => string.Equals(x.InternalName, internalName, StringComparison.OrdinalIgnoreCase));
        var canTesting = remote is not null && !remote.IsTestingExclusive && pluginManager.CanUseTesting(remote);
        var canToggle  = this.ComputeCanToggle(plugin, pluginManager, profileManager, out var blockReason);

        var cfgFile = string.IsNullOrEmpty(internalName)
                          ? null
                          : pluginManager.PluginConfigs.GetConfigFile(internalName);
        var cfgDir  = string.IsNullOrEmpty(internalName)
                          ? null
                          : pluginManager.PluginConfigs.GetConfigDirectory(internalName);

        var updateVer = update is null
                            ? null
                            : (update.UseTesting
                                   ? update.UpdateManifest?.TestingAssemblyVersion
                                   : update.UpdateManifest?.AssemblyVersion)?.ToString();

        var rawTags = (IReadOnlyList<string>?)manifest?.Tags
                      ?? (IReadOnlyList<string>?)remote?.Tags
                      ?? Array.Empty<string>();
        var tags = rawTags.Where(t => !string.IsNullOrWhiteSpace(t)).ToArray();

        return new HubContracts.InstalledPluginDto(
            WorkingId: wid.ToString(),
            InternalName: internalName,
            Name: displayName,
            Author: manifest?.Author,
            Punchline: manifest?.Punchline ?? remote?.Punchline,
            Description: manifest?.Description ?? remote?.Description,
            Version: plugin.EffectiveVersion?.ToString() ?? "0.0.0.0",
            State: plugin.State.ToString(),
            IsLoaded: plugin.IsLoaded,
            IsDev: plugin.IsDev,
            IsTesting: plugin.IsTesting,
            IsOutdated: plugin.IsOutdated,
            IsBanned: plugin.IsBanned,
            BanReason: plugin.BanReason,
            IsFavorite: isFav,
            IsPinned: isPinned,
            HasMainUi: plugin.State == PluginState.Loaded &&
                       (plugin.DalamudInterface?.LocalUiBuilder.HasMainUi ?? false),
            HasConfigUi: plugin.State == PluginState.Loaded &&
                         (plugin.DalamudInterface?.LocalUiBuilder.HasConfigUi ?? false),
            HasUpdate: update is not null,
            UpdateVersion: updateVer,
            RepoUrl: plugin.IsDev ? "DevPlugin" : manifest?.InstalledFromUrl,
            IconUrl: manifest?.IconUrl ?? remote?.IconUrl,
            Tags: tags,
            CanToggle: canToggle,
            ToggleBlockReason: blockReason,
            HasTestingOptIn: hasOptIn,
            CanUseTesting: canTesting,
            HasConfigFile: cfgFile?.Exists ?? false,
            HasConfigDir: cfgDir?.Exists ?? false);
    }

    private static HubContracts.AvailablePluginDto BuildAvailablePluginDto
    (
        RemotePluginManifest manifest,
        PluginManager        pluginManager,
        HashSet<string>      installedNames
    )
    {
        var effectiveApi = pluginManager.UseTesting(manifest) && manifest.TestingDalamudApiLevel.HasValue
                               ? manifest.TestingDalamudApiLevel.Value
                               : manifest.DalamudApiLevel;
        var minVer    = manifest.MinimumDalamudVersion;
        var supported = effectiveApi == PluginManager.DalamudApiLevel &&
                        (minVer is null || minVer <= Versioning.GetAssemblyVersionParsed());
        var internalName = manifest.InternalName ?? string.Empty;
        var tags = ((IReadOnlyList<string>?)manifest.Tags ?? Array.Empty<string>())
                   .Where(t => !string.IsNullOrWhiteSpace(t))
                   .ToArray();

        return new HubContracts.AvailablePluginDto(
            InternalName: internalName,
            Name: manifest.Name,
            Author: manifest.Author,
            Punchline: manifest.Punchline,
            Description: manifest.Description,
            Version: manifest.AssemblyVersion?.ToString() ?? "0.0.0.0",
            TestingVersion: manifest.TestingAssemblyVersion?.ToString(),
            RepoUrl: manifest.SourceRepo?.PluginMasterUrl ?? string.Empty,
            IconUrl: manifest.IconUrl,
            ProjectUrl: manifest.RepoUrl,
            DownloadCount: manifest.DownloadCount,
            LastUpdate: manifest.LastUpdate,
            Tags: tags,
            IsInstalled: !string.IsNullOrEmpty(internalName) && installedNames.Contains(internalName),
            IsTestingExclusive: manifest.IsTestingExclusive,
            IsSupported: supported,
            CanUseTesting: pluginManager.CanUseTesting(manifest),
            Changelog: manifest.Changelog);
    }

    private static IReadOnlyList<HubContracts.ProfileDto> BuildProfileDtos
    (
        ProfileManager?            profileManager,
        IReadOnlyList<LocalPlugin> installedRaw
    )
    {
        if (profileManager is null)
            return Array.Empty<HubContracts.ProfileDto>();

        var installedByWid  = new Dictionary<Guid, LocalPlugin>();
        var installedByName = new Dictionary<string, LocalPlugin>(StringComparer.OrdinalIgnoreCase);
        foreach (var plugin in installedRaw)
        {
            installedByWid.TryAdd(plugin.EffectiveWorkingPluginId, plugin);
            if (!string.IsNullOrEmpty(plugin.InternalName))
                installedByName.TryAdd(plugin.InternalName, plugin);
        }

        using (profileManager.GetSyncScope())
        {
            return profileManager.Profiles
                                 .Select(p =>
                                 {
                                     var entries    = p.Plugins.ToArray();
                                     var pluginDtos = new List<HubContracts.ProfilePluginDto>(entries.Length);
                                     foreach (var entry in entries)
                                     {
                                         if (!installedByWid.TryGetValue(entry.WorkingPluginId, out var matched) &&
                                             !string.IsNullOrEmpty(entry.InternalName))
                                             installedByName.TryGetValue(entry.InternalName, out matched);

                                         var internalName = entry.InternalName ?? matched?.InternalName ?? string.Empty;
                                         var displayName  = !string.IsNullOrEmpty(matched?.Name)
                                                                ? matched.Name
                                                                : (!string.IsNullOrEmpty(internalName)
                                                                       ? internalName
                                                                       : entry.WorkingPluginId.ToString());

                                         pluginDtos.Add(new HubContracts.ProfilePluginDto(
                                             entry.WorkingPluginId.ToString(),
                                             internalName,
                                             displayName,
                                             entry.IsEnabled,
                                             matched is not null));
                                     }

                                     return new HubContracts.ProfileDto(
                                         p.Guid.ToString(),
                                         p.Name,
                                         p.IsEnabled,
                                         p.IsDefaultProfile,
                                         p.StartupPolicy.ToString(),
                                         entries.Length,
                                         pluginDtos);
                                 })
                                 .ToArray();
        }
    }

    private sealed record CatalogSnapshot(
        bool                                                         PluginsReady,
        bool                                                         ReposReady,
        bool                                                         SafeMode,
        List<LocalPlugin>                                            InstalledRaw,
        List<RemotePluginManifest>                                   AvailableRaw,
        Dictionary<Guid, AvailablePluginUpdate>                      UpdatesByWorkingId,
        Dictionary<string, AvailablePluginUpdate>                    UpdatesByInternal,
        Dictionary<(string Repo, string Name), RemotePluginManifest> RemoteByRepoAndName,
        Dictionary<string, RemotePluginManifest>                     RemoteByKey,
        List<string>                                                 FailedRepos);

    private static string NormalizeRepoKey(string? url) =>
        string.IsNullOrWhiteSpace(url) ? string.Empty : url.Trim().ToLowerInvariant();
}
