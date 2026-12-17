using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Game.Player;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Orchestrates plugin catalog, lifecycle, update, and profile actions for the unified Hub window.
/// </summary>
internal sealed class HubPluginsService
{
    private static readonly ModuleLog Log = ModuleLog.Create<HubPluginsService>();

    private readonly DalamudConfiguration configuration;
    private readonly Framework            framework;
    private readonly Action               onStateChanged;
    private readonly Action<HubContracts.HubBusyState> onBusyChanged;

    private int busyFlag;

    public HubPluginsService
    (
        DalamudConfiguration                 configuration,
        Framework                            framework,
        Action                               onStateChanged,
        Action<HubContracts.HubBusyState>    onBusyChanged
    )
    {
        this.configuration  = configuration;
        this.framework      = framework;
        this.onStateChanged = onStateChanged;
        this.onBusyChanged  = onBusyChanged;
    }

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

    public async Task TogglePluginAsync(string workingIdText, bool enable)
    {
        if (!this.TryBeginBusy("toggle", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var pluginManager  = Service<PluginManager>.Get();
            var profileManager = Service<ProfileManager>.Get();
            var plugin         = FindInstalledByWorkingId(pluginManager, wid)
                                 ?? throw new InvalidOperationException("Plugin not found.");

            if (!this.ComputeCanToggle(plugin, pluginManager, profileManager, out var blockReason))
                throw new InvalidOperationException(blockReason ?? "Plugin toggle blocked.");

            if (plugin is LocalDevPlugin devPlugin)
            {
                try
                {
                    devPlugin.ReloadManifest();
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Failed reloading dev plugin manifest for {InternalName}", plugin.InternalName);
                }
            }

            var targetProfile = ResolveTargetProfile(profileManager, plugin);

            if (enable)
            {
                await targetProfile.AddOrUpdateAsync(
                    plugin.EffectiveWorkingPluginId,
                    plugin.Manifest.InternalName,
                    true,
                    false);
                await plugin.LoadAsync(PluginLoadReason.Installer);
                Service<NotificationManager>.GetNullable()?.AddNotification(
                    $"已启用插件“{plugin.Manifest.Name}”。",
                    "插件已启用",
                    NotificationType.Success);
            }
            else
            {
                await plugin.UnloadAsync();
                await targetProfile.AddOrUpdateAsync(
                    plugin.EffectiveWorkingPluginId,
                    plugin.Manifest.InternalName,
                    false,
                    false);
                Service<NotificationManager>.GetNullable()?.AddNotification(
                    $"禁用了“{plugin.Manifest.Name}”。",
                    "插件已禁用",
                    NotificationType.Success);
            }

            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] TogglePluginAsync failed id={WorkingId}", workingIdText);
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task ReloadPluginAsync(string workingIdText)
    {
        if (!this.TryBeginBusy("reload", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var plugin = FindInstalledByWorkingId(Service<PluginManager>.Get(), wid)
                         ?? throw new InvalidOperationException("Plugin not found.");
            await plugin.ReloadAsync();
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] ReloadPluginAsync failed id={WorkingId}", workingIdText);
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task InstallPluginAsync(string internalName, string repoUrl, bool useTesting)
    {
        if (!this.TryBeginBusy("install", internalName))
            return;

        try
        {
            var pluginManager = Service<PluginManager>.Get();
            if (pluginManager.SafeMode)
                throw new InvalidOperationException("Cannot install plugins while Safe Mode is enabled.");

            await pluginManager.WaitForReposAsync();
            RemotePluginManifest manifest;
            using (pluginManager.GetSyncScope())
            {
                manifest = pluginManager.AvailablePlugins.FirstOrDefault(m =>
                               string.Equals(m.InternalName, internalName, StringComparison.OrdinalIgnoreCase) &&
                               (string.IsNullOrEmpty(repoUrl) || string.Equals(
                                    m.SourceRepo?.PluginMasterUrl,
                                    repoUrl,
                                    StringComparison.OrdinalIgnoreCase)))
                           ?? throw new InvalidOperationException("Plugin manifest not found after refresh.");
            }

            var installed = await pluginManager.InstallPluginAsync(
                manifest,
                (useTesting || manifest.IsTestingExclusive) && pluginManager.CanUseTesting(manifest),
                PluginLoadReason.Installer);
            if (installed.State is PluginState.Loaded or PluginState.Unloaded)
            {
                Service<NotificationManager>.GetNullable()?.AddNotification(
                    $"安装了“{manifest.Name}”。",
                    "插件已安装",
                    NotificationType.Success);
                this.EndBusy(null);
            }
            else
            {
                this.EndBusy($"Failed to load installed plugin: {installed.State}");
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] InstallPluginAsync failed name={Name}", internalName);
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task UpdatePluginAsync(string workingIdText)
    {
        if (!this.TryBeginBusy("update", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var pluginManager = Service<PluginManager>.Get();
            await pluginManager.WaitForReposAsync();
            AvailablePluginUpdate update;
            using (pluginManager.GetSyncScope())
            {
                update = pluginManager.UpdatablePlugins.FirstOrDefault(
                             u => u.InstalledPlugin.EffectiveWorkingPluginId == wid)
                         ?? throw new InvalidOperationException("Update entry no longer available.");
            }

            var result = await pluginManager.UpdateSinglePluginAsync(update, true, false);
            if (result.Status != PluginUpdateStatus.StatusKind.Success)
                throw new InvalidOperationException($"Update failed: {result.Status}");

            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] UpdatePluginAsync failed id={WorkingId}", workingIdText);
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task UpdateAllPluginsAsync()
    {
        if (!this.TryBeginBusy("updateAll", null))
            return;

        try
        {
            var pluginManager = Service<PluginManager>.Get();
            await pluginManager.WaitForReposAsync();
            List<AvailablePluginUpdate> updatable;
            using (pluginManager.GetSyncScope())
                updatable = pluginManager.UpdatablePlugins.ToList();
            if (updatable.Count > 0)
            {
                var results = (await pluginManager.UpdatePluginsAsync(updatable, dryRun: false)).ToList();
                var failed = results.Where(r => r.Status is not (
                                        PluginUpdateStatus.StatusKind.Success
                                        or PluginUpdateStatus.StatusKind.AlreadyUpToDate))
                                    .ToList();
                if (failed.Count > 0)
                {
                    var summary = string.Join(
                        ", ",
                        failed.Take(3).Select(f => $"{f.AffectedPlugin.InternalName}: {f.Status}"));
                    this.EndBusy($"Failed updating {failed.Count} plugin(s): {summary}");
                    return;
                }
            }

            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] UpdateAllPluginsAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task UninstallPluginAsync(string workingIdText, bool deleteConfig)
    {
        if (!this.TryBeginBusy("uninstall", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var pluginManager = Service<PluginManager>.Get();
            var plugin = FindInstalledByWorkingId(pluginManager, wid)
                         ?? throw new InvalidOperationException("Plugin not found.");

            if (deleteConfig)
                await pluginManager.DeleteConfigurationAsync(plugin);

            await plugin.UnloadAsync();
            pluginManager.RemovePlugin(plugin);
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] UninstallPluginAsync failed id={WorkingId}", workingIdText);
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task ResetPluginConfigAsync(string workingIdText)
    {
        if (!this.TryBeginBusy("resetConfig", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var pluginManager = Service<PluginManager>.Get();
            var plugin = FindInstalledByWorkingId(pluginManager, wid)
                         ?? throw new InvalidOperationException("Plugin not found.");
            await pluginManager.DeleteConfigurationAsync(plugin);
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] ResetPluginConfigAsync failed id={WorkingId}", workingIdText);
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public void OpenPluginUi(string workingIdText, bool configUi)
    {
        if (!Guid.TryParse(workingIdText, out var wid))
            return;

        var plugin = FindInstalledByWorkingId(Service<PluginManager>.Get(), wid);
        if (plugin?.DalamudInterface is null)
            return;

        this.framework.RunOnTick(() =>
        {
            try
            {
                if (configUi)
                    plugin.DalamudInterface.LocalUiBuilder.OpenConfig();
                else
                    plugin.DalamudInterface.LocalUiBuilder.OpenMain();
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Failed opening plugin UI for {InternalName}", plugin.InternalName);
            }
        });
    }

    public void OpenPluginPath(string workingIdText, string kind)
    {
        if (!Guid.TryParse(workingIdText, out var wid))
            return;

        var pluginManager = Service<PluginManager>.Get();
        var plugin = FindInstalledByWorkingId(pluginManager, wid);
        if (plugin is null)
            return;

        switch (kind)
        {
            case "pluginDir":
                if (plugin.DllFile.Directory is { Exists: true } dir)
                    Util.OpenLink(dir.FullName);
                break;
            case "configFile":
                var cfgFile = pluginManager.PluginConfigs.GetConfigFile(plugin.InternalName);
                if (cfgFile.Exists)
                    Util.OpenLink(cfgFile.FullName);
                break;
            case "configDir":
                var cfgDir = pluginManager.PluginConfigs.GetConfigDirectory(plugin.InternalName);
                if (cfgDir.Exists)
                    Util.OpenLink(cfgDir.FullName);
                break;
        }
    }

    public void SetPluginFlag(string workingIdText, string flag, bool value)
    {
        if (!Guid.TryParse(workingIdText, out var wid))
            return;

        this.framework.RunOnTick(() =>
        {
            var pluginManager = Service<PluginManager>.GetNullable();
            if (pluginManager is null)
                return;

            var plugin = FindInstalledByWorkingId(pluginManager, wid);
            var internalName = plugin?.Manifest?.InternalName ?? plugin?.InternalName;
            if (string.IsNullOrEmpty(internalName))
                return;

            switch (flag)
            {
                case "favorite":
                    UpdateStringListFlag(this.configuration.FavoritePluginInternalName, internalName, value);
                    break;

                case "pinned":
                    UpdateStringListFlag(this.configuration.PinnedPluginInternalName, internalName, value);
                    break;

                case "testing":
                    var existing = this.configuration.PluginTestingOptIns.FirstOrDefault(
                        x => string.Equals(x.InternalName, internalName, StringComparison.OrdinalIgnoreCase));
                    if (value && existing is null)
                        this.configuration.PluginTestingOptIns.Add(new PluginTestingOptIn(internalName));
                    else if (!value && existing is not null)
                        this.configuration.PluginTestingOptIns.Remove(existing);
                    _ = pluginManager.ReloadAllReposAsync();
                    break;

                default:
                    return;
            }

            this.configuration.QueueSave();
            this.onStateChanged();
        });
    }

    private static void UpdateStringListFlag(ICollection<string> items, string internalName, bool value)
    {
        if (value && !items.Contains(internalName))
            items.Add(internalName);
        else if (!value)
            items.Remove(internalName);
    }

    public async Task RefreshCatalogAsync()
    {
        if (!this.TryBeginBusy("refresh", null))
            return;

        try
        {
            var pm = Service<PluginManager>.Get();
            await Task.WhenAll(pm.ReloadAllReposAsync(force: true), pm.ScanDevPluginsAsync());
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] RefreshCatalogAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task RetryFailedReposAsync()
    {
        if (!this.TryBeginBusy("refresh", null))
            return;

        try
        {
            var pm = Service<PluginManager>.Get();
            List<PluginRepository> failedRepos;
            using (pm.GetSyncScope())
                failedRepos = pm.Repos.Where(r => r.IsEnabled && r.State == PluginRepositoryState.Fail).ToList();

            if (failedRepos.Count > 0)
                await Task.WhenAll(failedRepos.Select(r => pm.ReloadRepoAsync(r)));

            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] RetryFailedReposAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public void ClearError()
    {
        if (Volatile.Read(ref this.busyFlag) == 0)
            this.onBusyChanged(new HubContracts.HubBusyState(false, string.Empty, null, null));
    }

    public async Task ToggleProfileAsync(string guidText, bool enable)
    {
        if (!this.TryBeginBusy("profile", guidText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid))
                throw new ArgumentException("Invalid profile ID.");

            var profileManager = Service<ProfileManager>.Get();
            Profile? profile;
            using (profileManager.GetSyncScope())
                profile = profileManager.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");
            if (profile.IsEnabled == enable)
            {
                this.EndBusy(null);
                return;
            }

            await profile.SetStateAsync(enable, apply: true);
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] ToggleProfileAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public void CreateProfile(string name)
    {
        var profile = Service<ProfileManager>.Get().AddNewProfile();
        if (!string.IsNullOrWhiteSpace(name))
            profile.Name = name.Trim();
        this.onStateChanged();
    }

    public async Task DeleteProfileAsync(string guidText)
    {
        if (!this.TryBeginBusy("deleteProfile", guidText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid))
                throw new ArgumentException("Invalid profile ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is not null && !profile.IsDefaultProfile)
            {
                await pm.DeleteProfileAsync(profile);
                await pm.ApplyAllWantStatesAsync("Delete profile");
            }

            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] DeleteProfileAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public void RenameProfile(string guidText, string name)
    {
        if (!Guid.TryParse(guidText, out var guid))
            return;

        var trimmed = name.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return;

        var pm = Service<ProfileManager>.Get();
        Profile? profile;
        using (pm.GetSyncScope())
            profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
        if (profile is null || profile.IsDefaultProfile)
            return;

        profile.Name = trimmed;
        this.onStateChanged();
    }

    public void SetProfileStartupPolicy(string guidText, string policyText)
    {
        if (!Guid.TryParse(guidText, out var guid) ||
            !Enum.TryParse<ProfileModelV1.ProfileStartupPolicy>(policyText, ignoreCase: true, out var policy))
            return;

        var pm = Service<ProfileManager>.Get();
        Profile? profile;
        using (pm.GetSyncScope())
            profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
        if (profile is null || profile.IsDefaultProfile)
            return;

        profile.StartupPolicy = policy;
        this.onStateChanged();
    }

    public async Task AddPluginToProfileAsync(string guidText, string workingIdText)
    {
        if (!this.TryBeginBusy("profilePlugin", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid) || !Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid profile or plugin ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");
            if (profile.IsDefaultProfile)
                throw new InvalidOperationException("Cannot manually add plugins to default profile.");

            var plugin = FindInstalledByWorkingId(Service<PluginManager>.Get(), wid)
                         ?? throw new InvalidOperationException("Plugin not found.");
            await profile.AddOrUpdateAsync(wid, plugin.Manifest.InternalName, true, apply: true);
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] AddPluginToProfileAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task RemovePluginFromProfileAsync(string guidText, string workingIdText)
    {
        if (!this.TryBeginBusy("profilePlugin", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid) || !Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid profile or plugin ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");
            if (profile.IsDefaultProfile)
                throw new InvalidOperationException("Cannot remove plugins directly from default profile.");

            await profile.RemoveAsync(wid, apply: true);
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] RemovePluginFromProfileAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task TogglePluginInProfileAsync(string guidText, string workingIdText, bool enable)
    {
        if (!this.TryBeginBusy("profilePlugin", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(guidText, out var guid) || !Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid profile or plugin ID.");

            var pm = Service<ProfileManager>.Get();
            Profile? profile;
            using (pm.GetSyncScope())
                profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
            if (profile is null)
                throw new InvalidOperationException("Profile not found.");

            var entry = profile.Plugins.FirstOrDefault(x => x.WorkingPluginId == wid)
                        ?? throw new InvalidOperationException("Plugin not found in profile.");

            await profile.AddOrUpdateAsync(wid, entry.InternalName, enable, apply: true);
            this.EndBusy(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] TogglePluginInProfileAsync failed");
            this.EndBusy(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public string? ExportProfile(string guidText)
    {
        if (!Guid.TryParse(guidText, out var guid))
            return null;

        var pm = Service<ProfileManager>.Get();
        using (pm.GetSyncScope())
            return pm.Profiles.FirstOrDefault(p => p.Guid == guid)?.Model.SerializeForShare();
    }

    public (bool Ok, string? Error) ImportProfile(string shareData)
    {
        var trimmed = shareData.Trim();
        if (trimmed.Length < 3)
            return (false, "Invalid collection share string.");

        try
        {
            var imported = Service<ProfileManager>.Get().ImportProfile(trimmed);
            if (imported is null)
                return (false, "Could not parse collection share string.");

            this.onStateChanged();
            return (true, null);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[HubPluginsService] ImportProfile failed");
            return (false, ex.Message);
        }
    }

    public void CloneProfile(string guidText)
    {
        if (!Guid.TryParse(guidText, out var guid))
            return;

        var pm = Service<ProfileManager>.Get();
        Profile? profile;
        using (pm.GetSyncScope())
            profile = pm.Profiles.FirstOrDefault(p => p.Guid == guid);
        if (profile is null || profile.IsDefaultProfile)
            return;

        pm.CloneProfile(profile);
        this.onStateChanged();
    }

    private bool ComputeCanToggle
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

    private static IReadOnlyList<HubContracts.ProfileDto> BuildProfileDtos
    (
        ProfileManager?            profileManager,
        IReadOnlyList<LocalPlugin> installedRaw
    )
    {
        if (profileManager is null)
            return Array.Empty<HubContracts.ProfileDto>();

        var installedByWid = new Dictionary<Guid, LocalPlugin>();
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
                                     var entries = p.Plugins.ToArray();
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

    private static LocalPlugin? FindInstalledByWorkingId(PluginManager pluginManager, Guid workingId)
    {
        using (pluginManager.GetSyncScope())
        {
            return pluginManager.InstalledPlugins.FirstOrDefault(p => p.EffectiveWorkingPluginId == workingId);
        }
    }

    private static Profile ResolveTargetProfile(ProfileManager profileManager, LocalPlugin plugin)
    {
        using (profileManager.GetSyncScope())
        {
            var matched = profileManager.Profiles
                                        .Where(p => p.WantsPlugin(plugin.EffectiveWorkingPluginId) is not null)
                                        .ToList();
            return matched.Count == 1 ? matched[0] : profileManager.DefaultProfile;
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

    private bool TryBeginBusy(string operation, string? target)
    {
        if (Interlocked.CompareExchange(ref this.busyFlag, 1, 0) != 0)
            return false;

        this.onBusyChanged(new HubContracts.HubBusyState(true, operation, target, null));
        return true;
    }

    private void EndBusy(string? error)
    {
        Interlocked.Exchange(ref this.busyFlag, 0);
        this.onBusyChanged(new HubContracts.HubBusyState(false, string.Empty, null, error));
    }
}
