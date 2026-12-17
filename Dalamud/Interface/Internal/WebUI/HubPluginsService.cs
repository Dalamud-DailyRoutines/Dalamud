using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Configuration.Internal;
using Dalamud.Game;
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

internal sealed class HubBusyTracker
{
    private readonly Action<HubContracts.HubBusyState> onBusyChanged;
    private int busyFlag;

    public HubBusyTracker(Action<HubContracts.HubBusyState> onBusyChanged) =>
        this.onBusyChanged = onBusyChanged;

    public bool TryBegin(string operation, string? target)
    {
        if (Interlocked.CompareExchange(ref this.busyFlag, 1, 0) != 0)
            return false;

        this.onBusyChanged(new HubContracts.HubBusyState(true, operation, target, null));
        return true;
    }

    public void End(string? error)
    {
        Interlocked.Exchange(ref this.busyFlag, 0);
        this.onBusyChanged(new HubContracts.HubBusyState(false, string.Empty, null, error));
    }

    public void ClearError()
    {
        if (Volatile.Read(ref this.busyFlag) == 0)
            this.onBusyChanged(new HubContracts.HubBusyState(false, string.Empty, null, null));
    }
}

/// <summary>
/// Orchestrates plugin lifecycle, install/update actions, and profile/catalog collaboration for the Hub window.
/// </summary>
internal sealed class HubPluginsService
{
    private static readonly ModuleLog Log = ModuleLog.Create<HubPluginsService>();

    private readonly DalamudConfiguration    configuration;
    private readonly Framework               framework;
    private readonly Action                  onStateChanged;
    private readonly HubBusyTracker          busyTracker;
    private readonly HubPluginCatalogBuilder catalogBuilder;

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
        this.busyTracker    = new HubBusyTracker(onBusyChanged);
        this.catalogBuilder = new HubPluginCatalogBuilder(configuration);
        this.Profiles       = new HubProfileService(onStateChanged, this.busyTracker);
    }

    public HubProfileService Profiles { get; }

    public HubContracts.HubPluginsSnapshot BuildSnapshot() =>
        this.catalogBuilder.BuildSnapshot();

    public void ClearError() =>
        this.busyTracker.ClearError();

    public async Task TogglePluginAsync(string workingIdText, bool enable)
    {
        if (!this.busyTracker.TryBegin("toggle", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var pluginManager  = Service<PluginManager>.Get();
            var profileManager = Service<ProfileManager>.Get();
            var plugin         = HubPluginCatalogBuilder.FindInstalledByWorkingId(pluginManager, wid)
                                 ?? throw new InvalidOperationException("Plugin not found.");

            if (!this.catalogBuilder.ComputeCanToggle(plugin, pluginManager, profileManager, out var blockReason))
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

            var targetProfile = HubPluginCatalogBuilder.ResolveTargetProfile(profileManager, plugin);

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

            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] TogglePluginAsync failed id={WorkingId}", workingIdText);
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task ReloadPluginAsync(string workingIdText)
    {
        if (!this.busyTracker.TryBegin("reload", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var plugin = HubPluginCatalogBuilder.FindInstalledByWorkingId(Service<PluginManager>.Get(), wid)
                         ?? throw new InvalidOperationException("Plugin not found.");
            await plugin.ReloadAsync();
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] ReloadPluginAsync failed id={WorkingId}", workingIdText);
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task InstallPluginAsync(string internalName, string repoUrl, bool useTesting)
    {
        if (!this.busyTracker.TryBegin("install", internalName))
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
                this.busyTracker.End(null);
            }
            else
            {
                this.busyTracker.End($"Failed to load installed plugin: {installed.State}");
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] InstallPluginAsync failed name={Name}", internalName);
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task UpdatePluginAsync(string workingIdText)
    {
        if (!this.busyTracker.TryBegin("update", workingIdText))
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

            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] UpdatePluginAsync failed id={WorkingId}", workingIdText);
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task UpdateAllPluginsAsync()
    {
        if (!this.busyTracker.TryBegin("updateAll", null))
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
                    this.busyTracker.End($"Failed updating {failed.Count} plugin(s): {summary}");
                    return;
                }
            }

            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] UpdateAllPluginsAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task UninstallPluginAsync(string workingIdText, bool deleteConfig, bool deleteDevDll)
    {
        if (!this.busyTracker.TryBegin("uninstall", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var pluginManager = Service<PluginManager>.Get();
            var plugin = HubPluginCatalogBuilder.FindInstalledByWorkingId(pluginManager, wid)
                         ?? throw new InvalidOperationException("Plugin not found.");

            if (deleteDevDll != plugin.IsDev)
                throw new InvalidOperationException("插件类型与删除请求不符，请重新确认。");

            if (plugin.IsDev && plugin.IsLoaded)
                throw new InvalidOperationException("请先禁用开发插件再删除 DLL。");

            if (plugin.State is PluginState.Loaded or PluginState.LoadError)
                await plugin.UnloadAsync();

            if (plugin.State != PluginState.Unloaded &&
                plugin is not { State: PluginState.DependencyResolutionFailed, HasEverStartedLoad: false })
                throw new InvalidOperationException($"无法卸载 {plugin.Name}，当前状态为 {plugin.State}。");

            if (plugin is LocalDevPlugin devPlugin)
            {
                // Developer DLLs live outside the install directory scanned by startup cleanup.
                devPlugin.DllFile.Delete();
                devPlugin.DisableReloading();
            }
            else
            {
                if (deleteConfig)
                    await pluginManager.DeleteConfigurationAsync(plugin);

                plugin.ScheduleDeletion();
            }

            pluginManager.RemovePlugin(plugin);
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] UninstallPluginAsync failed id={WorkingId}", workingIdText);
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task ResetPluginConfigAsync(string workingIdText)
    {
        if (!this.busyTracker.TryBegin("resetConfig", workingIdText))
            return;

        try
        {
            if (!Guid.TryParse(workingIdText, out var wid))
                throw new ArgumentException("Invalid working plugin ID.");

            var pluginManager = Service<PluginManager>.Get();
            var plugin = HubPluginCatalogBuilder.FindInstalledByWorkingId(pluginManager, wid)
                         ?? throw new InvalidOperationException("Plugin not found.");
            await pluginManager.DeleteConfigurationAsync(plugin);
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] ResetPluginConfigAsync failed id={WorkingId}", workingIdText);
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public void OpenPluginUI(string workingIdText, bool configUI)
    {
        if (!Guid.TryParse(workingIdText, out var wid))
            return;

        var plugin = HubPluginCatalogBuilder.FindInstalledByWorkingId(Service<PluginManager>.Get(), wid);
        if (plugin?.DalamudInterface is null)
            return;

        this.framework.RunOnTick(() =>
        {
            try
            {
                if (configUI)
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
        var plugin = HubPluginCatalogBuilder.FindInstalledByWorkingId(pluginManager, wid);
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

            var plugin       = HubPluginCatalogBuilder.FindInstalledByWorkingId(pluginManager, wid);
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

    public async Task RefreshCatalogAsync()
    {
        if (!this.busyTracker.TryBegin("refresh", null))
            return;

        try
        {
            var pm = Service<PluginManager>.Get();
            await Task.WhenAll(pm.ReloadAllReposAsync(force: true), pm.ScanDevPluginsAsync());
            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] RefreshCatalogAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    public async Task RetryFailedReposAsync()
    {
        if (!this.busyTracker.TryBegin("refresh", null))
            return;

        try
        {
            var pm = Service<PluginManager>.Get();
            List<PluginRepository> failedRepos;
            using (pm.GetSyncScope())
                failedRepos = pm.Repos.Where(r => r.IsEnabled && r.State == PluginRepositoryState.Fail).ToList();

            if (failedRepos.Count > 0)
                await Task.WhenAll(failedRepos.Select(r => pm.ReloadRepoAsync(r)));

            this.busyTracker.End(null);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[HubPluginsService] RetryFailedReposAsync failed");
            this.busyTracker.End(ex.Message);
        }
        finally
        {
            this.onStateChanged();
        }
    }

    private static void UpdateStringListFlag(ICollection<string> items, string internalName, bool value)
    {
        if (value && !items.Contains(internalName))
            items.Add(internalName);
        else if (!value)
            items.Remove(internalName);
    }
}
