using System;
using System.Numerics;
using System.Text.Json;
using System.Threading;

using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Style;
using Dalamud.Interface.WebView;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Unified Dalamud Hub WebView window combining Plugin Installer, Settings, and About.
/// </summary>
internal sealed class DalamudWebHubWindow : IDisposable
{
    private readonly Dalamud              dalamud;
    private readonly DalamudConfiguration configuration;
    private readonly DalamudWebUiHost     webUiHost;
    private readonly Localization         localization;
    private readonly Framework            framework;
    private readonly HubPluginsService    pluginsService;
    private readonly HubSettingsService   settingsService;

    private readonly Lock             pmSubscriptionLock = new();

    private IWebWindow?                       webWindow;
    private PluginManager?                    subscribedPm;
    private volatile HubContracts.HubNavState currentNav;
    private volatile HubContracts.HubBusyState latestBusy = new(false, string.Empty, null, null);
    private int                               dirtyPlugins = 1;
    private int                               dirtySettings = 1;
    private int                               dirtyNav = 1;
    private int                               dirtyBusy = 1;
    private int                               dirtyLanguage = 1;
    private volatile bool                     disposed;

    public DalamudWebHubWindow
    (
        Dalamud              dalamud,
        DalamudConfiguration configuration,
        DalamudWebUiHost     webUiHost,
        Localization         localization,
        InterfaceManager     interfaceManager,
        WebViewManager       webViewManager,
        Framework            framework
    )
    {
        this.dalamud       = dalamud;
        this.configuration = configuration;
        this.webUiHost     = webUiHost;
        this.localization  = localization;
        this.framework     = framework;
        this.currentNav    = HubContracts.MapInstallerOpenKind(configuration.PluginInstallerOpen);

        this.pluginsService = new HubPluginsService(
            configuration,
            framework,
            this.MarkPluginsDirty,
            this.SetBusyState);

        this.settingsService = new HubSettingsService(
            dalamud,
            configuration,
            localization,
            interfaceManager,
            webViewManager,
            framework,
            this.MarkSettingsDirty);

        this.configuration.DalamudConfigurationSaved += this.OnConfigurationSaved;
        this.localization.LocalizationChanged        += this.OnLocalizationChanged;
        this.framework.Update                        += this.OnFrameworkUpdate;

        Service<PluginManager>.GetAsync().ContinueWith(t =>
        {
            if (!t.IsCompletedSuccessfully)
                return;

            var pm = t.Result;
            lock (this.pmSubscriptionLock)
            {
                if (this.disposed)
                    return;

                this.subscribedPm              =  pm;
                pm.OnInstalledPluginsChanged += this.MarkPluginsDirty;
                pm.OnAvailablePluginsChanged += this.OnAvailablePluginsChanged;
            }

            this.MarkPluginsDirty();
        });
    }

    public bool IsOpen
    {
        get => this.webWindow?.IsOpen ?? false;
        set
        {
            if (value)
                this.EnsureWindowCreated(open: true);
            else if (this.webWindow is not null)
                this.webWindow.IsOpen = false;
        }
    }

    public void OpenInstaller(PluginInstallerOpenKind kind) =>
        this.OpenNav(HubContracts.MapInstallerOpenKind(kind, this.currentNav.SearchText));

    public void ToggleInstaller(PluginInstallerOpenKind kind)
    {
        var nextNav = HubContracts.MapInstallerOpenKind(kind);
        if (this.IsOpen && string.Equals(this.currentNav.Section, nextNav.Section, StringComparison.Ordinal))
        {
            this.IsOpen = false;
            return;
        }

        this.OpenNav(nextNav);
    }

    public void OpenSettings(SettingsOpenKind? kind = null)
    {
        var nextNav = kind.HasValue
                          ? HubContracts.MapSettingsOpenKind(kind.Value, this.currentNav.SearchText)
                          : new HubContracts.HubNavState(
                              HubContracts.SectionSettings,
                              "general",
                              this.currentNav.SearchText);
        this.OpenNav(nextNav);
    }

    public void ToggleSettings()
    {
        var isSettingsOrAbout = this.currentNav.Section == HubContracts.SectionSettings
                                || this.currentNav.Section == HubContracts.SectionAbout;
        if (this.IsOpen && isSettingsOrAbout)
        {
            this.IsOpen = false;
            return;
        }

        this.OpenSettings(null);
    }

    public void SetPluginSearchText(string text)
    {
        this.currentNav = new HubContracts.HubNavState(
            this.currentNav.Section is HubContracts.SectionDiscover or HubContracts.SectionInstalled
                ? this.currentNav.Section
                : HubContracts.SectionDiscover,
            this.currentNav.SubTab,
            text ?? string.Empty);
        Interlocked.Exchange(ref this.dirtyNav, 1);
    }

    public void SetSettingsSearchText(string text)
    {
        this.currentNav = new HubContracts.HubNavState(HubContracts.SectionSettings, "general", text ?? string.Empty);
        Interlocked.Exchange(ref this.dirtyNav, 1);
    }

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.framework.Update                        -= this.OnFrameworkUpdate;
        this.configuration.DalamudConfigurationSaved -= this.OnConfigurationSaved;
        this.localization.LocalizationChanged        -= this.OnLocalizationChanged;

        PluginManager? pmToDetach;
        lock (this.pmSubscriptionLock)
        {
            pmToDetach        = this.subscribedPm;
            this.subscribedPm = null;
        }

        if (pmToDetach is not null)
        {
            pmToDetach.OnInstalledPluginsChanged -= this.MarkPluginsDirty;
            pmToDetach.OnAvailablePluginsChanged -= this.OnAvailablePluginsChanged;
        }

        this.webWindow?.Dispose();
        this.webWindow = null;
    }

    private void OpenNav(HubContracts.HubNavState nav)
    {
        this.currentNav = nav;
        Interlocked.Exchange(ref this.dirtyNav, 1);
        Interlocked.Exchange(ref this.dirtyPlugins, 1);
        Interlocked.Exchange(ref this.dirtySettings, 1);
        Interlocked.Exchange(ref this.dirtyBusy, 1);
        Interlocked.Exchange(ref this.dirtyLanguage, 1);

        this.EnsureWindowCreated(open: true);
        this.webWindow?.BringToFront();

        if (Service<PluginManager>.GetNullable() is { } pm)
        {
            _ = pm.ReloadAllReposAsync(false);
            _ = pm.ScanDevPluginsAsync();
        }
    }

    private void EnsureWindowCreated(bool open)
    {
        if (this.disposed)
            return;

        if (this.webWindow is null)
        {
            var win = this.webUiHost.CreateCoreWindow(new CoreWindowOptions(
                Title: "Dalamud###DalamudCoreHub",
                Route: "hub/installed",
                InitialSize: new Vector2(1060f, 680f))
            {
                SizeConstraints = new WindowSizeConstraints
                {
                    MinimumSize = new Vector2(680f, 460f),
                    MaximumSize = new Vector2(1920f, 1200f),
                },
                RememberLayout     = true,
                RespectCloseHotkey = true,
            });

            if (win is null)
                return;

            this.webWindow = win;
            win.VisibilityChanged += visible =>
            {
                win.IsAudioMuted = !visible;
                if (visible)
                {
                    Interlocked.Exchange(ref this.dirtyNav, 1);
                    Interlocked.Exchange(ref this.dirtyPlugins, 1);
                    Interlocked.Exchange(ref this.dirtySettings, 1);
                    Interlocked.Exchange(ref this.dirtyBusy, 1);
                    Interlocked.Exchange(ref this.dirtyLanguage, 1);
                }
            };
            win.Ready += () =>
            {
                Interlocked.Exchange(ref this.dirtyNav, 1);
                Interlocked.Exchange(ref this.dirtyPlugins, 1);
                Interlocked.Exchange(ref this.dirtySettings, 1);
                Interlocked.Exchange(ref this.dirtyBusy, 1);
                Interlocked.Exchange(ref this.dirtyLanguage, 1);
            };

            this.RegisterBridgeHandlers(win);
            Interlocked.Exchange(ref this.dirtyLanguage, 1);
        }

        if (open)
            this.webWindow.IsOpen = true;
    }

    private void RegisterBridgeHandlers(IWebWindow win)
    {
        var bridge = win.Bridge;

        bridge.RegisterCommand("hub.nav.set", payload =>
        {
            var section = WebUiBridgeJson.ReadString(payload, "section") ?? HubContracts.SectionInstalled;
            var subTab  = WebUiBridgeJson.ReadString(payload, "subTab")  ?? string.Empty;
            var search  = WebUiBridgeJson.ReadString(payload, "searchText") ?? string.Empty;
            this.currentNav = new HubContracts.HubNavState(section, subTab, search);
            Interlocked.Exchange(ref this.dirtyNav, 1);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.refresh", async _ =>
        {
            await this.pluginsService.RefreshCatalogAsync();
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.retryFailedRepos", async _ =>
        {
            await this.pluginsService.RetryFailedReposAsync();
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.busy.clearError", _ =>
        {
            this.pluginsService.ClearError();
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.toggle", async payload =>
        {
            var wid    = WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty;
            var enable = WebUiBridgeJson.ReadBool(payload, "enable") ?? false;
            await this.pluginsService.TogglePluginAsync(wid, enable);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.reload", async payload =>
        {
            var wid = WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty;
            await this.pluginsService.ReloadPluginAsync(wid);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.install", async payload =>
        {
            await this.pluginsService.InstallPluginAsync(
                WebUiBridgeJson.ReadString(payload, "internalName") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "repoUrl")      ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "useTesting")     ?? false);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.update", async payload =>
        {
            var wid = WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty;
            await this.pluginsService.UpdatePluginAsync(wid);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.updateAll", async _ =>
        {
            await this.pluginsService.UpdateAllPluginsAsync();
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.uninstall", async payload =>
        {
            await this.pluginsService.UninstallPluginAsync(
                WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "deleteConfig") ?? false);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.resetConfig", async payload =>
        {
            var wid = WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty;
            await this.pluginsService.ResetPluginConfigAsync(wid);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.openUi", payload =>
        {
            this.pluginsService.OpenPluginUi(
                WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "config") ?? false);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.openPath", payload =>
        {
            this.pluginsService.OpenPluginPath(
                WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "kind")      ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.plugins.setFlag", payload =>
        {
            this.pluginsService.SetPluginFlag(
                WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "flag")      ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "value") ?? false);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.toggle", async payload =>
        {
            await this.pluginsService.ToggleProfileAsync(
                WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "enable") ?? false);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.create", payload =>
        {
            this.pluginsService.CreateProfile(WebUiBridgeJson.ReadString(payload, "name") ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.delete", async payload =>
        {
            await this.pluginsService.DeleteProfileAsync(WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.rename", payload =>
        {
            this.pluginsService.RenameProfile(
                WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "name") ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.setStartupPolicy", payload =>
        {
            this.pluginsService.SetProfileStartupPolicy(
                WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "policy") ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.addPlugin", async payload =>
        {
            await this.pluginsService.AddPluginToProfileAsync(
                WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.removePlugin", async payload =>
        {
            await this.pluginsService.RemovePluginFromProfileAsync(
                WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.togglePlugin", async payload =>
        {
            await this.pluginsService.TogglePluginInProfileAsync(
                WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "workingId") ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "enable") ?? false);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.profiles.export", payload =>
        {
            var data = this.pluginsService.ExportProfile(WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty);
            return new { ok = data is not null, data };
        });

        bridge.RegisterCommand("hub.profiles.import", payload =>
        {
            var data = WebUiBridgeJson.ReadString(payload, "data") ?? string.Empty;
            var (ok, error) = this.pluginsService.ImportProfile(data);
            return new { ok, error };
        });

        bridge.RegisterCommand("hub.profiles.clone", payload =>
        {
            this.pluginsService.CloneProfile(WebUiBridgeJson.ReadString(payload, "guid") ?? string.Empty);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.settings.patch", payload =>
        {
            this.settingsService.PatchSettings(payload);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.settings.repos", payload =>
        {
            this.settingsService.MutateRepo(
                WebUiBridgeJson.ReadString(payload, "action") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "url")    ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "isEnabled"));
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.settings.devPaths", payload =>
        {
            this.settingsService.MutateDevLocation(
                WebUiBridgeJson.ReadString(payload, "action") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "path")   ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "isEnabled"));
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.settings.dtr", payload =>
        {
            this.settingsService.MutateDtr(
                WebUiBridgeJson.ReadString(payload, "action") ?? string.Empty,
                WebUiBridgeJson.ReadString(payload, "title")  ?? string.Empty,
                WebUiBridgeJson.ReadBool(payload, "visible"));
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.theme.preset", payload =>
        {
            var presetId = WebUiBridgeJson.ReadString(payload, "presetId") ?? WebUiThemeConfig.PresetDefault;
            this.settingsService.ApplyThemePreset(presetId);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.theme.update", payload =>
        {
            this.settingsService.UpdateTheme(payload);
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.theme.importCss", payload =>
        {
            var ok = this.settingsService.ImportThemeCss(WebUiBridgeJson.ReadString(payload, "css") ?? string.Empty);
            return new { ok };
        });

        bridge.RegisterCommand("hub.theme.extractFromImGui", _ =>
        {
            this.settingsService.ExtractThemeFromImGui();
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.theme.reset", _ =>
        {
            this.settingsService.ResetTheme();
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.action.clearHiddenPlugins", _payload =>
        {
            this.framework.RunOnTick(() =>
            {
                if (this.disposed)
                    return;

                this.configuration.HiddenPluginInternalName.Clear();
                this.configuration.QueueSave();
                _ = Service<PluginManager>.GetNullable()?.ReloadAllReposAsync();
                this.MarkPluginsDirty();
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.action.openStyleEditor", _ =>
        {
            this.framework.RunOnTick(() => Service<DalamudInterface>.GetNullable()?.OpenStyleEditor());
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.action.openNotificationPositioner", _ =>
        {
            this.framework.RunOnTick(() => Service<NotificationManager>.GetNullable()?.StartPositionChooser());
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.action.openConsole", _ =>
        {
            this.framework.RunOnTick(() => Service<DalamudInterface>.GetNullable()?.OpenLogWindow(null));
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.action.retryMcp", _ =>
        {
            Service<MCPHost>.GetNullable()?.RetryStart();
            this.MarkSettingsDirty();
            return new { ok = true };
        });

        bridge.RegisterCommand("hub.action.openUrl", payload =>
        {
            var url = WebUiBridgeJson.ReadString(payload, "url");
            if (string.IsNullOrWhiteSpace(url) || !WebUiBridgeJson.IsSafeHttpUrl(url))
                return new { ok = false };

            Util.OpenLink(url.Trim());
            return new { ok = true };
        });
    }

    private void OnAvailablePluginsChanged()
    {
        Interlocked.Exchange(ref this.dirtyPlugins, 1);
        Interlocked.Exchange(ref this.dirtySettings, 1);
    }

    private void MarkPluginsDirty() =>
        Interlocked.Exchange(ref this.dirtyPlugins, 1);

    private void MarkSettingsDirty() =>
        Interlocked.Exchange(ref this.dirtySettings, 1);

    private void SetBusyState(HubContracts.HubBusyState state)
    {
        this.latestBusy = state;
        Interlocked.Exchange(ref this.dirtyBusy, 1);
    }

    private void OnFrameworkUpdate(IFramework _) => this.PushDirtyStates();

    private void PushDirtyStates()
    {
        var win = this.webWindow;
        if (this.disposed || win is null || !win.IsVisible)
            return;

        if (Interlocked.Exchange(ref this.dirtyLanguage, 0) == 1)
            this.PushLanguageContext();

        if (Interlocked.Exchange(ref this.dirtyNav, 0) == 1)
            win.Bridge.SetState("hub.nav", this.currentNav);

        var needAbout = false;

        if (Interlocked.Exchange(ref this.dirtyPlugins, 0) == 1)
        {
            var pluginsBytes = JsonSerializer.SerializeToUtf8Bytes(this.pluginsService.BuildSnapshot());
            win.Bridge.SetState("hub.plugins", pluginsBytes, WebStateTransport.Stream);
            needAbout = true;
        }

        if (Interlocked.Exchange(ref this.dirtySettings, 0) == 1)
        {
            win.Bridge.SetState("hub.settings", this.settingsService.BuildSettingsSnapshot());
            needAbout = true;
        }

        if (needAbout)
            win.Bridge.SetState("hub.about", this.settingsService.BuildAboutSnapshot());

        if (Interlocked.Exchange(ref this.dirtyBusy, 0) == 1 || needAbout)
            win.Bridge.SetState("hub.busy", this.latestBusy);
    }

    private void OnConfigurationSaved(DalamudConfiguration _)
    {
        Interlocked.Exchange(ref this.dirtySettings, 1);
        Interlocked.Exchange(ref this.dirtyLanguage, 1);
    }

    private void OnLocalizationChanged(string _)
    {
        Interlocked.Exchange(ref this.dirtyLanguage, 1);
        Interlocked.Exchange(ref this.dirtySettings, 1);
    }

    private void PushLanguageContext()
    {
        if (this.disposed)
            return;

        DalamudWebUiHost.PushCoreContext(this.webWindow, this.localization, this.configuration);
    }
}
