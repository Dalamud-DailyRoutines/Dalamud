using System;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Configuration.Internal;
using Dalamud.Console;
using Dalamud.Game;
using Dalamud.Game.Addon.Lifecycle;
using Dalamud.Game.ClientState;
using Dalamud.Game.Gui;
using Dalamud.Interface.Internal.Windows;
using Dalamud.Interface.Internal.Windows.PluginInstaller;
using Dalamud.Interface.Internal.Windows.Settings;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Plugin.Internal;
using Dalamud.Storage.Assets;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

internal sealed record BuiltInUIServices
(
    TitleScreenMenu  TitleScreenMenu,
    ConsoleManager   ConsoleManager,
    WebViewManager   WebViewManager,
    Localization     Localization,
    AddonLifecycle   AddonLifecycle,
    FontAtlasFactory FontAtlasFactory
);

internal sealed record BuiltInLegacyHosts
(
    WindowSystem        WindowSystem,
    PluginStatWindow    PluginStatWindow,
    ProfilerWindow      ProfilerWindow,
    HitchSettingsWindow HitchSettingsWindow,
    DevBarCallbacks     DevBarCallbacks
);

/// <summary>
/// Coordinates built-in WebUI windows, lazy legacy ImGui fallbacks, and live backend switching.
/// </summary>
internal sealed class BuiltInUIRouter : IDisposable
{
    private readonly DalamudConfiguration configuration;
    private readonly PluginImageCache     pluginImageCache;
    private readonly Framework            framework;
    private readonly WindowSystem         windowSystem;
    private readonly PluginStatWindow     pluginStatWindow;
    private readonly ProfilerWindow       profilerWindow;
    private readonly HitchSettingsWindow  hitchSettingsWindow;

    private readonly DalamudWebUIHost             webUIHost;
    private readonly DalamudWebConsoleWindow      consoleWindow;
    private readonly DalamudWebHubWindow          hubWindow;
    private readonly DalamudWebErrorWindow        errorWindow;
    private readonly DalamudWebDevBarWindow       devBarWindow;
    private readonly DalamudWebDiagnosticsWindow  diagnosticsWindow;
    private readonly DalamudWebTitleMenuWindow?   titleMenuWindow;
    private readonly Lazy<TitleScreenMenuWindow>  titleScreenMenuWindow;

    private SettingsWindow?        legacySettingsWindow;
    private PluginInstallerWindow? legacyPluginInstallerWindow;
    private ConsoleWindow?         legacyConsoleWindow;
    private bool?                  devMenuLegacyOverride;
    private int                    lastUseLegacyUI;
    private int                    legacySettingsInitiatedSwitch;
    private volatile bool          disposed;

    public BuiltInUIRouter
    (
        Dalamud              dalamud,
        DalamudConfiguration configuration,
        InterfaceManager     interfaceManager,
        PluginImageCache     pluginImageCache,
        DalamudAssetManager  assetManager,
        Framework            framework,
        ClientState          clientState,
        GameGui              gameGui,
        BuiltInUIServices    services,
        BuiltInLegacyHosts   legacyHosts
    )
    {
        this.configuration       = configuration;
        this.pluginImageCache    = pluginImageCache;
        this.framework           = framework;
        this.windowSystem        = legacyHosts.WindowSystem;
        this.pluginStatWindow    = legacyHosts.PluginStatWindow;
        this.profilerWindow      = legacyHosts.ProfilerWindow;
        this.hitchSettingsWindow = legacyHosts.HitchSettingsWindow;

        this.webUIHost     = new DalamudWebUIHost(services.WebViewManager, assetManager);
        this.consoleWindow = new DalamudWebConsoleWindow(
            dalamud,
            configuration,
            this.webUIHost,
            services.Localization,
            services.ConsoleManager,
            framework);
        this.hubWindow = new DalamudWebHubWindow(
            dalamud,
            configuration,
            this.webUIHost,
            services.Localization,
            interfaceManager,
            services.WebViewManager,
            framework);
        this.errorWindow  = new DalamudWebErrorWindow(configuration, this.webUIHost, services.Localization, framework);
        this.devBarWindow = new DalamudWebDevBarWindow(
            dalamud,
            configuration,
            this.webUIHost,
            services.Localization,
            interfaceManager,
            pluginImageCache,
            gameGui,
            framework,
            legacyHosts.DevBarCallbacks);
        this.diagnosticsWindow = new DalamudWebDiagnosticsWindow(
            configuration,
            this.webUIHost,
            services.Localization,
            framework);

        var showTsm = services.ConsoleManager.AddVariable("dalamud.show_tsm", "显示标题界面菜单", true);
        if (this.webUIHost.IsAvailable)
        {
            this.titleMenuWindow = new DalamudWebTitleMenuWindow(
                dalamud,
                clientState,
                configuration,
                this.webUIHost,
                services.Localization,
                framework,
                gameGui,
                services.TitleScreenMenu,
                showTsm);
        }

        this.titleScreenMenuWindow = new(() =>
        {
            var win = new TitleScreenMenuWindow
            (
                clientState,
                configuration,
                assetManager,
                services.FontAtlasFactory,
                framework,
                gameGui,
                services.TitleScreenMenu,
                showTsm,
                services.AddonLifecycle,
                interfaceManager,
                hasWebTitleMenu: this.titleMenuWindow is not null
            )
            {
                IsOpen = false,
            };
            this.windowSystem.AddWindow(win);
            return win;
        });

        if (this.titleMenuWindow is null || configuration.UseLegacyUI)
            _ = this.titleScreenMenuWindow.Value;

        this.lastUseLegacyUI                        =  configuration.UseLegacyUI ? 1 : 0;
        configuration.DalamudConfigurationSaved     += this.OnConfigurationSaved;
    }

    public bool IsPluginInstallerOpen
    {
        get => this.hubWindow.IsOpen || (this.legacyPluginInstallerWindow?.IsOpen ?? false);
        set
        {
            if (this.ShouldUseLegacy(null))
                this.GetLegacyPluginInstallerWindow().IsOpen = value;
            else
                this.hubWindow.IsOpen = value;
        }
    }

    internal static bool ResolveUseLegacyUI(bool webUIAvailable, bool configUseLegacyUI, bool? forceLegacy) =>
        !webUIAvailable || (forceLegacy ?? configUseLegacyUI);

    public void OpenLogWindow(string? textFilter, bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            var legacy = this.GetLegacyConsoleWindow();
            if (textFilter is not null)
                legacy.TextFilter = textFilter;
            legacy.IsOpen = true;
            legacy.BringToFront();
            return;
        }

        this.consoleWindow.Open(textFilter);
    }

    public void ToggleLogWindow(bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            var legacy = this.GetLegacyConsoleWindow();
            legacy.Toggle();
            if (legacy.IsOpen)
                legacy.BringToFront();
            return;
        }

        this.consoleWindow.Toggle();
    }

    public void OpenPluginStats(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            this.diagnosticsWindow.OpenTab(DiagnosticsContracts.TabDraw);
            return;
        }

        this.pluginStatWindow.IsOpen = true;
        this.pluginStatWindow.BringToFront();
    }

    public void TogglePluginStatsWindow(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            this.diagnosticsWindow.ToggleTab(DiagnosticsContracts.TabDraw);
            return;
        }

        this.pluginStatWindow.Toggle();
    }

    public void OpenPluginInstallerTo(PluginInstallerOpenKind kind, bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            this.GetLegacyPluginInstallerWindow().OpenTo(kind);
            return;
        }

        this.hubWindow.OpenInstaller(kind);
    }

    public void TogglePluginInstallerWindowTo(PluginInstallerOpenKind kind, bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            this.GetLegacyPluginInstallerWindow().ToggleTo(kind);
            return;
        }

        this.hubWindow.ToggleInstaller(kind);
    }

    public void OpenSettings(bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            this.GetLegacySettingsWindow().IsOpen = true;
            this.GetLegacySettingsWindow().BringToFront();
            return;
        }

        this.hubWindow.OpenSettings();
    }

    public void OpenSettingsTo(SettingsOpenKind kind, bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            var legacy = this.GetLegacySettingsWindow();
            legacy.OpenTo(kind);
            legacy.BringToFront();
            return;
        }

        this.hubWindow.OpenSettings(kind);
    }

    public void ToggleSettingsWindow(bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            var legacy = this.GetLegacySettingsWindow();
            legacy.Toggle();
            if (legacy.IsOpen)
                legacy.BringToFront();
            return;
        }

        this.hubWindow.ToggleSettings();
    }

    public void OpenProfiler(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            this.diagnosticsWindow.OpenTab(DiagnosticsContracts.TabProfiler);
            return;
        }

        this.profilerWindow.IsOpen = true;
        this.profilerWindow.BringToFront();
    }

    public void ToggleProfilerWindow(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            this.diagnosticsWindow.ToggleTab(DiagnosticsContracts.TabProfiler);
            return;
        }

        this.profilerWindow.Toggle();
    }

    public void OpenHitchSettings()
    {
        if (!this.ShouldUseLegacy(null))
        {
            this.diagnosticsWindow.OpenTab(DiagnosticsContracts.TabHitch);
            return;
        }

        this.hitchSettingsWindow.IsOpen = true;
        this.hitchSettingsWindow.BringToFront();
    }

    public bool ToggleDevMenu(bool isCurrentlyOpen, bool? forceLegacy)
    {
        if (forceLegacy.HasValue)
        {
            var prevMode = !this.devBarWindow.IsAvailable
                           || (this.devMenuLegacyOverride ?? this.configuration.UseLegacyUI);
            this.devMenuLegacyOverride = forceLegacy.Value;
            if (isCurrentlyOpen && prevMode != forceLegacy.Value)
                return true;
        }
        else
        {
            this.devMenuLegacyOverride = null;
        }

        var nextOpen = !isCurrentlyOpen;
        if (!nextOpen)
            this.devMenuLegacyOverride = null;

        return nextOpen;
    }

    public bool ShouldDrawLegacyDevMenu(bool isDevMenuOpen, ulong frameCount)
    {
        if (!isDevMenuOpen)
            this.devMenuLegacyOverride = null;

        var useLegacy = !this.devBarWindow.IsAvailable
                        || (this.devMenuLegacyOverride ?? this.configuration.UseLegacyUI);
        if (!useLegacy)
        {
            this.devBarWindow.Sync(isDevMenuOpen, frameCount);
            return false;
        }

        if (this.devBarWindow.IsAvailable)
            this.devBarWindow.Sync(false, frameCount);

        return true;
    }

    public void ClearDevMenuOverride() => this.devMenuLegacyOverride = null;

    public bool TryShowPluginRenderError(
        string      pluginKey,
        string      pluginName,
        Exception   exception,
        Action      onRetry,
        Func<Task>  onReload,
        Func<Task>? onUnload) =>
        this.errorWindow.TryShowError(pluginKey, pluginName, exception, onRetry, onReload, onUnload);

    public void DismissPluginRenderError(string pluginKey) =>
        this.errorWindow.Dismiss(pluginKey);

    public void SetPluginInstallerSearchText(string text)
    {
        this.hubWindow.SetPluginSearchText(text);
        this.legacyPluginInstallerWindow?.SetSearchText(text);
    }

    public void SetSettingsSearchText(string text)
    {
        this.hubWindow.SetSettingsSearchText(text);
        this.legacySettingsWindow?.SetSearchText(text);
    }

    public void ClearWebConsole() => this.consoleWindow.Clear();

    public void ClearLegacyConsole() => this.legacyConsoleWindow?.QueueClear();

    public void NotifyLegacySettingsBackendChange() =>
        Interlocked.Exchange(ref this.legacySettingsInitiatedSwitch, 1);

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed                                    =  true;
        this.configuration.DalamudConfigurationSaved     -= this.OnConfigurationSaved;

        this.consoleWindow.Dispose();
        this.hubWindow.Dispose();
        this.errorWindow.Dispose();
        this.devBarWindow.Dispose();
        this.diagnosticsWindow.Dispose();
        this.titleMenuWindow?.Dispose();
        if (this.titleScreenMenuWindow.IsValueCreated)
            this.titleScreenMenuWindow.Value.Dispose();
        this.webUIHost.Dispose();
    }

    private bool ShouldUseLegacy(bool? forceLegacy) =>
        ResolveUseLegacyUI(this.webUIHost.IsAvailable, this.configuration.UseLegacyUI, forceLegacy);

    private void OnConfigurationSaved(DalamudConfiguration cfg)
    {
        if (this.disposed)
            return;

        this.errorWindow.SyncCoreContext();
        this.diagnosticsWindow.SyncCoreContext();
        this.devBarWindow.SyncCoreContext();
        this.titleMenuWindow?.SyncCoreContext();

        var newLegacy                   = cfg.UseLegacyUI ? 1 : 0;
        var initiatedFromLegacySettings = Interlocked.Exchange(ref this.legacySettingsInitiatedSwitch, 0) == 1;
        if (Interlocked.Exchange(ref this.lastUseLegacyUI, newLegacy) == newLegacy)
            return;

        var useLegacy = cfg.UseLegacyUI;
        // Dispatch window swap on main thread because QueueSave may notify off-thread
        this.framework.RunOnTick(() =>
        {
            if (this.disposed)
                return;

            if (useLegacy)
                this.SwapToLegacyUI();
            else
                this.SwapToWebUI(initiatedFromLegacySettings);
        });
    }

    private void SwapToLegacyUI()
    {
        _ = this.titleScreenMenuWindow.Value;

        var hubWasOpen  = this.hubWindow.IsOpen;
        var logWasOpen  = this.consoleWindow.IsOpen;
        var diagWasOpen = this.diagnosticsWindow.IsOpen;

        this.consoleWindow.CloseIfOpen();
        this.hubWindow.IsOpen = false;
        this.diagnosticsWindow.Close();

        if (hubWasOpen)
            this.OpenSettingsTo(SettingsOpenKind.LookAndFeel, forceLegacy: true);
        if (logWasOpen)
            this.OpenLogWindow(null, forceLegacy: true);
        if (diagWasOpen)
            this.OpenPluginStats(forceLegacy: true);
    }

    private void SwapToWebUI(bool initiatedFromLegacySettings)
    {
        var settingsWasOpen   = this.legacySettingsWindow?.IsOpen == true;
        var pluginsWasOpen    = this.legacyPluginInstallerWindow?.IsOpen == true;
        var legacyLogWasOpen  = this.legacyConsoleWindow?.IsOpen == true;
        var legacyDiagWasOpen =
            this.pluginStatWindow.IsOpen ||
            this.profilerWindow.IsOpen ||
            this.hitchSettingsWindow.IsOpen;
        var cameFromLegacySettings = settingsWasOpen || initiatedFromLegacySettings;

        if (this.legacySettingsWindow is not null)
            this.legacySettingsWindow.IsOpen = false;
        if (this.legacyPluginInstallerWindow is not null)
            this.legacyPluginInstallerWindow.IsOpen = false;
        if (this.legacyConsoleWindow is not null)
            this.legacyConsoleWindow.IsOpen = false;
        this.pluginStatWindow.IsOpen    = false;
        this.profilerWindow.IsOpen      = false;
        this.hitchSettingsWindow.IsOpen = false;

        if (cameFromLegacySettings)
            this.OpenSettingsTo(SettingsOpenKind.LookAndFeel, forceLegacy: false);
        else if (pluginsWasOpen)
            this.OpenPluginInstallerTo(this.configuration.PluginInstallerOpen, forceLegacy: false);
        if (legacyLogWasOpen)
            this.OpenLogWindow(null, forceLegacy: false);
        if (legacyDiagWasOpen)
            this.OpenPluginStats(forceLegacy: false);
    }

    private SettingsWindow GetLegacySettingsWindow()
    {
        if (this.legacySettingsWindow is not null)
            return this.legacySettingsWindow;

        var win = new SettingsWindow { IsOpen = false };
        this.windowSystem.AddWindow(win);
        this.legacySettingsWindow = win;
        return win;
    }

    private PluginInstallerWindow GetLegacyPluginInstallerWindow()
    {
        if (this.legacyPluginInstallerWindow is not null)
            return this.legacyPluginInstallerWindow;

        var win = new PluginInstallerWindow(this.pluginImageCache, this.configuration) { IsOpen = false };
        this.windowSystem.AddWindow(win);
        this.legacyPluginInstallerWindow = win;
        return win;
    }

    private ConsoleWindow GetLegacyConsoleWindow()
    {
        if (this.legacyConsoleWindow is not null)
            return this.legacyConsoleWindow;

        var win = new ConsoleWindow(this.configuration) { IsOpen = false };
        this.windowSystem.AddWindow(win);
        this.legacyConsoleWindow = win;
        return win;
    }
}
