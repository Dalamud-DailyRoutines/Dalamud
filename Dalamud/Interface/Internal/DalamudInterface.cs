using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using CheapLoc;
using Dalamud.Bindings.ImGui;
using Dalamud.Bindings.ImPlot;
using Dalamud.Configuration.Internal;
using Dalamud.Console;
using Dalamud.Game;
using Dalamud.Game.Addon.Lifecycle;
using Dalamud.Game.Agent;
using Dalamud.Game.ClientState;
using Dalamud.Game.ClientState.Conditions;
using Dalamud.Game.ClientState.GamePad;
using Dalamud.Game.Gui;
using Dalamud.Hooking;
using Dalamud.Interface.Animation.EasingFunctions;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Internal.WebUI;
using Dalamud.Interface.Internal.Windows;
using Dalamud.Interface.Internal.Windows.Data;
using Dalamud.Interface.Internal.Windows.PluginInstaller;
using Dalamud.Interface.Internal.Windows.SelfTest;
using Dalamud.Interface.Internal.Windows.Settings;
using Dalamud.Interface.Internal.Windows.StyleEditor;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.Style;
using Dalamud.Interface.Textures;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.SelfTest.Internal;
using Dalamud.Storage.Assets;
using Dalamud.Utility;
using FFXIVClientStructs;
using FFXIVClientStructs.FFXIV.Client.UI;
using FFXIVClientStructs.FFXIV.Component.GUI;
using Serilog.Events;
using CSFramework = FFXIVClientStructs.FFXIV.Client.System.Framework.Framework;

namespace Dalamud.Interface.Internal;

/// <summary>
///     This plugin implements all the Dalamud interface separately, to allow for reloading of the interface and rapid
///     prototyping.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
[ServiceManager.EarlyLoadedService]
internal class DalamudInterface : IInternalDisposableService
{
    private const float CreditsDarkeningMaxAlpha = 0.8f;

    private static readonly ModuleLog Log                             = ModuleLog.Create<DalamudInterface>();
    private static readonly long      DevBarStatsRefreshIntervalTicks = Stopwatch.Frequency / 4;
    private static readonly string    DevBarBranchText                = $"分支：{Versioning.GetGitBranch() ?? "???"}";
    private static readonly string    DevBarVersionText               = $"版本：{Versioning.GetScmVersion()}";

    private readonly Dalamud              dalamud;
    private readonly DalamudConfiguration configuration;
    private readonly InterfaceManager     interfaceManager;
    private readonly PluginImageCache     pluginImageCache;
    private readonly GameGui              gameGui;

    private readonly ColorDemoWindow         colorDemoWindow;
    private readonly ComponentDemoWindow     componentDemoWindow;
    private readonly DataWindow              dataWindow;
    private readonly GamepadModeNotifier     gamepadModeNotifier;
    private readonly DalamudWebUiHost          webUiHost;
    private readonly DalamudWebConsoleWindow   consoleWindow;
    private readonly DalamudWebHubWindow       hubWindow;
    private readonly DalamudWebErrorWindow     errorWindow;
    private readonly DalamudWebDevBarWindow    devBarWindow;
    private readonly DalamudWebDiagnosticsWindow diagnosticsWindow;
    private readonly DalamudWebTitleMenuWindow?  titleMenuWindow;
    private readonly PluginStatWindow          pluginStatWindow;
    private readonly SelfTestWindow            selfTestWindow;
    private readonly StyleEditorWindow         styleEditorWindow;
    private readonly TitleScreenMenuWindow?    titleScreenMenuWindow;
    private readonly ProfilerWindow            profilerWindow;
    private readonly HitchSettingsWindow       hitchSettingsWindow;

    private SettingsWindow?        legacySettingsWindow;
    private PluginInstallerWindow? legacyPluginInstallerWindow;
    private ConsoleWindow?         legacyConsoleWindow;
    private bool?                  devMenuLegacyOverride;
    private int                    lastUseLegacyUi;
    private int                    legacySettingsInitiatedSwitch;
    private volatile bool          disposed;

    private readonly OutCubic creditsDarkeningAnimation = new(TimeSpan.FromSeconds(10));
    private          bool     isCreditsDarkening;

    private bool       hasDrawError;
    private Exception? lastDrawError;
    private bool       isDrawSuppressed;

#if DEBUG
    private bool isImGuiDrawDevMenu = true;
#else
    private bool isImGuiDrawDevMenu;
#endif

#if BOOT_AGING
        private bool signaledBoot = false;
#endif

    private bool isImGuiDrawDemoWindow;
    private bool isImPlotDrawDemoWindow;
    private bool isImGuiTestWindowsInMonospace;
    private bool isImGuiDrawMetricsWindow;

    private long   lastDevBarStatsTimestamp;
    private string devBarFramerateText   = "000";
    private string devBarMemoryText      = "内存：???";
    private string devBarVideoMemoryText = "显存：???";

    [ServiceManager.ServiceConstructor]
    private DalamudInterface
    (
        Dalamud              dalamud,
        DalamudConfiguration configuration,
        FontAtlasFactory     fontAtlasFactory,
        InterfaceManager     interfaceManager,
        PluginImageCache     pluginImageCache,
        DalamudAssetManager  dalamudAssetManager,
        Framework            framework,
        ClientState          clientState,
        TitleScreenMenu      titleScreenMenu,
        GameGui              gameGui,
        ConsoleManager       consoleManager,
        AddonLifecycle       addonLifecycle,
        SelfTestRegistry     selfTestRegistry,
        WebViewManager       webViewManager,
        Localization         localization
    )
    {
        this.dalamud          = dalamud;
        this.configuration    = configuration;
        this.interfaceManager = interfaceManager;
        this.pluginImageCache = pluginImageCache;
        this.gameGui          = gameGui;

        WindowSystem = new WindowSystem("DalamudCore");

        colorDemoWindow     = new ColorDemoWindow { IsOpen          = false };
        componentDemoWindow = new ComponentDemoWindow { IsOpen      = false };
        dataWindow          = new DataWindow(WindowSystem) { IsOpen = false };
        gamepadModeNotifier = new GamepadModeNotifier(fontAtlasFactory);
        webUiHost           = new DalamudWebUiHost(webViewManager, dalamudAssetManager);
        consoleWindow       = new DalamudWebConsoleWindow(dalamud, configuration, webUiHost, localization, consoleManager, framework);
        hubWindow           = new DalamudWebHubWindow(dalamud, configuration, webUiHost, localization, interfaceManager, webViewManager, framework);
        errorWindow         = new DalamudWebErrorWindow(configuration, webUiHost, localization, framework);
        devBarWindow        = new DalamudWebDevBarWindow(
            dalamud,
            configuration,
            webUiHost,
            localization,
            interfaceManager,
            pluginImageCache,
            gameGui,
            framework,
            new DevBarCallbacks(
                () => isImGuiTestWindowsInMonospace,
                v => isImGuiTestWindowsInMonospace = v,
                () => isImGuiDrawDemoWindow,
                v => isImGuiDrawDemoWindow = v,
                () => isImPlotDrawDemoWindow,
                v => isImPlotDrawDemoWindow = v,
                () => isImGuiDrawMetricsWindow,
                v => isImGuiDrawMetricsWindow = v,
                () =>
                {
                    isImGuiDrawDevMenu    = false;
                    devMenuLegacyOverride = null;
                }));
        diagnosticsWindow   = new DalamudWebDiagnosticsWindow(configuration, webUiHost, localization, framework);
        pluginStatWindow    = new PluginStatWindow { IsOpen                                       = false };
        selfTestWindow      = new SelfTestWindow(selfTestRegistry) { IsOpen                       = false };
        styleEditorWindow   = new StyleEditorWindow { IsOpen                                      = false };
        if (webUiHost.IsAvailable)
        {
            titleMenuWindow = new DalamudWebTitleMenuWindow(
                dalamud,
                clientState,
                configuration,
                webUiHost,
                localization,
                framework,
                gameGui,
                titleScreenMenu,
                consoleManager);
        }
        else
        {
            titleScreenMenuWindow = new TitleScreenMenuWindow
            (
                clientState,
                configuration,
                dalamudAssetManager,
                fontAtlasFactory,
                framework,
                gameGui,
                titleScreenMenu,
                consoleManager,
                addonLifecycle
            )
            {
                IsOpen = false
            };
        }

        profilerWindow      = new ProfilerWindow { IsOpen      = false };
        hitchSettingsWindow = new HitchSettingsWindow { IsOpen = false };

        WindowSystem.AddWindow(colorDemoWindow);
        WindowSystem.AddWindow(componentDemoWindow);
        WindowSystem.AddWindow(dataWindow);
        WindowSystem.AddWindow(pluginStatWindow);
        WindowSystem.AddWindow(selfTestWindow);
        WindowSystem.AddWindow(styleEditorWindow);
        if (titleScreenMenuWindow is not null)
            WindowSystem.AddWindow(titleScreenMenuWindow);
        WindowSystem.AddWindow(profilerWindow);
        WindowSystem.AddWindow(hitchSettingsWindow);

        isImGuiDrawDevMenu = isImGuiDrawDevMenu || configuration.DevBarOpenAtStartup;
        lastUseLegacyUi    = configuration.UseLegacyUi ? 1 : 0;

        configuration.DalamudConfigurationSaved += this.OnConfigurationSaved;
        this.interfaceManager.Draw              += OnDraw;

        Service<InterfaceManager.InterfaceManagerWithScene>.GetAsync().ContinueWith
        (_ =>
            {
                titleScreenMenu.AddEntryCore
                (
                    Loc.Localize("TSMDalamudPlugins", "Plugin Installer"),
                    new ForwardingSharedImmediateTexture(dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.LogoSmall)),
                    OpenPluginInstaller
                );
                titleScreenMenu.AddEntryCore
                (
                    Loc.Localize("TSMDalamudSettings", "Dalamud Settings"),
                    new ForwardingSharedImmediateTexture(dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.LogoSmall)),
                    OpenSettings
                );

                titleScreenMenu.AddEntryCore
                (
                    Loc.Localize("TSMDalamudDevMenu", "Developer Menu"),
                    new ForwardingSharedImmediateTexture(dalamudAssetManager.GetDalamudTextureWrap(DalamudAsset.LogoSmall)),
                    () => isImGuiDrawDevMenu ^= true
                );
            }
        );

        creditsDarkeningAnimation.Point1 = Vector2.Zero;
        creditsDarkeningAnimation.Point2 = new Vector2(CreditsDarkeningMaxAlpha);

        // This is temporary, until we know the repercussions of vtable hooking mode
        consoleManager.AddCommand
        (
            "dalamud.interface.swapchain_mode",
            "Set swapchain hooking mode",
            (string mode) =>
            {
                switch (mode)
                {
                    case "vtable":
                        this.configuration.SwapChainHookMode = SwapChainHelper.HookMode.VTable;
                        break;
                    case "bytecode":
                        this.configuration.SwapChainHookMode = SwapChainHelper.HookMode.ByteCode;
                        break;
                    default:
                        Log.Error("Unknown swapchain mode: {Mode}", mode);
                        return false;
                }

                this.configuration.QueueSave();
                return true;
            }
        );
    }

    private delegate nint CrashDebugDelegate(nint self);

    /// <summary>
    ///     Gets the number of frames since Dalamud has loaded.
    /// </summary>
    public ulong FrameCount { get; private set; }

    /// <summary>
    ///     Gets the <see cref="WindowSystem" /> controlling all Dalamud-internal windows.
    /// </summary>
    public WindowSystem WindowSystem { get; init; }

    /// <summary>
    ///     Gets or sets a value indicating whether the /xldev menu is open.
    /// </summary>
    public bool IsDevMenuOpen
    {
        get => isImGuiDrawDevMenu;
        set => isImGuiDrawDevMenu = value;
    }

    /// <summary>
    ///     Gets or sets a value indicating whether the plugin installer is open.
    /// </summary>
    public bool IsPluginInstallerOpen
    {
        get => hubWindow.IsOpen || (legacyPluginInstallerWindow?.IsOpen ?? false);
        set
        {
            if (ShouldUseLegacy(null))
                GetLegacyPluginInstallerWindow().IsOpen = value;
            else
                hubWindow.IsOpen = value;
        }
    }

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService()
    {
        this.disposed = true;
        configuration.DalamudConfigurationSaved -= this.OnConfigurationSaved;
        interfaceManager.Draw                   -= OnDraw;

        WindowSystem.Windows.OfType<IDisposable>().AggregateToDisposable().Dispose();
        WindowSystem.RemoveAllWindows();

        consoleWindow.Dispose();
        hubWindow.Dispose();
        errorWindow.Dispose();
        devBarWindow.Dispose();
        diagnosticsWindow.Dispose();
        titleMenuWindow?.Dispose();
        webUiHost.Dispose();
        gamepadModeNotifier.Dispose();
    }

    #region Open

    /// <summary>
    ///     Opens the <see cref="ColorDemoWindow" />.
    /// </summary>
    public void OpenColorsDemoWindow() => colorDemoWindow.IsOpen = true;

    /// <summary>
    ///     Opens the <see cref="ComponentDemoWindow" />.
    /// </summary>
    public void OpenComponentDemoWindow() => componentDemoWindow.IsOpen = true;

    /// <summary>
    ///     Opens the <see cref="DataWindow" />.
    /// </summary>
    /// <param name="dataKind">The data kind to switch to after opening.</param>
    public void OpenDataWindow(string? dataKind = null)
    {
        dataWindow.IsOpen = true;

        if (dataKind != null && dataWindow.IsOpen)
            dataWindow.SetDataKind(dataKind);
    }

    /// <summary>
    ///     Opens the dev menu bar.
    /// </summary>
    public void OpenDevMenu() => isImGuiDrawDevMenu = true;

    /// <summary>
    ///     Opens the built-in console log window.
    /// </summary>
    /// <param name="textFilter">The filter to set, if not null.</param>
    public void OpenLogWindow(string? textFilter = "") =>
        this.OpenLogWindow(textFilter, null);

    /// <summary>
    ///     Opens the built-in console log window using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="textFilter">The filter to set, if not null.</param>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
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

        consoleWindow.Open(textFilter);
    }

    /// <summary>
    ///     Opens the built-in Diagnostics window on the plugin stats tab.
    /// </summary>
    public void OpenPluginStats() => this.OpenPluginStats(null);

    /// <summary>
    ///     Opens the plugin stats window using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void OpenPluginStats(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            diagnosticsWindow.OpenTab(DiagnosticsContracts.TabDraw);
            return;
        }

        pluginStatWindow.IsOpen = true;
        pluginStatWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the unified Hub on the default installer page.
    /// </summary>
    public void OpenPluginInstaller() =>
        this.OpenPluginInstallerTo(configuration.PluginInstallerOpen, null);

    /// <summary>
    ///     Opens the plugin installer using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void OpenPluginInstaller(bool? forceLegacy) =>
        this.OpenPluginInstallerTo(configuration.PluginInstallerOpen, forceLegacy);

    /// <summary>
    ///     Opens the unified Hub on the specified installer page.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void OpenPluginInstallerTo(PluginInstallerOpenKind kind) =>
        this.OpenPluginInstallerTo(kind, null);

    /// <summary>
    ///     Opens the plugin installer on the specified page using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void OpenPluginInstallerTo(PluginInstallerOpenKind kind, bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            this.GetLegacyPluginInstallerWindow().OpenTo(kind);
            return;
        }

        hubWindow.OpenInstaller(kind);
    }

    /// <summary>
    ///     Opens the unified Hub on the Settings page.
    /// </summary>
    public void OpenSettings() =>
        this.OpenSettings((bool?)null);

    /// <summary>
    ///     Opens Dalamud Settings using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void OpenSettings(bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            this.GetLegacySettingsWindow().IsOpen = true;
            this.GetLegacySettingsWindow().BringToFront();
            return;
        }

        hubWindow.OpenSettings();
    }

    /// <summary>
    ///     Opens the unified Hub on the specified settings tab.
    /// </summary>
    /// <param name="kind">The tab of the settings to open.</param>
    public void OpenSettingsTo(SettingsOpenKind kind) =>
        this.OpenSettingsTo(kind, null);

    /// <summary>
    ///     Opens Dalamud Settings on the specified tab using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="kind">The tab of the settings to open.</param>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void OpenSettingsTo(SettingsOpenKind kind, bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            var legacy = this.GetLegacySettingsWindow();
            legacy.OpenTo(kind);
            legacy.BringToFront();
            return;
        }

        hubWindow.OpenSettings(kind);
    }

    /// <summary>
    ///     Opens the <see cref="SelfTestWindow" />.
    /// </summary>
    public void OpenSelfTest()
    {
        selfTestWindow.IsOpen = true;
        selfTestWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the <see cref="StyleEditorWindow" />.
    /// </summary>
    public void OpenStyleEditor()
    {
        styleEditorWindow.IsOpen = true;
        styleEditorWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the built-in Diagnostics window on the profiler timeline tab.
    /// </summary>
    public void OpenProfiler() => this.OpenProfiler(null);

    /// <summary>
    ///     Opens the profiler window using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void OpenProfiler(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            diagnosticsWindow.OpenTab(DiagnosticsContracts.TabProfiler);
            return;
        }

        profilerWindow.IsOpen = true;
        profilerWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the built-in Diagnostics window on the Hitch thresholds tab.
    /// </summary>
    public void OpenHitchSettings()
    {
        if (!this.ShouldUseLegacy(null))
        {
            diagnosticsWindow.OpenTab(DiagnosticsContracts.TabHitch);
            return;
        }

        hitchSettingsWindow.IsOpen = true;
        hitchSettingsWindow.BringToFront();
    }

    #endregion

    #region Toggle

    /// <summary>
    ///     Toggles the <see cref="ColorDemoWindow" />.
    /// </summary>
    public void ToggleColorsDemoWindow() => colorDemoWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="ComponentDemoWindow" />.
    /// </summary>
    public void ToggleComponentDemoWindow() => componentDemoWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="DataWindow" />.
    /// </summary>
    /// <param name="dataKind">The data kind to switch to after opening.</param>
    public void ToggleDataWindow(string? dataKind = null)
    {
        dataWindow.Toggle();

        if (dataKind != null && dataWindow.IsOpen)
            dataWindow.SetDataKind(dataKind);
    }

    /// <summary>
    ///     Toggles the dev menu bar.
    /// </summary>
    public void ToggleDevMenu() => this.ToggleDevMenu(null);

    /// <summary>
    ///     Toggles the dev menu bar using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void ToggleDevMenu(bool? forceLegacy)
    {
        if (forceLegacy.HasValue)
        {
            var prevMode = !devBarWindow.IsAvailable || (devMenuLegacyOverride ?? configuration.UseLegacyUi);
            devMenuLegacyOverride = forceLegacy.Value;
            if (isImGuiDrawDevMenu && prevMode != forceLegacy.Value)
                return;
        }
        else
        {
            devMenuLegacyOverride = null;
        }

        isImGuiDrawDevMenu ^= true;
        if (!isImGuiDrawDevMenu)
            devMenuLegacyOverride = null;
    }

    /// <summary>
    ///     Toggles the <see cref="ConsoleWindow" />.
    /// </summary>
    public void ToggleLogWindow() => this.ToggleLogWindow(null);

    /// <summary>
    ///     Toggles the console log window using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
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

        consoleWindow.Toggle();
    }

    /// <summary>
    ///     Toggles the built-in Diagnostics window on the plugin stats tab.
    /// </summary>
    public void TogglePluginStatsWindow() => this.TogglePluginStatsWindow(null);

    /// <summary>
    ///     Toggles the plugin stats window using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void TogglePluginStatsWindow(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            diagnosticsWindow.ToggleTab(DiagnosticsContracts.TabDraw);
            return;
        }

        pluginStatWindow.Toggle();
    }

    /// <summary>
    ///     Toggles the unified Hub installer page.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void TogglePluginInstallerWindowTo(PluginInstallerOpenKind kind) =>
        this.TogglePluginInstallerWindowTo(kind, null);

    /// <summary>
    ///     Toggles the plugin installer using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void TogglePluginInstallerWindowTo(PluginInstallerOpenKind kind, bool? forceLegacy)
    {
        if (this.ShouldUseLegacy(forceLegacy))
        {
            this.GetLegacyPluginInstallerWindow().ToggleTo(kind);
            return;
        }

        hubWindow.ToggleInstaller(kind);
    }

    /// <summary>
    ///     Toggles the unified Hub settings page.
    /// </summary>
    public void ToggleSettingsWindow() => this.ToggleSettingsWindow(null);

    /// <summary>
    ///     Toggles Dalamud Settings using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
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

        hubWindow.ToggleSettings();
    }

    /// <summary>
    ///     Toggles the <see cref="SelfTestWindow" />.
    /// </summary>
    public void ToggleSelfTestWindow() => selfTestWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="StyleEditorWindow" />.
    /// </summary>
    public void ToggleStyleEditorWindow() => styleEditorWindow.Toggle();

    /// <summary>
    ///     Toggles the built-in Diagnostics window on the profiler tab.
    /// </summary>
    public void ToggleProfilerWindow() => this.ToggleProfilerWindow(null);

    /// <summary>
    ///     Toggles the profiler window using either WebUI or legacy ImGui.
    /// </summary>
    /// <param name="forceLegacy">Optional per-call override; null follows <see cref="DalamudConfiguration.UseLegacyUi" />.</param>
    public void ToggleProfilerWindow(bool? forceLegacy)
    {
        if (!this.ShouldUseLegacy(forceLegacy))
        {
            diagnosticsWindow.ToggleTab(DiagnosticsContracts.TabProfiler);
            return;
        }

        profilerWindow.Toggle();
    }

    internal bool TryShowPluginRenderError(
        string                              pluginKey,
        string                              pluginName,
        Exception                           exception,
        Action                              onRetry,
        Func<System.Threading.Tasks.Task>   onReload,
        Func<System.Threading.Tasks.Task>?  onUnload) =>
        errorWindow.TryShowError(pluginKey, pluginName, exception, onRetry, onReload, onUnload);

    internal void DismissPluginRenderError(string pluginKey) =>
        errorWindow.Dismiss(pluginKey);

    #endregion

    /// <summary>
    ///     Sets the current search text for the plugin installer.
    /// </summary>
    /// <param name="text">The search term.</param>
    public void SetPluginInstallerSearchText(string text)
    {
        hubWindow.SetPluginSearchText(text);
        this.legacyPluginInstallerWindow?.SetSearchText(text);
    }

    /// <summary>
    ///     Sets the current search text for the settings window.
    /// </summary>
    /// <param name="text">The search term.</param>
    public void SetSettingsSearchText(string text)
    {
        hubWindow.SetSettingsSearchText(text);
        this.legacySettingsWindow?.SetSearchText(text);
    }

    private bool ShouldUseLegacy(bool? forceLegacy) =>
        !webUiHost.IsAvailable || (forceLegacy ?? configuration.UseLegacyUi);

    internal void ClearWebConsole() => this.consoleWindow.Clear();

    internal void ClearLegacyConsole() => this.legacyConsoleWindow?.QueueClear();

    internal void NotifyLegacySettingsBackendChange() =>
        Interlocked.Exchange(ref this.legacySettingsInitiatedSwitch, 1);

    private void OnConfigurationSaved(DalamudConfiguration cfg)
    {
        if (this.disposed)
            return;

        this.errorWindow.SyncCoreContext();
        this.diagnosticsWindow.SyncCoreContext();
        this.devBarWindow.SyncCoreContext();
        this.titleMenuWindow?.SyncCoreContext();

        var newLegacy = cfg.UseLegacyUi ? 1 : 0;
        var initiatedFromLegacySettings = Interlocked.Exchange(ref this.legacySettingsInitiatedSwitch, 0) == 1;
        if (Interlocked.Exchange(ref this.lastUseLegacyUi, newLegacy) == newLegacy)
            return;

        var useLegacy = cfg.UseLegacyUi;

        // Dispatch window swap on main thread because QueueSave may notify off-thread
        Service<Framework>.Get().RunOnTick(() =>
        {
            if (this.disposed)
                return;

            if (useLegacy)
                this.SwapToLegacyUi();
            else
                this.SwapToWebUi(initiatedFromLegacySettings);
        });
    }

    private void SwapToLegacyUi()
    {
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

    private void SwapToWebUi(bool initiatedFromLegacySettings)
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
            this.OpenPluginInstaller(forceLegacy: false);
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
        WindowSystem.AddWindow(win);
        this.legacySettingsWindow = win;
        return win;
    }

    private PluginInstallerWindow GetLegacyPluginInstallerWindow()
    {
        if (this.legacyPluginInstallerWindow is not null)
            return this.legacyPluginInstallerWindow;

        var win = new PluginInstallerWindow(this.pluginImageCache, this.configuration) { IsOpen = false };
        WindowSystem.AddWindow(win);
        this.legacyPluginInstallerWindow = win;
        return win;
    }

    private ConsoleWindow GetLegacyConsoleWindow()
    {
        if (this.legacyConsoleWindow is not null)
            return this.legacyConsoleWindow;

        var win = new ConsoleWindow(this.configuration) { IsOpen = false };
        WindowSystem.AddWindow(win);
        this.legacyConsoleWindow = win;
        return win;
    }

    /// <summary>
    ///     Toggle the screen darkening effect used for the credits.
    /// </summary>
    /// <param name="status">Whether to turn the effect on.</param>
    public void SetCreditsDarkeningAnimation(bool status)
    {
        isCreditsDarkening = status;

        if (status)
            creditsDarkeningAnimation.Restart();
    }

    /// <inheritdoc cref="DataWindow.GetWidget{T}" />
    public T GetDataWindowWidget<T>() where T : IDataWindowWidget => dataWindow.GetWidget<T>();

    /// <summary>Sets the data window current widget.</summary>
    /// <param name="widget">Widget to set current.</param>
    public void SetDataWindowWidget(IDataWindowWidget widget) => dataWindow.CurrentWidget = widget;

    private void OnDraw()
    {
        FrameCount++;

#if BOOT_AGING
            if (this.frameCount > 500 && !this.signaledBoot)
            {
                this.signaledBoot = true;

                System.Threading.Tasks.Task.Run(async () =>
                {
                    using var client = new System.Net.Http.HttpClient();
                    await client.PostAsync("http://localhost:1415/aging/success", new System.Net.Http.StringContent(string.Empty));
                });
            }
#endif

        DrawGamepadNotifier();

        if (!hasDrawError && !isDrawSuppressed)
        {
            try
            {
                DrawHiddenDevMenuOpener();
                DrawDevMenu();

                if (gameGui.GameUiHidden)
                    return;

                WindowSystem.Draw();

                if (isImGuiTestWindowsInMonospace)
                    ImGui.PushFont(InterfaceManager.MonoFont);

                if (isImGuiDrawDemoWindow)
                    ImGui.ShowDemoWindow(ref isImGuiDrawDemoWindow);

                if (isImPlotDrawDemoWindow)
                    ImPlot.ShowDemoWindow(ref isImPlotDrawDemoWindow);

                if (isImGuiDrawMetricsWindow)
                    ImGui.ShowMetricsWindow(ref isImGuiDrawMetricsWindow);

                if (isImGuiTestWindowsInMonospace)
                    ImGui.PopFont();

                if (isCreditsDarkening)
                    DrawCreditsDarkeningAnimation();
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Error during OnDraw");
                hasDrawError  = true;
                lastDrawError = ex;
            }
        }

        if (hasDrawError)
            DrawInternalErrorWindow();
    }

    /// <summary>
    ///     Draws the gamepad mode notifier while inputs are caught.
    /// </summary>
    private void DrawGamepadNotifier()
    {
        var gamepadState = Service<GamepadState>.GetNullable();

        if (gamepadState?.EnableGamepadNav != true)
            return;

        try
        {
            gamepadModeNotifier.Draw();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Error drawing gamepad mode notifier, disabling gamepad mode");
            gamepadState.EnableGamepadNav = false;
        }
    }

    private void DrawInternalErrorWindow()
    {
        ImGui.SetNextWindowPos(ImGuiHelpers.MainViewport.GetCenter(), ImGuiCond.Appearing, new Vector2(0.5f));
        ImGui.SetNextWindowSizeConstraints(new Vector2(800 * ImGuiHelpers.GlobalScale, 0), new Vector2(float.MaxValue));
        ImGuiHelpers.ForceNextWindowMainViewport();

        if (!ImGui.Begin
            (
                Loc.Localize("DalamudInternalDrawErrorTitle", "Dalamud Error"),
                ImGuiWindowFlags.NoCollapse | ImGuiWindowFlags.AlwaysAutoResize
            ))
        {
            ImGui.End();
            return;
        }

        DalamudComponents.DrawErrorDisplay
        (
            Loc.Localize
            (
                "DalamudInternalDrawError",
                "An error occurred while rendering the Dalamud interface. Some features may be unavailable, you may need to restart your game to continue using plugins.\nPlease contact us via Discord or GitHub."
            ),
            lastDrawError,
            [
                (Loc.Localize("DalamudInternalDrawErrorRecoverButton", "Attempt to retry"), () =>
                    {
                        hasDrawError     = false;
                        lastDrawError    = null;
                        isDrawSuppressed = false;
                    }),
                (Loc.Localize("DalamudInternalDrawErrorIgnoreButton", "Ignore and disable Dalamud UI"), () =>
                    {
                        hasDrawError     = false;
                        lastDrawError    = null;
                        isDrawSuppressed = true;
                    })
            ]
        );

        ImGui.End();
    }

    private void DrawCreditsDarkeningAnimation()
    {
        using var style1 = ImRaii.PushStyle(ImGuiStyleVar.WindowRounding,   0f);
        using var style2 = ImRaii.PushStyle(ImGuiStyleVar.WindowBorderSize, 0f);
        using var color  = ImRaii.PushColor(ImGuiCol.WindowBg, new Vector4(0, 0, 0, 0));

        ImGui.SetNextWindowPos(ImGuiHelpers.MainViewport.Pos);
        ImGui.SetNextWindowSize(ImGuiHelpers.MainViewport.Size);
        ImGuiHelpers.ForceNextWindowMainViewport();

        creditsDarkeningAnimation.Update();
        ImGui.SetNextWindowBgAlpha(Math.Min(creditsDarkeningAnimation.EasedPoint.X, CreditsDarkeningMaxAlpha));

        ImGui.Begin
        (
            "###CreditsDarkenWindow"u8,
            ImGuiWindowFlags.NoInputs              |
            ImGuiWindowFlags.NoDocking             |
            ImGuiWindowFlags.NoTitleBar            |
            ImGuiWindowFlags.NoMove                |
            ImGuiWindowFlags.NoResize              |
            ImGuiWindowFlags.NoFocusOnAppearing    |
            ImGuiWindowFlags.NoBringToFrontOnFocus |
            ImGuiWindowFlags.NoNav
        );
        ImGui.End();
    }

    private void DrawHiddenDevMenuOpener()
    {
        var condition = Service<Condition>.Get();

        var windowPos = ImGui.GetMainViewport().Pos + new Vector2(20);

        using var style = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, Vector2.Zero);
        style.Push(ImGuiStyleVar.WindowBorderSize, 0);
        style.Push(ImGuiStyleVar.FrameBorderSize,  0);

        if (!isImGuiDrawDevMenu && !condition.Any())
        {
            using var color = ImRaii.PushColor(ImGuiCol.Button, Vector4.Zero);
            color.Push(ImGuiCol.ButtonActive,   Vector4.Zero);
            color.Push(ImGuiCol.ButtonHovered,  Vector4.Zero);
            color.Push(ImGuiCol.TextSelectedBg, new Vector4(0, 0, 0, 1));
            color.Push(ImGuiCol.Border,         new Vector4(0, 0, 0, 1));
            color.Push(ImGuiCol.BorderShadow,   new Vector4(0, 0, 0, 1));
            color.Push(ImGuiCol.WindowBg,       new Vector4(0, 0, 0, 1));

            ImGui.SetNextWindowPos(windowPos, ImGuiCond.Always);
            ImGui.SetNextWindowBgAlpha(1);

            if (ImGui.Begin
                (
                    "DevMenu Opener"u8,
                    ImGuiWindowFlags.AlwaysAutoResize |
                    ImGuiWindowFlags.NoBackground     |
                    ImGuiWindowFlags.NoDecoration     |
                    ImGuiWindowFlags.NoMove           |
                    ImGuiWindowFlags.NoScrollbar      |
                    ImGuiWindowFlags.NoResize         |
                    ImGuiWindowFlags.NoSavedSettings
                ))
            {
                ImGui.SetNextItemWidth(40);
                if (ImGui.Button("###devMenuOpener"u8, new Vector2(20, 20)))
                    isImGuiDrawDevMenu = true;
            }

            ImGui.End();

            if (EnvironmentConfiguration.DalamudUseSafetyHook || Util.IsAppContainer())
            {
                ImGui.SetNextWindowPos(windowPos, ImGuiCond.Always);
                ImGui.SetNextWindowBgAlpha(1);

                if (ImGui.Begin
                    (
                        "Disclaimer"u8,
                        ImGuiWindowFlags.AlwaysAutoResize |
                        ImGuiWindowFlags.NoBackground     |
                        ImGuiWindowFlags.NoDecoration     |
                        ImGuiWindowFlags.NoMove           |
                        ImGuiWindowFlags.NoScrollbar      |
                        ImGuiWindowFlags.NoMouseInputs    |
                        ImGuiWindowFlags.NoResize         |
                        ImGuiWindowFlags.NoSavedSettings
                    ))
                {
                    if (EnvironmentConfiguration.DalamudUseSafetyHook)
                        ImGui.TextColoredWrapped(ImGuiColors.AttentionForeground, "sh!"u8);

                    if (Util.IsAppContainer())
                        ImGui.TextColoredWrapped(ImGuiColors.AttentionForeground, "ac!"u8);
                }

                ImGui.End();
            }
        }
    }

    private unsafe void DrawDevMenu()
    {
        if (!isImGuiDrawDevMenu)
            this.devMenuLegacyOverride = null;

        var useLegacy = !devBarWindow.IsAvailable || (this.devMenuLegacyOverride ?? configuration.UseLegacyUi);
        if (!useLegacy)
        {
            devBarWindow.Sync(isImGuiDrawDevMenu, FrameCount);
            return;
        }

        if (devBarWindow.IsAvailable)
            devBarWindow.Sync(false, FrameCount);

        if (isImGuiDrawDevMenu)
        {
            using var barColor = ImRaii.PushColor(ImGuiCol.WindowBg, new Vector4(0.060f, 0.060f, 0.060f, 0.773f));
            barColor.Push(ImGuiCol.MenuBarBg,    Vector4.Zero);
            barColor.Push(ImGuiCol.Border,       Vector4.Zero);
            barColor.Push(ImGuiCol.BorderShadow, Vector4.Zero);

            if (ImGui.BeginMainMenuBar())
            {
                var pluginManager = Service<PluginManager>.Get();

                if (ImGui.BeginMenu("Dalamud"))
                {
                    ImGui.MenuItem("显示开发菜单栏", (byte*)null, ref isImGuiDrawDevMenu);

                    if (ImGui.MenuItem("在游戏启动时显示开发菜单栏"u8, (byte*)null, configuration.DevBarOpenAtStartup))
                    {
                        configuration.DevBarOpenAtStartup ^= true;
                        configuration.QueueSave();
                    }

                    ImGui.Separator();

                    if (ImGui.MenuItem("日志"))
                        OpenLogWindow();

                    if (ImGui.BeginMenu("设置日志播报等级"))
                    {
                        foreach (var logLevel in Enum.GetValues<LogEventLevel>())
                        {
                            if (ImGui.MenuItem(logLevel + "##logLevelSwitch", (byte*)null, EntryPoint.LogLevelSwitch.MinimumLevel == logLevel))
                            {
                                EntryPoint.LogLevelSwitch.MinimumLevel = logLevel;
                                configuration.LogLevel                 = logLevel;
                                configuration.QueueSave();
                            }
                        }

                        ImGui.EndMenu();
                    }

                    if (ImGui.MenuItem("以同步方式输出日志"u8, (byte*)null, configuration.LogSynchronously))
                    {
                        configuration.LogSynchronously ^= true;
                        configuration.QueueSave();

                        EntryPoint.InitLogging
                        (
                            dalamud.StartInfo.LogPath!,
                            dalamud.StartInfo.BootShowConsole,
                            configuration.LogSynchronously,
                            dalamud.StartInfo.LogName
                        );
                    }

                    ImGui.Separator();

                    if (ImGui.MenuItem("数据"))
                        OpenDataWindow();

                    if (ImGui.MenuItem("设置"))
                        OpenSettings();

                    if (ImGui.MenuItem("预设 ImGui 组件"))
                        OpenComponentDemoWindow();

                    if (ImGui.MenuItem("预设颜色预览"))
                        OpenColorsDemoWindow();

                    if (ImGui.MenuItem("自检"))
                        OpenSelfTest();

                    if (ImGui.MenuItem("样式编辑器"))
                        OpenStyleEditor();

                    if (ImGui.MenuItem("性能分析器"))
                        OpenProfiler();

                    if (ImGui.MenuItem("Hitch 设置"))
                        OpenHitchSettings();

                    ImGui.Separator();

                    if (ImGui.MenuItem("卸载 Dalamud"))
                        Service<Framework>.Get().UnloadDalamud();

                    if (ImGui.MenuItem("重启游戏"))
                        Dalamud.RestartGame();

                    if (ImGui.MenuItem("关闭游戏"))
                        Process.GetCurrentProcess().Kill();

                    ImGui.Separator();

                    var addonLifecycle = Service<AddonLifecycle>.Get();
                    var agentLifecycle = Service<AgentLifecycle>.Get();

                    if (ImGui.MenuItem("启用 Addon Lifecycle", (byte*)null, addonLifecycle.IsEnabled))
                    {
                        if (addonLifecycle.IsEnabled)
                            addonLifecycle.UnloadAddonLifecycle();
                        else
                            addonLifecycle.InitializeAddonLifecycle();
                    }

                    if (ImGui.MenuItem("启用 Agent Lifecycle", (byte*)null, agentLifecycle.IsEnabled))
                    {
                        if (agentLifecycle.IsEnabled)
                            agentLifecycle.UnloadAgentLifecycle();
                        else
                            agentLifecycle.InitializeAgentLifecycle();
                    }

                    ImGui.Separator();

                    if (ImGui.BeginMenu("崩溃游戏"u8))
                    {
                        if (ImGui.MenuItem("非法访问"))
                            Marshal.ReadByte(IntPtr.Zero);

                        if (ImGui.MenuItem("设置 UIModule 为 NULL"))
                        {
                            var framework = CSFramework.Instance();
                            framework->UIModule = (UIModule*)0;
                        }

                        if (ImGui.MenuItem("为 UIModule 写入非法地址"))
                        {
                            var framework = CSFramework.Instance();
                            framework->UIModule = (UIModule*)0x12345678;
                        }

                        if (ImGui.MenuItem("为 Hook 传入空引用"))
                        {
                            var hook = Hook<CrashDebugDelegate>.FromAddress
                            (
                                (nint)UIModule.StaticVirtualTablePointer->GetUIInputData,
                                self =>
                                {
                                    _ = *(byte*)0;
                                    return (nint)UIModule.Instance()->GetUIInputData();
                                }
                            );
                            hook.Enable();
                        }

                        if (ImGui.MenuItem("触发 CLR 快速失败"))
                        {
                            static void CauseFastFail()
                            {
                                // ReSharper disable once NotAccessedVariable
                                var texture = Unsafe.AsRef<AtkTexture>((void*)0x12345678);
                                texture.TextureType = TextureType.Crest;
                            }

                            Service<Framework>.Get().RunOnTick(CauseFastFail);
                        }

                        if (ImGui.MenuItem("触发 ImGui 断言"))
                        {
                            ImGui.PopStyleVar();
                            ImGui.PopStyleVar();
                        }

                        if (ImGui.MenuItem("通过 boot 触发外部事件"))
                            ErrorHandling.CrashWithContext("Tést");

                        ImGui.EndMenu();
                    }

                    ImGui.MenuItem(dalamud.StartInfo.GameVersion?.ToString() ?? "未知版本", false, false);
                    ImGui.MenuItem($"Dalamud: {Versioning.GetScmVersion()}",            false, false);
                    ImGui.MenuItem
                    (
                        $"FFXIVClientStructs: {typeof(ThisAssembly).Assembly.GetName().Version!}[{ThisAssembly.Git.Commit}]",
                        false,
                        false
                    );
                    ImGui.MenuItem($"运行时: {Environment.Version}", false, false);

                    ImGui.EndMenu();
                }

                if (ImGui.BeginMenu("绘制"u8))
                {
                    ImGui.MenuItem("为之后的窗口应用 Monospace 字体", string.Empty, ref isImGuiTestWindowsInMonospace);
                    ImGui.MenuItem("显示 ImGui Demo",         string.Empty, ref isImGuiDrawDemoWindow);
                    ImGui.MenuItem("显示 ImPlot Demo",        string.Empty, ref isImPlotDrawDemoWindow);
                    ImGui.MenuItem("显示绘制数据",                string.Empty, ref isImGuiDrawMetricsWindow);

                    ImGui.Separator();

                    if (ImGui.MenuItem("清除窗口焦点"))
                        ImGui.SetWindowFocus((byte*)null);

                    if (ImGui.MenuItem("导出绘制样式"u8))
                    {
                        var info      = string.Empty;
                        var style     = StyleModelV1.Get();
                        var enCulture = new CultureInfo("en-US");

                        foreach (var propertyInfo in typeof(StyleModel).GetProperties(BindingFlags.Public | BindingFlags.Instance))
                        {
                            if (propertyInfo.PropertyType == typeof(Vector2))
                            {
                                var vec2 = (Vector2)propertyInfo.GetValue(style)!;
                                info += $"{propertyInfo.Name} = new Vector2({vec2.X.ToString(enCulture)}f, {vec2.Y.ToString(enCulture)}f),\n";
                            }
                            else
                                info += $"{propertyInfo.Name} = {propertyInfo.GetValue(style)},\n";
                        }

                        info += "Colors = new Dictionary<string, Vector4>()\n";
                        info += "{\n";

                        foreach (var color in style.Colors)
                        {
                            info +=
                                $"{{\"{color.Key}\", new Vector4({color.Value.X.ToString(enCulture)}f, {color.Value.Y.ToString(enCulture)}f, {color.Value.Z.ToString(enCulture)}f, {color.Value.W.ToString(enCulture)}f)}},\n";
                        }

                        info += "},";

                        Log.Information("{Style:l}", info);
                    }

                    if (ImGui.MenuItem("显示调试信息"u8, (byte*)null, configuration.ShowDevBarInfo))
                        configuration.ShowDevBarInfo ^= true;

                    ImGui.EndMenu();
                }

                if (ImGui.BeginMenu("游戏"u8))
                {
                    if (ImGui.MenuItem("使用游戏默认的异常处理器"))
                        dalamud.UseDefaultExceptionHandler();

                    if (ImGui.MenuItem("使用游戏调试用异常处理器"))
                        dalamud.UseDebugExceptionHandler();

                    if (ImGui.MenuItem("禁用游戏内置的异常处理器"))
                        dalamud.UseNoExceptionHandler();

                    ImGui.EndMenu();
                }

                if (ImGui.BeginMenu("插件"u8))
                {
                    if (ImGui.MenuItem("插件安装器"))
                        OpenPluginInstaller();

                    if (ImGui.MenuItem("清除图片/图标缓存"))
                        this.pluginImageCache.ClearIconCache();

                    ImGui.Separator();

                    if (ImGui.MenuItem("插件统计数据"))
                        OpenPluginStats();

                    if (ImGui.MenuItem("打印插件信息"))
                    {
                        foreach (var plugin in pluginManager.InstalledPlugins)
                            // TODO: some more here, state maybe?
                            Log.Information("{PluginName:l}", plugin.Name);
                    }

                    if (ImGui.MenuItem("扫描开发版插件"))
                        _ = pluginManager.ScanDevPluginsAsync();

                    ImGui.Separator();

                    if (ImGui.MenuItem("加载黑名单插件"u8, (byte*)null, pluginManager.LoadBannedPlugins))
                        pluginManager.LoadBannedPlugins ^= true;

                    if (pluginManager.SafeMode && ImGui.MenuItem("禁用安全模式"))
                        pluginManager.SafeMode = false;

                    ImGui.Separator();
                    ImGui.MenuItem("API 等级:" + PluginManager.DalamudApiLevel,          false, false);
                    ImGui.MenuItem("已加载插件数:" + pluginManager.InstalledPlugins.Count(), false, false);
                    ImGui.EndMenu();
                }

                if (ImGui.BeginMenu("本地化"u8))
                {
                    var localization = Service<Localization>.Get();

                    if (ImGui.MenuItem("导出本地化用文本"))
                        localization.ExportLocalizable(true);

                    if (ImGui.BeginMenu("加载语言..."))
                    {
                        if (ImGui.MenuItem("备用"))
                            localization.SetupWithFallbacks();

                        if (ImGui.MenuItem("UI 语言"))
                            localization.SetupWithUiCulture();

                        foreach (var applicableLangCode in Localization.ApplicableLangCodes)
                        {
                            if (ImGui.MenuItem($"应用: {applicableLangCode}"))
                                localization.SetupWithLangCode(applicableLangCode);
                        }

                        ImGui.EndMenu();
                    }

                    ImGui.EndMenu();
                }

                if (gameGui.GameUiHidden)
                    ImGui.BeginMenu("UI 隐藏中...", false);

                if (configuration.ShowDevBarInfo)
                {
                    var now = Stopwatch.GetTimestamp();

                    if (lastDevBarStatsTimestamp == 0 || now - lastDevBarStatsTimestamp >= DevBarStatsRefreshIntervalTicks)
                    {
                        lastDevBarStatsTimestamp = now;
                        devBarFramerateText      = ImGui.GetIO().Framerate.ToString("000", CultureInfo.InvariantCulture);
                        devBarMemoryText         = $"内存：{Util.FormatBytes(GC.GetTotalMemory(false))}";

                        var videoMem = interfaceManager.GetD3dMemoryInfo();
                        devBarVideoMemoryText = !videoMem.HasValue ?
                                                    "显存：???" :
                                                    $"显存：{Util.FormatBytes(videoMem.Value.Used)}";
                    }

                    ImGui.PushFont(InterfaceManager.MonoFont);

                    ImGui.BeginMenu(DevBarBranchText,                                            false);
                    ImGui.BeginMenu(DevBarVersionText,                                           false);
                    ImGui.BeginMenu(FrameCount.ToString("000000", CultureInfo.InvariantCulture), false);
                    ImGui.BeginMenu(devBarFramerateText,                                         false);
                    ImGui.BeginMenu(devBarMemoryText,                                            false);
                    ImGui.BeginMenu(devBarVideoMemoryText,                                       false);

                    ImGui.PopFont();
                }

                ImGui.EndMainMenuBar();
            }
        }
    }
}
