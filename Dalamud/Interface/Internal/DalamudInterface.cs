using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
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
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Badge;
using Dalamud.Interface.Internal.DesignSystem;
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
    private readonly GameGui              gameGui;

    private readonly ColorDemoWindow       colorDemoWindow;
    private readonly ComponentDemoWindow   componentDemoWindow;
    private readonly DataWindow            dataWindow;
    private readonly GamepadModeNotifier   gamepadModeNotifier;
    private readonly ConsoleWindow         consoleWindow;
    private readonly PluginStatWindow      pluginStatWindow;
    private readonly PluginInstallerWindow pluginWindow;
    private readonly SettingsWindow        settingsWindow;
    private readonly SelfTestWindow        selfTestWindow;
    private readonly StyleEditorWindow     styleEditorWindow;
    private readonly TitleScreenMenuWindow titleScreenMenuWindow;
    private readonly ProfilerWindow        profilerWindow;
    private readonly HitchSettingsWindow   hitchSettingsWindow;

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
        SelfTestRegistry     selfTestRegistry
    )
    {
        this.dalamud          = dalamud;
        this.configuration    = configuration;
        this.interfaceManager = interfaceManager;
        this.gameGui          = gameGui;

        WindowSystem = new WindowSystem("DalamudCore");

        colorDemoWindow     = new ColorDemoWindow { IsOpen          = false };
        componentDemoWindow = new ComponentDemoWindow { IsOpen      = false };
        dataWindow          = new DataWindow(WindowSystem) { IsOpen = false };
        gamepadModeNotifier = new GamepadModeNotifier(fontAtlasFactory);
        consoleWindow       = new ConsoleWindow(configuration) { IsOpen                           = configuration.LogOpenAtStartup };
        pluginStatWindow    = new PluginStatWindow { IsOpen                                       = false };
        pluginWindow        = new PluginInstallerWindow(pluginImageCache, configuration) { IsOpen = false };
        settingsWindow      = new SettingsWindow { IsOpen                                         = false };
        selfTestWindow      = new SelfTestWindow(selfTestRegistry) { IsOpen                       = false };
        styleEditorWindow   = new StyleEditorWindow { IsOpen                                      = false };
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

        profilerWindow      = new ProfilerWindow { IsOpen      = false };
        hitchSettingsWindow = new HitchSettingsWindow { IsOpen = false };

        WindowSystem.AddWindow(colorDemoWindow);
        WindowSystem.AddWindow(componentDemoWindow);
        WindowSystem.AddWindow(dataWindow);
        WindowSystem.AddWindow(consoleWindow);
        WindowSystem.AddWindow(pluginStatWindow);
        WindowSystem.AddWindow(pluginWindow);
        WindowSystem.AddWindow(settingsWindow);
        WindowSystem.AddWindow(selfTestWindow);
        WindowSystem.AddWindow(styleEditorWindow);
        WindowSystem.AddWindow(titleScreenMenuWindow);
        WindowSystem.AddWindow(profilerWindow);
        WindowSystem.AddWindow(hitchSettingsWindow);

        isImGuiDrawDevMenu = isImGuiDrawDevMenu || configuration.DevBarOpenAtStartup;

        this.interfaceManager.Draw += OnDraw;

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
        get => pluginWindow.IsOpen;
        set => pluginWindow.IsOpen = value;
    }

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService()
    {
        interfaceManager.Draw -= OnDraw;

        WindowSystem.Windows.OfType<IDisposable>().AggregateToDisposable().Dispose();
        WindowSystem.RemoveAllWindows();

        consoleWindow.Dispose();
        gamepadModeNotifier.Dispose();
        pluginWindow.Dispose();
        titleScreenMenuWindow.Dispose();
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
    ///     Opens the <see cref="ConsoleWindow" />.
    /// </summary>
    /// <param name="textFilter">The filter to set, if not null.</param>
    public void OpenLogWindow(string? textFilter = "")
    {
        if (textFilter != null)
            consoleWindow.TextFilter = textFilter;

        consoleWindow.IsOpen = true;
        consoleWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the <see cref="PluginStatWindow" />.
    /// </summary>
    public void OpenPluginStats()
    {
        pluginStatWindow.IsOpen = true;
        pluginStatWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the <see cref="PluginInstallerWindow" /> on the plugin installed.
    /// </summary>
    public void OpenPluginInstaller()
    {
        pluginWindow.OpenTo(configuration.PluginInstallerOpen);
        pluginWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the <see cref="PluginInstallerWindow" /> on the specified page.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void OpenPluginInstallerTo(PluginInstallerOpenKind kind)
    {
        pluginWindow.OpenTo(kind);
        pluginWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the <see cref="SettingsWindow" />.
    /// </summary>
    public void OpenSettings()
    {
        settingsWindow.IsOpen = true;
        settingsWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the <see cref="SettingsWindow" /> on the specified tab.
    /// </summary>
    /// <param name="kind">The tab of the settings to open.</param>
    public void OpenSettingsTo(SettingsOpenKind kind)
    {
        settingsWindow.OpenTo(kind);
        settingsWindow.BringToFront();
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
    ///     Opens the <see cref="ProfilerWindow" />.
    /// </summary>
    public void OpenProfiler()
    {
        profilerWindow.IsOpen = true;
        profilerWindow.BringToFront();
    }

    /// <summary>
    ///     Opens the <see cref="HitchSettingsWindow" />.
    /// </summary>
    public void OpenHitchSettings()
    {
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
    public void ToggleDevMenu() => isImGuiDrawDevMenu ^= true;

    /// <summary>
    ///     Toggles the <see cref="ConsoleWindow" />.
    /// </summary>
    public void ToggleLogWindow() => consoleWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="PluginStatWindow" />.
    /// </summary>
    public void TogglePluginStatsWindow() => pluginStatWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="PluginInstallerWindow" />.
    /// </summary>
    /// <param name="kind">The page of the installer to open.</param>
    public void TogglePluginInstallerWindowTo(PluginInstallerOpenKind kind) => pluginWindow.ToggleTo(kind);

    /// <summary>
    ///     Toggles the <see cref="SettingsWindow" />.
    /// </summary>
    public void ToggleSettingsWindow() => settingsWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="SelfTestWindow" />.
    /// </summary>
    public void ToggleSelfTestWindow() => selfTestWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="StyleEditorWindow" />.
    /// </summary>
    public void ToggleStyleEditorWindow() => styleEditorWindow.Toggle();

    /// <summary>
    ///     Toggles the <see cref="ProfilerWindow" />.
    /// </summary>
    public void ToggleProfilerWindow() => profilerWindow.Toggle();

    #endregion

    /// <summary>
    ///     Sets the current search text for the plugin installer.
    /// </summary>
    /// <param name="text">The search term.</param>
    public void SetPluginInstallerSearchText(string text) =>
        pluginWindow.SetSearchText(text);

    /// <summary>
    ///     Sets the current search text for the settings window.
    /// </summary>
    /// <param name="text">The search term.</param>
    public void SetSettingsSearchText(string text) =>
        settingsWindow.SetSearchText(text);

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

    /// <summary>
    ///     Play an animation when a badge has been unlocked.
    /// </summary>
    /// <param name="badge">The badge that has been unlocked.</param>
    // TODO: Make it more fancy?
    public void StartBadgeUnlockAnimation(BadgeInfo badge)
        => Service<NotificationManager>.Get().AddNotification
        (
            new Notification
            {
                Title   = "Badge unlocked!",
                Content = $"You unlocked the badge '{badge.Name()}'",
                Type    = NotificationType.Success
            }
        );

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
                DrawTitleScreenBadges();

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

    private void DrawTitleScreenBadges()
    {
        if (!titleScreenMenuWindow.IsOpen)
            return;

        var badgeManager = Service<BadgeManager>.Get();
        if (!configuration.ShowBadgesOnTitleScreen || !badgeManager.UnlockedBadges.Any())
            return;

        var vp = ImGui.GetMainViewport();
        ImGui.SetNextWindowPos(vp.Pos);
        ImGui.SetNextWindowSize(vp.Size);
        ImGuiHelpers.ForceNextWindowMainViewport();
        ImGui.SetNextWindowBgAlpha(0f);

        ImGui.Begin
        (
            "###TitleScreenBadgeWindow"u8,
            ImGuiWindowFlags.NoInputs              |
            ImGuiWindowFlags.NoDocking             |
            ImGuiWindowFlags.NoTitleBar            |
            ImGuiWindowFlags.NoMove                |
            ImGuiWindowFlags.NoResize              |
            ImGuiWindowFlags.NoFocusOnAppearing    |
            ImGuiWindowFlags.NoBringToFrontOnFocus |
            ImGuiWindowFlags.NoNav                 |
            ImGuiWindowFlags.NoScrollbar
        );

        var badgeAtlas = Service<DalamudAssetManager>.Get().GetDalamudTextureWrap(DalamudAsset.BadgeAtlas);
        var badgeSize  = ImGuiHelpers.GlobalScale * 80;

        var iconSize = BadgeInfo.GetIconSize(badgeSize);
        var overhang = (iconSize - new Vector2(badgeSize)) / 2;

        var         spacing = ImGuiHelpers.GlobalScale * 45;
        const float MARGIN  = 60f;

        var corner = configuration.TitleScreenBadgeCorner;
        var isLeft = corner is BadgeCorner.TopLeft or BadgeCorner.BottomLeft;
        var isTop  = corner is BadgeCorner.TopLeft or BadgeCorner.TopRight;
        var startPos = new Vector2
        (
            isLeft ?
                MARGIN :
                vp.Size.X - MARGIN - badgeSize,
            isTop ?
                MARGIN :
                vp.Size.Y - MARGIN - badgeSize
        );
        var step = isLeft ?
                       badgeSize + spacing :
                       -(badgeSize + spacing);

        // Use the mouse position in screen space for hover detection because the usual ImGui hover checks
        // don't work with this full-viewport overlay window setup.
        var mouse = ImGui.GetMousePos();

        foreach (var badge in badgeManager.UnlockedBadges)
        {
            var uvs = badge.GetIconUv(badgeAtlas.Width, badgeAtlas.Height);

            ImGui.SetCursorPos(startPos - overhang);
            ImGui.Image(badgeAtlas.Handle, iconSize, uvs.Uv0, uvs.Uv1);

            // Get the actual screen-space bounds of the badge body we just drew
            var badgeMin = ImGui.GetItemRectMin() + overhang;
            var badgeMax = ImGui.GetItemRectMax() - overhang;

            startPos.X += step;

            // Manual hit test using mouse position
            if (mouse.X >= badgeMin.X && mouse.X <= badgeMax.X && mouse.Y >= badgeMin.Y && mouse.Y <= badgeMax.Y)
            {
                ImGui.BeginTooltip();
                ImGui.PushTextWrapPos(300 * ImGuiHelpers.GlobalScale);
                ImGui.TextWrapped(badge.Name());
                ImGui.Separator();
                ImGui.TextColoredWrapped(ImGuiColors.DalamudGrey, badge.Description());
                ImGui.PopTextWrapPos();

                var trimmed     = badge.GetTrimmedIconUv(badgeAtlas.Size);
                var previewSize = (trimmed.Uv1 - trimmed.Uv0) * badgeAtlas.Size * 0.5f;
                ImGui.Separator();
                ImGui.Image(badgeAtlas.Handle, previewSize, trimmed.Uv0, trimmed.Uv1);

                if (!string.IsNullOrEmpty(badge.Artist))
                {
                    ImGui.TextColored(ImGuiColors.DalamudGrey, string.Format(Loc.Localize("DalamudBadgeArtist", "Art by {0}"), badge.Artist));
                }

                ImGui.EndTooltip();
            }
        }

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
                        pluginWindow?.ClearIconCache();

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
