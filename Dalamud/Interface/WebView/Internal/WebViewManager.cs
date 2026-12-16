using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Text.Json;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.ClientState.Keys;
using Dalamud.Hooking.WndProcHook;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Utility;
using Dalamud.Interface.WebView.Protocol;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using FFXIVClientStructs.FFXIV.Client.Graphics.Kernel;
using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;
using static TerraFX.Interop.Windows.Windows;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Process-wide WebView host living strictly in Dalamud's default ALC.
/// </summary>
[ServiceManager.EarlyLoadedService]
internal sealed class WebViewManager : IInternalDisposableService
{
    private static readonly ModuleLog Log = ModuleLog.Create<WebViewManager>();

    private readonly WndProcHookManager         wndProcHookManager;
    private readonly DalamudIme                 ime;
    private readonly KeyState                   keyState;
    private readonly WebViewCEFClient           cefClient;
    private readonly WebViewStreamStore         streamStore         = new();
    private readonly WebViewVirtualHostRegistry virtualHostRegistry = new();
    private readonly WindowSystem               windowSystem        = new("Dalamud.WebView");
    private readonly Lock                       objectsLock         = new();
    private readonly Lock                       windowSystemLock    = new();
    private readonly List<WebViewInGameWindow>  inGameWindows       = [];

    private WebViewInGameWindow? focusedInGameWindow;
    private long                 lastFpsSyncTs;
    private int                  lastSyncedGameFps;
    private float                observedGameFps;
    private long                 lastThemeSyncTs;
    private string               lastThemeSig = string.Empty;
    private object?              latestThemePayload;
    private bool                 disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewManager"/> class.
    /// </summary>
    /// <param name="dalamud">Core Dalamud instance for config/runtime path lookup.</param>
    /// <param name="wndProcHookManager">WndProc hook manager for IME and key routing.</param>
    /// <param name="ime">Input method service for the focused web document.</param>
    /// <param name="keyState">Game keys to release when keyboard input moves to a WebView.</param>
    [ServiceManager.ServiceConstructor]
    private WebViewManager
    (
        Dalamud            dalamud,
        WndProcHookManager wndProcHookManager,
        DalamudIme         ime,
        KeyState           keyState
    )
    {
        this.wndProcHookManager = wndProcHookManager;
        this.ime                = ime;
        this.keyState           = keyState;

        var configRoot   = Path.GetDirectoryName(dalamud.StartInfo.ConfigurationPath)      ?? dalamud.StartInfo.TempDirectory    ?? Path.GetTempPath();
        var loaderFolder = Path.GetDirectoryName(typeof(WebViewManager).Assembly.Location) ?? dalamud.StartInfo.WorkingDirectory ?? string.Empty;

        this.cefClient                     =  new WebViewCEFClient(configRoot, loaderFolder);
        this.wndProcHookManager.PreWndProc += this.OnPreWndProc;
        this.ime.SetExternalTargetProvider(() => this.ActiveIMETarget);
    }

    /// <summary>Gets the active external IME target when a WebView owns input focus.</summary>
    public IExternalIMETarget? ActiveIMETarget =>
        !this.disposed && this.focusedInGameWindow is { WantsTextInput: true } win ?
            win :
            null;

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.ime.SetExternalTargetProvider(null);
        this.wndProcHookManager.PreWndProc -= this.OnPreWndProc;
        this.focusedInGameWindow           =  null;

        List<IDisposable> toDispose;

        lock (this.objectsLock)
        {
            toDispose = [.. this.inGameWindows];
            this.inGameWindows.Clear();
        }

        foreach (var item in toDispose)
            item.Dispose();

        this.cefClient.Dispose();
        this.streamStore.Dispose();
        this.virtualHostRegistry.Clear();
    }

    /// <summary>
    /// Resolves capabilities for the CEF backend.
    /// </summary>
    /// <returns>Capabilities record describing the CEF backend.</returns>
    public WebViewBackendCapabilities GetCapabilities()
    {
        var cefAvailable = this.cefClient.IsRuntimeAvailable;
        return new WebViewBackendCapabilities
        (
            IsCEFRuntimeInstalled: cefAvailable,
            SupportsDX11ZeroCopy: cefAvailable,
            SupportsImGuiZOrder: true
        );
    }

    /// <summary>
    /// Creates a Dalamud-managed WebView window using the CEF off-screen DX11 backend.
    /// </summary>
    /// <param name="options">Window options and initial bounds.</param>
    /// <param name="onDisposed">Optional callback invoked when the resource is disposed.</param>
    /// <param name="uiBuilderProvider">Optional provider for the owning plugin's UiBuilder visibility rules.</param>
    /// <param name="pluginScopeId">Optional plugin scope identifier to disambiguate window IDs across plugins.</param>
    /// <returns>A new <see cref="IWebWindow"/> handle.</returns>
    public IWebWindow CreateWindow
    (
        WebWindowOptions     options,
        Action<IDisposable>? onDisposed        = null,
        Func<IUiBuilder?>?   uiBuilderProvider = null,
        string?              pluginScopeId     = null
    )
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);

        if (!this.cefClient.IsRuntimeAvailable)
        {
            const string msg = "Dalamud CEF WebView runtime is not installed. "                                  +
                               @"Expected cefhost\Dalamud.CEFHost.exe and webRuntimes\cef\<version>\libcef.dll " +
                               "(or DALAMUD_CEF_DIR).";
            Log.Error("[WebViewManager] {Message}", msg);
            throw new InvalidOperationException(msg);
        }

        var scopedOptions = string.IsNullOrWhiteSpace(pluginScopeId) ?
                                options :
                                options with { Title = ScopeWindowTitle(options.Title, pluginScopeId) };

        var handleDisposed = this.CombineDisposeTracker(onDisposed);
        this.SyncCEFFrameRateWithGame(force: true);

        var width   = Math.Max(200, (int)MathF.Round(scopedOptions.InitialSize.X));
        var height  = Math.Max(120, (int)MathF.Round(scopedOptions.InitialSize.Y));
        var surface = new WebViewCEFSurface(this.cefClient, width, height, scopedOptions.BackgroundColorRgba);

        WebViewInGameWindow inGame;

        try
        {
            inGame = new WebViewInGameWindow
            (
                surface,
                this.windowSystem,
                this.windowSystemLock,
                scopedOptions,
                handleDisposed,
                this.OnWindowFocusCleared,
                uiBuilderProvider,
                this.streamStore,
                this.ReleaseCEFStream,
                this.latestThemePayload,
                this.virtualHostRegistry
            );
        }
        catch
        {
            surface.Dispose();
            throw;
        }

        lock (this.objectsLock)
            this.inGameWindows.Add(inGame);
        return inGame;
    }

    internal static string ScopeWindowTitle(string title, string pluginScopeId)
    {
        if (string.IsNullOrWhiteSpace(pluginScopeId) || string.IsNullOrEmpty(title))
            return title;

        var idx = title.IndexOf("###", StringComparison.Ordinal);

        if (idx >= 0)
        {
            var label = title[..idx];
            var id    = title[(idx + 3)..];
            return $"{label}###wv:{pluginScopeId}:{id}";
        }

        return $"{title}###wv:{pluginScopeId}:{title}";
    }

    /// <summary>
    /// Releases a window previously registered with this manager.
    /// </summary>
    /// <param name="resource">Managed WebView handle to dispose and untrack.</param>
    public void ReleaseResource(IDisposable resource)
    {
        this.UntrackResource(resource);
        resource.Dispose();
    }

    internal void UntrackResource(IDisposable resource)
    {
        lock (this.objectsLock)
        {
            if (resource is WebViewInGameWindow inGame)
            {
                if (ReferenceEquals(this.focusedInGameWindow, inGame))
                    this.focusedInGameWindow = null;
                this.inGameWindows.Remove(inGame);
            }
        }
    }

    private Action<IDisposable> CombineDisposeTracker(Action<IDisposable>? onDisposed) =>
        onDisposed is null ?
            this.UntrackResource :
            r =>
            {
                this.UntrackResource(r);
                onDisposed(r);
            };

    /// <summary>
    /// Returns a JSON snapshot of active WebView windows, memory, and render telemetry.
    /// </summary>
    /// <returns>Serialized JSON diagnostics payload.</returns>
    public string GetDiagnosticsSnapshot()
    {
        WebViewInGameWindow[] inGameSnapshot;
        lock (this.objectsLock)
            inGameSnapshot = [.. this.inGameWindows];

        var surfaces = new List<object>(inGameSnapshot.Length);
        foreach (var win in inGameSnapshot)
            surfaces.Add(DescribeSurface(win.WindowName, win.IsOpen, win.Surface));

        using var currentProc = Process.GetCurrentProcess();
        var       wsMb        = Math.Round(currentProc.WorkingSet64        / (1024.0 * 1024.0), 1);
        var       privMb      = Math.Round(currentProc.PrivateMemorySize64 / (1024.0 * 1024.0), 1);
        var       gcMb        = Math.Round(GC.GetTotalMemory(false)        / (1024.0 * 1024.0), 1);

        return JsonSerializer.Serialize
        (
            new
            {
                cefRuntimeInstalled = this.cefClient.IsRuntimeAvailable,
                cefHostRunning      = this.cefClient.IsHostRunning,
                targetFrameRate     = this.cefClient.TargetFrameRate,
                ffxivWorkingSetMb   = wsMb,
                ffxivPrivateMb      = privMb,
                managedGcMb         = gcMb,
                inGameWindowCount   = inGameSnapshot.Length,
                surfaces
            }
        );
    }

    private static object DescribeSurface(string name, bool active, WebViewCEFSurface surface) => new
    {
        name,
        active,
        size           = $"{(int)surface.Size.X}x{(int)surface.Size.Y}",
        intervalMs     = surface.CurrentCaptureIntervalMs,
        lastCaptureMs  = Math.Round(surface.LastCaptureMs, 3),
        avgCaptureMs   = Math.Round(surface.AvgCaptureMs,  3),
        lastUploadMs   = Math.Round(surface.LastUploadMs,  3),
        capturedFrames = surface.CapturedFrames,
        uploadedFrames = surface.UploadedFrames,
        wantsTextInput = surface.WantsTextInput
    };

    /// <summary>
    /// Synchronizes Tier B window visibility with Dalamud's UI hide state.
    /// </summary>
    /// <param name="uiVisible">True when Dalamud UI should be shown.</param>
    internal void SyncUiVisibility(bool uiVisible)
    {
        if (this.disposed)
            return;

        if (!uiVisible)
            this.focusedInGameWindow = null;

        WebViewInGameWindow[] inGameSnapshot;
        lock (this.objectsLock)
            inGameSnapshot = [.. this.inGameWindows];

        if (inGameSnapshot.Length == 0)
            return;

        var config = Service<DalamudConfiguration>.GetNullable();

        foreach (var win in inGameSnapshot)
        {
            var winVisible = uiVisible &&
                             !ShouldHideForUiState
                             (
                                 config,
                                 win.OwnerUiBuilder,
                                 win.HideOnUserUiHide,
                                 win.HideInCutscenes,
                                 win.HideInGpose
                             );
            win.ApplyUiVisibility(winVisible);
        }
    }

    private void OnWindowFocusCleared(WebViewInGameWindow window)
    {
        if (ReferenceEquals(this.focusedInGameWindow, window))
            this.focusedInGameWindow = null;
    }

    private static bool ShouldHideForUiState
    (
        DalamudConfiguration? config,
        IUiBuilder?           uiBuilder,
        bool?                 hideUserOverride,
        bool?                 hideCutsceneOverride,
        bool?                 hideGposeOverride
    )
    {
        var autoHideDisabled = uiBuilder?.DisableAutomaticUiHide == true;

        if (UiHideState.GameUiHidden)
        {
            var hide = hideUserOverride ?? ((config?.ToggleUiHide ?? true) && !autoHideDisabled && uiBuilder?.DisableUserUiHide != true);
            if (hide)
                return true;
        }

        if (UiHideState.CutsceneActive)
        {
            var hide = hideCutsceneOverride ?? ((config?.ToggleUiHideDuringCutscenes ?? true) && !autoHideDisabled && uiBuilder?.DisableCutsceneUiHide != true);
            if (hide)
                return true;
        }

        if (UiHideState.GPosing)
        {
            var hide = hideGposeOverride ?? ((config?.ToggleUiHideDuringGpose ?? true) && !autoHideDisabled && uiBuilder?.DisableGposeUiHide != true);
            if (hide)
                return true;
        }

        return false;
    }

    /// <summary>
    /// Uploads staged DX11 pixels and draws all active Mode B ImGui WebView windows.
    /// </summary>
    internal unsafe void Draw()
    {
        if (this.disposed)
            return;

        if (this.cefClient.IsRuntimeAvailable)
        {
            this.observedGameFps = ImGui.GetIO().Framerate;
            this.SyncCEFFrameRateWithGame();
        }

        WebViewInGameWindow[] windowsSnapshot;
        lock (this.objectsLock)
            windowsSnapshot = [.. this.inGameWindows];

        if (windowsSnapshot.Length == 0)
        {
            this.focusedInGameWindow = null;
            return;
        }

        var devicePtr = (ID3D11Device*)(Service<InterfaceManager>.GetNullable()?.Backend?.DeviceHandle ?? 0);

        if (devicePtr != null)
        {
            foreach (var win in windowsSnapshot)
            {
                if (win.IsOpen)
                    win.Surface.UploadGpuTextureIfDirty(devicePtr);
            }
        }

        lock (this.windowSystemLock)
            this.windowSystem.Draw();

        WebViewInGameWindow? nextFocus = null;

        foreach (var win in windowsSnapshot)
        {
            if (win.HasWebFocus)
            {
                nextFocus = win;
                break;
            }
        }

        if (nextFocus is not null)
        {
            // The game will miss key-up messages for keys held before the WebView took focus.
            if (this.focusedInGameWindow is null)
                this.keyState.ClearAll();

            ImGui.SetNextFrameWantCaptureKeyboard(true);
        }

        this.focusedInGameWindow = nextFocus;

        this.SyncThemeSnapshot(windowsSnapshot);
    }

    private void ReleaseCEFStream(string effectiveKey)
    {
        if (!this.disposed && !string.IsNullOrEmpty(effectiveKey) && this.cefClient.IsHostRunning)
        {
            this.cefClient.SendCommand(new WebViewIPC.ReleaseStreamCommand(effectiveKey));
        }
    }

    private void SyncThemeSnapshot(WebViewInGameWindow[] windowsSnapshot)
    {
        if (this.lastThemeSyncTs != 0 && Stopwatch.GetElapsedTime(this.lastThemeSyncTs).TotalMilliseconds < 500.0)
        {
            return;
        }

        this.lastThemeSyncTs = Stopwatch.GetTimestamp();
        var style  = ImGui.GetStyle();
        var colors = style.Colors;
        var winBg  = colors[(int)ImGuiCol.WindowBg];
        var lum    = (0.2126f * winBg.X) + (0.7152f * winBg.Y) + (0.0722f * winBg.Z);
        var colorScheme = lum < 0.5f ?
                              "dark" :
                              "light";
        var windowBg     = ToCssRgba(winBg);
        var childBg      = ToCssRgba(colors[(int)ImGuiCol.ChildBg]);
        var text         = ToCssRgba(colors[(int)ImGuiCol.Text]);
        var textMuted    = ToCssRgba(colors[(int)ImGuiCol.TextDisabled]);
        var border       = ToCssRgba(colors[(int)ImGuiCol.Border]);
        var accent       = ToCssRgba(colors[(int)ImGuiCol.Button]);
        var accentHover  = ToCssRgba(colors[(int)ImGuiCol.ButtonHovered]);
        var accentActive = ToCssRgba(colors[(int)ImGuiCol.ButtonActive]);
        var header       = ToCssRgba(colors[(int)ImGuiCol.Header]);
        var frameBg      = ToCssRgba(colors[(int)ImGuiCol.FrameBg]);
        var winRadius    = MathF.Round(style.WindowRounding,     1);
        var frameRadius  = MathF.Round(style.FrameRounding,      1);
        var scale        = MathF.Round(ImGuiHelpers.GlobalScale, 2);
        var fontSize     = MathF.Round(ImGui.GetFontSize(),      1);

        var sig = string.Create
        (
            CultureInfo.InvariantCulture,
            $"{colorScheme}|{windowBg}|{text}|{accent}|{border}|{winRadius}|{frameRadius}|{scale}|{fontSize}"
        );
        if (sig == this.lastThemeSig)
            return;

        this.lastThemeSig = sig;
        var payload = new
        {
            colorScheme,
            windowBg,
            childBg,
            text,
            textMuted,
            border,
            accent,
            accentHover,
            accentActive,
            header,
            frameBg,
            windowRounding = winRadius,
            frameRounding  = frameRadius,
            scale,
            fontSize
        };
        this.latestThemePayload = payload;

        foreach (var win in windowsSnapshot)
        {
            if (win.IsOpen)
                win.ApplyThemeSnapshot(payload);
        }
    }

    private static string ToCssRgba(Vector4 c)
    {
        var r = Math.Clamp((int)MathF.Round(c.X * 255f), 0,  255);
        var g = Math.Clamp((int)MathF.Round(c.Y * 255f), 0,  255);
        var b = Math.Clamp((int)MathF.Round(c.Z * 255f), 0,  255);
        var a = Math.Clamp(c.W,                          0f, 1f);
        return string.Create(CultureInfo.InvariantCulture, $"rgba({r}, {g}, {b}, {a:0.###})");
    }

    private unsafe void SyncCEFFrameRateWithGame(bool force = false)
    {
        if (!force && this.lastFpsSyncTs != 0 && Stopwatch.GetElapsedTime(this.lastFpsSyncTs).TotalMilliseconds < 1000.0)
        {
            return;
        }

        this.lastFpsSyncTs = Stopwatch.GetTimestamp();
        var dev = Device.Instance();
        if (dev == null)
            return;

        var monitorHz     = QueryMonitorRefreshHz((HWND)dev->hWnd);
        var explicitLimit = (int)dev->FrameRateLimitPresent;
        if (explicitLimit <= 0)
            explicitLimit = dev->FrameRateLimit;

        var preset = dev->FrameRateLimitPresetPresent;
        var resolved = preset switch
        {
            0 => explicitLimit > 0 ?
                     explicitLimit :
                     monitorHz,
            1 => explicitLimit > 0 ?
                     Math.Min(explicitLimit, monitorHz) :
                     monitorHz,
            2 => Math.Max(30, monitorHz / 2),
            3 => Math.Max(30, monitorHz / 3),
            4 => Math.Max(30, monitorHz / 4),
            _ => explicitLimit > 0 ?
                     explicitLimit :
                     monitorHz
        };

        // The game's own settings do not see frame limiters outside of them (plugins, driver or overlay caps),
        // nor a game that simply cannot reach its cap. Frames rendered faster than the game presents are never
        // shown, so cap the target at the observed frame rate, rounded up to a multiple of 5 to avoid churn.
        var observed = this.observedGameFps;
        if (observed > 0f && float.IsFinite(observed))
            resolved = Math.Min(resolved, (int)MathF.Ceiling(observed / 5f) * 5);

        resolved = Math.Clamp(resolved, 30, 240);

        if (resolved == this.lastSyncedGameFps)
            return;

        this.lastSyncedGameFps = resolved;
        Log.Debug
        (
            "[WebViewManager] Synced CEF WindowlessFrameRate={Fps}Hz " +
            "(preset={Preset}, limit={Limit}, monitor={MonitorHz}Hz, observed={ObservedFps:F1}fps)",
            resolved,
            preset,
            explicitLimit,
            monitorHz,
            observed
        );
        this.cefClient.SetTargetFrameRate(resolved);
    }

    private static unsafe int QueryMonitorRefreshHz(HWND hwnd)
    {
        if (hwnd == HWND.NULL)
            return 60;

        const uint MonitorDefaultToNearest = 2u;
        const uint EnumCurrentSettings     = unchecked((uint)-1);

        var hMonitor = MonitorFromWindow(hwnd, MonitorDefaultToNearest);
        if (hMonitor == HMONITOR.NULL)
            return 60;

        var monInfo = new MONITORINFOEXW();
        monInfo.Base.cbSize = (uint)sizeof(MONITORINFOEXW);
        if (!GetMonitorInfoW(hMonitor, (MONITORINFO*)&monInfo))
            return 60;

        var devMode = new DEVMODEW
        {
            dmSize = (ushort)sizeof(DEVMODEW)
        };

        if (!EnumDisplaySettingsW((char*)&monInfo.szDevice, EnumCurrentSettings, &devMode) || devMode.dmDisplayFrequency < 24)
        {
            return 60;
        }

        return Math.Clamp((int)devMode.dmDisplayFrequency, 30, 240);
    }

    private void OnPreWndProc(WndProcEventArgs args)
    {
        if (this.disposed || args.SuppressCall)
            return;

        var focusedWin = this.focusedInGameWindow;
        if (focusedWin is null)
            return;

        if (!focusedWin.HasWebFocus)
        {
            focusedWin.ClearWebFocusAndIME();
            return;
        }

        // Let Windows IME consume VK_PROCESSKEY and candidate selection keys without leaking to DOM.
        if ((int)args.WParam == VK.VK_PROCESSKEY || this.ime.IsComposingExternal)
        {
            return;
        }

        switch (args.Message)
        {
            case WM.WM_KEYDOWN:
            case WM.WM_KEYUP:
            case WM.WM_SYSKEYDOWN:
            case WM.WM_SYSKEYUP:
            case WM.WM_CHAR:
                focusedWin.Surface.ForwardKeyEvent(args.Message, args.WParam.Value, args.LParam.Value);
                args.SuppressCall = true;
                return;
        }
    }
}
