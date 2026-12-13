using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Console;
using Dalamud.Hooking.WndProcHook;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.Utility;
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

    private readonly WndProcHookManager wndProcHookManager;
    private readonly WebViewCefClient cefClient;
    private readonly WebViewAssetBridge assetBridge;
    private readonly WebViewStreamStore streamStore = new();
    private readonly WindowSystem windowSystem = new("Dalamud.WebView");
    private readonly Lock objectsLock = new();
    private readonly List<WebViewInGameWindow> inGameWindows = [];
    private readonly List<IInternalInGameSurface> standaloneSurfaces = [];
    private readonly CancellationTokenSource preWarmCts = new();

    private WebViewInGameWindow? focusedInGameWindow;
    private IWebWindow? demoWindow;
    private long lastFpsSyncTs;
    private int lastSyncedGameFps;
    private long lastThemeSyncTs;
    private string lastThemeSig = string.Empty;
    private object? latestThemePayload;
    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewManager"/> class.
    /// </summary>
    /// <param name="dalamud">Core Dalamud instance for config/runtime path lookup.</param>
    /// <param name="wndProcHookManager">WndProc hook manager for Mode B IME and key routing.</param>
    /// <param name="consoleManager">Console manager for diagnostic commands.</param>
    [ServiceManager.ServiceConstructor]
    private WebViewManager(
        Dalamud dalamud,
        WndProcHookManager wndProcHookManager,
        ConsoleManager consoleManager)
    {
        this.wndProcHookManager = wndProcHookManager;

        var configRoot = Path.GetDirectoryName(dalamud.StartInfo.ConfigurationPath)
            ?? dalamud.StartInfo.TempDirectory
            ?? Path.GetTempPath();
        var loaderFolder = Path.GetDirectoryName(typeof(WebViewManager).Assembly.Location)
            ?? dalamud.StartInfo.WorkingDirectory
            ?? string.Empty;

        this.assetBridge = new WebViewAssetBridge(configRoot);
        this.cefClient = new WebViewCefClient(configRoot, loaderFolder)
        {
            IconResolver = (iconId, isHq, hiRes) =>
                this.assetBridge.TryEnsureIconPng(iconId, isHq, hiRes, out var path) ? path : null,
        };

        this.wndProcHookManager.PreWndProc += this.OnPreWndProc;

        _ = consoleManager.AddCommand(
            "dalamud.webview.demo",
            "Open built-in WebView smoke-test window (args: close)",
            this.HandleDemoCommand);

        if (this.cefClient.IsRuntimeAvailable)
            _ = this.ScheduleCefPreWarmAsync(this.preWarmCts.Token);
    }

    /// <summary>Gets the active external IME target when a Mode B WebView owns input focus.</summary>
    public IExternalImeTarget? ActiveImeTarget =>
        !this.disposed && this.focusedInGameWindow is { WantsTextInput: true } win ? win : null;

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.preWarmCts.Cancel();
        this.preWarmCts.Dispose();
        this.wndProcHookManager.PreWndProc -= this.OnPreWndProc;
        this.focusedInGameWindow = null;

        List<IDisposable> toDispose;
        lock (this.objectsLock)
        {
            toDispose =
            [
                .. this.inGameWindows,
                .. this.standaloneSurfaces,
            ];
            this.inGameWindows.Clear();
            this.standaloneSurfaces.Clear();
        }

        if (this.demoWindow is not null)
        {
            toDispose.Add(this.demoWindow);
            this.demoWindow = null;
        }

        foreach (var item in toDispose)
            item.Dispose();

        this.cefClient.Dispose();
        this.streamStore.Dispose();
    }

    /// <summary>
    /// Resolves capabilities and active render mode for the specified preference.
    /// </summary>
    /// <param name="preferredMode">Requested render mode.</param>
    /// <returns>Capabilities record describing the CEF backend.</returns>
    public WebViewBackendCapabilities GetCapabilities(WebViewRenderMode preferredMode = WebViewRenderMode.Auto)
    {
        _ = preferredMode;
        var cefAvailable = this.cefClient.IsRuntimeAvailable;
        return new WebViewBackendCapabilities(
            ActiveMode: WebViewRenderMode.InGameCef,
            IsCefRuntimeInstalled: cefAvailable,
            SupportsDx11ZeroCopy: cefAvailable,
            SupportsImGuiZOrder: true);
    }

    /// <summary>
    /// Creates a Dalamud-managed WebView window using the CEF off-screen DX11 backend.
    /// </summary>
    /// <param name="options">Window options and initial bounds.</param>
    /// <param name="onDisposed">Optional callback invoked when the resource is disposed.</param>
    /// <param name="uiBuilderProvider">Optional provider for the owning plugin's UiBuilder visibility rules.</param>
    /// <returns>A new <see cref="IWebWindow"/> handle.</returns>
    public IWebWindow CreateWindow(
        WebWindowOptions options,
        Action<IDisposable>? onDisposed = null,
        Func<IUiBuilder?>? uiBuilderProvider = null)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        if (!this.cefClient.IsRuntimeAvailable)
        {
            const string msg = "Dalamud CEF WebView runtime is not installed. "
                + "Expected addon\\WebRuntimes\\cef\\Dalamud.CefHost.exe.";
            Log.Error("[WebViewManager] {Message}", msg);
            throw new InvalidOperationException(msg);
        }

        var handleDisposed = this.CombineDisposeTracker(onDisposed);
        this.SyncCefFrameRateWithGame(force: true);

        var width = Math.Max(200, (int)MathF.Round(options.InitialSize.X));
        var height = Math.Max(120, (int)MathF.Round(options.InitialSize.Y));
        var surface = new WebViewCefSurface(this.cefClient, width, height, options.BackgroundColorRgba);

        var inGame = new WebViewInGameWindow(
            surface,
            this.windowSystem,
            options,
            handleDisposed,
            uiBuilderProvider,
            this.streamStore,
            this.ReleaseCefStream,
            this.latestThemePayload);
        lock (this.objectsLock)
            this.inGameWindows.Add(inGame);
        return inGame;
    }

    /// <summary>
    /// Creates an embeddable off-screen WebView surface backed by an <see cref="IDalamudTextureWrap"/>.
    /// </summary>
    /// <param name="width">Initial width in pixels.</param>
    /// <param name="height">Initial height in pixels.</param>
    /// <param name="preferredMode">Requested render mode (Auto or InGameCef).</param>
    /// <param name="onDisposed">Optional callback invoked when the resource is disposed.</param>
    /// <returns>A new <see cref="IWebSurface"/> handle.</returns>
    public IWebSurface CreateSurface(
        int width,
        int height,
        WebViewRenderMode preferredMode = WebViewRenderMode.Auto,
        Action<IDisposable>? onDisposed = null)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        _ = preferredMode;
        if (!this.cefClient.IsRuntimeAvailable)
        {
            const string msg = "Dalamud CEF WebView runtime is not installed. "
                + "Expected addon\\WebRuntimes\\cef\\Dalamud.CefHost.exe.";
            Log.Error("[WebViewManager] {Message}", msg);
            throw new InvalidOperationException(msg);
        }

        var handleDisposed = this.CombineDisposeTracker(onDisposed);
        this.SyncCefFrameRateWithGame(force: true);

        var surface = new WebViewCefSurface(this.cefClient, width, height, onDisposed: handleDisposed);
        lock (this.objectsLock)
            this.standaloneSurfaces.Add(surface);
        return surface;
    }

    /// <summary>
    /// Releases a window or surface previously registered with this manager.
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
            switch (resource)
            {
                case WebViewInGameWindow inGame:
                    if (ReferenceEquals(this.focusedInGameWindow, inGame))
                        this.focusedInGameWindow = null;
                    this.inGameWindows.Remove(inGame);
                    break;
                case IInternalInGameSurface surface:
                    this.standaloneSurfaces.Remove(surface);
                    break;
            }
        }
    }

    private Action<IDisposable> CombineDisposeTracker(Action<IDisposable>? onDisposed) =>
        onDisposed is null
            ? this.UntrackResource
            : r =>
            {
                this.UntrackResource(r);
                onDisposed(r);
            };

    /// <summary>
    /// Returns a JSON snapshot of active WebView windows, surfaces, memory, and render telemetry.
    /// </summary>
    /// <returns>Serialized JSON diagnostics payload.</returns>
    public string GetDiagnosticsSnapshot()
    {
        WebViewInGameWindow[] inGameSnapshot;
        IInternalInGameSurface[] standaloneSnapshot;
        lock (this.objectsLock)
        {
            inGameSnapshot = this.inGameWindows.ToArray();
            standaloneSnapshot = this.standaloneSurfaces.ToArray();
        }

        var surfaces = new List<object>(inGameSnapshot.Length + standaloneSnapshot.Length);
        foreach (var win in inGameSnapshot)
            surfaces.Add(DescribeSurface(win.WindowName, win.IsOpen, win.Surface));

        foreach (var surface in standaloneSnapshot)
            surfaces.Add(DescribeSurface("StandaloneSurface", surface.IsReady, surface));

        using var currentProc = Process.GetCurrentProcess();
        var wsMb = Math.Round(currentProc.WorkingSet64 / (1024.0 * 1024.0), 1);
        var privMb = Math.Round(currentProc.PrivateMemorySize64 / (1024.0 * 1024.0), 1);
        var gcMb = Math.Round(GC.GetTotalMemory(false) / (1024.0 * 1024.0), 1);

        return JsonSerializer.Serialize(new
        {
            cefRuntimeInstalled = this.cefClient.IsRuntimeAvailable,
            cefHostRunning = this.cefClient.IsHostRunning,
            targetFrameRate = this.cefClient.TargetFrameRate,
            ffxivWorkingSetMb = wsMb,
            ffxivPrivateMb = privMb,
            managedGcMb = gcMb,
            inGameWindowCount = inGameSnapshot.Length,
            standaloneSurfaceCount = standaloneSnapshot.Length,
            surfaces,
        });
    }

    private static object DescribeSurface(string name, bool active, IInternalInGameSurface surface) => new
    {
        name,
        mode = surface.ActiveMode.ToString(),
        active,
        size = $"{(int)surface.Size.X}x{(int)surface.Size.Y}",
        intervalMs = surface.CurrentCaptureIntervalMs,
        lastCaptureMs = Math.Round(surface.LastCaptureMs, 3),
        avgCaptureMs = Math.Round(surface.AvgCaptureMs, 3),
        lastUploadMs = Math.Round(surface.LastUploadMs, 3),
        capturedFrames = surface.CapturedFrames,
        skippedUnchangedFrames = surface.SkippedUnchangedFrames,
        uploadedFrames = surface.UploadedFrames,
        wantsTextInput = surface.WantsTextInput,
    };

    /// <summary>
    /// Synchronizes Tier B window visibility with Dalamud's UI hide state.
    /// </summary>
    /// <param name="uiVisible">True when Dalamud UI should be shown.</param>
    internal void SyncUiVisibility(bool uiVisible)
    {
        if (this.disposed)
            return;

        WebViewInGameWindow[] inGameSnapshot;
        lock (this.objectsLock)
            inGameSnapshot = this.inGameWindows.ToArray();

        if (inGameSnapshot.Length == 0)
            return;

        var config = Service<DalamudConfiguration>.GetNullable();
        foreach (var win in inGameSnapshot)
        {
            var winVisible = uiVisible && !ShouldHideForUiState(
                config,
                win.OwnerUiBuilder,
                win.HideOnUserUiHide,
                win.HideInCutscenes,
                win.HideInGpose);
            win.ApplyUiVisibility(winVisible);
        }
    }

    private static bool ShouldHideForUiState(
        DalamudConfiguration? config,
        IUiBuilder? uiBuilder,
        bool? hideUserOverride,
        bool? hideCutsceneOverride,
        bool? hideGposeOverride)
    {
        var autoHideDisabled = uiBuilder?.DisableAutomaticUiHide == true;

        if (UiHideState.GameUiHidden)
        {
            var hide = hideUserOverride
                ?? ((config?.ToggleUiHide ?? true)
                    && !autoHideDisabled
                    && uiBuilder?.DisableUserUiHide != true);
            if (hide)
                return true;
        }

        if (UiHideState.CutsceneActive)
        {
            var hide = hideCutsceneOverride
                ?? ((config?.ToggleUiHideDuringCutscenes ?? true)
                    && !autoHideDisabled
                    && uiBuilder?.DisableCutsceneUiHide != true);
            if (hide)
                return true;
        }

        if (UiHideState.GPosing)
        {
            var hide = hideGposeOverride
                ?? ((config?.ToggleUiHideDuringGpose ?? true)
                    && !autoHideDisabled
                    && uiBuilder?.DisableGposeUiHide != true);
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
            this.SyncCefFrameRateWithGame();

        var hasWindows = false;
        var hasSurfaces = false;
        lock (this.objectsLock)
        {
            hasWindows = this.inGameWindows.Count > 0;
            hasSurfaces = this.standaloneSurfaces.Count > 0;
        }

        if (!hasWindows && !hasSurfaces)
        {
            this.focusedInGameWindow = null;
            return;
        }

        var devicePtr = (ID3D11Device*)(Service<InterfaceManager>.GetNullable()?.Backend?.DeviceHandle ?? 0);
        WebViewInGameWindow[] windowsSnapshot;
        IInternalInGameSurface[] surfacesSnapshot;

        lock (this.objectsLock)
        {
            windowsSnapshot = this.inGameWindows.ToArray();
            surfacesSnapshot = this.standaloneSurfaces.ToArray();
        }

        if (devicePtr != null)
        {
            foreach (var win in windowsSnapshot)
            {
                if (win.IsOpen)
                    win.Surface.UploadGpuTextureIfDirty(devicePtr);
            }

            foreach (var surface in surfacesSnapshot)
                surface.UploadGpuTextureIfDirty(devicePtr);
        }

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

        this.focusedInGameWindow = nextFocus;
        if (this.ActiveImeTarget is not null)
            ImGui.SetNextFrameWantCaptureKeyboard(true);

        this.SyncThemeSnapshot(windowsSnapshot);
    }

    private void ReleaseCefStream(string effectiveKey)
    {
        if (!this.disposed && !string.IsNullOrEmpty(effectiveKey) && this.cefClient.IsHostRunning)
            this.cefClient.SendCommand(new { op = "releaseStream", id = "host", key = effectiveKey });
    }

    private void SyncThemeSnapshot(WebViewInGameWindow[] windowsSnapshot)
    {
        if (this.lastThemeSyncTs != 0
            && Stopwatch.GetElapsedTime(this.lastThemeSyncTs).TotalMilliseconds < 500.0)
        {
            return;
        }

        this.lastThemeSyncTs = Stopwatch.GetTimestamp();
        var style = ImGui.GetStyle();
        var colors = style.Colors;
        var winBg = colors[(int)ImGuiCol.WindowBg];
        var lum = (0.2126f * winBg.X) + (0.7152f * winBg.Y) + (0.0722f * winBg.Z);
        var colorScheme = lum < 0.5f ? "dark" : "light";
        var windowBg = ToCssRgba(winBg);
        var childBg = ToCssRgba(colors[(int)ImGuiCol.ChildBg]);
        var text = ToCssRgba(colors[(int)ImGuiCol.Text]);
        var textMuted = ToCssRgba(colors[(int)ImGuiCol.TextDisabled]);
        var border = ToCssRgba(colors[(int)ImGuiCol.Border]);
        var accent = ToCssRgba(colors[(int)ImGuiCol.Button]);
        var accentHover = ToCssRgba(colors[(int)ImGuiCol.ButtonHovered]);
        var accentActive = ToCssRgba(colors[(int)ImGuiCol.ButtonActive]);
        var header = ToCssRgba(colors[(int)ImGuiCol.Header]);
        var frameBg = ToCssRgba(colors[(int)ImGuiCol.FrameBg]);
        var winRadius = MathF.Round(style.WindowRounding, 1);
        var frameRadius = MathF.Round(style.FrameRounding, 1);
        var scale = MathF.Round(ImGuiHelpers.GlobalScale, 2);
        var fontSize = MathF.Round(ImGui.GetFontSize(), 1);

        var sig = string.Create(
            CultureInfo.InvariantCulture,
            $"{colorScheme}|{windowBg}|{text}|{accent}|{border}|{winRadius}|{frameRadius}|{scale}|{fontSize}");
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
            frameRounding = frameRadius,
            scale,
            fontSize,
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
        var r = Math.Clamp((int)MathF.Round(c.X * 255f), 0, 255);
        var g = Math.Clamp((int)MathF.Round(c.Y * 255f), 0, 255);
        var b = Math.Clamp((int)MathF.Round(c.Z * 255f), 0, 255);
        var a = Math.Clamp(c.W, 0f, 1f);
        return string.Create(CultureInfo.InvariantCulture, $"rgba({r}, {g}, {b}, {a:0.###})");
    }

    private async Task ScheduleCefPreWarmAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            if (this.disposed)
                return;

            Log.Information("[WebViewManager] Pre-warming out-of-process CEF host in background");
            this.cefClient.PreWarmAsync();
        }
        catch (OperationCanceledException)
        {
            // Expected during shutdown before pre-warm timer fires.
        }
    }

    private unsafe void SyncCefFrameRateWithGame(bool force = false)
    {
        if (!force
            && this.lastFpsSyncTs != 0
            && Stopwatch.GetElapsedTime(this.lastFpsSyncTs).TotalMilliseconds < 1000.0)
        {
            return;
        }

        this.lastFpsSyncTs = Stopwatch.GetTimestamp();
        var dev = Device.Instance();
        if (dev == null)
            return;

        var monitorHz = QueryMonitorRefreshHz((HWND)dev->hWnd);
        var explicitLimit = (int)dev->FrameRateLimitPresent;
        if (explicitLimit <= 0)
            explicitLimit = dev->FrameRateLimit;

        var preset = dev->FrameRateLimitPresetPresent;
        var resolved = preset switch
        {
            0 => explicitLimit > 0 ? explicitLimit : monitorHz,
            1 => explicitLimit > 0 ? Math.Min(explicitLimit, monitorHz) : monitorHz,
            2 => Math.Max(30, monitorHz / 2),
            3 => Math.Max(30, monitorHz / 3),
            4 => Math.Max(30, monitorHz / 4),
            _ => explicitLimit > 0 ? explicitLimit : monitorHz,
        };
        resolved = Math.Clamp(resolved, 30, 240);

        if (resolved == this.lastSyncedGameFps)
            return;

        this.lastSyncedGameFps = resolved;
        Log.Debug(
            "[WebViewManager] Synced CEF WindowlessFrameRate={Fps}Hz " +
            "(preset={Preset}, limit={Limit}, monitor={MonitorHz}Hz)",
            resolved,
            preset,
            explicitLimit,
            monitorHz);
        this.cefClient.SetTargetFrameRate(resolved);
    }

    private static unsafe int QueryMonitorRefreshHz(HWND hwnd)
    {
        if (hwnd == HWND.NULL)
            return 60;

        const uint MonitorDefaultToNearest = 2u;
        const uint EnumCurrentSettings = unchecked((uint)-1);

        var hMonitor = MonitorFromWindow(hwnd, MonitorDefaultToNearest);
        if (hMonitor == HMONITOR.NULL)
            return 60;

        var monInfo = new MONITORINFOEXW();
        monInfo.Base.cbSize = (uint)sizeof(MONITORINFOEXW);
        if (!GetMonitorInfoW(hMonitor, (MONITORINFO*)&monInfo))
            return 60;

        var devMode = new DEVMODEW
        {
            dmSize = (ushort)sizeof(DEVMODEW),
        };
        if (!EnumDisplaySettingsW((char*)&monInfo.szDevice, EnumCurrentSettings, &devMode)
            || devMode.dmDisplayFrequency < 24)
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

        // Let Windows IME consume VK_PROCESSKEY and candidate selection keys without leaking to DOM.
        if ((int)args.WParam == VK.VK_PROCESSKEY
            || Service<DalamudIme>.GetNullable()?.IsComposingExternal == true)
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

    private bool HandleDemoCommand(string arg)
    {
        var modeArg = arg.Trim().ToLowerInvariant();
        if (modeArg == "close")
        {
            if (this.demoWindow is not null)
            {
                this.ReleaseResource(this.demoWindow);
                this.demoWindow = null;
            }

            return true;
        }

        if (this.demoWindow is null)
        {
            this.demoWindow = this.CreateWindow(new WebWindowOptions(
                Title: "Dalamud WebView Demo (CEF)",
                InitialSize: new Vector2(560f, 420f),
                PreferredMode: WebViewRenderMode.InGameCef,
                BackgroundColorRgba: 0x201E24FF));

            this.demoWindow.MessageReceived += msg =>
            {
                Log.Information("[WebViewDemo] MessageReceived: {Json}", msg);
                this.demoWindow?.PostMessage(JsonSerializer.Serialize(new { echo = msg }));
            };
            this.demoWindow.NavigateToString(BuildDemoHtml(WebViewRenderMode.InGameCef));
        }

        this.demoWindow.IsOpen = true;
        this.demoWindow.BringToFront();
        return true;
    }

    private static string BuildDemoHtml(WebViewRenderMode mode) =>
        $$"""
        <!doctype html>
        <html lang="zh-CN">
        <head>
        <meta charset="utf-8" />
        <style>
          body {
            margin:0; padding:18px;
            font-family:"Microsoft YaHei UI",system-ui,sans-serif;
            background:#1b1920; color:#f4eef2;
          }
          .card { border:1px solid #3c3442; border-radius:10px; padding:14px; background:#24202b; }
          .badge {
            display:inline-block; padding:3px 9px; border-radius:999px;
            background:#e05688; color:#fff; font-size:12px; font-weight:600;
          }
          button {
            margin-top:10px; padding:7px 14px; border-radius:7px;
            border:0; background:#e05688; color:#fff; cursor:pointer;
          }
          input {
            width:100%; box-sizing:border-box; margin-top:10px; padding:8px 10px;
            border-radius:6px; border:1px solid #52475a; background:#151319; color:#fff;
          }
          pre {
            margin-top:10px; padding:8px; border-radius:6px;
            background:#151319; font-size:12px; color:#d8cdd4; min-height:42px;
          }
        </style>
        </head>
        <body>
          <div class="card">
            <span class="badge">{{mode}}</span>
            <h3>Dalamud-CN WebView M1 验证页</h3>
            <div id="clock">Tick: 0</div>
            <input id="ime" placeholder="点击此处测试中文/英文输入法..." />
            <button id="ping">发送 PostMessage 测试</button>
            <pre id="log">等待交互...</pre>
          </div>
          <script>
            let ticks = 0;
            setInterval(() => {
              ticks++;
              document.getElementById('clock').textContent = 'Tick: ' + ticks + ' | ' + new Date().toLocaleTimeString();
            }, 250);
            document.getElementById('ping').addEventListener('click', () => {
              const val = document.getElementById('ime').value;
              if (window.chrome && window.chrome.webview) {
                window.chrome.webview.postMessage({ type: 'demo_ping', text: val, ticks });
              }
            });
            if (window.chrome && window.chrome.webview) {
              window.chrome.webview.addEventListener('message', e => {
                document.getElementById('log').textContent = 'Host Echo: ' + JSON.stringify(e.data);
              });
            }
          </script>
        </body>
        </html>
        """;
}
