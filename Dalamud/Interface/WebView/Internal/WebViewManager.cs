using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.ClientState.Keys;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.Internal;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.Style;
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
///     Process-wide WebView host living strictly in Dalamud's default ALC.
/// </summary>
[ServiceManager.EarlyLoadedService]
internal sealed class WebViewManager : IInternalDisposableService
{
    private static readonly ModuleLog        Log          = ModuleLog.Create<WebViewManager>();
    private static readonly WebUIThemeConfig DefaultTheme = WebUIThemeConfig.CreateDefault();

    private readonly KeyState                   keyState;
    private readonly WebViewCEFClient           cefClient;
    private readonly WebViewStreamStore         streamStore         = new();
    private readonly WebViewVirtualHostRegistry virtualHostRegistry = new();
    private readonly WindowSystem               windowSystem        = new("Dalamud.WebView");
    private readonly Lock                       objectsLock         = new();
    private readonly Lock                       windowSystemLock    = new();
    private readonly List<WebViewInGameWindow>  inGameWindows       = [];

    // publish only on membership changes
    // readers may call back into the manager
    private volatile WebViewInGameWindow[] windowSnapshot = [];
    private WebViewInGameWindow? focusedInGameWindow;
    private long                 lastFpsSyncTs;
    private long                 lastGCTickMs;
    private long                 zeroSurfacesSinceMs;
    private int                  lastSyncedGameFps;
    private float                observedGameFps;
    private long                 lastThemeSyncTs;
    private string               lastThemeSig      = string.Empty;
    private float                lastThemeScale    = 1f;
    private float                lastThemeFontSize = 13f;
    private object?              latestThemePayload;
    private bool                 disposed;

    /// <summary>
    ///     Initializes a new instance of the <see cref="WebViewManager" /> class.
    /// </summary>
    /// <param name="dalamud">Core Dalamud instance for config/runtime path lookup.</param>
    /// <param name="keyState">Game keys to release when keyboard input moves to a WebView.</param>
    [ServiceManager.ServiceConstructor]
    private WebViewManager(Dalamud dalamud, KeyState keyState)
    {
        this.keyState = keyState;

        var configRoot = Path.GetDirectoryName(dalamud.StartInfo.ConfigurationPath) ??
                         dalamud.StartInfo.TempDirectory ??
                         Path.GetTempPath();
        var loaderFolder = Path.GetDirectoryName(typeof(WebViewManager).Assembly.Location) ??
                           dalamud.StartInfo.WorkingDirectory ??
                           string.Empty;

        cefClient = new WebViewCEFClient(configRoot, loaderFolder);
    }

    internal bool HitsTopmostOverlay(System.Numerics.Vector2 position)
    {
        foreach (var window in windowSnapshot)
        {
            if (window.HitsTopmostOverlay(position))
                return true;
        }

        return false;
    }

    /// <summary>Gets the window that currently owns WebView keyboard input.</summary>
    internal WebViewInGameWindow? FocusedWindow => disposed ? null : focusedInGameWindow;

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService()
    {
        if (disposed)
            return;

        disposed = true;
        focusedInGameWindow = null;

        List<IDisposable> toDispose;

        lock (objectsLock)
        {
            toDispose = [.. inGameWindows];
            inGameWindows.Clear();
            windowSnapshot = [];
        }

        foreach (var item in toDispose)
            item.Dispose();

        cefClient.Dispose();
        streamStore.Dispose();
        virtualHostRegistry.Clear();
    }

    /// <summary>
    ///     Resolves capabilities for the CEF backend.
    /// </summary>
    /// <returns>Capabilities record describing the CEF backend.</returns>
    public WebViewBackendCapabilities GetCapabilities()
    {
        var cefAvailable = cefClient.IsRuntimeAvailable;
        return new WebViewBackendCapabilities
        (
            cefAvailable,
            cefAvailable,
            true
        );
    }

    /// <summary>
    ///     Creates a Dalamud-managed WebView window using the CEF off-screen DX11 backend.
    /// </summary>
    /// <param name="options">Window options and initial bounds.</param>
    /// <param name="onDisposed">Optional callback invoked when the resource is disposed.</param>
    /// <param name="uiBuilderProvider">Optional provider for the owning plugin's UiBuilder visibility rules.</param>
    /// <param name="pluginScopeId">Optional plugin scope identifier to disambiguate window IDs across plugins.</param>
    /// <returns>A new <see cref="IWebWindow" /> handle.</returns>
    public IWebWindow CreateWindow
    (
        WebWindowOptions     options,
        Action<IDisposable>? onDisposed        = null,
        Func<IUiBuilder?>?   uiBuilderProvider = null,
        string?              pluginScopeId     = null
    )
    {
        ObjectDisposedException.ThrowIf(disposed, this);

        if (!cefClient.IsRuntimeAvailable)
        {
            const string msg = "Dalamud CEF WebView runtime is not installed. "                                  +
                               @"Expected cefhost\Dalamud.CEFHost.exe and libcef.dll, icudtl.dat, resources.pak " +
                               @"in webRuntimes\cef\<version> or DALAMUD_CEF_DIR.";
            Log.Error("[WebViewManager] {Message}", msg);
            throw new InvalidOperationException(msg);
        }

        var scopedOptions = string.IsNullOrWhiteSpace(pluginScopeId) ?
                                options :
                                options with { Title = ScopeWindowTitle(options.Title, pluginScopeId) };

        var handleDisposed = CombineDisposeTracker(onDisposed);
        SyncCEFFrameRateWithGame(force: true);

        var width  = Math.Max(200, (int)MathF.Round(scopedOptions.InitialSize.X));
        var height = Math.Max(120, (int)MathF.Round(scopedOptions.InitialSize.Y));
        var surface = new WebViewCEFSurface
        (
            cefClient,
            width,
            height,
            scopedOptions.BackgroundColorRgba,
            startMaterialized: false
        );

        WebViewInGameWindow inGame;

        try
        {
            inGame = new WebViewInGameWindow
            (
                surface,
                windowSystem,
                windowSystemLock,
                scopedOptions,
                handleDisposed,
                OnWindowFocusCleared,
                uiBuilderProvider,
                streamStore,
                ReleaseCEFStream,
                GetOrBuildThemePayload(),
                virtualHostRegistry
            );
        }
        catch
        {
            surface.Dispose();
            throw;
        }

        inGame.GlobalThemeProvider = GetOrBuildThemePayload;

        lock (objectsLock)
        {
            inGameWindows.Add(inGame);
            windowSnapshot = [.. inGameWindows];
        }

        return inGame;
    }

    private object GetOrBuildThemePayload()
    {
        var existing = Volatile.Read(ref latestThemePayload);
        if (existing is not null)
            return existing;

        var config     = Service<DalamudConfiguration>.GetNullable();
        var scale      = Volatile.Read(ref lastThemeScale);
        var fontSize   = Volatile.Read(ref lastThemeFontSize);
        var fontFamily = ResolveWebViewFontFamily(config);
        var payload    = DefaultTheme.BuildRuntimePayload(scale, fontSize, fontFamily);
        Volatile.Write(ref latestThemePayload, payload);
        return payload;
    }

    private static string ResolveWebViewFontFamily(DalamudConfiguration? config)
    {
        var spec = Service<FontAtlasFactory>.GetNullable()?.DefaultFontSpec ?? config?.DefaultFontSpec;
        if (spec is not SingleFontSpec { FontId: SystemFontId sysFont })
            return string.Empty;

        var familyName = sysFont.Family.EnglishName.Trim();
        if (string.IsNullOrEmpty(familyName))
            return string.Empty;

        var safeName = familyName
                       .Replace("\\", string.Empty, StringComparison.Ordinal)
                       .Replace("\"", string.Empty, StringComparison.Ordinal);

        return $"\"{safeName}\", \"Segoe UI\", \"Microsoft YaHei UI\", system-ui, sans-serif";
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
    ///     Releases a window previously registered with this manager.
    /// </summary>
    /// <param name="resource">Managed WebView handle to dispose and untrack.</param>
    public void ReleaseResource(IDisposable resource)
    {
        UntrackResource(resource);
        resource.Dispose();
    }

    internal void UntrackResource(IDisposable resource)
    {
        lock (objectsLock)
        {
            if (resource is WebViewInGameWindow inGame)
            {
                if (ReferenceEquals(focusedInGameWindow, inGame))
                    focusedInGameWindow = null;
                if (inGameWindows.Remove(inGame))
                    windowSnapshot = [.. inGameWindows];
            }
        }
    }

    private Action<IDisposable> CombineDisposeTracker(Action<IDisposable>? onDisposed) =>
        onDisposed is null ?
            UntrackResource :
            r =>
            {
                UntrackResource(r);
                onDisposed(r);
            };

    internal void CollectIdleSurfaces()
    {
        if (disposed)
            return;

        var windowsSnapshot = windowSnapshot;

        var nowMs             = Math.Max(1L, Environment.TickCount64);
        var reclaimedSurfaces = 0;

        foreach (var win in windowsSnapshot)
        {
            if (win.TryReclaimIfExpired(nowMs, WebViewGCPolicy.DefaultSurfaceGraceMs))
                reclaimedSurfaces++;
        }

        if (reclaimedSurfaces > 0)
            Log.Debug("[WebViewManager] Reclaimed {Count} idle WebView surface(s)", reclaimedSurfaces);

        if (cefClient.HasActiveSurfaces || !cefClient.IsHostRunning)
        {
            Interlocked.Exchange(ref zeroSurfacesSinceMs, 0);
            return;
        }

        _ = Interlocked.CompareExchange(ref zeroSurfacesSinceMs, nowMs, 0);
        var zeroSince = Interlocked.Read(ref zeroSurfacesSinceMs);

        if (WebViewGCPolicy.ShouldStopIdleHost
            (
                cefClient.IsHostRunning,
                cefClient.ActiveSurfaceCount,
                zeroSince,
                nowMs
            ))
        {
            if (cefClient.StopHostIfIdle())
                Interlocked.Exchange(ref zeroSurfacesSinceMs, 0);
        }
    }

    private void TickGarbageCollection()
    {
        var nowMs = Math.Max(1L, Environment.TickCount64);
        var prev  = Interlocked.Read(ref lastGCTickMs);
        if (prev != 0 && nowMs - prev < 500)
            return;

        Interlocked.Exchange(ref lastGCTickMs, nowMs);
        CollectIdleSurfaces();
    }

    /// <summary>
    ///     Synchronizes WebView window visibility with Dalamud's UI hide state.
    /// </summary>
    /// <param name="uiVisible">True when Dalamud UI should be shown.</param>
    internal void SyncUiVisibility(bool uiVisible)
    {
        if (disposed)
            return;

        if (!uiVisible)
            focusedInGameWindow = null;

        var inGameSnapshot = windowSnapshot;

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
        if (ReferenceEquals(focusedInGameWindow, window))
            focusedInGameWindow = null;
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

        return ShouldHideForCondition
               (
                   UiHideState.GameUiHidden,
                   hideUserOverride,
                   config?.ToggleUiHide ?? true,
                   autoHideDisabled,
                   uiBuilder?.DisableUserUiHide
               ) ||
               ShouldHideForCondition
               (
                   UiHideState.CutsceneActive,
                   hideCutsceneOverride,
                   config?.ToggleUiHideDuringCutscenes ?? true,
                   autoHideDisabled,
                   uiBuilder?.DisableCutsceneUiHide
               ) ||
               ShouldHideForCondition
               (
                   UiHideState.GPosing,
                   hideGposeOverride,
                   config?.ToggleUiHideDuringGpose ?? true,
                   autoHideDisabled,
                   uiBuilder?.DisableGposeUiHide
               );
    }

    private static bool ShouldHideForCondition
    (
        bool  active,
        bool? overrideValue,
        bool  configDefault,
        bool  autoHideDisabled,
        bool? pluginDisableFlag
    ) =>
        active && (overrideValue ?? (configDefault && !autoHideDisabled && pluginDisableFlag != true));

    /// <summary>
    ///     Uploads staged DX11 pixels and draws all active ImGui WebView windows.
    /// </summary>
    internal unsafe void Draw()
    {
        if (disposed)
            return;

        TickGarbageCollection();
        var windowsSnapshot = windowSnapshot;

        if (windowsSnapshot.Length == 0)
        {
            focusedInGameWindow = null;
            return;
        }

        if (cefClient.IsRuntimeAvailable && Array.Exists(windowsSnapshot, static win => win.IsVisible))
        {
            observedGameFps = ImGui.GetIO().Framerate;
            SyncCEFFrameRateWithGame();
        }

        var devicePtr = (ID3D11Device*)(Service<InterfaceManager>.GetNullable()?.Backend?.DeviceHandle ?? 0);

        if (devicePtr != null)
        {
            foreach (var win in windowsSnapshot)
            {
                if (win.IsVisible)
                    win.Surface.UploadGpuTextureIfDirty(devicePtr);
            }
        }

        lock (windowSystemLock)
        {
            windowSystem.Draw();
        }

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
            // game misses key-up events for keys held before webview focus
            if (focusedInGameWindow is null)
                keyState.ClearAll();

            ImGui.SetNextFrameWantCaptureKeyboard(true);
        }

        focusedInGameWindow = nextFocus;

        SyncThemeSnapshot(windowsSnapshot);
    }

    private void ReleaseCEFStream(string effectiveKey)
    {
        if (!disposed && !string.IsNullOrEmpty(effectiveKey) && cefClient.IsHostRunning)
            cefClient.SendCommand(new WebViewIPC.ReleaseStreamCommand(effectiveKey));
    }

    private void SyncThemeSnapshot(WebViewInGameWindow[] windowsSnapshot)
    {
        var ts = Volatile.Read(ref lastThemeSyncTs);
        if (ts != 0 && Stopwatch.GetElapsedTime(ts).TotalMilliseconds < 500.0)
            return;

        Volatile.Write(ref lastThemeSyncTs, Stopwatch.GetTimestamp());

        var config   = Service<DalamudConfiguration>.GetNullable();
        var scale    = MathF.Round(ImGuiHelpers.GlobalScale, 2);
        var fontSize = MathF.Round(ImGui.GetFontSize(),      1);
        Volatile.Write
        (
            ref lastThemeScale,
            scale > 0f ?
                scale :
                1f
        );
        Volatile.Write
        (
            ref lastThemeFontSize,
            fontSize > 0f ?
                fontSize :
                13f
        );

        var fontFamily = ResolveWebViewFontFamily(config);
        var sig = string.Create(CultureInfo.InvariantCulture, $"{scale}|{fontSize}|{fontFamily}");
        if (sig == lastThemeSig)
            return;

        lastThemeSig = sig;
        var payload = DefaultTheme.BuildRuntimePayload(scale, fontSize, fontFamily);
        Volatile.Write(ref latestThemePayload, payload);

        foreach (var win in windowsSnapshot)
        {
            if (win.FollowGlobalTheme)
                win.ApplyThemeSnapshot(payload);
        }
    }

    private unsafe void SyncCEFFrameRateWithGame(bool force = false)
    {
        if (!force && lastFpsSyncTs != 0 && Stopwatch.GetElapsedTime(lastFpsSyncTs).TotalMilliseconds < 1000.0)
            return;

        lastFpsSyncTs = Stopwatch.GetTimestamp();
        var dev = Device.Instance();
        if (dev == null)
            return;

        var monitorHz     = QueryMonitorRefreshHz((HWND)dev->hWnd);
        var explicitLimit = (int)dev->FrameRateLimitPresent;
        if (explicitLimit <= 0)
            explicitLimit = dev->FrameRateLimit;

        var preset   = dev->FrameRateLimitPresetPresent;
        var resolved = ResolveTargetFrameRate(preset, explicitLimit, monitorHz);

        // game settings miss external caps and GPU bottlenecks
        // clamp to observed fps rounded up to 5 to avoid churn
        var observed = observedGameFps;
        if (observed > 0f && float.IsFinite(observed))
            resolved = Math.Min(resolved, (int)MathF.Ceiling(observed / 5f) * 5);

        resolved = Math.Clamp(resolved, 30, 240);

        if (resolved == lastSyncedGameFps)
            return;

        lastSyncedGameFps = resolved;
        Log.Verbose
        (
            "[WebViewManager] Synced CEF WindowlessFrameRate={Fps}Hz " +
            "(preset={Preset}, limit={Limit}, monitor={MonitorHz}Hz, observed={ObservedFps:F1}fps)",
            resolved,
            preset,
            explicitLimit,
            monitorHz,
            observed
        );
        cefClient.SetTargetFrameRate(resolved);
    }

    private static int ResolveTargetFrameRate(uint preset, int explicitLimit, int monitorHz) =>
        preset switch
        {
            1 => explicitLimit > 0 ? Math.Min(explicitLimit, monitorHz) : monitorHz,
            2 => Math.Max(30, monitorHz / 2),
            3 => Math.Max(30, monitorHz / 3),
            4 => Math.Max(30, monitorHz / 4),
            _ => explicitLimit > 0 ? explicitLimit : monitorHz
        };

    private static unsafe int QueryMonitorRefreshHz(HWND hwnd)
    {
        if (hwnd == HWND.NULL)
            return 60;

        const uint monitorDefaultToNearest = 2u;
        const uint enumCurrentSettings     = unchecked((uint)-1);

        var hMonitor = MonitorFromWindow(hwnd, monitorDefaultToNearest);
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

        if (!EnumDisplaySettingsW((char*)&monInfo.szDevice, enumCurrentSettings, &devMode) ||
            devMode.dmDisplayFrequency < 24)
            return 60;

        return Math.Clamp((int)devMode.dmDisplayFrequency, 30, 240);
    }
}
