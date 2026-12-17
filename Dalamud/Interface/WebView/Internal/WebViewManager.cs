using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.ClientState.Keys;
using Dalamud.Hooking.WndProcHook;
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
    private long                 lastGCTickMs;
    private long                 zeroSurfacesSinceMs;
    private int                  lastSyncedGameFps;
    private float                observedGameFps;
    private long                 lastThemeSyncTs;
    private long                 themeSyncVersion;
    private long                 appliedThemeVersion = -1;
    private string               lastThemeSig        = string.Empty;
    private float                lastThemeScale      = 1f;
    private float                lastThemeFontSize   = 13f;
    private object?              latestThemePayload;
    private bool                 initialImGuiThemeSynced;
    private bool                 disposed;

    /// <summary>
    ///     Initializes a new instance of the <see cref="WebViewManager" /> class.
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

        cefClient                          =  new WebViewCEFClient(configRoot, loaderFolder);
        this.wndProcHookManager.PreWndProc += OnPreWndProc;
        this.ime.SetExternalTargetProvider(() => ActiveIMETarget);
    }

    /// <summary>Gets the active external IME target when a WebView owns input focus.</summary>
    public IExternalIMETarget? ActiveIMETarget =>
        !disposed && focusedInGameWindow is { WantsTextInput: true } win ?
            win :
            null;

    /// <inheritdoc />
    void IInternalDisposableService.DisposeService()
    {
        if (disposed)
            return;

        disposed = true;
        ime.SetExternalTargetProvider(null);
        wndProcHookManager.PreWndProc -= OnPreWndProc;
        focusedInGameWindow           =  null;

        List<IDisposable> toDispose;

        lock (objectsLock)
        {
            toDispose = [.. inGameWindows];
            inGameWindows.Clear();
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
                               @"Expected cefhost\Dalamud.CEFHost.exe and webRuntimes\cef\<version>\libcef.dll " +
                               "(or DALAMUD_CEF_DIR).";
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
        }

        return inGame;
    }

    internal void NotifyThemeChanged()
    {
        Interlocked.Increment(ref themeSyncVersion);
        Volatile.Write(ref lastThemeSyncTs, 0);
    }

    private object GetOrBuildThemePayload()
    {
        var existing = Volatile.Read(ref latestThemePayload);
        if (existing is not null)
            return existing;

        var config = Service<DalamudConfiguration>.GetNullable();
        var theme  = (config?.WebUITheme ?? WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault)).Clone();
        theme.Normalize();
        var scale      = Volatile.Read(ref lastThemeScale);
        var fontSize   = Volatile.Read(ref lastThemeFontSize);
        var fontFamily = ResolveWebUIFontFamily(config);
        var payload    = theme.BuildRuntimePayload(scale, fontSize, fontFamily);
        Volatile.Write(ref latestThemePayload, payload);
        return payload;
    }

    private static string ResolveWebUIFontFamily(DalamudConfiguration? config)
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
                inGameWindows.Remove(inGame);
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

    /// <summary>
    ///     Returns a JSON snapshot of active WebView windows, memory, and render telemetry.
    /// </summary>
    /// <returns>Serialized JSON diagnostics payload.</returns>
    public string GetDiagnosticsSnapshot()
    {
        WebViewInGameWindow[] inGameSnapshot;

        lock (objectsLock)
        {
            inGameSnapshot = [.. inGameWindows];
        }

        var surfaces = new List<object>(inGameSnapshot.Length);
        foreach (var win in inGameSnapshot)
            surfaces.Add(DescribeSurface(win));

        using var currentProc = Process.GetCurrentProcess();
        var       wsMb        = Math.Round(currentProc.WorkingSet64        / (1024.0 * 1024.0), 1);
        var       privMb      = Math.Round(currentProc.PrivateMemorySize64 / (1024.0 * 1024.0), 1);
        var       gcMb        = Math.Round(GC.GetTotalMemory(false)        / (1024.0 * 1024.0), 1);

        return JsonSerializer.Serialize
        (
            new
            {
                cefRuntimeInstalled = cefClient.IsRuntimeAvailable,
                cefHostRunning      = cefClient.IsHostRunning,
                activeSurfaceCount  = cefClient.ActiveSurfaceCount,
                targetFrameRate     = cefClient.TargetFrameRate,
                ffxivWorkingSetMb   = wsMb,
                ffxivPrivateMb      = privMb,
                managedGcMb         = gcMb,
                inGameWindowCount   = inGameSnapshot.Length,
                surfaces
            }
        );
    }

    private static object DescribeSurface(WebViewInGameWindow win)
    {
        var surface = win.Surface;
        return new
        {
            name           = win.WindowName,
            active         = win.IsVisible,
            isOpen         = win.IsOpen,
            isHidden       = win.IsHidden,
            isDormant      = win.IsDormant,
            size           = $"{(int)surface.Size.X}x{(int)surface.Size.Y}",
            intervalMs     = surface.CurrentCaptureIntervalMs,
            lastCaptureMs  = Math.Round(surface.LastCaptureMs, 3),
            avgCaptureMs   = Math.Round(surface.AvgCaptureMs,  3),
            lastUploadMs   = Math.Round(surface.LastUploadMs,  3),
            capturedFrames = surface.CapturedFrames,
            uploadedFrames = surface.UploadedFrames,
            wantsTextInput = surface.WantsTextInput
        };
    }

    internal void CollectIdleSurfaces(bool includeGracePeriod = false)
    {
        if (disposed)
            return;

        WebViewInGameWindow[] windowsSnapshot;

        lock (objectsLock)
        {
            windowsSnapshot = [.. inGameWindows];
        }

        var nowMs             = Math.Max(1L, Environment.TickCount64);
        var reclaimedSurfaces = 0;

        foreach (var win in windowsSnapshot)
        {
            if (includeGracePeriod)
            {
                if (!win.IsOpen && !win.IsDormant)
                {
                    win.ReclaimSurface();
                    if (win.IsDormant)
                        reclaimedSurfaces++;
                }
            }
            else if (win.TryReclaimIfExpired(nowMs, WebViewGCPolicy.DefaultSurfaceGraceMs))
                reclaimedSurfaces++;
        }

        if (reclaimedSurfaces > 0)
        {
            Log.Debug
            (
                "[WebViewManager] Reclaimed {Count} idle WebView surface(s) (force={Force})",
                reclaimedSurfaces,
                includeGracePeriod
            );
        }

        if (cefClient.HasActiveSurfaces || !cefClient.IsHostRunning)
        {
            Interlocked.Exchange(ref zeroSurfacesSinceMs, 0);
            return;
        }

        if (includeGracePeriod)
        {
            Interlocked.Exchange(ref zeroSurfacesSinceMs, 0);
            _ = cefClient.StopHostIfIdle();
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

    internal bool ReclaimWindowBySurfaceId(string surfaceId)
    {
        if (disposed || string.IsNullOrWhiteSpace(surfaceId))
            return false;

        WebViewInGameWindow[] windowsSnapshot;

        lock (objectsLock)
        {
            windowsSnapshot = [.. inGameWindows];
        }

        foreach (var win in windowsSnapshot)
        {
            if (!string.Equals(win.Surface.SurfaceId, surfaceId, StringComparison.Ordinal))
                continue;

            if (win.IsOpen || win.IsDormant)
                return false;

            win.ReclaimSurface();
            if (!win.IsDormant)
                return false;

            if (!cefClient.HasActiveSurfaces && cefClient.IsHostRunning)
            {
                var nowMs = Math.Max(1L, Environment.TickCount64);
                _ = Interlocked.CompareExchange(ref zeroSurfacesSinceMs, nowMs, 0);
            }

            return true;
        }

        return false;
    }

    internal WebViewGCSnapshot CaptureGCSnapshot()
    {
        WebViewInGameWindow[] windowsSnapshot;

        lock (objectsLock)
        {
            windowsSnapshot = [.. inGameWindows];
        }

        var nowMs       = Math.Max(1L, Environment.TickCount64);
        var hostRunning = cefClient.IsHostRunning;
        var activeCount = cefClient.ActiveSurfaceCount;
        var zeroSince   = Interlocked.Read(ref zeroSurfacesSinceMs);
        var hostRemMs = WebViewGCPolicy.RemainingHostGraceMs
        (
            hostRunning,
            activeCount,
            zeroSince,
            nowMs
        );

        var rows = new List<WebViewGCWindowSnapshot>(windowsSnapshot.Length);

        foreach (var win in windowsSnapshot)
        {
            var isOpen    = win.IsOpen;
            var isHidden  = win.IsHidden;
            var isDormant = win.IsDormant;
            var stateKind = WebViewGCPolicy.ClassifyWindowState(isOpen, isHidden, isDormant);
            var remMs = WebViewGCPolicy.RemainingSurfaceGraceMs
            (
                isOpen,
                isDormant,
                win.ClosedSinceMs,
                nowMs
            );

            var surface = win.Surface;
            var size    = surface.Size;
            rows.Add
            (
                new WebViewGCWindowSnapshot
                (
                    surface.SurfaceId,
                    StripImGuiIdSuffix(win.WindowName),
                    stateKind.ToString().ToLowerInvariant(),
                    isOpen,
                    isHidden,
                    win.IsVisible,
                    isDormant,
                    remMs,
                    (int)size.X,
                    (int)size.Y,
                    surface.CapturedFrames,
                    Math.Round(surface.LastCaptureMs, 2)
                )
            );
        }

        return new WebViewGCSnapshot
        (
            hostRunning,
            activeCount,
            hostRemMs,
            WebViewGCPolicy.DefaultSurfaceGraceMs,
            WebViewGCPolicy.DefaultHostGraceMs,
            rows
        );
    }

    private void TickGarbageCollection()
    {
        var nowMs = Math.Max(1L, Environment.TickCount64);
        var prev  = Interlocked.Read(ref lastGCTickMs);
        if (prev != 0 && nowMs - prev < 500)
            return;

        Interlocked.Exchange(ref lastGCTickMs, nowMs);
        CollectIdleSurfaces(includeGracePeriod: false);
    }

    private static string StripImGuiIdSuffix(string windowName)
    {
        if (string.IsNullOrEmpty(windowName))
            return string.Empty;

        var idx = windowName.IndexOf("###", StringComparison.Ordinal);
        return idx >= 0 ?
                   windowName[..idx] :
                   windowName;
    }

    internal sealed record WebViewGCWindowSnapshot
    (
        string SurfaceId,
        string Title,
        string State,
        bool   IsOpen,
        bool   IsHidden,
        bool   IsVisible,
        bool   IsDormant,
        long   GCRemainingMs,
        int    Width,
        int    Height,
        long   CapturedFrames,
        double LastCopyMs
    );

    internal sealed record WebViewGCSnapshot
    (
        bool                                   HostRunning,
        int                                    ActiveSurfaceCount,
        long                                   HostIdleRemainingMs,
        long                                   SurfaceGraceMs,
        long                                   HostGraceMs,
        IReadOnlyList<WebViewGCWindowSnapshot> Windows
    );

    /// <summary>
    ///     Synchronizes Tier B window visibility with Dalamud's UI hide state.
    /// </summary>
    /// <param name="uiVisible">True when Dalamud UI should be shown.</param>
    internal void SyncUiVisibility(bool uiVisible)
    {
        if (disposed)
            return;

        if (!uiVisible)
            focusedInGameWindow = null;

        WebViewInGameWindow[] inGameSnapshot;

        lock (objectsLock)
        {
            inGameSnapshot = [.. inGameWindows];
        }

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
    ///     Uploads staged DX11 pixels and draws all active Mode B ImGui WebView windows.
    /// </summary>
    internal unsafe void Draw()
    {
        if (disposed)
            return;

        if (cefClient.IsRuntimeAvailable)
        {
            observedGameFps = ImGui.GetIO().Framerate;
            SyncCEFFrameRateWithGame();
        }

        WebViewInGameWindow[] windowsSnapshot;

        lock (objectsLock)
        {
            windowsSnapshot = [.. inGameWindows];
        }

        TickGarbageCollection();

        if (windowsSnapshot.Length == 0)
        {
            focusedInGameWindow = null;
            return;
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
            // The game will miss key-up messages for keys held before the WebView took focus.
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
        var version = Volatile.Read(ref themeSyncVersion);
        var ts      = Volatile.Read(ref lastThemeSyncTs);
        if (version == appliedThemeVersion && ts != 0 && Stopwatch.GetElapsedTime(ts).TotalMilliseconds < 500.0)
            return;

        Volatile.Write(ref lastThemeSyncTs, Stopwatch.GetTimestamp());
        appliedThemeVersion = version;

        var config = Service<DalamudConfiguration>.GetNullable();

        if (!initialImGuiThemeSynced && config is not null)
        {
            initialImGuiThemeSynced = true;
            if (config.WebUITheme is { SyncToImGui: true } configuredTheme)
                configuredTheme.ApplyToImGuiStyle();
        }

        var theme = (config?.WebUITheme ?? WebUIThemeConfig.CreatePreset(WebUIThemeConfig.PresetDefault)).Clone();
        theme.Normalize();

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

        var fontFamily = ResolveWebUIFontFamily(config);
        var sig = string.Create
        (
            CultureInfo.InvariantCulture,
            $"{theme.PresetID}|{theme.Accent}|{theme.SurfaceAcrylic}|{theme.SurfaceGaussian}|{theme.TextColor}|{theme.BorderColor}|{theme.RadiusPx:0.##}|{theme.BlurScale:0.##}|{scale}|{fontSize}|{fontFamily}"
        );
        if (sig == lastThemeSig)
            return;

        lastThemeSig = sig;
        var payload = theme.BuildRuntimePayload(scale, fontSize, fontFamily);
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
            return 60;

        return Math.Clamp((int)devMode.dmDisplayFrequency, 30, 240);
    }

    private void OnPreWndProc(WndProcEventArgs args)
    {
        if (disposed || args.SuppressCall)
            return;

        var focusedWin = focusedInGameWindow;
        if (focusedWin is null)
            return;

        if (!focusedWin.HasWebFocus)
        {
            focusedWin.ClearWebFocusAndIME();
            return;
        }

        // Let Windows IME consume VK_PROCESSKEY and candidate selection keys without leaking to DOM.
        if ((int)args.WParam == VK.VK_PROCESSKEY || ime.IsComposingExternal)
            return;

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
