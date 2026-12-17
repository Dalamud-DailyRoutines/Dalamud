using System.Collections.Generic;
using System.Numerics;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;

namespace Dalamud.Interface.WebView.Internal;

internal sealed partial class WebViewInGameWindow : IWebWindow, IExternalIMETarget
{
    private static readonly ModuleLog Log = ModuleLog.Create<WebViewInGameWindow>();

    private readonly Lock                         lifecycleLock = new();
    private readonly WebViewBridge                bridge;
    private readonly InnerImGuiWebWindow          innerWindow;
    private readonly WindowSystem                 windowSystem;
    private readonly Lock                         windowSystemLock;
    private readonly WindowHost?                  windowHost;
    private readonly Action<IDisposable>?         onDisposed;
    private readonly Action<WebViewInGameWindow>? onFocusCleared;
    private readonly Func<IUiBuilder?>?           uiBuilderProvider;
    private readonly WebViewVirtualHostRegistry?  virtualHostRegistry;
    private readonly string                       ownerId;
    private readonly uint                         backgroundColorRgba;

    private uint                    domBackgroundColorRgba;
    private int                     hasDomBackgroundColor;
    private bool                    showTitleBar = true;
    private bool                    showBorder   = true;
    private bool                    allowResize  = true;
    private bool?                   showResizeGrip;
    private bool                    transparentBackground;
    private WebBlurRegion[]?        blurRegions;
    private WebBackdropRegion[]?    domBackdropRegions;
    private WebHitRect[]?           interactiveRegions;
    private WebHitRect[]?           passthroughRegions;
    private bool                    devToolsOpen;
    private bool                    audioMuted;
    private bool                    followGlobalTheme;
    private bool                    disposed;
    private long                    closedSinceMs;
    private WebViewLifecycleTracker lifecycleTracker;

    public WebViewInGameWindow
    (
        WebViewCEFSurface            surface,
        WindowSystem                 windowSystem,
        Lock                         windowSystemLock,
        WebWindowOptions             options,
        Action<IDisposable>?         onDisposed          = null,
        Action<WebViewInGameWindow>? onFocusCleared      = null,
        Func<IUiBuilder?>?           uiBuilderProvider   = null,
        WebViewStreamStore?          streamStore         = null,
        Action<string>?              releaseCEFStream    = null,
        object?                      initialTheme        = null,
        WebViewVirtualHostRegistry?  virtualHostRegistry = null
    )
    {
        this.windowSystem          = windowSystem;
        this.windowSystemLock      = windowSystemLock;
        this.Surface               = surface;
        this.onDisposed            = onDisposed;
        this.onFocusCleared        = onFocusCleared;
        this.uiBuilderProvider     = uiBuilderProvider;
        this.virtualHostRegistry   = virtualHostRegistry;
        this.ownerId               = $"w{Guid.NewGuid():N}"[..10];
        this.showTitleBar          = options.ShowTitleBar;
        this.showBorder            = options.ShowBorder;
        this.allowResize           = options.AllowResize;
        this.showResizeGrip        = options.ShowResizeGrip;
        this.transparentBackground = options.TransparentBackground;
        this.backgroundColorRgba   = options.BackgroundColorRgba;
        this.HideOnUserUiHide      = options.HideOnUserUiHide;
        this.HideInCutscenes       = options.HideInCutscenes;
        this.HideInGpose           = options.HideInGpose;
        this.followGlobalTheme     = options.FollowGlobalTheme;

        this.bridge = new WebViewBridge
        (
            surface,
            this.ownerId,
            this.BuildWindowStatePayload,
            this.ApplyWindowCommand,
            this.ApplyDeclaredRegions,
            streamStore,
            releaseCEFStream,
            this.followGlobalTheme ? initialTheme : null
        );

        if (!string.IsNullOrWhiteSpace(options.VirtualHostName) && !string.IsNullOrWhiteSpace(options.VirtualHostFolderPath))
        {
            this.MapVirtualHost(options.VirtualHostName, options.VirtualHostFolderPath);
        }

        this.innerWindow = new InnerImGuiWebWindow(this, options);
        lock (this.windowSystemLock)
            this.windowSystem.AddWindow(this.innerWindow);

        this.windowHost = this.windowSystem.GetWindowHost(this.innerWindow);
        if (options.BackgroundBlurFactor.HasValue && this.windowHost is not null)
            this.windowHost.InternalBlurFactorOverride = options.BackgroundBlurFactor;

        this.innerWindow.SyncObservedState();
        this.lifecycleTracker = new WebViewLifecycleTracker(this.IsOpen, this.IsVisible, this.IsFocused);
    }

    public WebViewCEFSurface Surface { get; }

    public IWebViewBridge Bridge => this.bridge;

    internal bool HitsTopmostOverlay(Vector2 position) =>
        this.IsVisible && this.IsTopMost && this.IsClickthrough && !this.IsPinned &&
        this.innerWindow.HitsInteractiveRegion(position);

    public bool HasWebFocus =>
        this.IsFocused && this.innerWindow.HasWebFocus;

    // The DOM can keep the same editable element across hides without another focusin event.
    public bool WantsTextInput => this.HasWebFocus && this.Surface.WantsTextInput;

    internal IUiBuilder? OwnerUiBuilder => this.uiBuilderProvider?.Invoke();

    public string WindowName
    {
        get => this.innerWindow.WindowName;
        set => this.innerWindow.WindowName = value;
    }

    public bool IsOpen
    {
        get => this.innerWindow.IsOpen;
        set
        {
            lock (this.lifecycleLock)
            {
                if (this.disposed)
                    return;

                if (this.innerWindow.IsOpen == value)
                {
                    if (value)
                        this.EnsureActiveSurfaceOnOpenLocked();
                    return;
                }

                this.innerWindow.IsOpen = value;
                if (value)
                    this.EnsureActiveSurfaceOnOpenLocked();
                else
                    this.MarkClosedForGCLocked();
            }

            this.SyncVisibility();
        }
    }

    public bool IsHidden
    {
        get => this.innerWindow.IsHidden;
        set
        {
            if (this.disposed || this.innerWindow.IsHidden == value)
                return;

            this.innerWindow.IsHidden = value;
            var visible = this.IsVisible;
            this.Surface.SetCaptureActive(visible);

            if (!visible && this.innerWindow.HasWebFocus)
                this.ClearWebFocusAndIME();
            else
                this.SyncLifecycleState(forceNotifyWindowState: true);
        }
    }

    public bool IsDormant => this.disposed || this.Surface.IsDormant;

    internal long ClosedSinceMs => Interlocked.Read(ref this.closedSinceMs);

    public bool IsTopMost
    {
        get => this.innerWindow.IsTopMost;
        set
        {
            if (this.innerWindow.IsTopMost == value)
                return;

            this.innerWindow.IsTopMost = value;
            this.windowHost?.MarkPresetDirty();
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    public bool IsPinned
    {
        get => this.innerWindow.IsPinned;
        set
        {
            if (this.innerWindow.IsPinned == value)
                return;

            this.innerWindow.IsPinned = value;
            this.windowHost?.MarkPresetDirty();
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    public bool IsClickthrough
    {
        get => this.innerWindow.IsClickthrough;
        set
        {
            if (this.innerWindow.IsClickthrough == value)
                return;

            this.innerWindow.IsClickthrough = value;
            this.windowHost?.MarkPresetDirty();
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    public float Opacity
    {
        get => this.windowHost?.InternalAlpha ?? 1.0f;
        set
        {
            var clamped = Math.Clamp(value, 0.2f, 1.0f);
            float? target = clamped >= 0.999f ?
                                null :
                                clamped;

            if (this.windowHost is null || NullableFloatEquals(this.windowHost.InternalAlpha, target))
            {
                return;
            }

            this.windowHost.InternalAlpha = target;
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    public bool RespectCloseHotkey
    {
        get => this.innerWindow.RespectCloseHotkey;
        set => this.innerWindow.RespectCloseHotkey = value;
    }

    public bool AllowPinning
    {
        get => this.innerWindow.AllowPinning;
        set => this.innerWindow.AllowPinning = value;
    }

    public bool AllowClickthrough
    {
        get => this.innerWindow.AllowClickthrough;
        set => this.innerWindow.AllowClickthrough = value;
    }

    public bool AllowResize
    {
        get => this.allowResize;
        set
        {
            if (this.allowResize == value)
                return;

            this.allowResize = value;
            this.innerWindow.ApplyResizable(value);
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    public bool? ShowResizeGrip
    {
        get => this.showResizeGrip;
        set
        {
            if (this.showResizeGrip == value)
                return;

            this.showResizeGrip = value;
            this.NotifyWindowStateChanged();
        }
    }

    public bool ShowTitleBar
    {
        get => this.showTitleBar;
        set
        {
            if (this.showTitleBar == value)
                return;

            this.showTitleBar = value;
            this.innerWindow.ApplyTitleBarVisible(value);
            this.NotifyWindowStateChanged();
        }
    }

    public bool ShowBorder
    {
        get => this.showBorder;
        set
        {
            if (this.showBorder == value)
                return;

            this.showBorder = value;
            this.NotifyWindowStateChanged();
        }
    }

    public bool DisableFadeInFadeOut
    {
        get => this.innerWindow.DisableFadeInFadeOut;
        set => this.innerWindow.DisableFadeInFadeOut = value;
    }

    public bool AllowBackgroundBlur
    {
        get => this.innerWindow.AllowBackgroundBlur;
        set => this.innerWindow.AllowBackgroundBlur = value;
    }

    public float? BackgroundBlurFactor
    {
        get => this.windowHost?.InternalBlurFactorOverride;
        set
        {
            float? clamped = value.HasValue ?
                                 Math.Clamp(value.Value, 0.0f, 1.0f) :
                                 null;

            if (this.windowHost is null || NullableFloatEquals(this.windowHost.InternalBlurFactorOverride, clamped))
            {
                return;
            }

            this.windowHost.InternalBlurFactorOverride = clamped;
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    public bool TransparentBackground
    {
        get => this.transparentBackground;
        set
        {
            this.transparentBackground = value;
            this.innerWindow.ApplyTransparentBackground(value);
        }
    }

    public bool IsAudioMuted
    {
        get => this.audioMuted;
        set
        {
            if (this.disposed || this.audioMuted == value)
                return;

            this.audioMuted = value;
            this.Surface.SetAudioMuted(value);
            this.NotifyWindowStateChanged();
        }
    }

    public bool? HideOnUserUiHide { get; set; }

    public bool? HideInCutscenes { get; set; }

    public bool? HideInGpose { get; set; }

    public bool FollowGlobalTheme
    {
        get => this.followGlobalTheme;
        set
        {
            if (this.followGlobalTheme == value)
                return;

            this.followGlobalTheme = value;
            this.bridge.ApplyThemeSnapshot(value ? this.GlobalThemeProvider?.Invoke() : null);
        }
    }

    internal Func<object?>? GlobalThemeProvider { get; set; }

    public WindowSizeConstraints? SizeConstraints
    {
        get => this.innerWindow.SizeConstraints;
        set => this.innerWindow.SizeConstraints = value;
    }

    public Vector2? Position
    {
        get => this.innerWindow.CurrentPosition;
        set => this.innerWindow.SetOneShotPosition(value);
    }

    public Vector2? Size
    {
        get => this.innerWindow.CurrentSize;
        set => this.innerWindow.SetOneShotSize(value);
    }

    public bool IsReady => !this.disposed && this.Surface.IsReady;

    public bool IsVisible =>
        !this.disposed && this.innerWindow.IsOpen && !this.innerWindow.IsHidden && this.innerWindow.AllowDrawForUiState;

    public bool IsFocused => this.IsVisible && this.innerWindow.IsFocused;

    public event Action? Ready
    {
        add => this.Surface.Ready += value;
        remove => this.Surface.Ready -= value;
    }

    public event Action? Opened;

    public event Action? Closed;

    public event Action<bool>? VisibilityChanged;

    public event Action<bool>? FocusChanged;

    public event Action? WindowStateChanged;

    Vector2 IExternalIMETarget.IMEAnchorScreenPos =>
        this.innerWindow.GetIMEAnchorScreenPos(this.Surface.IMECaretLocalPos);

    void IExternalIMETarget.OnIMEComposition(string text) => this.Surface.ForwardIMEComposition(text);

    void IExternalIMETarget.OnIMECommit(string text) => this.Surface.ForwardIMECommit(text);

    void IExternalIMETarget.OnIMECancel() => this.Surface.ForwardIMECancel();

    public void Toggle()
    {
        if (this.disposed)
            return;

        this.IsOpen = !this.IsOpen;
        if (this.IsOpen)
            this.BringToFront();
    }

    public void ReclaimSurface()
    {
        bool reclaimed;
        lock (this.lifecycleLock)
        {
            if (this.disposed || this.IsOpen || this.Surface.IsDormant)
                return;

            reclaimed = this.ReclaimSurfaceInternalLocked();
        }

        if (reclaimed)
            this.NotifyWindowStateChanged();
    }

    internal bool TryReclaimIfExpired(long nowMs, long graceMs)
    {
        bool reclaimed;
        lock (this.lifecycleLock)
        {
            if (this.disposed)
                return false;

            if (!WebViewGCPolicy.ShouldReclaimSurface(
                    this.IsOpen,
                    this.Surface.IsDormant,
                    Interlocked.Read(ref this.closedSinceMs),
                    nowMs,
                    graceMs))
            {
                return false;
            }

            reclaimed = this.ReclaimSurfaceInternalLocked();
        }

        if (reclaimed)
            this.NotifyWindowStateChanged();

        return reclaimed;
    }

    private bool ReclaimSurfaceInternalLocked()
    {
        if (!this.Surface.Hibernate())
            return false;

        this.devToolsOpen = false;
        Interlocked.Exchange(ref this.closedSinceMs, 0);
        return true;
    }

    private void EnsureActiveSurfaceOnOpenLocked()
    {
        if (this.disposed)
            return;

        Interlocked.Exchange(ref this.closedSinceMs, 0);
        this.Surface.EnsureMaterialized();
    }

    private void MarkClosedForGCLocked()
    {
        if (this.disposed || this.Surface.IsDormant)
        {
            Interlocked.Exchange(ref this.closedSinceMs, 0);
            return;
        }

        var stamp = Math.Max(1L, Environment.TickCount64);
        _ = Interlocked.CompareExchange(ref this.closedSinceMs, stamp, 0);
    }

    public void ToggleAudioMute() => this.IsAudioMuted = !this.IsAudioMuted;

    public void BringToFront()
    {
        if (!this.disposed)
            this.innerWindow.RequestFocus = true;
    }

    public void BeginDrag()
    {
        if (this.disposed || this.IsPinned || this.IsClickthrough)
            return;

        this.BringToFront();
        this.innerWindow.StartFramelessDrag();
    }

    public void BeginResize(string edge = "se")
    {
        if (this.disposed || !this.allowResize || this.IsPinned || this.IsClickthrough)
        {
            return;
        }

        this.BringToFront();
        this.innerWindow.StartFramelessResize(edge);
    }

    public void OpenDevTools()
    {
        if (this.disposed)
            return;

        this.devToolsOpen = true;
        this.Surface.OpenDevTools();
        this.NotifyWindowStateChanged();
    }

    public void CloseDevTools()
    {
        if (this.disposed)
            return;

        this.devToolsOpen = false;
        this.Surface.CloseDevTools();
        this.NotifyWindowStateChanged();
    }

    public void SetBlurRegions(IReadOnlyList<WebBlurRegion>? regions)
    {
        if (regions is null || regions.Count == 0)
        {
            Volatile.Write(ref this.blurRegions, null);
            return;
        }

        var copy = new WebBlurRegion[regions.Count];
        for (var i = 0; i < regions.Count; i++)
            copy[i] = regions[i];

        Volatile.Write(ref this.blurRegions, copy);
    }

    public void Navigate(string url)
    {
        this.ClearDomRegions();
        this.Surface.Navigate(url);
    }

    public void NavigateToString(string htmlContent)
    {
        this.ClearDomRegions();
        this.Surface.NavigateToString(htmlContent);
    }

    public void MapVirtualHost(string hostName, string folderPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostName);
        ArgumentException.ThrowIfNullOrWhiteSpace(folderPath);
        ObjectDisposedException.ThrowIf(this.disposed, this);

        this.virtualHostRegistry?.Register(this.ownerId, hostName, folderPath);
        this.Surface.MapVirtualHost(hostName, folderPath);
    }

    public void RegisterResourceHandler
    (
        string                                                                       prefix,
        Func<WebResourceRequest, CancellationToken, ValueTask<WebResourceResponse?>> handler
    )
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        this.Surface.RegisterResourceHandler(prefix, handler);
    }

    public bool UnregisterResourceHandler(string prefix)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        return this.Surface.UnregisterResourceHandler(prefix);
    }

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.ClearWebFocusAndIME();
        this.Opened             = null;
        this.Closed             = null;
        this.VisibilityChanged  = null;
        this.FocusChanged       = null;
        this.WindowStateChanged = null;
        this.bridge.Dispose();
        this.virtualHostRegistry?.ReleaseOwner(this.ownerId);
        this.windowHost?.ClickthroughBypassActive = false;

        this.innerWindow.IsOpen = false;
        lock (this.windowSystemLock)
            this.windowSystem.RemoveWindow(this.innerWindow);

        this.Surface.Dispose();
        this.onDisposed?.Invoke(this);
    }

    internal void ClearWebFocusAndIME()
    {
        this.innerWindow.ResetFocus();
        this.onFocusCleared?.Invoke(this);
        this.SyncLifecycleState();
    }

    internal void ApplyUiVisibility(bool visible)
    {
        this.innerWindow.AllowDrawForUiState = visible;
        this.SyncVisibility();
    }

    private void SyncVisibility()
    {
        var visible = this.IsVisible;
        this.Surface.SetCaptureActive(visible);

        if (!visible && this.innerWindow.HasWebFocus)
            this.ClearWebFocusAndIME();
        else
            this.SyncLifecycleState();
    }

    internal void SyncLifecycleState(bool forceNotifyWindowState = false)
    {
        bool                  isOpen;
        bool                  isVisible;
        bool                  isFocused;
        WebViewLifecycleDelta delta;

        lock (this.lifecycleLock)
        {
            if (this.disposed)
                return;

            isOpen    = this.IsOpen;
            isVisible = this.IsVisible;
            isFocused = this.IsFocused;
            delta     = this.lifecycleTracker.Update(isOpen, isVisible, isFocused);
            if (!delta.HasAnyChange && !forceNotifyWindowState)
                return;

            if (delta.OpenChanged)
            {
                if (isOpen)
                    this.EnsureActiveSurfaceOnOpenLocked();
                else
                    this.MarkClosedForGCLocked();
            }

            if (delta.OpenChanged || delta.VisibleChanged)
                this.Surface.SetCaptureActive(isVisible);

            this.innerWindow.SyncObservedState();
        }

        this.NotifyWindowStateChanged();

        if (delta.OpenChanged)
            InvokeHandlers
            (
                isOpen ?
                    this.Opened :
                    this.Closed,
                isOpen ?
                    nameof(this.Opened) :
                    nameof(this.Closed)
            );

        if (delta.VisibleChanged)
            InvokeHandlers(this.VisibilityChanged, isVisible, nameof(this.VisibilityChanged));

        if (delta.FocusChanged)
            InvokeHandlers(this.FocusChanged, isFocused, nameof(this.FocusChanged));
    }

    internal void ApplyThemeSnapshot(object? themePayload) =>
        this.bridge.ApplyThemeSnapshot(this.followGlobalTheme ? themePayload : null);

    private void NotifyWindowStateChanged()
    {
        if (!this.disposed)
            this.bridge.PushWindowState(this.BuildWindowStatePayload());

        InvokeHandlers(this.WindowStateChanged, nameof(this.WindowStateChanged));
    }

    private static void InvokeHandlers(Action? multicast, string eventName)
    {
        if (multicast is null)
            return;

        foreach (var entry in multicast.GetInvocationList())
        {
            try
            {
                ((Action)entry).Invoke();
            }
            catch (Exception ex)
            {
                Log.Error(ex, "[WebViewInGameWindow] Lifecycle handler {EventName} threw", eventName);
            }
        }
    }

    private static void InvokeHandlers(Action<bool>? multicast, bool value, string eventName)
    {
        if (multicast is null)
            return;

        foreach (var entry in multicast.GetInvocationList())
        {
            try
            {
                ((Action<bool>)entry).Invoke(value);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "[WebViewInGameWindow] Lifecycle handler {EventName} threw", eventName);
            }
        }
    }

    private object BuildWindowStatePayload() => new
    {
        isOpen               = this.IsOpen,
        isHidden             = this.IsHidden,
        isDormant            = this.IsDormant,
        isVisible            = this.IsVisible,
        isTopMost            = this.IsTopMost,
        isPinned             = this.IsPinned,
        isClickthrough       = this.IsClickthrough,
        opacity              = this.Opacity,
        backgroundBlurFactor = this.BackgroundBlurFactor,
        showTitleBar         = this.ShowTitleBar,
        showBorder           = this.ShowBorder,
        allowResize          = this.AllowResize,
        isFocused            = this.IsFocused,
        isExternalViewport   = this.innerWindow.IsExternalViewport,
        isDevToolsOpen       = this.devToolsOpen,
        isAudioMuted         = this.audioMuted,
        width                = this.Size?.X                        ?? 0f,
        height               = this.Size?.Y                        ?? 0f,
        minWidth             = this.SizeConstraints?.MinimumSize.X ?? 0f,
        minHeight            = this.SizeConstraints?.MinimumSize.Y ?? 0f,
        maxWidth = this.SizeConstraints?.MaximumSize.X is < 100_000f and var mx ?
                       mx :
                       0f,
        maxHeight = this.SizeConstraints?.MaximumSize.Y is < 100_000f and var my ?
                        my :
                        0f
    };

    private static bool NullableFloatEquals(float? a, float? b) =>
        (!a.HasValue && !b.HasValue) || (a.HasValue && b.HasValue && MathF.Abs(a.Value - b.Value) < 0.001f);
}
