using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Interface.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Internal bridge allowing <see cref="WindowHost"/> to open WebView DevTools from the titlebar menu.
/// </summary>
internal interface IDevToolsHostWindow
{
    void OpenDevToolsFromHost();
}

/// <summary>
/// WebView window backed by an <see cref="IInternalInGameSurface"/> inside ImGui <see cref="WindowSystem"/>.
/// </summary>
internal sealed partial class WebViewInGameWindow : IWebWindow, IExternalImeTarget
{
    private static readonly ModuleLog Log = ModuleLog.Create<WebViewInGameWindow>();

    private readonly IInternalInGameSurface surface;
    private readonly InnerImGuiWebWindow innerWindow;
    private readonly WindowSystem windowSystem;
    private readonly Lock windowSystemLock;
    private readonly WindowHost? windowHost;
    private readonly Action<IDisposable>? onDisposed;
    private readonly Action<WebViewInGameWindow>? onFocusCleared;
    private readonly Func<IUiBuilder?>? uiBuilderProvider;
    private readonly WebViewStreamStore? streamStore;
    private readonly WebViewVirtualHostRegistry? virtualHostRegistry;
    private readonly Action<string>? releaseCefStream;
    private readonly string streamOwnerPrefix;
    private readonly ConcurrentDictionary<string, JsonElement> stateChannels = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, StreamDescriptor> streamChannels = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Func<JsonElement, Task<object?>>> commandHandlers =
        new(StringComparer.Ordinal);
    private readonly Lock messageEventLock = new();
    private readonly Lock eventLock = new();
    private readonly Lock hoverLock = new();
    private readonly Dictionary<string, List<Action<JsonElement>>> eventListeners = new(StringComparer.Ordinal);

    private Action<string>? externalMessageReceived;
    private readonly uint backgroundColorRgba;
    private uint domBackgroundColorRgba;
    private int hasDomBackgroundColor;
    private object? latestThemePayload;
    private WebAddonAnchor? addonAnchor;
    private HoverTooltipState? activeTooltip;
    private HoverTooltipState? renderedTooltip;
    private float tooltipAnim;
    private Vector2 tooltipAnchorPos;
    private Vector2 tooltipLastSize;
    private bool showTitleBar = true;
    private bool showBorder = true;
    private bool allowResize = true;
    private bool? showResizeGrip;
    private bool transparentBackground;
    private WebBlurRegion[]? blurRegions;
    private WebBackdropRegion[]? domBackdropRegions;
    private WebHitRect[]? interactiveRegions;
    private WebHitRect[]? passthroughRegions;
    private bool? hideOnUserUiHide;
    private bool? hideInCutscenes;
    private bool? hideInGpose;
    private bool devToolsOpen;
    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewInGameWindow"/> class.
    /// </summary>
    /// <param name="surface">Backing CEF in-game surface.</param>
    /// <param name="windowSystem">Dalamud WebView <see cref="WindowSystem"/>.</param>
    /// <param name="options">Window options and initial bounds.</param>
    /// <param name="onDisposed">Optional callback invoked after disposal to untrack the resource.</param>
    /// <param name="uiBuilderProvider">Optional provider for the owning plugin's UiBuilder visibility rules.</param>
    /// <param name="streamStore">Optional shared-memory binary stream store.</param>
    /// <param name="releaseCefStream">Optional callback releasing CEF stream slots when window closes.</param>
    /// <param name="initialTheme">Optional initial Dalamud theme token payload.</param>
    /// <param name="virtualHostRegistry">Optional registry enforcing shared virtual host ownership.</param>
    public WebViewInGameWindow(
        IInternalInGameSurface surface,
        WindowSystem windowSystem,
        Lock windowSystemLock,
        WebWindowOptions options,
        Action<IDisposable>? onDisposed = null,
        Action<WebViewInGameWindow>? onFocusCleared = null,
        Func<IUiBuilder?>? uiBuilderProvider = null,
        WebViewStreamStore? streamStore = null,
        Action<string>? releaseCefStream = null,
        object? initialTheme = null,
        WebViewVirtualHostRegistry? virtualHostRegistry = null)
    {
        this.windowSystem = windowSystem;
        this.windowSystemLock = windowSystemLock;
        this.surface = surface;
        this.onDisposed = onDisposed;
        this.onFocusCleared = onFocusCleared;
        this.uiBuilderProvider = uiBuilderProvider;
        this.streamStore = streamStore;
        this.virtualHostRegistry = virtualHostRegistry;
        this.releaseCefStream = releaseCefStream;
        this.latestThemePayload = initialTheme;
        this.streamOwnerPrefix = $"w{Guid.NewGuid():N}"[..10];
        this.showTitleBar = options.ShowTitleBar;
        this.showBorder = options.ShowBorder;
        this.allowResize = options.AllowResize;
        this.showResizeGrip = options.ShowResizeGrip;
        this.transparentBackground = options.TransparentBackground;
        this.backgroundColorRgba = options.BackgroundColorRgba;
        this.hideOnUserUiHide = options.HideOnUserUiHide;
        this.hideInCutscenes = options.HideInCutscenes;
        this.hideInGpose = options.HideInGpose;

        if (!string.IsNullOrWhiteSpace(options.VirtualHostName)
            && !string.IsNullOrWhiteSpace(options.VirtualHostFolderPath))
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
        this.surface.MessageReceived += this.HandleSurfaceMessage;
    }

    /// <summary>Gets the backing off-screen surface.</summary>
    public IInternalInGameSurface Surface => this.surface;

    /// <summary>Gets a value indicating whether this window's web canvas currently holds focus.</summary>
    public bool HasWebFocus =>
        !this.disposed
        && this.innerWindow.IsOpen
        && this.innerWindow.AllowDrawForUiState
        && this.innerWindow.HasWebFocus
        && this.innerWindow.IsAnchorCurrentlyVisible;

    /// <summary>Gets a value indicating whether an editable DOM input currently holds focus.</summary>
    public bool WantsTextInput => this.HasWebFocus && this.surface.WantsTextInput;

    internal IUiBuilder? OwnerUiBuilder => this.uiBuilderProvider?.Invoke();

    /// <inheritdoc/>
    public string WindowName
    {
        get => this.innerWindow.WindowName;
        set => this.innerWindow.WindowName = value;
    }

    /// <inheritdoc/>
    public bool IsOpen
    {
        get => this.innerWindow.IsOpen;
        set
        {
            if (this.innerWindow.IsOpen == value)
                return;

            this.innerWindow.IsOpen = value;
            this.surface.SetCaptureActive(value && this.innerWindow.AllowDrawForUiState);
            if (!value)
                this.ClearWebFocusAndIme();
        }
    }

    /// <inheritdoc/>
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

    /// <inheritdoc/>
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

    /// <inheritdoc/>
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

    /// <inheritdoc/>
    public float Opacity
    {
        get => this.windowHost?.InternalAlpha ?? 1.0f;
        set
        {
            var clamped = Math.Clamp(value, 0.2f, 1.0f);
            float? target = clamped >= 0.999f ? null : clamped;
            if (this.windowHost is null || NullableFloatEquals(this.windowHost.InternalAlpha, target))
                return;

            this.windowHost.InternalAlpha = target;
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    /// <inheritdoc/>
    public bool RespectCloseHotkey
    {
        get => this.innerWindow.RespectCloseHotkey;
        set => this.innerWindow.RespectCloseHotkey = value;
    }

    /// <inheritdoc/>
    public bool AllowPinning
    {
        get => this.innerWindow.AllowPinning;
        set => this.innerWindow.AllowPinning = value;
    }

    /// <inheritdoc/>
    public bool AllowClickthrough
    {
        get => this.innerWindow.AllowClickthrough;
        set => this.innerWindow.AllowClickthrough = value;
    }

    /// <inheritdoc/>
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

    /// <inheritdoc/>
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

    /// <inheritdoc/>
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

    /// <inheritdoc/>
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

    /// <inheritdoc/>
    public bool DisableFadeInFadeOut
    {
        get => this.innerWindow.DisableFadeInFadeOut;
        set => this.innerWindow.DisableFadeInFadeOut = value;
    }

    /// <inheritdoc/>
    public bool AllowBackgroundBlur
    {
        get => this.innerWindow.AllowBackgroundBlur;
        set => this.innerWindow.AllowBackgroundBlur = value;
    }

    /// <inheritdoc/>
    public float? BackgroundBlurFactor
    {
        get => this.windowHost?.InternalBlurFactorOverride;
        set
        {
            float? clamped = value.HasValue ? Math.Clamp(value.Value, 0.0f, 1.0f) : null;
            if (this.windowHost is null || NullableFloatEquals(this.windowHost.InternalBlurFactorOverride, clamped))
                return;

            this.windowHost.InternalBlurFactorOverride = clamped;
            this.innerWindow.SyncObservedState();
            this.NotifyWindowStateChanged();
        }
    }

    /// <inheritdoc/>
    public bool TransparentBackground
    {
        get => this.transparentBackground;
        set
        {
            this.transparentBackground = value;
            this.innerWindow.ApplyTransparentBackground(value);
        }
    }

    /// <inheritdoc/>
    public bool? HideOnUserUiHide
    {
        get => this.hideOnUserUiHide;
        set => this.hideOnUserUiHide = value;
    }

    /// <inheritdoc/>
    public bool? HideInCutscenes
    {
        get => this.hideInCutscenes;
        set => this.hideInCutscenes = value;
    }

    /// <inheritdoc/>
    public bool? HideInGpose
    {
        get => this.hideInGpose;
        set => this.hideInGpose = value;
    }

    /// <inheritdoc/>
    public WindowSizeConstraints? SizeConstraints
    {
        get => this.innerWindow.SizeConstraints;
        set => this.innerWindow.SizeConstraints = value;
    }

    /// <inheritdoc/>
    public Vector2? Position
    {
        get => this.innerWindow.CurrentPosition;
        set => this.innerWindow.SetOneShotPosition(value);
    }

    /// <inheritdoc/>
    public Vector2? Size
    {
        get => this.innerWindow.CurrentSize;
        set => this.innerWindow.SetOneShotSize(value);
    }

    /// <inheritdoc/>
    public WebAddonAnchor? AddonAnchor => Volatile.Read(ref this.addonAnchor);

    /// <inheritdoc/>
    public WebViewRenderMode ActiveMode => this.surface.ActiveMode;

    /// <inheritdoc/>
    public bool IsReady => !this.disposed && this.surface.IsReady;

    /// <inheritdoc/>
    public event Action<string>? MessageReceived
    {
        add
        {
            lock (this.messageEventLock)
                this.externalMessageReceived += value;
        }
        remove
        {
            lock (this.messageEventLock)
                this.externalMessageReceived -= value;
        }
    }

    /// <inheritdoc/>
    public event Action? Ready
    {
        add => this.surface.Ready += value;
        remove => this.surface.Ready -= value;
    }

    /// <inheritdoc/>
    public event Action? WindowStateChanged;

    /// <inheritdoc/>
    Vector2 IExternalImeTarget.ImeAnchorScreenPos =>
        this.innerWindow.GetImeAnchorScreenPos(this.surface.ImeCaretLocalPos);

    /// <inheritdoc/>
    void IExternalImeTarget.OnImeComposition(string text) => this.surface.ForwardImeComposition(text);

    /// <inheritdoc/>
    void IExternalImeTarget.OnImeCommit(string text) => this.surface.ForwardImeCommit(text);

    /// <inheritdoc/>
    void IExternalImeTarget.OnImeCancel() => this.surface.ForwardImeCancel();

    internal void ClearWebFocusAndIme()
    {
        this.innerWindow.ResetFocus();
        this.surface.ClearInputFocus();
        this.onFocusCleared?.Invoke(this);
    }

    internal void ApplyUiVisibility(bool visible)
    {
        this.innerWindow.AllowDrawForUiState = visible;
        var shouldCapture = visible && this.innerWindow.IsOpen;
        this.surface.SetCaptureActive(shouldCapture);
        if (!visible)
            this.ClearWebFocusAndIme();
    }

    /// <inheritdoc/>
    public void Toggle()
    {
        this.innerWindow.Toggle();
        this.surface.SetCaptureActive(this.innerWindow.IsOpen);
        if (this.innerWindow.IsOpen)
            this.BringToFront();
    }

    /// <inheritdoc/>
    public void BringToFront()
    {
        if (!this.disposed)
            this.innerWindow.RequestFocus = true;
    }

    /// <inheritdoc/>
    public void BeginDrag()
    {
        if (this.disposed || this.IsPinned || this.IsClickthrough)
            return;

        this.BringToFront();
        this.innerWindow.StartFramelessDrag();
    }

    /// <inheritdoc/>
    public void BeginResize(string edge = "se")
    {
        if (this.disposed || !this.allowResize || this.IsPinned || this.IsClickthrough)
            return;

        this.BringToFront();
        this.innerWindow.StartFramelessResize(edge);
    }

    /// <inheritdoc/>
    public void AnchorToAddon(WebAddonAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        ArgumentException.ThrowIfNullOrWhiteSpace(anchor.AddonName);
        if (this.disposed)
            return;

        Volatile.Write(ref this.addonAnchor, anchor);
        this.innerWindow.ApplyAnchoredMode(true);
        this.innerWindow.SyncObservedState();
        this.NotifyWindowStateChanged();
    }

    /// <inheritdoc/>
    public void AnchorToAddon(
        string addonName,
        Vector2 offset = default,
        WebAddonAnchorPoint anchor = WebAddonAnchorPoint.TopLeft,
        int index = 1,
        bool hideWhenAddonHidden = true) =>
        this.AnchorToAddon(new WebAddonAnchor(addonName, offset, anchor, Math.Max(1, index), hideWhenAddonHidden));

    /// <inheritdoc/>
    public void ClearAddonAnchor()
    {
        if (Volatile.Read(ref this.addonAnchor) is null)
            return;

        Volatile.Write(ref this.addonAnchor, null);
        this.innerWindow.ApplyAnchoredMode(false);
        this.innerWindow.SetOneShotPosition(null);
        this.innerWindow.SyncObservedState();
        this.NotifyWindowStateChanged();
    }

    /// <inheritdoc/>
    public void OpenDevTools()
    {
        if (this.disposed)
            return;

        this.devToolsOpen = true;
        this.surface.OpenDevTools();
        this.NotifyWindowStateChanged();
    }

    /// <inheritdoc/>
    public void CloseDevTools()
    {
        if (this.disposed)
            return;

        this.devToolsOpen = false;
        this.surface.CloseDevTools();
        this.NotifyWindowStateChanged();
    }

    /// <inheritdoc/>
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

    private void NotifyWindowStateChanged()
    {
        if (!this.disposed)
        {
            this.surface.PostMessage(JsonSerializer.Serialize(new
            {
                __dalamud = "windowState",
                window = this.BuildWindowStatePayload(),
            }));
        }

        this.WindowStateChanged?.Invoke();
    }

    private object BuildWindowStatePayload() => new
    {
        isOpen = this.IsOpen,
        isTopMost = this.IsTopMost,
        isPinned = this.IsPinned,
        isClickthrough = this.IsClickthrough,
        opacity = this.Opacity,
        backgroundBlurFactor = this.BackgroundBlurFactor,
        showTitleBar = this.ShowTitleBar,
        showBorder = this.ShowBorder,
        allowResize = this.AllowResize,
        isFocused = this.innerWindow.IsFocused,
        isExternalViewport = this.innerWindow.IsExternalViewport,
        isDevToolsOpen = this.devToolsOpen,
        addonAnchor = this.AddonAnchor is { } a ? a.AddonName : null,
        width = this.Size?.X ?? 0f,
        height = this.Size?.Y ?? 0f,
        minWidth = this.SizeConstraints?.MinimumSize.X ?? 0f,
        minHeight = this.SizeConstraints?.MinimumSize.Y ?? 0f,
        maxWidth = this.SizeConstraints?.MaximumSize.X is { } mx && mx < 100_000f ? mx : 0f,
        maxHeight = this.SizeConstraints?.MaximumSize.Y is { } my && my < 100_000f ? my : 0f,
    };

    private static bool NullableFloatEquals(float? a, float? b) =>
        (!a.HasValue && !b.HasValue)
        || (a.HasValue && b.HasValue && MathF.Abs(a.Value - b.Value) < 0.001f);

    /// <inheritdoc/>
    public void Navigate(string url)
    {
        this.ClearDomRegions();
        this.surface.Navigate(url);
    }

    /// <inheritdoc/>
    public void NavigateToString(string htmlContent)
    {
        this.ClearDomRegions();
        this.surface.NavigateToString(htmlContent);
    }

    /// <inheritdoc/>
    public void MapVirtualHost(string hostName, string folderPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostName);
        ArgumentException.ThrowIfNullOrWhiteSpace(folderPath);
        ObjectDisposedException.ThrowIf(this.disposed, this);

        this.virtualHostRegistry?.Register(this.streamOwnerPrefix, hostName, folderPath);
        this.surface.MapVirtualHost(hostName, folderPath);
    }

    /// <inheritdoc/>
    public void PostMessage(string json) => this.surface.PostMessage(json);

    /// <inheritdoc/>
    public void Emit(string eventName, object? payload = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventName);
        if (this.disposed)
            return;

        this.surface.PostMessage(JsonSerializer.Serialize(new
        {
            __dalamud = "event",
            name = eventName,
            payload,
        }));
    }

    /// <inheritdoc/>
    public IDisposable Listen(string eventName, Action<JsonElement> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventName);
        ArgumentNullException.ThrowIfNull(handler);
        lock (this.eventLock)
        {
            if (!this.eventListeners.TryGetValue(eventName, out var list))
            {
                list = [];
                this.eventListeners[eventName] = list;
            }

            list.Add(handler);
        }

        return new EventSubscription(this, eventName, handler);
    }

    /// <inheritdoc/>
    public void SetState(string channel, object? value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        if (this.disposed)
            return;

        if (value is null)
        {
            _ = this.stateChannels.TryRemove(channel, out _);
            this.surface.PostMessage(JsonSerializer.Serialize(new
            {
                __dalamud = "state",
                channel,
                value = (object?)null,
            }));
            return;
        }

        var element = JsonSerializer.SerializeToElement(value);
        this.stateChannels[channel] = element;
        this.surface.PostMessage(JsonSerializer.Serialize(new
        {
            __dalamud = "state",
            channel,
            value = element,
        }));
    }

    /// <inheritdoc/>
    public void PublishStream(string channel, ReadOnlySpan<byte> payload)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        if (this.disposed || this.streamStore is null)
            return;

        var logicalKey = $"{this.streamOwnerPrefix}_{HashChannel(channel)}";
        if (!this.streamStore.Publish(logicalKey, payload, out var seq, out var effectiveKey, out var retiredKey))
            return;

        if (!string.IsNullOrEmpty(retiredKey))
            this.releaseCefStream?.Invoke(retiredKey);

        var url = $"https://dalamud.local/stream/{effectiveKey}";
        this.streamChannels[channel] = new StreamDescriptor(url, seq, payload.Length);
        this.surface.PostMessage(JsonSerializer.Serialize(new
        {
            __dalamud = "streamTick",
            channel,
            seq,
            length = payload.Length,
            url,
        }));
    }

    /// <inheritdoc/>
    public void SetState(string channel, ReadOnlySpan<byte> payload, WebStateTransport transport)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        if (this.disposed)
            return;

        if (transport == WebStateTransport.Stream)
        {
            this.PublishStream(channel, payload);
            return;
        }

        using var doc = JsonDocument.Parse(payload.ToArray());
        var element = doc.RootElement.Clone();
        this.stateChannels[channel] = element;
        this.surface.PostMessage(JsonSerializer.Serialize(new
        {
            __dalamud = "state",
            channel,
            value = element,
        }));
    }

    internal void ApplyThemeSnapshot(object themePayload)
    {
        Volatile.Write(ref this.latestThemePayload, themePayload);
        if (this.disposed)
            return;

        this.surface.PostMessage(JsonSerializer.Serialize(new
        {
            __dalamud = "theme",
            theme = themePayload,
        }));
    }

    /// <inheritdoc/>
    public void RegisterCommand(string name, Func<JsonElement, Task<object?>> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(handler);
        this.commandHandlers[name] = handler;
    }

    /// <inheritdoc/>
    public void RegisterCommand(string name, Func<JsonElement, object?> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(handler);
        this.commandHandlers[name] = payload => Task.FromResult(handler(payload));
    }

    /// <inheritdoc/>
    public void UnregisterCommand(string name)
    {
        if (!string.IsNullOrWhiteSpace(name))
            _ = this.commandHandlers.TryRemove(name, out _);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.ClearWebFocusAndIme();
        this.surface.MessageReceived -= this.HandleSurfaceMessage;
        lock (this.messageEventLock)
            this.externalMessageReceived = null;
        this.WindowStateChanged = null;
        this.commandHandlers.Clear();
        this.stateChannels.Clear();
        this.streamChannels.Clear();
        lock (this.eventLock)
            this.eventListeners.Clear();
        lock (this.hoverLock)
            this.activeTooltip = null;
        if (this.streamStore is not null)
        {
            foreach (var effectiveKey in this.streamStore.ReleasePrefix(this.streamOwnerPrefix))
                this.releaseCefStream?.Invoke(effectiveKey);
        }
        this.virtualHostRegistry?.ReleaseOwner(this.streamOwnerPrefix);
        if (this.windowHost is not null)
            this.windowHost.ClickthroughBypassActive = false;

        this.innerWindow.IsOpen = false;
        lock (this.windowSystemLock)
            this.windowSystem.RemoveWindow(this.innerWindow);
        this.surface.Dispose();
        this.onDisposed?.Invoke(this);
    }

}
