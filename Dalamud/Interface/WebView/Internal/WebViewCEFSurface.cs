using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Numerics;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.WebView.Protocol;
using Dalamud.Logging.Internal;
using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;
using static TerraFX.Interop.Windows.Windows;

namespace Dalamud.Interface.WebView.Internal;

internal sealed class WebViewCEFSurface : IDisposable
{
    private const long DOUBLE_CLICK_MAX_DELAY_MS = 450;
    private const int  DOUBLE_CLICK_MAX_DELTA_PX = 6;
    private const int  MIN_DIMENSION             = 64;
    private const int  MAX_DIMENSION             = 4096;

    private static readonly ModuleLog Log = ModuleLog.Create<WebViewCEFSurface>();

    private readonly WebViewCEFClient           client;
    private readonly WebViewSharedTextureWrap   textureWrap = new();
    private readonly string                     surfaceId;
    private readonly uint                       backgroundColorRgba;
    private readonly Action<IDisposable>?       onDisposed;
    private readonly Lock                       stateLock            = new();
    private readonly Lock                       surfaceLifecycleLock = new();
    private readonly Dictionary<string, string> virtualHosts         = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, Func<WebResourceRequest, CancellationToken, ValueTask<WebResourceResponse?>>> resourceHandlers =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Channel<SurfaceEvent> callbackChannel = Channel.CreateUnbounded<SurfaceEvent>
    (
        new UnboundedChannelOptions { SingleReader = true }
    );

    private int             targetWidth;
    private int             targetHeight;
    private int             lastPointerX;
    private int             lastPointerY;
    private int             heldButtonsMask;
    private long            lastClickTickMs;
    private int             lastClickX;
    private int             lastClickY;
    private int             lastClickButton = -1;
    private int             currentClickCount;
    private int             captureRequested = 1;
    private int             audioMuted;
    private int             readyFiredOnce;
    private string?         lastNavigateUrl;
    private string?         lastNavigateHtml;
    private bool            ready;
    private int             detached;
    private int             materialized;
    private double          lastCopyMs;
    private double          avgCopyMs;
    private long            capturedFrames;
    private int             wantsTextInput;
    private int             hasIMECaret;
    private float           imeCaretX;
    private float           imeCaretY;
    private Action<string>? messageReceived;
    private Action?         readyEvent;

    public WebViewCEFSurface
    (
        WebViewCEFClient     client,
        int                  width,
        int                  height,
        uint                 backgroundColorRgba = 0x00000000,
        Action<IDisposable>? onDisposed          = null,
        bool                 startMaterialized   = false
    )
    {
        this.client              = client;
        this.surfaceId           = Guid.NewGuid().ToString("N");
        this.backgroundColorRgba = backgroundColorRgba;
        this.onDisposed          = onDisposed;
        this.targetWidth         = Math.Clamp(width,  MIN_DIMENSION, MAX_DIMENSION);
        this.targetHeight        = Math.Clamp(height, MIN_DIMENSION, MAX_DIMENSION);
        _                        = Task.Run(this.PumpCallbacksAsync);

        if (startMaterialized)
            this.EnsureMaterialized();
    }

    public IDalamudTextureWrap? Texture => this.textureWrap;

    public string SurfaceId => this.surfaceId;

    public bool IsDormant => Volatile.Read(ref this.materialized) == 0;

    public Vector2 Size
    {
        get
        {
            lock (this.stateLock)
                return new Vector2(this.targetWidth, this.targetHeight);
        }
    }

    public bool IsReady
    {
        get
        {
            lock (this.stateLock)
                return this.ready && Volatile.Read(ref this.detached) == 0;
        }
    }

    public Vector2 RenderedContentSize => this.textureWrap.ValidContentSize;

    public Vector2 TextureUvMax => this.textureWrap.ValidUvMax;

    public int CurrentCaptureIntervalMs => Volatile.Read(ref this.captureRequested) == 1 ?
                                               Math.Max(4, (int)MathF.Round(1000f / Math.Clamp(this.client.TargetFrameRate, 15, 240))) :
                                               0;

    public double LastCaptureMs => Volatile.Read(ref this.lastCopyMs);

    public double AvgCaptureMs => Volatile.Read(ref this.avgCopyMs);

    public double LastUploadMs => this.textureWrap.LastBindMs;

    public long CapturedFrames => Interlocked.Read(ref this.capturedFrames);

    public long UploadedFrames => this.textureWrap.TotalPresents;

    public bool WantsTextInput => Volatile.Read(ref this.wantsTextInput) == 1;

    public Vector2? IMECaretLocalPos => Volatile.Read(ref this.hasIMECaret) == 1 ?
                                            new Vector2(Volatile.Read(ref this.imeCaretX), Volatile.Read(ref this.imeCaretY)) :
                                            null;

    public bool IsAccelerated { get; private set; }

    public event Action<string>? MessageReceived
    {
        add
        {
            if (Volatile.Read(ref this.detached) != 0)
                return;

            lock (this.stateLock)
                this.messageReceived += value;
        }
        remove
        {
            lock (this.stateLock)
                this.messageReceived -= value;
        }
    }

    public event Action? Ready
    {
        add
        {
            if (Volatile.Read(ref this.detached) != 0)
                return;

            bool invokeNow;

            lock (this.stateLock)
            {
                this.readyEvent += value;
                invokeNow       =  this.ready;
            }

            if (invokeNow)
            {
                try
                {
                    value?.Invoke();
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "[WebViewCEFSurface] Ready callback threw surface={SurfaceId}", this.surfaceId);
                }
            }
        }
        remove
        {
            lock (this.stateLock)
                this.readyEvent -= value;
        }
    }

    public bool TryGetFrameSnapshot(out ImTextureID handle, out Vector2 contentSize, out Vector2 uvMax) =>
        this.textureWrap.TryGetFrameSnapshot(out handle, out contentSize, out uvMax);

    public void SetAudioMuted(bool muted)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var requested = muted ?
                            1 :
                            0;
        if (Interlocked.Exchange(ref this.audioMuted, requested) == requested)
            return;

        if (Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.SetAudioMutedCommand(this.surfaceId, muted));
    }

    public void SetCaptureActive(bool active)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var requested = active ?
                            1 :
                            0;
        if (Interlocked.Exchange(ref this.captureRequested, requested) == requested)
            return;

        if (Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.SetActiveCommand(this.surfaceId, active));
    }

    public unsafe void UploadGpuTextureIfDirty(ID3D11Device* device) =>
        this.textureWrap.UploadIfDirty(device);

    public void Navigate(string url)
    {
        if (Volatile.Read(ref this.detached) != 0 || string.IsNullOrWhiteSpace(url))
            return;

        lock (this.stateLock)
        {
            this.lastNavigateUrl  = url;
            this.lastNavigateHtml = null;
        }

        this.ClearInputFocus();
        if (Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.NavigateCommand(this.surfaceId, url));
    }

    public void NavigateToString(string htmlContent)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var html = htmlContent ?? string.Empty;

        lock (this.stateLock)
        {
            this.lastNavigateHtml = html;
            this.lastNavigateUrl  = null;
        }

        this.ClearInputFocus();
        if (Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.NavigateHtmlCommand(this.surfaceId, html));
    }

    public void MapVirtualHost(string hostName, string folderPath)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        if (!string.IsNullOrWhiteSpace(hostName) && !string.IsNullOrWhiteSpace(folderPath))
        {
            lock (this.stateLock)
                this.virtualHosts[hostName] = folderPath;
        }

        if (Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.RegisterVirtualHostCommand(this.surfaceId, hostName, folderPath));
    }

    public void RegisterResourceHandler
    (
        string                                                                       prefix,
        Func<WebResourceRequest, CancellationToken, ValueTask<WebResourceResponse?>> handler
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        ArgumentNullException.ThrowIfNull(handler);
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var normalized = NormalizeResourcePrefix(prefix);
        this.resourceHandlers[normalized] = handler;
    }

    public bool UnregisterResourceHandler(string prefix) =>
        !string.IsNullOrWhiteSpace(prefix) && this.resourceHandlers.TryRemove(NormalizeResourcePrefix(prefix), out _);

    public void Resize(int width, int height)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var clampedW = Math.Clamp(width,  MIN_DIMENSION, MAX_DIMENSION);
        var clampedH = Math.Clamp(height, MIN_DIMENSION, MAX_DIMENSION);

        lock (this.stateLock)
        {
            if (this.targetWidth == clampedW && this.targetHeight == clampedH)
                return;

            this.targetWidth  = clampedW;
            this.targetHeight = clampedH;
        }

        if (Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.ResizeCommand(this.surfaceId, clampedW, clampedH));
    }

    public void PostMessage(string json)
    {
        if (Volatile.Read(ref this.detached) != 0 ||
            Volatile.Read(ref this.materialized) == 0 ||
            string.IsNullOrEmpty(json))
        {
            return;
        }

        this.client.SendCommand(new WebViewIPC.PostMessageCommand(this.surfaceId, json));
    }

    public void SyncPointerPosition(Vector2 localPos)
    {
        Volatile.Write(ref this.lastPointerX, (int)MathF.Round(localPos.X));
        Volatile.Write(ref this.lastPointerY, (int)MathF.Round(localPos.Y));
    }

    public void ForwardPointerMove(Vector2 localPos)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        var x = (int)MathF.Round(localPos.X);
        var y = (int)MathF.Round(localPos.Y);
        Volatile.Write(ref this.lastPointerX, x);
        Volatile.Write(ref this.lastPointerY, y);

        this.client.SendCommand
        (
            new WebViewIPC.MouseMoveCommand
            (
                this.surfaceId,
                x,
                y,
                Volatile.Read(ref this.heldButtonsMask),
                GetCurrentModifiers()
            )
        );
    }

    public void ForwardPointerButton(int button, bool isDown, Vector2 localPos)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        var x = (int)MathF.Round(localPos.X);
        var y = (int)MathF.Round(localPos.Y);
        Volatile.Write(ref this.lastPointerX, x);
        Volatile.Write(ref this.lastPointerY, y);

        var bit = button switch
        {
            0 => 1,
            2 => 2,
            1 => 4,
            _ => 0
        };

        if (bit != 0)
        {
            _ = isDown ?
                    Interlocked.Or(ref this.heldButtonsMask, bit) :
                    Interlocked.And(ref this.heldButtonsMask, ~bit);
        }

        int clickCount;
        var nowMs = Environment.TickCount64;

        if (isDown)
        {
            var seq = this.lastClickButton          == button                    &&
                      nowMs - this.lastClickTickMs  <= DOUBLE_CLICK_MAX_DELAY_MS &&
                      Math.Abs(x - this.lastClickX) <= DOUBLE_CLICK_MAX_DELTA_PX &&
                      Math.Abs(y - this.lastClickY) <= DOUBLE_CLICK_MAX_DELTA_PX;
            this.currentClickCount = seq ?
                                         Math.Min(3, this.currentClickCount + 1) :
                                         1;
            this.lastClickTickMs = nowMs;
            this.lastClickX      = x;
            this.lastClickY      = y;
            this.lastClickButton = button;
            clickCount           = this.currentClickCount;
        }
        else
        {
            clickCount = Math.Max(1, this.currentClickCount);
        }

        this.client.SendCommand
        (
            new WebViewIPC.MouseButtonCommand
            (
                this.surfaceId,
                button,
                isDown,
                x,
                y,
                Volatile.Read(ref this.heldButtonsMask),
                GetCurrentModifiers(),
                clickCount
            )
        );
    }

    public void ForwardMouseWheel(Vector2 delta)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        this.client.SendCommand
        (
            new WebViewIPC.MouseWheelCommand
            (
                this.surfaceId,
                Volatile.Read(ref this.lastPointerX),
                Volatile.Read(ref this.lastPointerY),
                (int)MathF.Round(delta.X * 120f),
                (int)MathF.Round(delta.Y * 120f),
                GetCurrentModifiers()
            )
        );
    }

    public void ForwardKeyEvent(uint msg, nuint wParam, nint lParam)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        var kind = msg switch
        {
            WM.WM_CHAR                    => "char",
            WM.WM_KEYUP or WM.WM_SYSKEYUP => "keyUp",
            _                             => "rawKeyDown"
        };

        this.client.SendCommand
        (
            new WebViewIPC.KeyEventCommand
            (
                this.surfaceId,
                kind,
                (int)wParam,
                (int)lParam,
                GetCurrentModifiers(),
                msg is WM.WM_SYSKEYDOWN or WM.WM_SYSKEYUP
            )
        );
    }

    public void ForwardIMEComposition(string text)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        this.client.SendCommand(new WebViewIPC.IMECompositionCommand(this.surfaceId, text));
    }

    public void ForwardIMECommit(string text)
    {
        if (Volatile.Read(ref this.detached) != 0 ||
            Volatile.Read(ref this.materialized) == 0 ||
            string.IsNullOrEmpty(text))
        {
            return;
        }

        this.client.SendCommand(new WebViewIPC.IMECommitCommand(this.surfaceId, text));
    }

    public void ForwardIMECancel()
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        this.client.SendCommand(new WebViewIPC.IMECancelCommand(this.surfaceId));
    }

    public void OpenDevTools()
    {
        if (Volatile.Read(ref this.detached) == 0 && Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.OpenDevToolsCommand(this.surfaceId));
    }

    public void CloseDevTools()
    {
        if (Volatile.Read(ref this.detached) == 0 && Volatile.Read(ref this.materialized) == 1)
            this.client.SendCommand(new WebViewIPC.CloseDevToolsCommand(this.surfaceId));
    }

    private void ClearInputFocus()
    {
        Volatile.Write(ref this.wantsTextInput, 0);
        Volatile.Write(ref this.hasIMECaret,    0);
    }

    public void EnsureMaterialized()
    {
        lock (this.surfaceLifecycleLock)
        {
            if (Volatile.Read(ref this.detached) != 0)
                return;

            if (Interlocked.Exchange(ref this.materialized, 1) == 1)
                return;

            if (this.client.RegisterSurface(this.surfaceId, this))
                this.SendMaterializeCommands(this.client.SendCommand);
        }
    }

    public bool Hibernate()
    {
        lock (this.surfaceLifecycleLock)
        {
            if (Volatile.Read(ref this.detached) != 0)
                return false;

            if (Interlocked.Exchange(ref this.materialized, 0) == 0)
                return false;

            lock (this.stateLock)
                this.ready = false;

            Interlocked.Exchange(ref this.readyFiredOnce, 0);
            this.ClearInputFocus();
            Interlocked.Exchange(ref this.heldButtonsMask, 0);
            this.client.UnregisterSurface(this.surfaceId);
            _ = this.client.TrySendCommandIfRunning(new WebViewIPC.DisposeSurfaceCommand(this.surfaceId));
            this.textureWrap.ReleaseCurrentFrame();
            return true;
        }
    }

    public void Dispose()
    {
        bool wasMaterialized;
        lock (this.surfaceLifecycleLock)
        {
            if (Interlocked.Exchange(ref this.detached, 1) != 0)
                return;

            wasMaterialized = Interlocked.Exchange(ref this.materialized, 0) == 1;
            this.client.UnregisterSurface(this.surfaceId);
            if (wasMaterialized)
                _ = this.client.TrySendCommandIfRunning(new WebViewIPC.DisposeSurfaceCommand(this.surfaceId));
        }

        lock (this.stateLock)
        {
            this.messageReceived = null;
            this.readyEvent      = null;
            this.ready           = false;
        }

        this.resourceHandlers.Clear();
        _ = this.callbackChannel.Writer.TryComplete();
        this.textureWrap.Dispose();
        this.onDisposed?.Invoke(this);
    }

    internal async ValueTask<WebResourceResponse?> HandleResourceRequestAsync
    (
        string            fullPath,
        string            query,
        string            method,
        CancellationToken ct
    )
    {
        if (Volatile.Read(ref this.detached) != 0 || this.resourceHandlers.IsEmpty)
            return null;

        var                                                                           trimmed          = fullPath.TrimStart('/');
        Func<WebResourceRequest, CancellationToken, ValueTask<WebResourceResponse?>>? matchedHandler   = null;
        var                                                                           matchedPrefixLen = -1;
        var                                                                           relativePath     = string.Empty;

        foreach (var (prefix, handler) in this.resourceHandlers)
        {
            if (prefix.Length <= matchedPrefixLen)
                continue;

            if (string.Equals(trimmed, prefix, StringComparison.OrdinalIgnoreCase))
            {
                matchedHandler   = handler;
                matchedPrefixLen = prefix.Length;
                relativePath     = string.Empty;
            }
            else if (trimmed.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase))
            {
                matchedHandler   = handler;
                matchedPrefixLen = prefix.Length;
                relativePath     = trimmed[(prefix.Length + 1)..];
            }
        }

        if (matchedHandler is null)
            return null;

        return await matchedHandler(new WebResourceRequest(relativePath, query, method), ct).ConfigureAwait(false);
    }

    internal void NotifyHostDisconnected()
    {
        lock (this.stateLock)
            this.ready = false;

        Interlocked.Exchange(ref this.readyFiredOnce, 0);
        Interlocked.Exchange(ref this.heldButtonsMask, 0);
        this.ClearInputFocus();
    }

    internal void NotifyReady()
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        lock (this.stateLock)
            this.ready = true;

        if (Interlocked.Exchange(ref this.readyFiredOnce, 1) == 0)
            _ = this.callbackChannel.Writer.TryWrite(new SurfaceEvent(true, null));
    }

    internal void ReplayToRecoveredHost(Action<WebViewIPC.HostCommand> send)
    {
        lock (this.surfaceLifecycleLock)
        {
            if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
                return;

            this.SendMaterializeCommands(send);
        }
    }

    private void SendMaterializeCommands(Action<WebViewIPC.HostCommand> send)
    {
        int                                width;
        int                                height;
        List<KeyValuePair<string, string>> hosts;
        string?                            url;
        string?                            html;

        lock (this.stateLock)
        {
            width  = this.targetWidth;
            height = this.targetHeight;
            hosts  = [.. this.virtualHosts];
            url    = this.lastNavigateUrl;
            html   = this.lastNavigateHtml;
        }

        send
        (
            new WebViewIPC.CreateSurfaceCommand
            (
                this.surfaceId,
                width,
                height,
                this.backgroundColorRgba,
                this.client.TargetFrameRate,
                WebViewRuntimeScript.Script
            )
        );

        foreach (var pair in hosts)
            send(new WebViewIPC.RegisterVirtualHostCommand(this.surfaceId, pair.Key, pair.Value));

        if (Volatile.Read(ref this.captureRequested) == 0)
            send(new WebViewIPC.SetActiveCommand(this.surfaceId, false));

        if (Volatile.Read(ref this.audioMuted) != 0)
            send(new WebViewIPC.SetAudioMutedCommand(this.surfaceId, true));

        if (!string.IsNullOrWhiteSpace(url))
            send(new WebViewIPC.NavigateCommand(this.surfaceId, url));
        else if (html is not null)
            send(new WebViewIPC.NavigateHtmlCommand(this.surfaceId, html));
    }

    internal void NotifyFramePresented(WebViewIPC.FramePresentedEvent frame)
    {
        lock (this.surfaceLifecycleLock)
        {
            if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
                return;

            if (frame.PixelBufferId.HasValue)
                this.textureWrap.CommitPixels(frame);
            else
                this.textureWrap.CommitFrame(
                    (nint)frame.Handle0, (nint)frame.Handle1, frame.AllocWidth, frame.AllocHeight,
                    frame.Slot, frame.Width, frame.Height);
        }

        var copyMs = frame.CopyMs;
        Volatile.Write(ref this.lastCopyMs, copyMs);
        var prev = Volatile.Read(ref this.avgCopyMs);
        Volatile.Write
        (
            ref this.avgCopyMs,
            prev <= 0.001 ?
                copyMs :
                (prev * 0.85) + (copyMs * 0.15)
        );
        this.IsAccelerated = frame.Accelerated;
        _                  = Interlocked.Increment(ref this.capturedFrames);
    }

    internal void NotifyWebMessage(string json)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        _ = this.callbackChannel.Writer.TryWrite(new SurfaceEvent(false, json));
    }

    internal void NotifyIMECaretRect(int x, int y)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        Volatile.Write(ref this.imeCaretX,   x);
        Volatile.Write(ref this.imeCaretY,   y);
        Volatile.Write(ref this.hasIMECaret, 1);
    }

    internal void NotifyIMEFocus(bool editable, int x, int y)
    {
        if (Volatile.Read(ref this.detached) != 0 || Volatile.Read(ref this.materialized) == 0)
            return;

        Volatile.Write
        (
            ref this.wantsTextInput,
            editable ?
                1 :
                0
        );

        if (editable)
        {
            Volatile.Write(ref this.imeCaretX,   x);
            Volatile.Write(ref this.imeCaretY,   y);
            Volatile.Write(ref this.hasIMECaret, 1);
        }
        else
        {
            Volatile.Write(ref this.hasIMECaret, 0);
        }
    }

    private static string NormalizeResourcePrefix(string prefix) =>
        prefix.Trim().Trim('/');

    private async Task PumpCallbacksAsync()
    {
        try
        {
            await foreach (var ev in this.callbackChannel.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                if (Volatile.Read(ref this.detached) != 0)
                    break;

                if (ev.IsReady)
                    this.DispatchReadyCallbacks();
                else if (ev.Json is not null)
                    this.DispatchMessageCallbacks(ev.Json);
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[WebViewCEFSurface] Callback pump terminated unexpectedly");
        }
    }

    private void DispatchReadyCallbacks()
    {
        Action? callbacks;
        lock (this.stateLock)
            callbacks = this.readyEvent;

        if (callbacks is null)
            return;

        foreach (var entry in callbacks.GetInvocationList())
        {
            if (Volatile.Read(ref this.detached) != 0)
                return;

            try
            {
                ((Action)entry).Invoke();
            }
            catch (Exception ex)
            {
                Log.Error(ex, "[WebViewCEFSurface] Ready subscriber threw surface={SurfaceId}", this.surfaceId);
            }
        }
    }

    private void DispatchMessageCallbacks(string json)
    {
        Action<string>? handler;
        lock (this.stateLock)
            handler = this.messageReceived;

        if (handler is null)
            return;

        foreach (var entry in handler.GetInvocationList())
        {
            if (Volatile.Read(ref this.detached) != 0)
                return;

            try
            {
                ((Action<string>)entry).Invoke(json);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "[WebViewCEFSurface] Message subscriber threw surface={SurfaceId}", this.surfaceId);
            }
        }
    }

    private static int GetCurrentModifiers()
    {
        var modifiers = 0;
        if ((GetKeyState(VK.VK_MENU) & 0x8000) != 0)
            modifiers |= 1;
        if ((GetKeyState(VK.VK_CONTROL) & 0x8000) != 0)
            modifiers |= 2;
        if ((GetKeyState(VK.VK_SHIFT) & 0x8000) != 0)
            modifiers |= 8;
        return modifiers;
    }

    private readonly record struct SurfaceEvent
    (
        bool    IsReady,
        string? Json
    );
}
