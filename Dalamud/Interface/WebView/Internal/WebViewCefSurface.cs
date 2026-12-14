using System;
using System.Collections.Generic;
using System.Numerics;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Logging.Internal;

using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;

using static TerraFX.Interop.Windows.Windows;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Out-of-process Tier B2 CEF surface backed by shared DX11 texture swap handles.
/// </summary>
internal sealed class WebViewCefSurface : IInternalInGameSurface
{
    private const long DoubleClickMaxDelayMs = 450;
    private const int DoubleClickMaxDeltaPx = 6;
    private const int MinDimension = 64;
    private const int MaxDimension = 4096;

    private static readonly ModuleLog Log = ModuleLog.Create<WebViewCefSurface>();

    private readonly WebViewCefClient client;
    private readonly WebViewSharedTextureWrap textureWrap = new();
    private readonly string surfaceId;
    private readonly uint backgroundColorRgba;
    private readonly Action<IDisposable>? onDisposed;
    private readonly Lock stateLock = new();
    private readonly Dictionary<string, string> virtualHosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Channel<SurfaceEvent> callbackChannel = Channel.CreateUnbounded<SurfaceEvent>(
        new UnboundedChannelOptions { SingleReader = true });
    private readonly Task callbackPumpTask;

    private int targetWidth;
    private int targetHeight;
    private int lastPointerX;
    private int lastPointerY;
    private int heldButtonsMask;
    private long lastClickTickMs;
    private int lastClickX;
    private int lastClickY;
    private int lastClickButton = -1;
    private int currentClickCount;

    private int captureRequested = 1;
    private int readyFiredOnce;
    private string? lastNavigateUrl;
    private string? lastNavigateHtml;
    private bool ready;
    private int detached;
    private double lastCopyMs;
    private double avgCopyMs;
    private long capturedFrames;
    private bool acceleratedPaintActive;
    private int wantsTextInput;
    private int hasImeCaret;
    private float imeCaretX;
    private float imeCaretY;
    private Action<string>? messageReceived;
    private Action? readyEvent;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewCefSurface"/> class.
    /// </summary>
    /// <param name="client">Process-wide CEF out-of-process client manager.</param>
    /// <param name="width">Initial width in pixels.</param>
    /// <param name="height">Initial height in pixels.</param>
    /// <param name="backgroundColorRgba">Packed RGBA initial background color.</param>
    /// <param name="onDisposed">Optional callback invoked after disposal to untrack the resource.</param>
    public WebViewCefSurface(
        WebViewCefClient client,
        int width,
        int height,
        uint backgroundColorRgba = 0x00000000,
        Action<IDisposable>? onDisposed = null)
    {
        this.client = client;
        this.surfaceId = Guid.NewGuid().ToString("N");
        this.backgroundColorRgba = backgroundColorRgba;
        this.onDisposed = onDisposed;
        this.targetWidth = Math.Clamp(width, MinDimension, MaxDimension);
        this.targetHeight = Math.Clamp(height, MinDimension, MaxDimension);
        this.callbackPumpTask = Task.Run(this.PumpCallbacksAsync);

        this.client.RegisterSurface(this.surfaceId, this);
        this.client.SendCommand(new
        {
            op = "create",
            id = this.surfaceId,
            w = this.targetWidth,
            h = this.targetHeight,
            bg = backgroundColorRgba,
            fps = this.client.TargetFrameRate,
            initScript = WebViewRuntimeScript.Script,
        });
    }

    /// <inheritdoc/>
    public WebViewRenderMode ActiveMode => WebViewRenderMode.InGameCef;

    /// <inheritdoc/>
    public IDalamudTextureWrap? Texture => this.textureWrap;

    /// <inheritdoc/>
    public Vector2 Size
    {
        get
        {
            lock (this.stateLock)
                return new Vector2(this.targetWidth, this.targetHeight);
        }
    }

    /// <inheritdoc/>
    public bool IsReady
    {
        get
        {
            lock (this.stateLock)
                return this.ready && Volatile.Read(ref this.detached) == 0;
        }
    }

    /// <inheritdoc/>
    public Vector2 RenderedContentSize => this.textureWrap.ValidContentSize;

    /// <inheritdoc/>
    public Vector2 TextureUvMax => this.textureWrap.ValidUvMax;

    /// <inheritdoc/>
    public bool TryGetFrameSnapshot(out ImTextureID handle, out Vector2 contentSize, out Vector2 uvMax) =>
        this.textureWrap.TryGetFrameSnapshot(out handle, out contentSize, out uvMax);

    /// <inheritdoc/>
    public int CurrentCaptureIntervalMs => Volatile.Read(ref this.captureRequested) == 1
        ? Math.Max(4, (int)MathF.Round(1000f / Math.Clamp(this.client.TargetFrameRate, 15, 240)))
        : 0;

    /// <inheritdoc/>
    public double LastCaptureMs => Volatile.Read(ref this.lastCopyMs);

    /// <inheritdoc/>
    public double AvgCaptureMs => Volatile.Read(ref this.avgCopyMs);

    /// <inheritdoc/>
    public double LastUploadMs => this.textureWrap.LastBindMs;

    /// <inheritdoc/>
    public long CapturedFrames => Interlocked.Read(ref this.capturedFrames);

    /// <inheritdoc/>
    public long SkippedUnchangedFrames => 0;

    /// <inheritdoc/>
    public long UploadedFrames => this.textureWrap.TotalPresents;

    /// <inheritdoc/>
    public bool WantsTextInput => Volatile.Read(ref this.wantsTextInput) == 1;

    /// <inheritdoc/>
    public Vector2? ImeCaretLocalPos => Volatile.Read(ref this.hasImeCaret) == 1
        ? new Vector2(Volatile.Read(ref this.imeCaretX), Volatile.Read(ref this.imeCaretY))
        : null;

    /// <summary>Gets whether hardware shared-texture paint is active in CEF.</summary>
    public bool IsAccelerated => this.acceleratedPaintActive;

    /// <inheritdoc/>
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

    /// <inheritdoc/>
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
                invokeNow = this.ready;
            }

            if (invokeNow)
            {
                try
                {
                    value?.Invoke();
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "[WebViewCefSurface] Ready callback threw surface={SurfaceId}", this.surfaceId);
                }
            }
        }
        remove
        {
            lock (this.stateLock)
                this.readyEvent -= value;
        }
    }

    /// <inheritdoc/>
    public void SetCaptureActive(bool active)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var requested = active ? 1 : 0;
        if (Interlocked.Exchange(ref this.captureRequested, requested) == requested)
            return;

        this.client.SendCommand(new { op = "setActive", id = this.surfaceId, active });
    }

    /// <inheritdoc/>
    public unsafe void UploadGpuTextureIfDirty(ID3D11Device* device) =>
        this.textureWrap.UploadIfDirty(device);

    /// <inheritdoc/>
    public void Navigate(string url)
    {
        if (Volatile.Read(ref this.detached) != 0 || string.IsNullOrWhiteSpace(url))
            return;

        lock (this.stateLock)
        {
            this.lastNavigateUrl = url;
            this.lastNavigateHtml = null;
        }

        Volatile.Write(ref this.wantsTextInput, 0);
        Volatile.Write(ref this.hasImeCaret, 0);
        this.client.SendCommand(new { op = "navigate", id = this.surfaceId, url });
    }

    /// <inheritdoc/>
    public void NavigateToString(string htmlContent)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var html = htmlContent ?? string.Empty;
        lock (this.stateLock)
        {
            this.lastNavigateHtml = html;
            this.lastNavigateUrl = null;
        }

        Volatile.Write(ref this.wantsTextInput, 0);
        Volatile.Write(ref this.hasImeCaret, 0);
        this.client.SendCommand(new { op = "navigateHtml", id = this.surfaceId, html });
    }

    /// <inheritdoc/>
    public void MapVirtualHost(string hostName, string folderPath)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        if (!string.IsNullOrWhiteSpace(hostName) && !string.IsNullOrWhiteSpace(folderPath))
        {
            lock (this.stateLock)
                this.virtualHosts[hostName] = folderPath;
        }

        this.client.SendCommand(new
        {
            op = "virtualHost",
            id = this.surfaceId,
            host = hostName,
            folder = folderPath,
        });
    }

    /// <inheritdoc/>
    public void Resize(int width, int height)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var clampedW = Math.Clamp(width, MinDimension, MaxDimension);
        var clampedH = Math.Clamp(height, MinDimension, MaxDimension);

        lock (this.stateLock)
        {
            if (this.targetWidth == clampedW && this.targetHeight == clampedH)
                return;

            this.targetWidth = clampedW;
            this.targetHeight = clampedH;
        }

        this.client.SendCommand(new { op = "resize", id = this.surfaceId, w = clampedW, h = clampedH });
    }

    /// <inheritdoc/>
    public void PostMessage(string json)
    {
        if (Volatile.Read(ref this.detached) != 0 || string.IsNullOrEmpty(json))
            return;

        this.client.SendCommand(new { op = "postMessage", id = this.surfaceId, json });
    }

    /// <inheritdoc/>
    public void SyncPointerPosition(Vector2 localPos)
    {
        Volatile.Write(ref this.lastPointerX, (int)MathF.Round(localPos.X));
        Volatile.Write(ref this.lastPointerY, (int)MathF.Round(localPos.Y));
    }

    /// <inheritdoc/>
    public void ForwardPointerMove(Vector2 localPos)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var x = (int)MathF.Round(localPos.X);
        var y = (int)MathF.Round(localPos.Y);
        Volatile.Write(ref this.lastPointerX, x);
        Volatile.Write(ref this.lastPointerY, y);

        this.client.SendCommand(new
        {
            op = "mouseMove",
            id = this.surfaceId,
            x,
            y,
            buttons = Volatile.Read(ref this.heldButtonsMask),
            modifiers = GetCurrentModifiers(),
        });
    }

    /// <inheritdoc/>
    public void ForwardPointerButton(int button, bool isDown, Vector2 localPos)
    {
        if (Volatile.Read(ref this.detached) != 0)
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
            _ => 0,
        };
        if (bit != 0)
        {
            if (isDown)
                _ = Interlocked.Or(ref this.heldButtonsMask, bit);
            else
                _ = Interlocked.And(ref this.heldButtonsMask, ~bit);
        }

        int clickCount;
        var nowMs = Environment.TickCount64;
        if (isDown)
        {
            var seq = this.lastClickButton == button
                && nowMs - this.lastClickTickMs <= DoubleClickMaxDelayMs
                && Math.Abs(x - this.lastClickX) <= DoubleClickMaxDeltaPx
                && Math.Abs(y - this.lastClickY) <= DoubleClickMaxDeltaPx;
            this.currentClickCount = seq ? Math.Min(3, this.currentClickCount + 1) : 1;
            this.lastClickTickMs = nowMs;
            this.lastClickX = x;
            this.lastClickY = y;
            this.lastClickButton = button;
            clickCount = this.currentClickCount;
        }
        else
        {
            clickCount = Math.Max(1, this.currentClickCount);
        }

        this.client.SendCommand(new
        {
            op = "mouseButton",
            id = this.surfaceId,
            button,
            isDown,
            x,
            y,
            buttons = Volatile.Read(ref this.heldButtonsMask),
            modifiers = GetCurrentModifiers(),
            clickCount,
        });
    }

    /// <inheritdoc/>
    public void ForwardMouseWheel(Vector2 delta)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        this.client.SendCommand(new
        {
            op = "mouseWheel",
            id = this.surfaceId,
            x = Volatile.Read(ref this.lastPointerX),
            y = Volatile.Read(ref this.lastPointerY),
            dx = (int)MathF.Round(delta.X * 120f),
            dy = (int)MathF.Round(delta.Y * 120f),
            modifiers = GetCurrentModifiers(),
        });
    }

    /// <inheritdoc/>
    public void ForwardKeyEvent(uint msg, nuint wParam, nint lParam)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        var kind = msg == WM.WM_CHAR
            ? "char"
            : msg is WM.WM_KEYUP or WM.WM_SYSKEYUP
                ? "keyUp"
                : "rawKeyDown";

        this.client.SendCommand(new
        {
            op = "keyEvent",
            id = this.surfaceId,
            kind,
            vk = (int)wParam,
            nk = (int)lParam,
            modifiers = GetCurrentModifiers(),
            sys = msg is WM.WM_SYSKEYDOWN or WM.WM_SYSKEYUP,
        });
    }

    /// <inheritdoc/>
    public void ForwardImeComposition(string text)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        this.client.SendCommand(new { op = "imeComposition", id = this.surfaceId, text });
    }

    /// <inheritdoc/>
    public void ForwardImeCommit(string text)
    {
        if (Volatile.Read(ref this.detached) != 0 || string.IsNullOrEmpty(text))
            return;

        this.client.SendCommand(new { op = "imeCommit", id = this.surfaceId, text });
    }

    /// <inheritdoc/>
    public void ForwardImeCancel()
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        this.client.SendCommand(new { op = "imeCancel", id = this.surfaceId });
    }

    /// <inheritdoc/>
    public void OpenDevTools()
    {
        if (Volatile.Read(ref this.detached) == 0)
            this.client.SendCommand(new { op = "openDevTools", id = this.surfaceId });
    }

    /// <inheritdoc/>
    public void CloseDevTools()
    {
        if (Volatile.Read(ref this.detached) == 0)
            this.client.SendCommand(new { op = "closeDevTools", id = this.surfaceId });
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref this.detached, 1) != 0)
            return;

        lock (this.stateLock)
        {
            this.messageReceived = null;
            this.readyEvent = null;
            this.ready = false;
        }

        this.client.UnregisterSurface(this.surfaceId);
        this.client.SendCommand(new { op = "dispose", id = this.surfaceId });
        _ = this.callbackChannel.Writer.TryComplete();
        this.textureWrap.Dispose();
        this.onDisposed?.Invoke(this);
    }

    public void ClearInputFocus()
    {
        Volatile.Write(ref this.wantsTextInput, 0);
        Volatile.Write(ref this.hasImeCaret, 0);
    }

    internal void NotifyHostDisconnected()
    {
        lock (this.stateLock)
            this.ready = false;

        this.ClearInputFocus();
    }

    internal void NotifyReady()
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        lock (this.stateLock)
            this.ready = true;

        if (Interlocked.Exchange(ref this.readyFiredOnce, 1) == 0)
            _ = this.callbackChannel.Writer.TryWrite(new SurfaceEvent(true, null));
    }

    internal void ReplayToRecoveredHost()
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        int width;
        int height;
        List<KeyValuePair<string, string>> hosts;
        string? url;
        string? html;
        lock (this.stateLock)
        {
            width = this.targetWidth;
            height = this.targetHeight;
            hosts = [.. this.virtualHosts];
            url = this.lastNavigateUrl;
            html = this.lastNavigateHtml;
        }

        this.client.SendCommand(new
        {
            op = "create",
            id = this.surfaceId,
            w = width,
            h = height,
            bg = this.backgroundColorRgba,
            fps = this.client.TargetFrameRate,
            initScript = WebViewRuntimeScript.Script,
        });

        foreach (var pair in hosts)
        {
            this.client.SendCommand(new
            {
                op = "virtualHost",
                id = this.surfaceId,
                host = pair.Key,
                folder = pair.Value,
            });
        }

        if (Volatile.Read(ref this.captureRequested) == 0)
            this.client.SendCommand(new { op = "setActive", id = this.surfaceId, active = false });

        if (!string.IsNullOrWhiteSpace(url))
            this.client.SendCommand(new { op = "navigate", id = this.surfaceId, url });
        else if (html is not null)
            this.client.SendCommand(new { op = "navigateHtml", id = this.surfaceId, html });
    }

    internal void NotifyFramePresented(
        nint handle0,
        nint handle1,
        int allocW,
        int allocH,
        int slot,
        int validW,
        int validH,
        double copyMs,
        bool accelerated)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        this.textureWrap.CommitFrame(handle0, handle1, allocW, allocH, slot, validW, validH);
        Volatile.Write(ref this.lastCopyMs, copyMs);
        var prev = Volatile.Read(ref this.avgCopyMs);
        Volatile.Write(ref this.avgCopyMs, prev <= 0.001 ? copyMs : prev * 0.85 + copyMs * 0.15);
        this.acceleratedPaintActive = accelerated;
        _ = Interlocked.Increment(ref this.capturedFrames);
    }

    internal void NotifyWebMessage(string json)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        _ = this.callbackChannel.Writer.TryWrite(new SurfaceEvent(false, json));
    }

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
            Log.Error(ex, "[WebViewCefSurface] Callback pump terminated unexpectedly");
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
                Log.Error(ex, "[WebViewCefSurface] Ready subscriber threw surface={SurfaceId}", this.surfaceId);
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
                Log.Error(ex, "[WebViewCefSurface] Message subscriber threw surface={SurfaceId}", this.surfaceId);
            }
        }
    }

    private readonly record struct SurfaceEvent(bool IsReady, string? Json);

    internal void NotifyImeCaretRect(int x, int y)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        Volatile.Write(ref this.imeCaretX, x);
        Volatile.Write(ref this.imeCaretY, y);
        Volatile.Write(ref this.hasImeCaret, 1);
    }

    internal void NotifyImeFocus(bool editable, int x, int y)
    {
        if (Volatile.Read(ref this.detached) != 0)
            return;

        Volatile.Write(ref this.wantsTextInput, editable ? 1 : 0);
        if (editable)
        {
            Volatile.Write(ref this.imeCaretX, x);
            Volatile.Write(ref this.imeCaretY, y);
            Volatile.Write(ref this.hasImeCaret, 1);
        }
        else
        {
            Volatile.Write(ref this.hasImeCaret, 0);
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
}
