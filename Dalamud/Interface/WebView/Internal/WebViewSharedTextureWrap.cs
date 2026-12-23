using System;
using System.Diagnostics;
using System.IO;
using System.Numerics;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.WebView.Protocol;
using Dalamud.Logging.Internal;
using Dalamud.Storage.Assets;
using Dalamud.Utility;
using Dalamud.Utility.Internal;
using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;
using static TerraFX.Interop.Windows.Windows;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Presents CEF surfaces from a BGRA mailbox or a pair of shared DX11 textures.
/// </summary>
internal sealed unsafe class WebViewSharedTextureWrap : IDalamudTextureWrap, IDeferredDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<WebViewSharedTextureWrap>();

    private readonly Lock handleLock = new();

    private WebViewPixelBuffer?             pixels;
    private WebViewIPC.FramePresentedEvent? pendingPixels;
    private nint                            pendingHandle0;
    private nint                            pendingHandle1;
    private int                             pendingWidth;
    private int                             pendingHeight;
    private int                             pendingSlot;
    private int                             pendingValidWidth;
    private int                             pendingValidHeight;
    private bool                            handlesDirty;

    private nint                             openHandle0;
    private nint                             openHandle1;
    private ComPtr<ID3D11Texture2D>          tex0;
    private ComPtr<ID3D11Texture2D>          tex1;
    private ComPtr<ID3D11ShaderResourceView> srv0;
    private ComPtr<ID3D11ShaderResourceView> srv1;

    private          int    activeSlot;
    private          int    gpuWidth;
    private          int    gpuHeight;
    private          int    slot0ValidWidth;
    private          int    slot0ValidHeight;
    private          int    slot1ValidWidth;
    private          int    slot1ValidHeight;
    private          int    presentedValidWidth;
    private          int    presentedValidHeight;
    private          long   totalPresents;
    private          long   releaseEpoch;
    private          double lastBindMs;
    private volatile bool   disposed;

    /// <summary>Finalizes an instance of the <see cref="WebViewSharedTextureWrap"/> class.</summary>
    ~WebViewSharedTextureWrap() => ((IDeferredDisposable)this).RealDispose();

    /// <inheritdoc/>
    public ImTextureID Handle
    {
        get
        {
            ID3D11ShaderResourceView* srv;

            lock (this.handleLock)
            {
                var slot = Volatile.Read(ref this.activeSlot);
                srv = slot == 1 ?
                          this.srv1.Get() :
                          this.srv0.Get();
                if (srv == null)
                    srv = this.srv0.Get();
                if (srv == null)
                    srv = this.srv1.Get();
            }

            if (srv == null)
                return Service<DalamudAssetManager>.Get().Empty4X4.Handle;

            return new ImTextureID(srv);
        }
    }

    /// <inheritdoc/>
    public int Width => this.gpuWidth > 0 ?
                            this.gpuWidth :
                            this.pendingWidth;

    /// <inheritdoc/>
    public int Height => this.gpuHeight > 0 ?
                             this.gpuHeight :
                             this.pendingHeight;

    /// <summary>Gets the pixel dimensions of the currently presented valid sub-rect.</summary>
    public Vector2 ValidContentSize =>
        new(Volatile.Read(ref this.presentedValidWidth), Volatile.Read(ref this.presentedValidHeight));

    /// <summary>Gets the UV upper-right matching <see cref="ValidContentSize"/> inside the texture.</summary>
    public Vector2 ValidUvMax
    {
        get
        {
            var gw = Volatile.Read(ref this.gpuWidth);
            var gh = Volatile.Read(ref this.gpuHeight);
            var vw = Volatile.Read(ref this.presentedValidWidth);
            var vh = Volatile.Read(ref this.presentedValidHeight);
            if (gw <= 0 || gh <= 0 || vw <= 0 || vh <= 0)
                return Vector2.One;

            return new Vector2(Math.Clamp(vw / (float)gw, 0f, 1f), Math.Clamp(vh / (float)gh, 0f, 1f));
        }
    }

    /// <summary>
    /// Atomically reads the active SRV handle, valid pixel size, and UV upper-right coordinates.
    /// </summary>
    public bool TryGetFrameSnapshot(out ImTextureID handle, out Vector2 contentSize, out Vector2 uvMax)
    {
        lock (this.handleLock)
        {
            var slot = this.activeSlot;
            var srv = slot == 1 ?
                          this.srv1.Get() :
                          this.srv0.Get();
            var vw = slot == 1 ?
                         this.slot1ValidWidth :
                         this.slot0ValidWidth;
            var vh = slot == 1 ?
                         this.slot1ValidHeight :
                         this.slot0ValidHeight;

            if (srv == null)
            {
                srv = slot == 1 ?
                          this.srv0.Get() :
                          this.srv1.Get();
                vw = slot == 1 ?
                         this.slot0ValidWidth :
                         this.slot1ValidWidth;
                vh = slot == 1 ?
                         this.slot0ValidHeight :
                         this.slot1ValidHeight;
            }

            if (srv != null && this.gpuWidth > 0 && this.gpuHeight > 0 && vw > 0 && vh > 0)
            {
                handle      = new ImTextureID(srv);
                contentSize = new Vector2(vw, vh);
                uvMax = new Vector2
                (
                    Math.Clamp(vw / (float)this.gpuWidth,  0f, 1f),
                    Math.Clamp(vh / (float)this.gpuHeight, 0f, 1f)
                );
                return true;
            }
        }

        handle      = this.Handle;
        contentSize = Vector2.Zero;
        uvMax       = Vector2.One;
        return false;
    }

    // Called by the IPC reader. Superseded notifications never enqueue GPU work.
    internal void CommitPixels(WebViewIPC.FramePresentedEvent frame)
    {
        if (frame.PixelBufferId is not { } id                    ||
            frame.Width is <= 0 or > 4096                        ||
            frame.Height is <= 0 or > 4096                       ||
            frame.PixelCapacity < frame.Width * frame.Height * 4 ||
            frame.PixelCapacity > 4096        * 4096         * 4 ||
            (uint)frame.Slot    > 1                              ||
            frame.PixelStamp    <= 0)
            return;

        lock (this.handleLock)
        {
            if (this.disposed)
                return;

            if (this.pixels?.Id == id)
            {
                if (this.pixels.Capacity == frame.PixelCapacity)
                    this.pendingPixels = frame;
                return;
            }
        }

        // The previous mapping can disappear before its last resize notification arrives.
        WebViewPixelBuffer next;

        try
        {
            next = new WebViewPixelBuffer(frame.PixelCapacity, id);
        }
        catch (FileNotFoundException)
        {
            return;
        }

        lock (this.handleLock)
        {
            if (this.disposed)
            {
                next.Dispose();
                return;
            }

            this.pixels?.Dispose();
            this.pixels        = next;
            this.pendingPixels = frame;
            this.handlesDirty  = false;
        }
    }

    /// <summary>Gets total frame slot flips completed.</summary>
    public long TotalPresents => Interlocked.Read(ref this.totalPresents);

    /// <summary>Gets duration in milliseconds of the last shared-handle bind pass.</summary>
    public double LastBindMs => Volatile.Read(ref this.lastBindMs);

    /// <summary>
    /// Atomically commits shared handles, allocated dimensions, front slot, and valid content rect.
    /// </summary>
    public void CommitFrame
    (
        nint handle0,
        nint handle1,
        int  allocW,
        int  allocH,
        int  slot,
        int  validW,
        int  validH
    )
    {
        if (this.disposed || handle0 == 0 || handle1 == 0 || allocW <= 0 || allocH <= 0)
            return;

        var clampedSlot = slot == 1 ?
                              1 :
                              0;
        var nextValidW = validW > 0 ?
                             validW :
                             allocW;
        var nextValidH = validH > 0 ?
                             validH :
                             allocH;

        lock (this.handleLock)
        {
            if (this.disposed)
                return;

            this.ReleasePixels();

            if (!this.handlesDirty && handle0 == this.openHandle0 && handle1 == this.openHandle1 && this.srv0.Get() != null && this.srv1.Get() != null)
            {
                if (clampedSlot == 1)
                {
                    this.slot1ValidWidth  = nextValidW;
                    this.slot1ValidHeight = nextValidH;
                }
                else
                {
                    this.slot0ValidWidth  = nextValidW;
                    this.slot0ValidHeight = nextValidH;
                }

                Volatile.Write(ref this.activeSlot,           clampedSlot);
                Volatile.Write(ref this.presentedValidWidth,  nextValidW);
                Volatile.Write(ref this.presentedValidHeight, nextValidH);
                _ = Interlocked.Increment(ref this.totalPresents);
                return;
            }

            // Stage new handles and wait for UploadIfDirty on the render thread before flipping slot.
            this.pendingHandle0     = handle0;
            this.pendingHandle1     = handle1;
            this.pendingWidth       = allocW;
            this.pendingHeight      = allocH;
            this.pendingSlot        = clampedSlot;
            this.pendingValidWidth  = nextValidW;
            this.pendingValidHeight = nextValidH;
            this.handlesDirty       = true;
        }
    }

    /// <summary>
    /// Opens updated cross-process shared DX11 resources on the game device when dirty.
    /// </summary>
    /// <param name="device">Active D3D11 device handle.</param>
    public void UploadIfDirty(ID3D11Device* device)
    {
        if (this.disposed || device == null)
            return;

        nint h0;
        nint h1;
        int  width;
        int  height;
        int  slot;
        int  validW;
        int  validH;
        long epochBefore;

        lock (this.handleLock)
        {
            if (this.pendingPixels is { } frame && this.pixels is { } buffer)
            {
                this.pendingPixels = null;
                this.UploadPixels(device, buffer, frame);
                return;
            }

            if (!this.handlesDirty || this.pendingHandle0 == 0 || this.pendingHandle1 == 0)
                return;

            epochBefore       = this.releaseEpoch;
            h0                = this.pendingHandle0;
            h1                = this.pendingHandle1;
            width             = this.pendingWidth;
            height            = this.pendingHeight;
            slot              = this.pendingSlot;
            validW            = this.pendingValidWidth;
            validH            = this.pendingValidHeight;
            this.handlesDirty = false;

            if (h0 == this.openHandle0 && h1 == this.openHandle1 && this.srv0.Get() != null && this.srv1.Get() != null)
            {
                if (slot == 1)
                {
                    this.slot1ValidWidth  = validW;
                    this.slot1ValidHeight = validH;
                }
                else
                {
                    this.slot0ValidWidth  = validW;
                    this.slot0ValidHeight = validH;
                }

                Volatile.Write(ref this.activeSlot,           slot);
                Volatile.Write(ref this.presentedValidWidth,  validW);
                Volatile.Write(ref this.presentedValidHeight, validH);
                _ = Interlocked.Increment(ref this.totalPresents);
                return;
            }
        }

        var startTs = Stopwatch.GetTimestamp();

        using var nextTex0 = default(ComPtr<ID3D11Texture2D>);
        using var nextTex1 = default(ComPtr<ID3D11Texture2D>);
        using var nextSrv0 = default(ComPtr<ID3D11ShaderResourceView>);
        using var nextSrv1 = default(ComPtr<ID3D11ShaderResourceView>);

        if (!TryOpenSharedSlot(device, h0, nextTex0.GetAddressOf(), nextSrv0.GetAddressOf()) ||
            !TryOpenSharedSlot(device, h1, nextTex1.GetAddressOf(), nextSrv1.GetAddressOf()))
        {
            return;
        }

        lock (this.handleLock)
        {
            if (this.disposed || this.releaseEpoch != epochBefore)
                return;

            nextTex0.Swap(ref this.tex0);
            nextTex1.Swap(ref this.tex1);
            nextSrv0.Swap(ref this.srv0);
            nextSrv1.Swap(ref this.srv1);
            this.openHandle0      = h0;
            this.openHandle1      = h1;
            this.slot0ValidWidth  = 0;
            this.slot0ValidHeight = 0;
            this.slot1ValidWidth  = 0;
            this.slot1ValidHeight = 0;
            Volatile.Write(ref this.gpuWidth,  width);
            Volatile.Write(ref this.gpuHeight, height);

            if (this.pendingHandle0 == h0 && this.pendingHandle1 == h1)
            {
                slot   = this.pendingSlot;
                validW = this.pendingValidWidth;
                validH = this.pendingValidHeight;
            }

            if (slot == 1)
            {
                this.slot1ValidWidth  = validW;
                this.slot1ValidHeight = validH;
            }
            else
            {
                this.slot0ValidWidth  = validW;
                this.slot0ValidHeight = validH;
            }

            Volatile.Write(ref this.activeSlot,           slot);
            Volatile.Write(ref this.presentedValidWidth,  validW);
            Volatile.Write(ref this.presentedValidHeight, validH);
            _ = Interlocked.Increment(ref this.totalPresents);
        }

        // Retire prior textures and SRVs strictly after the current GPU frame finishes.
        if (nextTex0.Get() != null || nextTex1.Get() != null || nextSrv0.Get() != null || nextSrv1.Get() != null)
        {
            var retired = new DeferredSlotPair
            (
                nextTex0.Detach(),
                nextTex1.Detach(),
                nextSrv0.Detach(),
                nextSrv1.Detach()
            );
            if (Service<InterfaceManager>.GetNullable() is { } im)
                im.EnqueueDeferredDispose(retired);
            else
                retired.RealDispose();
        }

        Volatile.Write(ref this.lastBindMs, Stopwatch.GetElapsedTime(startTs).TotalMilliseconds);
    }

    private void ReleasePixels()
    {
        this.pendingPixels = null;
        this.pixels?.Dispose();
        this.pixels = null;
    }

    // Runs before ImGui rendering on the game's immediate context. No cross-device
    // fence, readback, Flush or wait. Keep the last complete frame on a stale stamp.
    private void UploadPixels(ID3D11Device* device, WebViewPixelBuffer buffer, WebViewIPC.FramePresentedEvent frame)
    {
        var src = buffer.TryBeginRead(frame.Slot, frame.PixelStamp);
        if (src == null)
            return;

        try
        {
            var start  = Stopwatch.GetTimestamp();
            var width  = (frame.Width  + 63) & ~63;
            var height = (frame.Height + 63) & ~63;

            if (this.openHandle0 != 0 || this.tex0.Get() == null || width != this.gpuWidth || height != this.gpuHeight)
            {
                using var texture = default(ComPtr<ID3D11Texture2D>);
                using var srv     = default(ComPtr<ID3D11ShaderResourceView>);
                var desc = new D3D11_TEXTURE2D_DESC
                {
                    Width      = (uint)width,
                    Height     = (uint)height,
                    MipLevels  = 1,
                    ArraySize  = 1,
                    Format     = DXGI_FORMAT.DXGI_FORMAT_B8G8R8A8_UNORM,
                    SampleDesc = new(1, 0),
                    Usage      = D3D11_USAGE.D3D11_USAGE_DEFAULT,
                    BindFlags  = (uint)D3D11_BIND_FLAG.D3D11_BIND_SHADER_RESOURCE,
                };

                if (device->CreateTexture2D(&desc, null, texture.GetAddressOf()).FAILED ||
                    device->CreateShaderResourceView((ID3D11Resource*)texture.Get(), null, srv.GetAddressOf()).FAILED)
                {
                    this.pendingPixels = frame;
                    return;
                }

                var retired = this.tex0.Get() == null && this.tex1.Get() == null ?
                                  null :
                                  new DeferredSlotPair
                                  (
                                      this.tex0.Detach(),
                                      this.tex1.Detach(),
                                      this.srv0.Detach(),
                                      this.srv1.Detach()
                                  );
                texture.Swap(ref this.tex0);
                srv.Swap(ref this.srv0);
                this.openHandle0 = this.openHandle1 = 0;
                this.gpuWidth    = width;
                this.gpuHeight   = height;

                if (retired != null)
                {
                    if (Service<InterfaceManager>.GetNullable() is { } im)
                        im.EnqueueDeferredDispose(retired);
                    else
                        retired.RealDispose();
                }
            }

            using var context = default(ComPtr<ID3D11DeviceContext>);
            device->GetImmediateContext(context.GetAddressOf());
            var box = new D3D11_BOX
            {
                right  = (uint)frame.Width,
                bottom = (uint)frame.Height,
                back   = 1
            };
            context.Get()->UpdateSubresource((ID3D11Resource*)this.tex0.Get(), 0, &box, src, (uint)frame.Width * 4, 0);
            this.slot0ValidWidth  = frame.Width;
            this.slot0ValidHeight = frame.Height;
            Volatile.Write(ref this.activeSlot,           0);
            Volatile.Write(ref this.presentedValidWidth,  frame.Width);
            Volatile.Write(ref this.presentedValidHeight, frame.Height);
            _ = Interlocked.Increment(ref this.totalPresents);
            Volatile.Write(ref this.lastBindMs, Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        }
        finally
        {
            // A failed texture allocation must leave a static page available for retry.
            buffer.EndRead(frame.Slot, src, this.pendingPixels?.PixelStamp ?? 0);
        }
    }

    /// <summary>
    /// Releases current D3D11 shared textures so the surface can hibernate without disposing this wrapper.
    /// </summary>
    public void ReleaseCurrentFrame()
    {
        ComPtr<ID3D11Texture2D>          retiredTex0 = default;
        ComPtr<ID3D11Texture2D>          retiredTex1 = default;
        ComPtr<ID3D11ShaderResourceView> retiredSrv0 = default;
        ComPtr<ID3D11ShaderResourceView> retiredSrv1 = default;

        lock (this.handleLock)
        {
            if (this.disposed)
                return;

            this.releaseEpoch++;
            this.ReleasePixels();
            this.handlesDirty       = false;
            this.pendingHandle0     = 0;
            this.pendingHandle1     = 0;
            this.pendingWidth       = 0;
            this.pendingHeight      = 0;
            this.pendingSlot        = 0;
            this.pendingValidWidth  = 0;
            this.pendingValidHeight = 0;
            this.openHandle0        = 0;
            this.openHandle1        = 0;
            this.slot0ValidWidth    = 0;
            this.slot0ValidHeight   = 0;
            this.slot1ValidWidth    = 0;
            this.slot1ValidHeight   = 0;
            Volatile.Write(ref this.activeSlot,           0);
            Volatile.Write(ref this.gpuWidth,             0);
            Volatile.Write(ref this.gpuHeight,            0);
            Volatile.Write(ref this.presentedValidWidth,  0);
            Volatile.Write(ref this.presentedValidHeight, 0);

            retiredTex0.Attach(this.tex0.Detach());
            retiredTex1.Attach(this.tex1.Detach());
            retiredSrv0.Attach(this.srv0.Detach());
            retiredSrv1.Attach(this.srv1.Detach());
        }

        if (retiredTex0.Get() != null || retiredTex1.Get() != null || retiredSrv0.Get() != null || retiredSrv1.Get() != null)
        {
            var retired = new DeferredSlotPair
            (
                retiredTex0.Detach(),
                retiredTex1.Detach(),
                retiredSrv0.Detach(),
                retiredSrv1.Detach()
            );
            if (Service<InterfaceManager>.GetNullable() is { } im)
                im.EnqueueDeferredDispose(retired);
            else
                retired.RealDispose();
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;

        lock (this.handleLock)
        {
            this.ReleasePixels();
            this.handlesDirty   = false;
            this.pendingHandle0 = 0;
            this.pendingHandle1 = 0;
        }

        if (Service<InterfaceManager>.GetNullable() is { } im)
            im.EnqueueDeferredDispose(this);
        else
            ((IDeferredDisposable)this).RealDispose();

        GC.SuppressFinalize(this);
    }

    /// <inheritdoc/>
    void IDeferredDisposable.RealDispose()
    {
        this.srv0.Reset();
        this.srv1.Reset();
        this.tex0.Reset();
        this.tex1.Reset();
        this.openHandle0      = 0;
        this.openHandle1      = 0;
        this.slot0ValidWidth  = 0;
        this.slot0ValidHeight = 0;
        this.slot1ValidWidth  = 0;
        this.slot1ValidHeight = 0;
        Volatile.Write(ref this.gpuWidth,             0);
        Volatile.Write(ref this.gpuHeight,            0);
        Volatile.Write(ref this.presentedValidWidth,  0);
        Volatile.Write(ref this.presentedValidHeight, 0);
    }

    private static bool TryOpenSharedSlot
    (
        ID3D11Device*              device,
        nint                       sharedHandle,
        ID3D11Texture2D**          outTex,
        ID3D11ShaderResourceView** outSrv
    )
    {
        var       iid = typeof(ID3D11Texture2D).GUID;
        using var tex = default(ComPtr<ID3D11Texture2D>);
        var       hr  = device->OpenSharedResource((HANDLE)sharedHandle, &iid, (void**)tex.GetAddressOf());

        if (hr.FAILED || tex.Get() == null)
        {
            Log.Warning
            (
                "[WebViewSharedTextureWrap] OpenSharedResource failed handle=0x{Handle:X} hr=0x{Hr:X8}",
                (long)sharedHandle,
                hr.Value
            );
            return false;
        }

        var       srvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC(tex, D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D);
        using var srv     = default(ComPtr<ID3D11ShaderResourceView>);
        hr = device->CreateShaderResourceView((ID3D11Resource*)tex.Get(), &srvDesc, srv.GetAddressOf());

        if (hr.FAILED || srv.Get() == null)
        {
            Log.Warning
            (
                "[WebViewSharedTextureWrap] CreateShaderResourceView failed handle=0x{Handle:X} hr=0x{Hr:X8}",
                (long)sharedHandle,
                hr.Value
            );
            return false;
        }

        *outTex = tex.Detach();
        *outSrv = srv.Detach();
        return true;
    }

    private sealed class DeferredSlotPair : IDeferredDisposable
    {
        private ComPtr<ID3D11Texture2D>          retiredTex0;
        private ComPtr<ID3D11Texture2D>          retiredTex1;
        private ComPtr<ID3D11ShaderResourceView> retiredSrv0;
        private ComPtr<ID3D11ShaderResourceView> retiredSrv1;

        public DeferredSlotPair
        (
            ID3D11Texture2D*          tex0,
            ID3D11Texture2D*          tex1,
            ID3D11ShaderResourceView* srv0,
            ID3D11ShaderResourceView* srv1
        )
        {
            this.retiredTex0.Attach(tex0);
            this.retiredTex1.Attach(tex1);
            this.retiredSrv0.Attach(srv0);
            this.retiredSrv1.Attach(srv1);
        }

        public void Dispose() => this.RealDispose();

        public void RealDispose()
        {
            this.retiredSrv0.Reset();
            this.retiredSrv1.Reset();
            this.retiredTex0.Reset();
            this.retiredTex1.Reset();
        }
    }
}
