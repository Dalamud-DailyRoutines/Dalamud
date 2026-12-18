using System.Diagnostics;
using System.Runtime.InteropServices;
using Dalamud.Interface.WebView.Protocol;
using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;
using static TerraFX.Interop.DirectX.D3D_DRIVER_TYPE;
using static TerraFX.Interop.DirectX.D3D_FEATURE_LEVEL;
using static TerraFX.Interop.DirectX.DirectX;
using static TerraFX.Interop.DirectX.D3D11;
using static TerraFX.Interop.DirectX.D3D11_BIND_FLAG;
using static TerraFX.Interop.DirectX.D3D11_CREATE_DEVICE_FLAG;
using static TerraFX.Interop.DirectX.D3D11_RESOURCE_MISC_FLAG;
using static TerraFX.Interop.DirectX.D3D11_USAGE;
using static TerraFX.Interop.DirectX.DXGI_FORMAT;

namespace Dalamud.CEFHost;

/// <summary>
/// Owns a dedicated hardware D3D11 device inside CEFHost and copies CEF shared handles
/// into double-buffered cross-process shared textures opened by Dalamud.
/// </summary>
internal sealed unsafe class CEFDX11SharedBuffer : IDisposable
{
    private const int BucketAlign     = 256;
    private const int ShrinkThreshold = 512;
    private const int MaxDimension    = 4096;

    private readonly Lock                      gpuLock = new();
    private readonly HashSet<SurfaceSwapChain> surfaces = new();
    private readonly AutoResetEvent            completion = new(false);
    private readonly Thread                    presenter;

    private ComPtr<ID3D11Device>         device;
    private ComPtr<ID3D11Device1>        device1;
    private ComPtr<ID3D11DeviceContext>  context;
    private ComPtr<ID3D11DeviceContext4> context4;
    private ComPtr<ID3D11Fence>          copyFence;
    private ulong                        copyFenceValue;
    private bool                         disposed;

    private int    copyWaitCount;
    private int    lateCopies;
    private double copyWaitMaxMs;
    private long   copyWaitWindowStart = Stopwatch.GetTimestamp();

    /// <summary>
    /// Initializes the D3D11 hardware device and immediate context.
    /// </summary>
    public CEFDX11SharedBuffer()
    {
        const uint flags = (uint)D3D11_CREATE_DEVICE_BGRA_SUPPORT;
        var featureLevels = stackalloc D3D_FEATURE_LEVEL[]
        {
            D3D_FEATURE_LEVEL_11_1,
            D3D_FEATURE_LEVEL_11_0,
            D3D_FEATURE_LEVEL_10_1
        };
        D3D_FEATURE_LEVEL chosenLevel;

        var hr = D3D11CreateDevice
        (
            null,
            D3D_DRIVER_TYPE_HARDWARE,
            default,
            flags,
            featureLevels,
            3,
            D3D11_SDK_VERSION,
            this.device.GetAddressOf(),
            &chosenLevel,
            this.context.GetAddressOf()
        );
        Marshal.ThrowExceptionForHR(hr);

        var iidDev1  = typeof(ID3D11Device1).GUID;
        var hr1      = this.device.Get()->QueryInterface(&iidDev1, (void**)this.device1.GetAddressOf());
        var hasFence = this.TryCreateCopyFence();
        Program.Log($"d3d11.init ok level={chosenLevel} device1Hr=0x{hr1.Value:X8} hasDevice1={this.device1.Get() != null} fence={hasFence}");
        this.presenter = new Thread(this.PresentCompletedFrames) { IsBackground = true, Name = "WebView GPU completion" };
        this.presenter.Start();
    }

    // Both CEF inputs are borrowed only for this callback. Submit and flush the copy here.
    // The presenter only observes our own fence/query and the destination textures.
    public void SubmitFrame(SurfaceSwapChain chain, nint source, int width, int height, bool accelerated)
    {
        if (source == 0 || width <= 0 || height <= 0)
            return;

        var start = Stopwatch.GetTimestamp();
        lock (this.gpuLock)
        {
            if (this.disposed || chain.Closed)
                return;

            if (chain.Pending)
            {
                // Never overwrite an unpublished slot. CEF may not paint a static page again.
                chain.Repaint = true;
                return;
            }

            this.surfaces.Add(chain);
            using var srcTex = default(ComPtr<ID3D11Texture2D>);
            var rowPitch = (uint)width * 4;
            if (accelerated)
            {
                if (!this.TryOpenCefSharedTexture(source, srcTex.GetAddressOf()))
                    return;

                D3D11_TEXTURE2D_DESC desc;
                srcTex.Get()->GetDesc(&desc);
                width = (int)desc.Width;
                height = (int)desc.Height;
            }

            width = Math.Clamp(width, 1, MaxDimension);
            height = Math.Clamp(height, 1, MaxDimension);
            if (!this.EnsureSurfaceSlotsLocked(chain, width, height))
                return;

            var dst = chain.NextSlot == 0 ? chain.Tex0.Get() : chain.Tex1.Get();
            var box = new D3D11_BOX { right = (uint)width, bottom = (uint)height, back = 1 };
            var ctx = this.context.Get();
            if (accelerated)
                ctx->CopySubresourceRegion((ID3D11Resource*)dst, 0, 0, 0, 0, (ID3D11Resource*)srcTex.Get(), 0, &box);
            else
                ctx->UpdateSubresource((ID3D11Resource*)dst, 0, &box, (void*)source, rowPitch, 0);

            chain.Width = width;
            chain.Height = height;
            chain.Accelerated = accelerated;
            chain.Start = start;
            chain.FenceValue = 0;
            if (this.copyFence.Get() != null && this.context4.Get()->Signal(this.copyFence.Get(), ++this.copyFenceValue).SUCCEEDED)
            {
                chain.FenceValue = this.copyFenceValue;
            }
            else
            {
                // A query belongs to exactly one outstanding copy, including on pre-fence devices.
                if (chain.Query.Get() == null)
                {
                    var desc = new D3D11_QUERY_DESC { Query = D3D11_QUERY.D3D11_QUERY_EVENT };
                    if (this.device.Get()->CreateQuery(&desc, chain.Query.GetAddressOf()).FAILED)
                    {
                        ctx->Flush();
                        Program.Log("d3d11.createQuery failed");
                        return;
                    }
                }

                ctx->End((ID3D11Asynchronous*)chain.Query.Get());
            }

            ctx->Flush();
            chain.Pending = true;
            // This event belongs to the presenter for its entire lifetime. Only poll if registration is unavailable.
            var handle = (HANDLE)this.completion.SafeWaitHandle.DangerousGetHandle();
            chain.Poll = chain.FenceValue == 0 || this.copyFence.Get()->SetEventOnCompletion(chain.FenceValue, handle).FAILED;
            if (chain.Poll)
                this.completion.Set();
        }
    }

    public void ReleaseSurface(SurfaceSwapChain chain)
    {
        lock (this.gpuLock)
        {
            if (this.disposed)
                return;

            this.surfaces.Remove(chain);
            chain.Closed = true;
            chain.Release();
        }
    }

    public void Dispose()
    {
        lock (this.gpuLock)
        {
            if (this.disposed)
                return;
            this.disposed = true;
        }

        this.completion.Set();
        this.presenter.Join();
        foreach (var chain in this.surfaces)
            chain.Release();
        this.surfaces.Clear();
        this.copyFence.Reset();
        this.context4.Reset();
        this.context.Reset();
        this.device1.Reset();
        this.device.Reset();
        this.completion.Dispose();
    }

    private bool TryCreateCopyFence()
    {
        // ID3D11Fence (Windows 10 1703+): lets the wait block on an event that fires exactly when the copy is done,
        // instead of spinning on GetData (which burns a core and, in background processes, oversleeps to the 15.6 ms tick).
        using var device5 = default(ComPtr<ID3D11Device5>);
        var       iidDev5 = typeof(ID3D11Device5).GUID;
        var       iidCtx4 = typeof(ID3D11DeviceContext4).GUID;
        var       iidFnc  = typeof(ID3D11Fence).GUID;

        if (this.device.Get()->QueryInterface(&iidDev5, (void**)device5.GetAddressOf()).FAILED ||
            this.context.Get()->QueryInterface(&iidCtx4, (void**)this.context4.GetAddressOf()).FAILED ||
            device5.Get()->CreateFence(0, D3D11_FENCE_FLAG.D3D11_FENCE_FLAG_NONE, &iidFnc, (void**)this.copyFence.GetAddressOf()).FAILED)
        {
            this.context4.Reset();
            this.copyFence.Reset();
            return false;
        }

        return true;
    }

    private void PresentCompletedFrames()
    {
        var delay = Timeout.Infinite;
        while (true)
        {
            this.completion.WaitOne(delay);
            delay = Timeout.Infinite;
            lock (this.gpuLock)
            {
                if (this.disposed)
                    return;

                // Multiple fence signals can coalesce into one wake-up.
                foreach (var chain in this.surfaces)
                {
                    if (!chain.Pending)
                        continue;

                    var status = this.GetCopyStatus(chain);
                    if (status == CopyStatus.Pending)
                    {
                        if (chain.Poll)
                            delay = 1;
                        continue;
                    }

                    chain.Pending = false;
                    var repaint = chain.Repaint;
                    chain.Repaint = false;
                    if (status == CopyStatus.Failed)
                    {
                        Program.Log($"surface[{chain.Id}] GPU completion failed");
                        continue;
                    }

                    var ms = Stopwatch.GetElapsedTime(chain.Start).TotalMilliseconds;
                    this.RecordCopyWait(ms);
                    var frame = new WebViewIPC.FramePresentedEvent(
                        chain.Id, chain.Handle0, chain.Handle1, chain.AllocWidth, chain.AllocHeight,
                        chain.NextSlot, chain.Width, chain.Height, Math.Round(ms, 3), chain.Accelerated);
                    chain.NextSlot ^= 1;
                    try
                    {
                        chain.Present(frame, repaint);
                    }
                    catch (Exception ex)
                    {
                        Program.Log($"surface[{chain.Id}] present error: {ex.Message}");
                    }
                }
            }
        }
    }

    private enum CopyStatus
    {
        Pending,
        Ready,
        Failed,
    }

    private CopyStatus GetCopyStatus(SurfaceSwapChain chain)
    {
        if (chain.FenceValue != 0)
        {
            var completed = this.copyFence.Get()->GetCompletedValue();
            if (completed == ulong.MaxValue)
                return CopyStatus.Failed;
            return completed >= chain.FenceValue ? CopyStatus.Ready : CopyStatus.Pending;
        }

        uint done = 0;
        // Allow GetData to flush. Some drivers otherwise stop advancing the query on a static page.
        var hr = this.context.Get()->GetData((ID3D11Asynchronous*)chain.Query.Get(), &done, sizeof(uint), 0);
        if (hr.FAILED)
            return CopyStatus.Failed;
        return hr.Value == 0 && done != 0 ? CopyStatus.Ready : CopyStatus.Pending;
    }

    private void RecordCopyWait(double ms)
    {
        this.copyWaitCount++;
        if (ms > 16)
            this.lateCopies++;
        if (ms > this.copyWaitMaxMs)
            this.copyWaitMaxMs = ms;

        if (Stopwatch.GetElapsedTime(this.copyWaitWindowStart).TotalSeconds < 5)
            return;

        if (this.lateCopies > 0)
        {
            Program.Log
            (
                $"d3d11.copyWait {this.lateCopies}/{this.copyWaitCount} completed after 16 ms, max {this.copyWaitMaxMs:F1} ms"
            );
        }

        this.copyWaitCount       = 0;
        this.lateCopies          = 0;
        this.copyWaitMaxMs       = 0;
        this.copyWaitWindowStart = Stopwatch.GetTimestamp();
    }

    private bool EnsureSurfaceSlotsLocked(SurfaceSwapChain chain, int reqW, int reqH)
    {
        var neededW = AlignBucket(reqW);
        var neededH = AlignBucket(reqH);

        if (chain.Handle0               != 0                 &&
            chain.Handle1               != 0                 &&
            reqW                        <= chain.AllocWidth  &&
            reqH                        <= chain.AllocHeight &&
            chain.AllocWidth  - neededW < ShrinkThreshold    &&
            chain.AllocHeight - neededH < ShrinkThreshold)
        {
            return true;
        }

        chain.Release();
        return this.CreateSharedTexturePair(neededW, neededH, chain);
    }

    private static int AlignBucket(int v) =>
        Math.Clamp((v + BucketAlign - 1) / BucketAlign * BucketAlign, BucketAlign, MaxDimension);

    private bool CreateSharedTexturePair(int width, int height, SurfaceSwapChain chain)
    {
        var desc = new D3D11_TEXTURE2D_DESC
        {
            Width          = (uint)width,
            Height         = (uint)height,
            MipLevels      = 1,
            ArraySize      = 1,
            Format         = DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc     = new(1, 0),
            Usage          = D3D11_USAGE_DEFAULT,
            BindFlags      = (uint)(D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET),
            CPUAccessFlags = 0,
            MiscFlags      = (uint)D3D11_RESOURCE_MISC_SHARED
        };

        using var tex0 = default(ComPtr<ID3D11Texture2D>);
        using var tex1 = default(ComPtr<ID3D11Texture2D>);
        var       hr0  = this.device.Get()->CreateTexture2D(&desc, null, tex0.GetAddressOf());
        var       hr1  = this.device.Get()->CreateTexture2D(&desc, null, tex1.GetAddressOf());

        if (hr0.FAILED || hr1.FAILED)
        {
            Program.Log($"d3d11.createPair failed {width}x{height} hr0=0x{hr0.Value:X8} hr1=0x{hr1.Value:X8}");
            return false;
        }

        if (!TryGetSharedHandle(tex0.Get(), out var h0) || !TryGetSharedHandle(tex1.Get(), out var h1))
        {
            Program.Log($"d3d11.getSharedHandle failed {width}x{height}");
            return false;
        }

        chain.Tex0.Attach(tex0.Detach());
        chain.Tex1.Attach(tex1.Detach());
        chain.Handle0     = h0;
        chain.Handle1     = h1;
        chain.AllocWidth  = width;
        chain.AllocHeight = height;
        chain.NextSlot    = 0;
        return true;
    }

    private bool TryOpenCefSharedTexture(nint sharedHandle, ID3D11Texture2D** outTex)
    {
        var iid = typeof(ID3D11Texture2D).GUID;
        var hr1 = 0;

        if (this.device1.Get() != null)
        {
            var res1 = this.device1.Get()->OpenSharedResource1((HANDLE)sharedHandle, &iid, (void**)outTex);
            hr1 = res1.Value;
            if (res1.SUCCEEDED && *outTex != null)
                return true;
        }

        var res0 = this.device.Get()->OpenSharedResource((HANDLE)sharedHandle, &iid, (void**)outTex);
        if (res0.SUCCEEDED && *outTex != null)
            return true;

        Program.Log
        (
            $"d3d11.openCefHandle failed handle=0x{sharedHandle:X} hr1=0x{hr1:X8} hr0=0x{res0.Value:X8}"
        );
        return false;
    }

    private static bool TryGetSharedHandle(ID3D11Texture2D* tex, out nint sharedHandle)
    {
        sharedHandle = 0;
        var       iid     = typeof(IDXGIResource).GUID;
        using var dxgiRes = default(ComPtr<IDXGIResource>);
        if (tex->QueryInterface(&iid, (void**)dxgiRes.GetAddressOf()).FAILED || dxgiRes.Get() == null)
            return false;

        HANDLE handle;
        if (dxgiRes.Get()->GetSharedHandle(&handle).FAILED || handle == HANDLE.NULL)
            return false;

        sharedHandle = (nint)handle.Value;
        return true;
    }

    // One instance per browser lifetime, even when a reopened window reuses its IPC id.
    internal sealed class SurfaceSwapChain(string id, Action<WebViewIPC.FramePresentedEvent, bool> present)
    {
        public readonly string Id = id;
        public readonly Action<WebViewIPC.FramePresentedEvent, bool> Present = present;
        public ComPtr<ID3D11Query> Query;
        public ulong FenceValue;
        public long Start;
        public int Width;
        public int Height;
        public bool Accelerated;
        public bool Closed;
        public bool Pending;
        public bool Poll;
        public bool Repaint;
        public ComPtr<ID3D11Texture2D> Tex0;
        public ComPtr<ID3D11Texture2D> Tex1;
        public nint                    Handle0;
        public nint                    Handle1;
        public int                     AllocWidth;
        public int                     AllocHeight;
        public int                     NextSlot;

        public void Release()
        {
            this.Query.Reset();
            this.Tex0.Reset();
            this.Tex1.Reset();
            this.Handle0     = 0;
            this.Handle1     = 0;
            this.AllocWidth  = 0;
            this.AllocHeight = 0;
            this.NextSlot    = 0;
        }
    }
}
