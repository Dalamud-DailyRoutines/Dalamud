using System.Diagnostics;
using System.Runtime.InteropServices;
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

    private readonly Lock                                 gpuLock  = new();
    private readonly Dictionary<string, SurfaceSwapChain> surfaces = new(StringComparer.Ordinal);

    private ComPtr<ID3D11Device>        device;
    private ComPtr<ID3D11Device1>       device1;
    private ComPtr<ID3D11DeviceContext> context;
    private ComPtr<ID3D11Query>         copyFenceQuery;
    private bool                        disposed;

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

        var iidDev1 = typeof(ID3D11Device1).GUID;
        var hr1     = this.device.Get()->QueryInterface(&iidDev1, (void**)this.device1.GetAddressOf());
        var qDesc = new D3D11_QUERY_DESC
        {
            Query     = D3D11_QUERY.D3D11_QUERY_EVENT,
            MiscFlags = 0
        };
        var qHr = this.device.Get()->CreateQuery(&qDesc, this.copyFenceQuery.GetAddressOf());
        Program.Log
        (
            $"d3d11.init ok level={chosenLevel} device1Hr=0x{hr1.Value:X8} " +
            $"hasDevice1={this.device1.Get() != null} queryHr=0x{qHr.Value:X8}"
        );
    }

    /// <summary>
    /// Ensures a double-buffered shared texture pair exists for the requested surface dimensions.
    /// </summary>
    public bool EnsureSurfaceSlots
    (
        string   surfaceId,
        int      width,
        int      height,
        out nint handle0,
        out nint handle1,
        out bool handlesChanged
    )
    {
        handle0        = 0;
        handle1        = 0;
        handlesChanged = false;
        if (this.disposed || width <= 0 || height <= 0)
            return false;

        lock (this.gpuLock)
        {
            if (this.disposed || this.device.Get() == null)
                return false;

            if (!this.surfaces.TryGetValue(surfaceId, out var chain))
            {
                chain                    = new SurfaceSwapChain();
                this.surfaces[surfaceId] = chain;
            }

            if (chain.AllocWidth >= width && chain.AllocHeight >= height && chain.Handle0 != 0 && chain.Handle1 != 0)
            {
                handle0 = chain.Handle0;
                handle1 = chain.Handle1;
                return true;
            }

            var neededW = AlignBucket(width);
            var neededH = AlignBucket(height);
            chain.Release();
            if (!this.CreateSharedTexturePair(neededW, neededH, chain))
                return false;

            handle0        = chain.Handle0;
            handle1        = chain.Handle1;
            handlesChanged = true;
            return true;
        }
    }

    /// <summary>
    /// Performs a GPU-to-GPU sub-rect copy from CEF's accelerated handle into the next swap slot.
    /// </summary>
    public bool CopyAcceleratedFrame
    (
        string     surfaceId,
        nint       cefSharedHandle,
        int        width,
        int        height,
        out int    slotIndex,
        out nint   handle0,
        out nint   handle1,
        out int    allocW,
        out int    allocH,
        out int    validW,
        out int    validH,
        out bool   handlesChanged,
        out double copyMs
    )
    {
        slotIndex      = 0;
        handle0        = 0;
        handle1        = 0;
        allocW         = 0;
        allocH         = 0;
        validW         = 0;
        validH         = 0;
        handlesChanged = false;
        copyMs         = 0.0;

        if (this.disposed || cefSharedHandle == 0 || width <= 0 || height <= 0)
            return false;

        var startTs = Stopwatch.GetTimestamp();

        lock (this.gpuLock)
        {
            if (this.disposed || this.device.Get() == null || this.context.Get() == null)
                return false;

            using var srcTex = default(ComPtr<ID3D11Texture2D>);
            if (!this.TryOpenCefSharedTexture(cefSharedHandle, srcTex.GetAddressOf()))
                return false;

            D3D11_TEXTURE2D_DESC srcDesc;
            srcTex.Get()->GetDesc(&srcDesc);
            var texW = Math.Clamp((int)srcDesc.Width,  1, MaxDimension);
            var texH = Math.Clamp((int)srcDesc.Height, 1, MaxDimension);

            if (!this.EnsureSurfaceSlotsLocked(surfaceId, texW, texH, out var chain, out handlesChanged))
                return false;

            var slot = chain.NextSlot;
            var dstTex = slot == 1 ?
                             chain.Tex1.Get() :
                             chain.Tex0.Get();
            if (dstTex == null)
                return false;

            var srcBox = new D3D11_BOX
            {
                left   = 0,
                top    = 0,
                front  = 0,
                right  = (uint)texW,
                bottom = (uint)texH,
                back   = 1
            };
            this.context.Get()->CopySubresourceRegion
            (
                (ID3D11Resource*)dstTex,
                0,
                0,
                0,
                0,
                (ID3D11Resource*)srcTex.Get(),
                0,
                &srcBox
            );
            if (!this.WaitForCopyCompletion())
                return false;

            chain.NextSlot = slot == 0 ?
                                 1 :
                                 0;
            slotIndex = slot;
            handle0   = chain.Handle0;
            handle1   = chain.Handle1;
            allocW    = chain.AllocWidth;
            allocH    = chain.AllocHeight;
            validW    = texW;
            validH    = texH;
            copyMs    = Stopwatch.GetElapsedTime(startTs).TotalMilliseconds;
            return true;
        }
    }

    /// <summary>
    /// Fallback software buffer upload via UpdateSubresource when OnAcceleratedPaint is unavailable.
    /// </summary>
    public bool UploadSoftwareFrame
    (
        string     surfaceId,
        nint       bgraPtr,
        int        width,
        int        height,
        out int    slotIndex,
        out nint   handle0,
        out nint   handle1,
        out int    allocW,
        out int    allocH,
        out bool   handlesChanged,
        out double copyMs
    )
    {
        slotIndex      = 0;
        handle0        = 0;
        handle1        = 0;
        allocW         = 0;
        allocH         = 0;
        handlesChanged = false;
        copyMs         = 0.0;

        if (this.disposed || bgraPtr == 0 || width <= 0 || height <= 0)
            return false;

        var clampedW = Math.Clamp(width,  1, MaxDimension);
        var clampedH = Math.Clamp(height, 1, MaxDimension);
        var startTs  = Stopwatch.GetTimestamp();

        lock (this.gpuLock)
        {
            if (this.disposed || this.device.Get() == null || this.context.Get() == null)
                return false;

            if (!this.EnsureSurfaceSlotsLocked(surfaceId, clampedW, clampedH, out var chain, out handlesChanged))
                return false;

            var slot = chain.NextSlot;
            var dstTex = slot == 1 ?
                             chain.Tex1.Get() :
                             chain.Tex0.Get();
            if (dstTex == null)
                return false;

            var dstBox = new D3D11_BOX
            {
                left   = 0,
                top    = 0,
                front  = 0,
                right  = (uint)clampedW,
                bottom = (uint)clampedH,
                back   = 1
            };
            this.context.Get()->UpdateSubresource
            (
                (ID3D11Resource*)dstTex,
                0,
                &dstBox,
                (void*)bgraPtr,
                (uint)(width * 4),
                0
            );
            if (!this.WaitForCopyCompletion())
                return false;

            chain.NextSlot = slot == 0 ?
                                 1 :
                                 0;
            slotIndex = slot;
            handle0   = chain.Handle0;
            handle1   = chain.Handle1;
            allocW    = chain.AllocWidth;
            allocH    = chain.AllocHeight;
            copyMs    = Stopwatch.GetElapsedTime(startTs).TotalMilliseconds;
            return true;
        }
    }

    /// <summary>
    /// Releases the shared swap textures associated with a closed surface.
    /// </summary>
    public void ReleaseSurface(string surfaceId)
    {
        lock (this.gpuLock)
        {
            if (this.surfaces.Remove(surfaceId, out var chain))
                chain.Release();
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (this.gpuLock)
        {
            if (this.disposed)
                return;

            this.disposed = true;
            foreach (var chain in this.surfaces.Values)
                chain.Release();

            this.surfaces.Clear();
            this.copyFenceQuery.Reset();
            this.context.Reset();
            this.device1.Reset();
            this.device.Reset();
        }
    }

    private bool WaitForCopyCompletion()
    {
        var query = this.copyFenceQuery.Get();

        if (query == null)
        {
            this.context.Get()->Flush();
            return true;
        }

        this.context.Get()->End((ID3D11Asynchronous*)query);
        this.context.Get()->Flush();

        uint done      = 0;
        var  waitStart = Stopwatch.GetTimestamp();

        while (Stopwatch.GetElapsedTime(waitStart).TotalMilliseconds < 8.0)
        {
            var hr = this.context.Get()->GetData((ID3D11Asynchronous*)query, &done, sizeof(uint), 0);

            switch (hr.Value)
            {
                case 0 when done != 0:
                    return true;
                case < 0:
                    return false;
            }

            Thread.SpinWait(64);
        }

        return false;
    }

    private bool EnsureSurfaceSlotsLocked
    (
        string               surfaceId,
        int                  reqW,
        int                  reqH,
        out SurfaceSwapChain chain,
        out bool             handlesChanged
    )
    {
        handlesChanged = false;

        if (!this.surfaces.TryGetValue(surfaceId, out chain!))
        {
            chain                    = new SurfaceSwapChain();
            this.surfaces[surfaceId] = chain;
        }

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
        if (!this.CreateSharedTexturePair(neededW, neededH, chain))
            return false;

        handlesChanged = true;
        return true;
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

    private sealed class SurfaceSwapChain
    {
        public ComPtr<ID3D11Texture2D> Tex0;
        public ComPtr<ID3D11Texture2D> Tex1;
        public nint                    Handle0;
        public nint                    Handle1;
        public int                     AllocWidth;
        public int                     AllocHeight;
        public int                     NextSlot;

        public void Release()
        {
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
