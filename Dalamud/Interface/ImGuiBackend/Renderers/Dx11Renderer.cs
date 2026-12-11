using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Dalamud.Bindings.ImGui;
using Dalamud.Game;
using Dalamud.Interface.ImGuiBackend.Helpers.D3D11;
using Dalamud.Interface.Textures;
using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.Textures.TextureWraps.Internal;
using Dalamud.Interface.Utility;
using Dalamud.Utility;
using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;
using static TerraFX.Interop.Windows.Windows;

namespace Dalamud.Interface.ImGuiBackend.Renderers;

/// <summary>
///     Deals with rendering ImGui using DirectX 11.
///     See https://github.com/ocornut/imgui/blob/master/examples/imgui_impl_dx11.cpp for the original implementation.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
[SuppressMessage
(
    "StyleCop.CSharp.LayoutRules",
    "SA1519:Braces should not be omitted from multi-line child statement",
    Justification = "Multiple fixed/using scopes"
)]
internal unsafe partial class Dx11Renderer : IImGuiRenderer
{
    private readonly List<IDalamudTextureWrap> fontTextures = [];
    private readonly D3D_FEATURE_LEVEL         featureLevel;
    private readonly ViewportHandler           viewportHandler;
    private readonly nint                      renderNamePtr;
    private readonly DXGI_FORMAT               rtvFormat;
    private readonly ViewportData              mainViewport;

    private bool    releaseUnmanagedResourceCalled;
    private bool    deviceObjectsInitialized;
    private bool    hasProjectionBufferData;
    private Vector2 lastDisplayPos;
    private Vector2 lastDisplaySize;

    private ComPtr<ID3D11Device>            device;
    private ComPtr<ID3D11DeviceContext>     context;
    private ComPtr<ID3D11VertexShader>      vertexShader;
    private ComPtr<ID3D11PixelShader>       pixelShader;
    private ComPtr<ID3D11SamplerState>      sampler;
    private ComPtr<ID3D11InputLayout>       inputLayout;
    private ComPtr<ID3D11Buffer>            vertexConstantBuffer;
    private ComPtr<ID3D11BlendState>        blendState;
    private ComPtr<ID3D11RasterizerState>   rasterizerState;
    private ComPtr<ID3D11DepthStencilState> depthStencilState;
    private ComPtr<ID3D11Buffer>            vertexBuffer;
    private ComPtr<ID3D11Buffer>            indexBuffer;
    private int                             vertexBufferSize;
    private int                             indexBufferSize;

    private ComPtr<ID3D11VertexShader> blurFullscreenVertexShader;
    private ComPtr<ID3D11PixelShader>  kawaseDownsamplePixelShader;
    private ComPtr<ID3D11PixelShader>  kawaseUpsamplePixelShader;
    private ComPtr<ID3D11PixelShader>  kawaseUpsampleCompositePixelShader;
    private ComPtr<ID3D11Buffer>       blurConstantBuffer;
    private ComPtr<ID3D11SamplerState> blurClampSampler;
    private ComPtr<ID3D11BlendState>   blurBlendState;

    private ComPtr<ID3D11Texture2D>          blurCaptureTexture;
    private ComPtr<ID3D11ShaderResourceView> blurCaptureSrv;
    private ComPtr<ID3D11Texture2D>          blurHalfTexture;
    private ComPtr<ID3D11ShaderResourceView> blurHalfSrv;
    private ComPtr<ID3D11RenderTargetView>   blurHalfRtv;
    private ComPtr<ID3D11Texture2D>          blurQuarterTexture;
    private ComPtr<ID3D11ShaderResourceView> blurQuarterSrv;
    private ComPtr<ID3D11RenderTargetView>   blurQuarterRtv;
    private ComPtr<ID3D11Texture2D>          blurEighthTexture;
    private ComPtr<ID3D11ShaderResourceView> blurEighthSrv;
    private ComPtr<ID3D11RenderTargetView>   blurEighthRtv;
    private ComPtr<ID3D11Texture2D>          blurNoiseTexture;
    private ComPtr<ID3D11ShaderResourceView> blurNoiseSrv;
    private int                              blurTexWidth;
    private int                              blurTexHeight;
    private DXGI_FORMAT                      blurTexFormat;

    private ComPtr<IDCompositionDevice> dcompDevice;

    /// <summary>
    ///     Initializes a new instance of the <see cref="Dx11Renderer" /> class.
    /// </summary>
    /// <param name="swapChain">The swap chain.</param>
    /// <param name="device">A pointer to an instance of <see cref="ID3D11Device" />.</param>
    /// <param name="context">A pointer to an instance of <see cref="ID3D11DeviceContext" />.</param>
    public Dx11Renderer(IDXGISwapChain* swapChain, ID3D11Device* device, ID3D11DeviceContext* context)
    {
        var io = ImGui.GetIO();
        if (ImGui.GetIO().Handle->BackendRendererName is not null)
            throw new InvalidOperationException("ImGui backend renderer seems to be have been already attached.");

        try
        {
            DXGI_SWAP_CHAIN_DESC desc;
            swapChain->GetDesc(&desc).ThrowOnError();
            rtvFormat    = desc.BufferDesc.Format;
            this.device  = new(device);
            this.context = new(context);
            featureLevel = device->GetFeatureLevel();

            io.BackendFlags |= ImGuiBackendFlags.RendererHasVtxOffset | ImGuiBackendFlags.RendererHasViewports;

            renderNamePtr                  = Marshal.StringToHGlobalAnsi("imgui_impl_dx11_c#");
            io.Handle->BackendRendererName = (byte*)renderNamePtr;

            if (io.ConfigFlags.HasFlag(ImGuiConfigFlags.ViewportsEnable))
            {
                try
                {
                    fixed (IDCompositionDevice** pp = &dcompDevice.GetPinnableReference())
                    fixed (Guid* piidDCompositionDevice = &IID.IID_IDCompositionDevice)
                        DirectX.DCompositionCreateDevice(null, piidDCompositionDevice, (void**)pp).ThrowOnError();
                }
                catch
                {
                    // don't care; not using DComposition then
                }

                viewportHandler = new(this);
            }

            mainViewport = ViewportData.Create(this, swapChain, null, null);
            var vp = ImGui.GetPlatformIO().Viewports[0];
            vp.RendererUserData = mainViewport.Handle;
        }
        catch
        {
            ReleaseUnmanagedResources();
            throw;
        }
    }

    /// <summary>
    ///     Finalizes an instance of the <see cref="Dx11Renderer" /> class.
    /// </summary>
    ~Dx11Renderer() => ReleaseUnmanagedResources();

    /// <inheritdoc />
    public void Dispose()
    {
        ReleaseUnmanagedResources();
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc />
    public void OnNewFrame()
    {
        if (!deviceObjectsInitialized)
            EnsureDeviceObjects();
    }

    /// <inheritdoc />
    public void OnPreResize() => mainViewport.ResetBuffers();

    /// <inheritdoc />
    public void OnPostResize(int width, int height) => mainViewport.ResizeBuffers(width, height, false);

    /// <inheritdoc />
    public void RenderDrawData(ImDrawDataPtr drawData) =>
        mainViewport.Draw(drawData, mainViewport.SwapChain == null);

    /// <summary>
    ///     Rebuilds font texture.
    /// </summary>
    public void RebuildFontTexture()
    {
        foreach (var fontResourceView in fontTextures)
            fontResourceView.Dispose();
        fontTextures.Clear();

        CreateFontsTexture();
    }

    /// <inheritdoc />
    public IDalamudTextureWrap CreateTexture2D
    (
        ReadOnlySpan<byte>        data,
        RawImageSpecification     specs,
        bool                      cpuRead,
        bool                      cpuWrite,
        bool                      allowRenderTarget,
        [CallerMemberName] string debugName = ""
    )
    {
        if (cpuRead && cpuWrite)
            throw new ArgumentException("cpuRead and cpuWrite cannot be set at the same time.");

        var cpuaf = default(D3D11_CPU_ACCESS_FLAG);
        if (cpuRead)
            cpuaf |= D3D11_CPU_ACCESS_FLAG.D3D11_CPU_ACCESS_READ;
        if (cpuWrite)
            cpuaf |= D3D11_CPU_ACCESS_FLAG.D3D11_CPU_ACCESS_WRITE;

        D3D11_USAGE usage;
        if (cpuRead)
            usage = D3D11_USAGE.D3D11_USAGE_STAGING;
        else if (cpuWrite)
            usage = D3D11_USAGE.D3D11_USAGE_DYNAMIC;
        else
            usage = D3D11_USAGE.D3D11_USAGE_DEFAULT;

        var texDesc = new D3D11_TEXTURE2D_DESC
        {
            Width      = (uint)specs.Width,
            Height     = (uint)specs.Height,
            MipLevels  = 1,
            ArraySize  = 1,
            Format     = specs.Format,
            SampleDesc = new(1, 0),
            Usage      = usage,
            BindFlags = (uint)(D3D11_BIND_FLAG.D3D11_BIND_SHADER_RESOURCE |
                               (allowRenderTarget ?
                                    D3D11_BIND_FLAG.D3D11_BIND_RENDER_TARGET :
                                    0)),
            CPUAccessFlags = (uint)cpuaf,
            MiscFlags      = 0
        };
        using var texture = default(ComPtr<ID3D11Texture2D>);

        if (data.IsEmpty)
            Marshal.ThrowExceptionForHR(device.Get()->CreateTexture2D(&texDesc, null, texture.GetAddressOf()));
        else
        {
            fixed (void* dataPtr = data)
            {
                var subrdata = new D3D11_SUBRESOURCE_DATA { pSysMem = dataPtr, SysMemPitch = (uint)specs.Pitch };
                Marshal.ThrowExceptionForHR
                (
                    device.Get()->CreateTexture2D(&texDesc, &subrdata, texture.GetAddressOf())
                );
            }
        }

        texture.Get()->SetDebugName($"Texture:{debugName}:SRV");

        using var srvTemp = default(ComPtr<ID3D11ShaderResourceView>);
        var srvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC
        (
            texture,
            D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D
        );
        device.Get()->CreateShaderResourceView((ID3D11Resource*)texture.Get(), &srvDesc, srvTemp.GetAddressOf())
            .ThrowOnError();
        srvTemp.Get()->SetDebugName($"Texture:{debugName}:SRV");

        return new UnknownTextureWrap((IUnknown*)srvTemp.Get(), specs.Width, specs.Height, true);
    }

    private void RenderDrawDataInternal
    (
        ID3D11Texture2D*        renderTargetTexture,
        ID3D11RenderTargetView* renderTargetView,
        ImDrawDataPtr           drawData,
        bool                    clearRenderTarget
    )
    {
        // Do nothing when there's nothing to draw
        if (drawData.IsNull || !drawData.Valid)
            return;

        // Avoid rendering when minimized
        if (drawData.DisplaySize.X <= 0 || drawData.DisplaySize.Y <= 0)
            return;

        var cmdLists          = new Span<ImDrawListPtr>(drawData.Handle->CmdLists, drawData.Handle->CmdListsCount);
        var hasGeometry       = drawData is { TotalVtxCount: > 0, TotalIdxCount: > 0 };
        var hasBlurCallback   = false;
        var hasCustomCallback = false;

        foreach (ref var cmdList in cmdLists)
        {
            var cmds = new ImVectorWrapper<ImDrawCmd>(cmdList.Handle->CmdBuffer.ToUntyped());

            foreach (ref var cmd in cmds.DataSpan)
            {
                var cb = (nint)cmd.UserCallback;
                if (cb == (nint)ImDrawCallbackEnum.Empty || cb == (nint)ImDrawCallbackEnum.ResetRenderState)
                    continue;

                if (cb == (nint)CustomImDrawCallbackEnum.Blur)
                    hasBlurCallback = true;
                else
                    hasCustomCallback = true;
            }
        }

        if (!hasGeometry && !hasBlurCallback && !hasCustomCallback)
        {
            if (clearRenderTarget)
            {
                const int RtvCount = D3D11.D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT;
                var       prevRtvs = stackalloc ID3D11RenderTargetView*[RtvCount];
                using var prevDsv  = default(ComPtr<ID3D11DepthStencilView>);
                var       ctxClear = context.Get();
                ctxClear->OMGetRenderTargets(RtvCount, prevRtvs, prevDsv.GetAddressOf());

                ctxClear->OMSetRenderTargets(1, &renderTargetView, null);
                var clearColor = default(Vector4);
                ctxClear->ClearRenderTargetView(renderTargetView, (float*)&clearColor);

                var prevRtvCount = (uint)RtvCount;
                while (prevRtvCount > 0 && prevRtvs[prevRtvCount - 1] is null)
                    prevRtvCount--;

                ctxClear->OMSetRenderTargets(prevRtvCount, prevRtvs, prevDsv);

                for (var i = 0; i < RtvCount; i++)
                    if (prevRtvs[i] is not null)
                        prevRtvs[i]->Release();
            }

            return;
        }

        // Create and grow vertex/index buffers if needed
        if (hasGeometry)
        {
            if (vertexBufferSize < drawData.TotalVtxCount)
                vertexBuffer.Dispose();

            if (vertexBuffer.Get() is null)
            {
                vertexBufferSize = drawData.TotalVtxCount + 8192;
                var desc = new D3D11_BUFFER_DESC
                (
                    (uint)(sizeof(ImDrawVert) * vertexBufferSize),
                    (uint)D3D11_BIND_FLAG.D3D11_BIND_VERTEX_BUFFER,
                    D3D11_USAGE.D3D11_USAGE_DYNAMIC,
                    (uint)D3D11_CPU_ACCESS_FLAG.D3D11_CPU_ACCESS_WRITE
                );
                var buffer = default(ID3D11Buffer*);
                device.Get()->CreateBuffer(&desc, null, &buffer).ThrowOnError();
                vertexBuffer.Attach(buffer);
            }

            if (indexBufferSize < drawData.TotalIdxCount)
                indexBuffer.Dispose();

            if (indexBuffer.Get() is null)
            {
                indexBufferSize = drawData.TotalIdxCount + 16384;
                var desc = new D3D11_BUFFER_DESC
                (
                    (uint)(sizeof(ushort) * indexBufferSize),
                    (uint)D3D11_BIND_FLAG.D3D11_BIND_INDEX_BUFFER,
                    D3D11_USAGE.D3D11_USAGE_DYNAMIC,
                    (uint)D3D11_CPU_ACCESS_FLAG.D3D11_CPU_ACCESS_WRITE
                );
                var buffer = default(ID3D11Buffer*);
                device.Get()->CreateBuffer(&desc, null, &buffer).ThrowOnError();
                indexBuffer.Attach(buffer);
            }
        }

        var fullStateBackup    = default(D3D11DeviceContextStateBackup);
        var minimalStateBackup = default(D3D11DeviceContextStateBackup.Minimal);
        if (hasCustomCallback)
            fullStateBackup = new D3D11DeviceContextStateBackup(featureLevel, context.Get());
        else
            minimalStateBackup = D3D11DeviceContextStateBackup.Minimal.From(context.Get(), hasBlurCallback);

        try
        {
            // Set up render target after capturing previous context state
            context.Get()->OMSetRenderTargets(1, &renderTargetView, null);

            if (clearRenderTarget)
            {
                var color = default(Vector4);
                context.Get()->ClearRenderTargetView(renderTargetView, (float*)&color);
            }

            // Setup desired DX state
            SetupRenderState(drawData);

            var updateProjection = !hasProjectionBufferData || lastDisplayPos != drawData.DisplayPos || lastDisplaySize != drawData.DisplaySize;

            if (hasGeometry || updateProjection)
            {
                var vertexMapped   = false;
                var indexMapped    = false;
                var constantMapped = false;

                try
                {
                    if (hasGeometry)
                    {
                        // Upload vertex/index data into a single contiguous GPU buffer.
                        var vertexData = default(D3D11_MAPPED_SUBRESOURCE);
                        var indexData  = default(D3D11_MAPPED_SUBRESOURCE);
                        context.Get()->Map
                        (
                            (ID3D11Resource*)vertexBuffer.Get(),
                            0,
                            D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                            0,
                            &vertexData
                        ).ThrowOnError();
                        vertexMapped = true;
                        context.Get()->Map
                        (
                            (ID3D11Resource*)indexBuffer.Get(),
                            0,
                            D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                            0,
                            &indexData
                        ).ThrowOnError();
                        indexMapped = true;

                        var targetVertices = new Span<ImDrawVert>(vertexData.pData, vertexBufferSize);
                        var targetIndices  = new Span<ushort>(indexData.pData, indexBufferSize);

                        foreach (ref var cmdList in cmdLists)
                        {
                            var vertices = new ImVectorWrapper<ImDrawVert>(cmdList.Handle->VtxBuffer.ToUntyped());
                            var indices  = new ImVectorWrapper<ushort>(cmdList.Handle->IdxBuffer.ToUntyped());

                            vertices.DataSpan.CopyTo(targetVertices);
                            indices.DataSpan.CopyTo(targetIndices);

                            targetVertices = targetVertices[vertices.Length..];
                            targetIndices  = targetIndices[indices.Length..];
                        }
                    }

                    if (updateProjection)
                    {
                        // Setup orthographic projection matrix into our constant buffer.
                        // Our visible imgui space lies from DisplayPos (LT) to DisplayPos+DisplaySize (RB).
                        // DisplayPos is (0,0) for single viewport apps.
                        var constantBufferData = default(D3D11_MAPPED_SUBRESOURCE);
                        context.Get()->Map
                        (
                            (ID3D11Resource*)vertexConstantBuffer.Get(),
                            0,
                            D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                            0,
                            &constantBufferData
                        ).ThrowOnError();
                        constantMapped = true;
                        *(Matrix4x4*)constantBufferData.pData = Matrix4x4.CreateOrthographicOffCenter
                        (
                            drawData.DisplayPos.X,
                            drawData.DisplayPos.X + drawData.DisplaySize.X,
                            drawData.DisplayPos.Y + drawData.DisplaySize.Y,
                            drawData.DisplayPos.Y,
                            1f,
                            0f
                        );
                        lastDisplayPos          = drawData.DisplayPos;
                        lastDisplaySize         = drawData.DisplaySize;
                        hasProjectionBufferData = true;
                    }
                }
                finally
                {
                    if (vertexMapped)
                        context.Get()->Unmap((ID3D11Resource*)vertexBuffer.Get(), 0);
                    if (indexMapped)
                        context.Get()->Unmap((ID3D11Resource*)indexBuffer.Get(), 0);
                    if (constantMapped)
                        context.Get()->Unmap((ID3D11Resource*)vertexConstantBuffer.Get(), 0);
                }
            }

            // Render command lists
            // (Because we merged all buffers into a single one, we maintain our own offset into them)
            var vertexOffset = 0;
            var indexOffset  = 0;
            var clipOff      = new Vector4(drawData.DisplayPos, drawData.DisplayPos.X, drawData.DisplayPos.Y);

            foreach (ref var cmdList in cmdLists)
            {
                var cmds = new ImVectorWrapper<ImDrawCmd>(cmdList.Handle->CmdBuffer.ToUntyped());

                foreach (ref var cmd in cmds.DataSpan)
                {
                    switch ((ImDrawCallbackEnum)(nint)cmd.UserCallback)
                    {
                        case ImDrawCallbackEnum.Empty:
                        {
                            var clipV4   = cmd.ClipRect - clipOff;
                            var clipRect = new RECT((int)clipV4.X, (int)clipV4.Y, (int)clipV4.Z, (int)clipV4.W);

                            // Skip the draw if nothing would be visible
                            if (clipRect.left >= clipRect.right || clipRect.top >= clipRect.bottom)
                                continue;

                            context.Get()->RSSetScissorRects(1, &clipRect);

                            // Bind texture and draw
                            var srv = (ID3D11ShaderResourceView*)cmd.TextureId.Handle;
                            context.Get()->PSSetShaderResources(0, 1, &srv);
                            context.Get()->DrawIndexed
                            (
                                cmd.ElemCount,
                                (uint)(cmd.IdxOffset + indexOffset),
                                (int)(cmd.VtxOffset  + vertexOffset)
                            );
                            break;
                        }

                        case ImDrawCallbackEnum.ResetRenderState:
                        {
                            // Special callback value used by the user to request the renderer to reset render state.
                            SetupRenderState(drawData);
                            break;
                        }

                        default:
                        {
                            if ((nint)cmd.UserCallback == (nint)CustomImDrawCallbackEnum.Blur)
                            {
                                var data            = (BlurCallbackData*)cmd.UserCallbackData;
                                var blurStrength    = data->BlurStrength;
                                var rounding        = data->Rounding;
                                var tintColor       = data->TintColor;
                                var luminosityColor = data->LuminosityColor;
                                var noiseOpacity    = data->NoiseOpacity;
                                BlurCallbackDataPool.Return(data);

                                var blurV4 = cmd.ClipRect - clipOff;
                                if (blurV4.X >= blurV4.Z || blurV4.Y >= blurV4.W)
                                    break;

                                var w = (int)drawData.DisplaySize.X;
                                var h = (int)drawData.DisplaySize.Y;

                                // Query format from the live RT texture and ensure intermediates exist
                                D3D11_TEXTURE2D_DESC rtDesc;
                                renderTargetTexture->GetDesc(&rtDesc);
                                EnsureBlurTextures(w, h, rtDesc.Format);

                                // Clear all bindings from previous commands
                                ID3D11ShaderResourceView* nullSrv = null;
                                for (uint s = 0; s < 8; s++)
                                    context.Get()->PSSetShaderResources(s, 1, &nullSrv);
                                context.Get()->OMSetRenderTargets(0, null, null);

                                // Snapshot the current RT into the capture texture
                                context.Get()->CopyResource
                                (
                                    (ID3D11Resource*)blurCaptureTexture.Get(),
                                    (ID3D11Resource*)renderTargetTexture
                                );

                                D3D11_MAPPED_SUBRESOURCE cbMap;

                                // 6-pass dual kawase, last upsample uses composite shader that applies SDF mask and effects
                                var halfW    = Math.Max(1, w / 2);
                                var halfH    = Math.Max(1, h / 2);
                                var quarterW = Math.Max(1, w / 4);
                                var quarterH = Math.Max(1, h / 4);
                                var eighthW  = Math.Max(1, w / 8);
                                var eighthH  = Math.Max(1, h / 8);

                                var vpFull    = new D3D11_VIEWPORT(0, 0, w,        h);
                                var vpHalf    = new D3D11_VIEWPORT(0, 0, halfW,    halfH);
                                var vpQuarter = new D3D11_VIEWPORT(0, 0, quarterW, quarterH);
                                var vpEighth  = new D3D11_VIEWPORT(0, 0, eighthW,  eighthH);
                                var scFull    = new RECT(0, 0, w,        h);
                                var scHalf    = new RECT(0, 0, halfW,    halfH);
                                var scQuarter = new RECT(0, 0, quarterW, quarterH);
                                var scEighth  = new RECT(0, 0, eighthW,  eighthH);

                                // Common pipeline state for all passes
                                context.Get()->RSSetState(rasterizerState);
                                context.Get()->IASetInputLayout(null);
                                context.Get()->IASetPrimitiveTopology
                                (
                                    D3D_PRIMITIVE_TOPOLOGY.D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST
                                );
                                context.Get()->VSSetShader(blurFullscreenVertexShader, null, 0);
                                var blurCb = blurConstantBuffer.Get();
                                context.Get()->PSSetConstantBuffers(0, 1, &blurCb);
                                // s0 = clamp (blur), s1 = wrap (noise in composite pass)
                                var clampSampler = blurClampSampler.Get();
                                var wrapSampler  = sampler.Get();
                                context.Get()->PSSetSamplers(0, 1, &clampSampler);
                                context.Get()->PSSetSamplers(1, 1, &wrapSampler);
                                context.Get()->OMSetBlendState(null, null, 0xffffffff);

                                // Pass 1, downsample full-res to half-res
                                context.Get()->Map
                                (
                                    (ID3D11Resource*)blurConstantBuffer.Get(),
                                    0,
                                    D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                                    0,
                                    &cbMap
                                ).ThrowOnError();
                                ((float*)cbMap.pData)[0] = 1f / w;
                                ((float*)cbMap.pData)[1] = 1f / h;
                                ((float*)cbMap.pData)[2] = blurStrength;
                                context.Get()->Unmap((ID3D11Resource*)blurConstantBuffer.Get(), 0);

                                context.Get()->RSSetViewports(1, &vpHalf);
                                context.Get()->RSSetScissorRects(1, &scHalf);
                                context.Get()->PSSetShader(kawaseDownsamplePixelShader, null, 0);
                                var capSrv = blurCaptureSrv.Get();
                                context.Get()->PSSetShaderResources(0, 1, &capSrv);
                                var halfRtv = blurHalfRtv.Get();
                                context.Get()->OMSetRenderTargets(1, &halfRtv, null);
                                context.Get()->Draw(3, 0);
                                context.Get()->OMSetRenderTargets(0, null, null);
                                context.Get()->PSSetShaderResources(0, 1, &nullSrv);

                                // Pass 2, downsample half-res to quarter-res
                                context.Get()->Map
                                (
                                    (ID3D11Resource*)blurConstantBuffer.Get(),
                                    0,
                                    D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                                    0,
                                    &cbMap
                                ).ThrowOnError();
                                ((float*)cbMap.pData)[0] = 2f / w;
                                ((float*)cbMap.pData)[1] = 2f / h;
                                ((float*)cbMap.pData)[2] = blurStrength;
                                context.Get()->Unmap((ID3D11Resource*)blurConstantBuffer.Get(), 0);

                                context.Get()->RSSetViewports(1, &vpQuarter);
                                context.Get()->RSSetScissorRects(1, &scQuarter);
                                var halfSrv = blurHalfSrv.Get();
                                context.Get()->PSSetShaderResources(0, 1, &halfSrv);
                                var quarterRtv = blurQuarterRtv.Get();
                                context.Get()->OMSetRenderTargets(1, &quarterRtv, null);
                                context.Get()->Draw(3, 0);
                                context.Get()->OMSetRenderTargets(0, null, null);
                                context.Get()->PSSetShaderResources(0, 1, &nullSrv);

                                // Pass 3, downsample quarter-res to eighth-res
                                context.Get()->Map
                                (
                                    (ID3D11Resource*)blurConstantBuffer.Get(),
                                    0,
                                    D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                                    0,
                                    &cbMap
                                ).ThrowOnError();
                                ((float*)cbMap.pData)[0] = 4f / w;
                                ((float*)cbMap.pData)[1] = 4f / h;
                                ((float*)cbMap.pData)[2] = blurStrength;
                                context.Get()->Unmap((ID3D11Resource*)blurConstantBuffer.Get(), 0);

                                context.Get()->RSSetViewports(1, &vpEighth);
                                context.Get()->RSSetScissorRects(1, &scEighth);
                                var quarterSrv = blurQuarterSrv.Get();
                                context.Get()->PSSetShaderResources(0, 1, &quarterSrv);
                                var eighthRtv = blurEighthRtv.Get();
                                context.Get()->OMSetRenderTargets(1, &eighthRtv, null);
                                context.Get()->Draw(3, 0);
                                context.Get()->OMSetRenderTargets(0, null, null);
                                context.Get()->PSSetShaderResources(0, 1, &nullSrv);

                                // Pass 4, upsample eighth-resto quarter-res
                                context.Get()->RSSetViewports(1, &vpQuarter);
                                context.Get()->RSSetScissorRects(1, &scQuarter);
                                context.Get()->PSSetShader(kawaseUpsamplePixelShader, null, 0);
                                var eighthSrv = blurEighthSrv.Get();
                                context.Get()->PSSetShaderResources(0, 1, &eighthSrv);
                                context.Get()->OMSetRenderTargets(1, &quarterRtv, null);
                                context.Get()->Draw(3, 0);
                                context.Get()->OMSetRenderTargets(0, null, null);
                                context.Get()->PSSetShaderResources(0, 1, &nullSrv);

                                // Pass 5, upsample quarter-res to half-res
                                context.Get()->Map
                                (
                                    (ID3D11Resource*)blurConstantBuffer.Get(),
                                    0,
                                    D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                                    0,
                                    &cbMap
                                ).ThrowOnError();
                                ((float*)cbMap.pData)[0] = 2f / w;
                                ((float*)cbMap.pData)[1] = 2f / h;
                                ((float*)cbMap.pData)[2] = blurStrength;
                                context.Get()->Unmap((ID3D11Resource*)blurConstantBuffer.Get(), 0);

                                context.Get()->RSSetViewports(1, &vpHalf);
                                context.Get()->RSSetScissorRects(1, &scHalf);
                                context.Get()->PSSetShaderResources(0, 1, &quarterSrv);
                                context.Get()->OMSetRenderTargets(1, &halfRtv, null);
                                context.Get()->Draw(3, 0);
                                context.Get()->OMSetRenderTargets(0, null, null);
                                context.Get()->PSSetShaderResources(0, 1, &nullSrv);

                                // Pass 6, upsample and composite half-res to full-res
                                context.Get()->Map
                                (
                                    (ID3D11Resource*)blurConstantBuffer.Get(),
                                    0,
                                    D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                                    0,
                                    &cbMap
                                ).ThrowOnError();
                                {
                                    var cb = (float*)cbMap.pData;
                                    cb[0]  = 1f / w;
                                    cb[1]  = 1f / h;
                                    cb[2]  = blurStrength;
                                    cb[3]  = noiseOpacity;
                                    cb[4]  = blurV4.X / w;
                                    cb[5]  = blurV4.Y / h;
                                    cb[6]  = blurV4.Z / w;
                                    cb[7]  = blurV4.W / h;
                                    cb[8]  = rounding;
                                    // cb[9..11] = _pad1 (zero from WRITE_DISCARD)
                                    cb[12] = tintColor.X;
                                    cb[13] = tintColor.Y;
                                    cb[14] = tintColor.Z;
                                    cb[15] = tintColor.W;
                                    cb[16] = luminosityColor.X;
                                    cb[17] = luminosityColor.Y;
                                    cb[18] = luminosityColor.Z;
                                    cb[19] = luminosityColor.W;
                                }

                                context.Get()->Unmap((ID3D11Resource*)blurConstantBuffer.Get(), 0);

                                context.Get()->RSSetViewports(1, &vpFull);
                                context.Get()->RSSetScissorRects(1, &scFull);
                                var blendColor = default(Vector4);
                                context.Get()->OMSetBlendState
                                (
                                    blurBlendState,
                                    (float*)&blendColor,
                                    0xffffffff
                                );
                                context.Get()->PSSetShader(kawaseUpsampleCompositePixelShader, null, 0);
                                context.Get()->PSSetShaderResources(0, 1, &halfSrv);
                                var noiseSrv = blurNoiseSrv.Get();
                                context.Get()->PSSetShaderResources(1, 1, &noiseSrv);
                                context.Get()->OMSetRenderTargets(1, &renderTargetView, null);
                                context.Get()->Draw(3, 0);

                                // Clean up all bindings before SetupRenderState restores ImGui state
                                context.Get()->PSSetShaderResources(0, 1, &nullSrv);
                                context.Get()->PSSetShaderResources(1, 1, &nullSrv);
                                ID3D11SamplerState* nullSampler = null;
                                context.Get()->PSSetSamplers(1, 1, &nullSampler);

                                // Restore full ImGui render state for subsequent draw commands in this frame
                                SetupRenderState(drawData);
                                break;
                            }

                            // User callback, registered via ImDrawList::AddCallback()
                            var userCb = (delegate* unmanaged<ImDrawListPtr, ImDrawCmdPtr, void>)cmd.UserCallback;
                            userCb(cmdList, (ImDrawCmdPtr)Unsafe.AsPointer(ref cmd));
                            break;
                        }
                    }
                }

                indexOffset  += cmdList.IdxBuffer.Size;
                vertexOffset += cmdList.VtxBuffer.Size;
            }
        }
        finally
        {
            if (hasCustomCallback)
                fullStateBackup.Dispose();
            else
                minimalStateBackup.Dispose();
        }
    }

    /// <summary>
    ///     Lazily creates (or recreates) intermediate textures used for blur commands.
    ///     No-ops when the requested dimensions and format already match the cached textures.
    /// </summary>
    /// <param name="width">Render-target width in pixels.</param>
    /// <param name="height">Render-target height in pixels.</param>
    /// <param name="format">DXGI format matching the active render target.</param>
    private void EnsureBlurTextures(int width, int height, DXGI_FORMAT format)
    {
        if (blurTexWidth == width && blurTexHeight == height && blurTexFormat == format)
            return;

        blurCaptureTexture.Reset();
        blurCaptureSrv.Reset();
        blurHalfTexture.Reset();
        blurHalfSrv.Reset();
        blurHalfRtv.Reset();
        blurQuarterTexture.Reset();
        blurQuarterSrv.Reset();
        blurQuarterRtv.Reset();
        blurEighthTexture.Reset();
        blurEighthSrv.Reset();
        blurEighthRtv.Reset();

        blurTexWidth  = width;
        blurTexHeight = height;
        blurTexFormat = format;

        var halfWidth     = Math.Max(1, width  / 2);
        var halfHeight    = Math.Max(1, height / 2);
        var quarterWidth  = Math.Max(1, width  / 4);
        var quarterHeight = Math.Max(1, height / 4);
        var eighthWidth   = Math.Max(1, width  / 8);
        var eighthHeight  = Math.Max(1, height / 8);

        var texDesc = new D3D11_TEXTURE2D_DESC
        {
            MipLevels      = 1,
            ArraySize      = 1,
            Format         = format,
            SampleDesc     = new(1, 0),
            Usage          = D3D11_USAGE.D3D11_USAGE_DEFAULT,
            CPUAccessFlags = 0,
            MiscFlags      = 0
        };

        // Full-res SRV-only capture snapshot
        texDesc.Width     = (uint)width;
        texDesc.Height    = (uint)height;
        texDesc.BindFlags = (uint)D3D11_BIND_FLAG.D3D11_BIND_SHADER_RESOURCE;
        fixed (ID3D11Texture2D** pp = &blurCaptureTexture.GetPinnableReference())
            device.Get()->CreateTexture2D(&texDesc, null, pp).ThrowOnError();
        var capSrvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC
        (
            blurCaptureTexture,
            D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D
        );

        fixed (ID3D11ShaderResourceView** pp = &blurCaptureSrv.GetPinnableReference())
        {
            device.Get()->CreateShaderResourceView
            (
                (ID3D11Resource*)blurCaptureTexture.Get(),
                &capSrvDesc,
                pp
            ).ThrowOnError();
        }

        texDesc.BindFlags = (uint)(D3D11_BIND_FLAG.D3D11_BIND_SHADER_RESOURCE |
                                   D3D11_BIND_FLAG.D3D11_BIND_RENDER_TARGET);

        // Half-res: written by DS pass 1 and US pass 5; read by DS pass 2 and US+Comp pass 6
        texDesc.Width  = (uint)halfWidth;
        texDesc.Height = (uint)halfHeight;
        fixed (ID3D11Texture2D** pp = &blurHalfTexture.GetPinnableReference())
            device.Get()->CreateTexture2D(&texDesc, null, pp).ThrowOnError();
        var halfSrvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC
        (
            blurHalfTexture,
            D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D
        );

        fixed (ID3D11ShaderResourceView** pp = &blurHalfSrv.GetPinnableReference())
        {
            device.Get()->CreateShaderResourceView
            (
                (ID3D11Resource*)blurHalfTexture.Get(),
                &halfSrvDesc,
                pp
            ).ThrowOnError();
        }

        fixed (ID3D11RenderTargetView** pp = &blurHalfRtv.GetPinnableReference())
        {
            device.Get()->CreateRenderTargetView
            (
                (ID3D11Resource*)blurHalfTexture.Get(),
                null,
                pp
            ).ThrowOnError();
        }

        // Quarter-res: written by DS pass 2 and US pass 4; read by DS pass 3 and US pass 5
        texDesc.Width  = (uint)quarterWidth;
        texDesc.Height = (uint)quarterHeight;
        fixed (ID3D11Texture2D** pp = &blurQuarterTexture.GetPinnableReference())
            device.Get()->CreateTexture2D(&texDesc, null, pp).ThrowOnError();
        var quarterSrvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC
        (
            blurQuarterTexture,
            D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D
        );

        fixed (ID3D11ShaderResourceView** pp = &blurQuarterSrv.GetPinnableReference())
        {
            device.Get()->CreateShaderResourceView
            (
                (ID3D11Resource*)blurQuarterTexture.Get(),
                &quarterSrvDesc,
                pp
            ).ThrowOnError();
        }

        fixed (ID3D11RenderTargetView** pp = &blurQuarterRtv.GetPinnableReference())
        {
            device.Get()->CreateRenderTargetView
            (
                (ID3D11Resource*)blurQuarterTexture.Get(),
                null,
                pp
            ).ThrowOnError();
        }

        // Eighth-res: written by DS pass 3; read by US pass 4
        texDesc.Width  = (uint)eighthWidth;
        texDesc.Height = (uint)eighthHeight;
        fixed (ID3D11Texture2D** pp = &blurEighthTexture.GetPinnableReference())
            device.Get()->CreateTexture2D(&texDesc, null, pp).ThrowOnError();
        var eighthSrvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC
        (
            blurEighthTexture,
            D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D
        );

        fixed (ID3D11ShaderResourceView** pp = &blurEighthSrv.GetPinnableReference())
        {
            device.Get()->CreateShaderResourceView
            (
                (ID3D11Resource*)blurEighthTexture.Get(),
                &eighthSrvDesc,
                pp
            ).ThrowOnError();
        }

        fixed (ID3D11RenderTargetView** pp = &blurEighthRtv.GetPinnableReference())
        {
            device.Get()->CreateRenderTargetView
            (
                (ID3D11Resource*)blurEighthTexture.Get(),
                null,
                pp
            ).ThrowOnError();
        }
    }

    /// <summary>
    ///     Builds fonts as necessary, and uploads the built data onto the GPU.<br />
    ///     No-op if it has already been done.
    /// </summary>
    private void CreateFontsTexture()
    {
        ObjectDisposedException.ThrowIf(device.IsEmpty(), this);

        if (fontTextures.Count != 0)
            return;

        if (Service<Framework>.GetNullable() is not { IsFrameworkUnloading: false })
            return;

        var io = ImGui.GetIO();
        if (io.Fonts.Textures.Size == 0)
            io.Fonts.Build();

        for (int textureIndex = 0, textureCount = io.Fonts.Textures.Size;
             textureIndex < textureCount;
             textureIndex++)
        {
            int   width      = 0, height = 0, bytespp = 0;
            byte* fontPixels = null;

            // Build texture atlas
            io.Fonts.GetTexDataAsRGBA32
            (
                textureIndex,
                &fontPixels,
                ref width,
                ref height,
                ref bytespp
            );

            var tex = CreateTexture2D
            (
                new(fontPixels, width                                                 * height * bytespp),
                new(width, height, (int)DXGI_FORMAT.DXGI_FORMAT_R8G8B8A8_UNORM, width * bytespp),
                false,
                false,
                false,
                $"Font#{textureIndex}"
            );
            io.Fonts.SetTexID(textureIndex, tex.Handle);
            fontTextures.Add(tex);
        }

        io.Fonts.ClearTexData();
    }

    /// <summary>
    ///     Initializes the device context's render state to what we would use for rendering ImGui by default.
    /// </summary>
    /// <param name="drawData">The relevant ImGui draw data.</param>
    private void SetupRenderState(ImDrawDataPtr drawData)
    {
        var ctx = context.Get();
        ctx->IASetInputLayout(inputLayout);
        var buffer = vertexBuffer.Get();
        var stride = (uint)sizeof(ImDrawVert);
        var offset = 0u;
        ctx->IASetVertexBuffers(0, 1, &buffer, &stride, &offset);
        ctx->IASetIndexBuffer(indexBuffer, DXGI_FORMAT.DXGI_FORMAT_R16_UINT, 0);
        ctx->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY.D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);

        var viewport = new D3D11_VIEWPORT(0, 0, drawData.DisplaySize.X, drawData.DisplaySize.Y);
        ctx->RSSetState(rasterizerState);
        ctx->RSSetViewports(1, &viewport);

        var blendColor = default(Vector4);
        ctx->OMSetBlendState(blendState, (float*)&blendColor, 0xffffffff);
        ctx->OMSetDepthStencilState(depthStencilState, 0);

        ctx->VSSetShader(vertexShader.Get(), null, 0);
        buffer = vertexConstantBuffer.Get();
        ctx->VSSetConstantBuffers(0, 1, &buffer);

        ctx->PSSetShader(pixelShader, null, 0);
        ctx->PSSetSamplers(0, 1, sampler.GetAddressOf());

        ctx->GSSetShader(null, null, 0);
        ctx->HSSetShader(null, null, 0);
        ctx->DSSetShader(null, null, 0);
        ctx->CSSetShader(null, null, 0);
    }

    /// <summary>
    ///     Creates objects from the device as necessary.<br />
    ///     No-op if objects already are built.
    /// </summary>
    private void EnsureDeviceObjects()
    {
        ObjectDisposedException.ThrowIf(device.IsEmpty(), this);

        var assembly = Assembly.GetExecutingAssembly();

        // Create the vertex shader
        if (vertexShader.IsEmpty() || inputLayout.IsEmpty())
        {
            using var stream = assembly.GetManifestResourceStream("imgui-vertex.hlsl.bytes")!;
            var       array  = ArrayPool<byte>.Shared.Rent((int)stream.Length);
            stream.ReadExactly(array, 0, (int)stream.Length);

            fixed (byte* pArray = array)
            fixed (ID3D11VertexShader** ppShader = &vertexShader.GetPinnableReference())
            fixed (ID3D11InputLayout** ppInputLayout = &inputLayout.GetPinnableReference())
            fixed (void* pszPosition = "POSITION"u8)
            fixed (void* pszTexCoord = "TEXCOORD"u8)
            fixed (void* pszColor = "COLOR"u8)
            {
                device.Get()->CreateVertexShader(pArray, (nuint)stream.Length, null, ppShader).ThrowOnError();

                var ied = stackalloc D3D11_INPUT_ELEMENT_DESC[]
                {
                    new()
                    {
                        SemanticName      = (sbyte*)pszPosition,
                        Format            = DXGI_FORMAT.DXGI_FORMAT_R32G32_FLOAT,
                        AlignedByteOffset = uint.MaxValue
                    },
                    new()
                    {
                        SemanticName      = (sbyte*)pszTexCoord,
                        Format            = DXGI_FORMAT.DXGI_FORMAT_R32G32_FLOAT,
                        AlignedByteOffset = uint.MaxValue
                    },
                    new()
                    {
                        SemanticName      = (sbyte*)pszColor,
                        Format            = DXGI_FORMAT.DXGI_FORMAT_R8G8B8A8_UNORM,
                        AlignedByteOffset = uint.MaxValue
                    }
                };
                device.Get()->CreateInputLayout(ied, 3, pArray, (nuint)stream.Length, ppInputLayout)
                    .ThrowOnError();
            }

            ArrayPool<byte>.Shared.Return(array);
        }

        // Create the pixel shader
        if (pixelShader.IsEmpty())
        {
            using var stream = assembly.GetManifestResourceStream("imgui-frag.hlsl.bytes")!;
            var       array  = ArrayPool<byte>.Shared.Rent((int)stream.Length);
            stream.ReadExactly(array, 0, (int)stream.Length);
            fixed (byte* pArray = array)
            fixed (ID3D11PixelShader** ppShader = &pixelShader.GetPinnableReference())
                device.Get()->CreatePixelShader(pArray, (nuint)stream.Length, null, ppShader).ThrowOnError();
            ArrayPool<byte>.Shared.Return(array);
        }

        // Create the sampler state
        if (sampler.IsEmpty())
        {
            var samplerDesc = new D3D11_SAMPLER_DESC
            {
                Filter         = D3D11_FILTER.D3D11_FILTER_MIN_MAG_MIP_LINEAR,
                AddressU       = D3D11_TEXTURE_ADDRESS_MODE.D3D11_TEXTURE_ADDRESS_WRAP,
                AddressV       = D3D11_TEXTURE_ADDRESS_MODE.D3D11_TEXTURE_ADDRESS_WRAP,
                AddressW       = D3D11_TEXTURE_ADDRESS_MODE.D3D11_TEXTURE_ADDRESS_WRAP,
                MipLODBias     = 0,
                MaxAnisotropy  = 0,
                ComparisonFunc = D3D11_COMPARISON_FUNC.D3D11_COMPARISON_ALWAYS,
                MinLOD         = 0,
                MaxLOD         = 0
            };

            fixed (ID3D11SamplerState** ppSampler = &sampler.GetPinnableReference())
                device.Get()->CreateSamplerState(&samplerDesc, ppSampler).ThrowOnError();
        }

        // Dedicated sampler for blur passes to avoid sampling from opposite side of the screen at borders
        if (blurClampSampler.IsEmpty())
        {
            var clampDesc = new D3D11_SAMPLER_DESC
            {
                Filter         = D3D11_FILTER.D3D11_FILTER_MIN_MAG_MIP_LINEAR,
                AddressU       = D3D11_TEXTURE_ADDRESS_MODE.D3D11_TEXTURE_ADDRESS_CLAMP,
                AddressV       = D3D11_TEXTURE_ADDRESS_MODE.D3D11_TEXTURE_ADDRESS_CLAMP,
                AddressW       = D3D11_TEXTURE_ADDRESS_MODE.D3D11_TEXTURE_ADDRESS_CLAMP,
                MipLODBias     = 0,
                MaxAnisotropy  = 0,
                ComparisonFunc = D3D11_COMPARISON_FUNC.D3D11_COMPARISON_ALWAYS,
                MinLOD         = 0,
                MaxLOD         = 0
            };

            fixed (ID3D11SamplerState** ppSampler = &blurClampSampler.GetPinnableReference())
                device.Get()->CreateSamplerState(&clampDesc, ppSampler).ThrowOnError();
        }

        // Create the constant buffer
        if (vertexConstantBuffer.IsEmpty())
        {
            var bufferDesc = new D3D11_BUFFER_DESC
            (
                (uint)sizeof(Matrix4x4),
                (uint)D3D11_BIND_FLAG.D3D11_BIND_CONSTANT_BUFFER,
                D3D11_USAGE.D3D11_USAGE_DYNAMIC,
                (uint)D3D11_CPU_ACCESS_FLAG.D3D11_CPU_ACCESS_WRITE
            );
            fixed (ID3D11Buffer** ppBuffer = &vertexConstantBuffer.GetPinnableReference())
                device.Get()->CreateBuffer(&bufferDesc, null, ppBuffer).ThrowOnError();
        }

        // Create the blending setup
        if (blendState.IsEmpty())
        {
            var blendStateDesc = new D3D11_BLEND_DESC
            {
                RenderTarget =
                {
                    e0 =
                    {
                        BlendEnable           = true,
                        SrcBlend              = D3D11_BLEND.D3D11_BLEND_SRC_ALPHA,
                        DestBlend             = D3D11_BLEND.D3D11_BLEND_INV_SRC_ALPHA,
                        BlendOp               = D3D11_BLEND_OP.D3D11_BLEND_OP_ADD,
                        SrcBlendAlpha         = D3D11_BLEND.D3D11_BLEND_INV_DEST_ALPHA,
                        DestBlendAlpha        = D3D11_BLEND.D3D11_BLEND_ONE,
                        BlendOpAlpha          = D3D11_BLEND_OP.D3D11_BLEND_OP_ADD,
                        RenderTargetWriteMask = (byte)D3D11_COLOR_WRITE_ENABLE.D3D11_COLOR_WRITE_ENABLE_ALL
                    }
                }
            };
            fixed (ID3D11BlendState** ppBlendState = &blendState.GetPinnableReference())
                device.Get()->CreateBlendState(&blendStateDesc, ppBlendState).ThrowOnError();
        }

        // Create the rasterizer state
        if (rasterizerState.IsEmpty())
        {
            var rasterizerDesc = new D3D11_RASTERIZER_DESC
            {
                FillMode        = D3D11_FILL_MODE.D3D11_FILL_SOLID,
                CullMode        = D3D11_CULL_MODE.D3D11_CULL_NONE,
                ScissorEnable   = true,
                DepthClipEnable = true
            };
            fixed (ID3D11RasterizerState** ppRasterizerState = &rasterizerState.GetPinnableReference())
                device.Get()->CreateRasterizerState(&rasterizerDesc, ppRasterizerState).ThrowOnError();
        }

        // Create the depth-stencil State
        if (depthStencilState.IsEmpty())
        {
            var dsDesc = new D3D11_DEPTH_STENCIL_DESC
            {
                DepthEnable      = false,
                DepthWriteMask   = D3D11_DEPTH_WRITE_MASK.D3D11_DEPTH_WRITE_MASK_ALL,
                DepthFunc        = D3D11_COMPARISON_FUNC.D3D11_COMPARISON_ALWAYS,
                StencilEnable    = false,
                StencilReadMask  = byte.MaxValue,
                StencilWriteMask = byte.MaxValue,
                FrontFace =
                {
                    StencilFailOp      = D3D11_STENCIL_OP.D3D11_STENCIL_OP_KEEP,
                    StencilDepthFailOp = D3D11_STENCIL_OP.D3D11_STENCIL_OP_KEEP,
                    StencilPassOp      = D3D11_STENCIL_OP.D3D11_STENCIL_OP_KEEP,
                    StencilFunc        = D3D11_COMPARISON_FUNC.D3D11_COMPARISON_ALWAYS
                },
                BackFace =
                {
                    StencilFailOp      = D3D11_STENCIL_OP.D3D11_STENCIL_OP_KEEP,
                    StencilDepthFailOp = D3D11_STENCIL_OP.D3D11_STENCIL_OP_KEEP,
                    StencilPassOp      = D3D11_STENCIL_OP.D3D11_STENCIL_OP_KEEP,
                    StencilFunc        = D3D11_COMPARISON_FUNC.D3D11_COMPARISON_ALWAYS
                }
            };
            fixed (ID3D11DepthStencilState** ppDepthStencilState = &depthStencilState.GetPinnableReference())
                device.Get()->CreateDepthStencilState(&dsDesc, ppDepthStencilState).ThrowOnError();
        }

        // Create the blur fullscreen vertex shader
        if (blurFullscreenVertexShader.IsEmpty())
        {
            using var stream = assembly.GetManifestResourceStream("blur-fullscreen.vs.bytes")!;
            var       array  = ArrayPool<byte>.Shared.Rent((int)stream.Length);
            stream.ReadExactly(array, 0, (int)stream.Length);
            fixed (byte* pArray = array)
            fixed (ID3D11VertexShader** ppShader = &blurFullscreenVertexShader.GetPinnableReference())
                device.Get()->CreateVertexShader(pArray, (nuint)stream.Length, null, ppShader).ThrowOnError();
            ArrayPool<byte>.Shared.Return(array);
        }

        // Create the Kawase downsample pixel shader
        if (kawaseDownsamplePixelShader.IsEmpty())
        {
            using var stream = assembly.GetManifestResourceStream("kawase-downsample.ps.bytes")!;
            var       array  = ArrayPool<byte>.Shared.Rent((int)stream.Length);
            stream.ReadExactly(array, 0, (int)stream.Length);
            fixed (byte* pArray = array)
            fixed (ID3D11PixelShader** ppShader = &kawaseDownsamplePixelShader.GetPinnableReference())
                device.Get()->CreatePixelShader(pArray, (nuint)stream.Length, null, ppShader).ThrowOnError();
            ArrayPool<byte>.Shared.Return(array);
        }

        // Create the Kawase intermediate upsample pixel shader
        if (kawaseUpsamplePixelShader.IsEmpty())
        {
            using var stream = assembly.GetManifestResourceStream("kawase-upsample.ps.bytes")!;
            var       array  = ArrayPool<byte>.Shared.Rent((int)stream.Length);
            stream.ReadExactly(array, 0, (int)stream.Length);
            fixed (byte* pArray = array)
            fixed (ID3D11PixelShader** ppShader = &kawaseUpsamplePixelShader.GetPinnableReference())
                device.Get()->CreatePixelShader(pArray, (nuint)stream.Length, null, ppShader).ThrowOnError();
            ArrayPool<byte>.Shared.Return(array);
        }

        // Create the Kawase upsample + composite pixel shader
        if (kawaseUpsampleCompositePixelShader.IsEmpty())
        {
            using var stream = assembly.GetManifestResourceStream("kawase-upsample-composite.ps.bytes")!;
            var       array  = ArrayPool<byte>.Shared.Rent((int)stream.Length);
            stream.ReadExactly(array, 0, (int)stream.Length);
            fixed (byte* pArray = array)
            fixed (ID3D11PixelShader** ppShader = &kawaseUpsampleCompositePixelShader.GetPinnableReference())
                device.Get()->CreatePixelShader(pArray, (nuint)stream.Length, null, ppShader).ThrowOnError();
            ArrayPool<byte>.Shared.Return(array);
        }

        // Create the blur constant buffer
        if (blurConstantBuffer.IsEmpty())
        {
            var bufferDesc = new D3D11_BUFFER_DESC
            (
                80,
                (uint)D3D11_BIND_FLAG.D3D11_BIND_CONSTANT_BUFFER,
                D3D11_USAGE.D3D11_USAGE_DYNAMIC,
                (uint)D3D11_CPU_ACCESS_FLAG.D3D11_CPU_ACCESS_WRITE
            );
            fixed (ID3D11Buffer** ppBuffer = &blurConstantBuffer.GetPinnableReference())
                device.Get()->CreateBuffer(&bufferDesc, null, ppBuffer).ThrowOnError();
        }

        // Load noise texture
        if (blurNoiseTexture.IsEmpty())
        {
            using var pngStream = assembly.GetManifestResourceStream("blur-noise.png")!;
            var       pngBytes  = ArrayPool<byte>.Shared.Rent((int)pngStream.Length);
            pngStream.ReadExactly(pngBytes, 0, (int)pngStream.Length);

            using var wicFactory = default(ComPtr<IWICImagingFactory>);

            fixed (Guid* pclsid = &CLSID.CLSID_WICImagingFactory)
            fixed (Guid* piid = &IID.IID_IWICImagingFactory)
            {
                CoCreateInstance
                (
                    pclsid,
                    null,
                    (uint)CLSCTX.CLSCTX_INPROC_SERVER,
                    piid,
                    (void**)wicFactory.GetAddressOf()
                ).ThrowOnError();
            }

            using var wicStream = default(ComPtr<IWICStream>);
            wicFactory.Get()->CreateStream(wicStream.GetAddressOf()).ThrowOnError();
            fixed (byte* pBytes = pngBytes)
                wicStream.Get()->InitializeFromMemory(pBytes, (uint)pngStream.Length).ThrowOnError();

            using var decoder = default(ComPtr<IWICBitmapDecoder>);
            wicFactory.Get()->CreateDecoderFromStream
            (
                (IStream*)wicStream.Get(),
                null,
                WICDecodeOptions.WICDecodeMetadataCacheOnDemand,
                decoder.GetAddressOf()
            ).ThrowOnError();

            using var frame = default(ComPtr<IWICBitmapFrameDecode>);
            decoder.Get()->GetFrame(0, frame.GetAddressOf()).ThrowOnError();

            // Convert to BGRA32 for easy D3D11 upload
            var       targetFmt = GUID.GUID_WICPixelFormat32bppBGRA;
            using var converter = default(ComPtr<IWICFormatConverter>);
            wicFactory.Get()->CreateFormatConverter(converter.GetAddressOf()).ThrowOnError();
            converter.Get()->Initialize
            (
                (IWICBitmapSource*)frame.Get(),
                &targetFmt,
                WICBitmapDitherType.WICBitmapDitherTypeNone,
                null,
                0.0,
                WICBitmapPaletteType.WICBitmapPaletteTypeCustom
            ).ThrowOnError();

            uint noiseW, noiseH;
            converter.Get()->GetSize(&noiseW, &noiseH).ThrowOnError();
            var pitch      = noiseW * 4;
            var pixelBytes = new byte[noiseH * pitch];

            fixed (byte* pPixels = pixelBytes)
            {
                converter.Get()->CopyPixels(null, pitch, (uint)pixelBytes.Length, pPixels).ThrowOnError();

                var noiseDesc = new D3D11_TEXTURE2D_DESC
                {
                    Width      = noiseW,
                    Height     = noiseH,
                    MipLevels  = 1,
                    ArraySize  = 1,
                    Format     = DXGI_FORMAT.DXGI_FORMAT_B8G8R8A8_UNORM,
                    SampleDesc = new(1, 0),
                    Usage      = D3D11_USAGE.D3D11_USAGE_IMMUTABLE,
                    BindFlags  = (uint)D3D11_BIND_FLAG.D3D11_BIND_SHADER_RESOURCE
                };
                var subData = new D3D11_SUBRESOURCE_DATA { pSysMem = pPixels, SysMemPitch = pitch };
                fixed (ID3D11Texture2D** pp = &blurNoiseTexture.GetPinnableReference())
                    device.Get()->CreateTexture2D(&noiseDesc, &subData, pp).ThrowOnError();
            }

            var noiseSrvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC
            (
                blurNoiseTexture,
                D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D
            );

            fixed (ID3D11ShaderResourceView** pp = &blurNoiseSrv.GetPinnableReference())
            {
                device.Get()->CreateShaderResourceView
                (
                    (ID3D11Resource*)blurNoiseTexture.Get(),
                    &noiseSrvDesc,
                    pp
                ).ThrowOnError();
            }

            ArrayPool<byte>.Shared.Return(pngBytes);
        }

        // Create the blur composite blend state with straight-alpha compositing
        if (blurBlendState.IsEmpty())
        {
            var blurBlendDesc = new D3D11_BLEND_DESC
            {
                RenderTarget =
                {
                    e0 =
                    {
                        BlendEnable           = true,
                        SrcBlend              = D3D11_BLEND.D3D11_BLEND_SRC_ALPHA,
                        DestBlend             = D3D11_BLEND.D3D11_BLEND_INV_SRC_ALPHA,
                        BlendOp               = D3D11_BLEND_OP.D3D11_BLEND_OP_ADD,
                        SrcBlendAlpha         = D3D11_BLEND.D3D11_BLEND_ONE,
                        DestBlendAlpha        = D3D11_BLEND.D3D11_BLEND_INV_SRC_ALPHA,
                        BlendOpAlpha          = D3D11_BLEND_OP.D3D11_BLEND_OP_ADD,
                        RenderTargetWriteMask = (byte)D3D11_COLOR_WRITE_ENABLE.D3D11_COLOR_WRITE_ENABLE_ALL
                    }
                }
            };
            fixed (ID3D11BlendState** ppBlendState = &blurBlendState.GetPinnableReference())
                device.Get()->CreateBlendState(&blurBlendDesc, ppBlendState).ThrowOnError();
        }

        CreateFontsTexture();
        deviceObjectsInitialized = fontTextures.Count != 0;
    }

    private void ReleaseUnmanagedResources()
    {
        if (releaseUnmanagedResourceCalled)
            return;
        releaseUnmanagedResourceCalled = true;
        deviceObjectsInitialized       = false;
        hasProjectionBufferData        = false;

        mainViewport.Dispose();
        var vp = ImGui.GetPlatformIO().Viewports[0];
        vp.RendererUserData = null;
        ImGui.DestroyPlatformWindows();

        viewportHandler.Dispose();

        var io = ImGui.GetIO();
        if (io.Handle->BackendRendererName == (void*)renderNamePtr)
            io.Handle->BackendRendererName = null;
        if (renderNamePtr != 0)
            Marshal.FreeHGlobal(renderNamePtr);

        foreach (var fontResourceView in fontTextures)
            fontResourceView.Dispose();

        foreach (var i in Enumerable.Range(0, io.Fonts.Textures.Size))
            io.Fonts.SetTexID(i, ImTextureID.Null);

        device.Reset();
        context.Reset();
        vertexShader.Reset();
        pixelShader.Reset();
        sampler.Reset();
        inputLayout.Reset();
        vertexConstantBuffer.Reset();
        blendState.Reset();
        rasterizerState.Reset();
        depthStencilState.Reset();
        vertexBuffer.Reset();
        indexBuffer.Reset();
        blurFullscreenVertexShader.Reset();
        kawaseDownsamplePixelShader.Reset();
        kawaseUpsamplePixelShader.Reset();
        kawaseUpsampleCompositePixelShader.Reset();
        blurConstantBuffer.Reset();
        blurClampSampler.Reset();
        blurBlendState.Reset();
        blurCaptureTexture.Reset();
        blurCaptureSrv.Reset();
        blurHalfTexture.Reset();
        blurHalfSrv.Reset();
        blurHalfRtv.Reset();
        blurQuarterTexture.Reset();
        blurQuarterSrv.Reset();
        blurQuarterRtv.Reset();
        blurEighthTexture.Reset();
        blurEighthSrv.Reset();
        blurEighthRtv.Reset();
        blurNoiseTexture.Reset();
        blurNoiseSrv.Reset();
        dcompDevice.Reset();
    }
}
