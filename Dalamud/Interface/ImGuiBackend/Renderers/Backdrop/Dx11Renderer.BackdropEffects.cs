using System;
using System.Buffers;
using System.Collections.Generic;
using System.Numerics;
using System.Reflection;

using Dalamud.Bindings.ImGui;
using Dalamud.Interface.ImGuiBackend.Helpers.D3D11;
using Dalamud.Utility;

using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;

namespace Dalamud.Interface.ImGuiBackend.Renderers;

internal unsafe partial class Dx11Renderer
{
    private readonly Dictionary<int, nint> customBackdropShaders = new();

    private ComPtr<ID3D11PixelShader>        liquidGlassPixelShader;
    private ComPtr<ID3D11PixelShader>        pureGaussianPixelShader;
    private long                             syncedShaderVersion;

    private static RECT IntersectRect(RECT a, RECT b) =>
        new(
            Math.Max(a.left, b.left),
            Math.Max(a.top, b.top),
            Math.Min(a.right, b.right),
            Math.Min(a.bottom, b.bottom));

    private static RECT ClampScissorRect(Vector4 rect, int pad, int maxW, int maxH) =>
        new(
            Math.Clamp((int)MathF.Floor(rect.X) - pad, 0, maxW),
            Math.Clamp((int)MathF.Floor(rect.Y) - pad, 0, maxH),
            Math.Clamp((int)MathF.Ceiling(rect.Z) + pad, 0, maxW),
            Math.Clamp((int)MathF.Ceiling(rect.W) + pad, 0, maxH));

    private void CreateBackdropEffectResources(Assembly assembly)
    {
        LoadEmbeddedPixelShader(assembly, "liquid-glass.ps.bytes", ref liquidGlassPixelShader);
        LoadEmbeddedPixelShader(assembly, "pure-gaussian.ps.bytes", ref pureGaussianPixelShader);
    }

    private void DisposeBackdropEffectResources()
    {
        liquidGlassPixelShader.Reset();
        pureGaussianPixelShader.Reset();
        ReleaseCustomBackdropShaders();
    }

    private void ExecuteBackdropEffectCallback(
        BackdropTextures textures,
        in ImDrawCmd cmd,
        Vector4 clipOff,
        ID3D11Texture2D* renderTargetTexture,
        ID3D11RenderTargetView* renderTargetView,
        bool clearRenderTarget,
        ImDrawDataPtr drawData)
    {
        var data = (BackdropCallbackData*)cmd.UserCallbackData;
        var fx   = *data;
        CallbackDataPool<BackdropCallbackData>.Return(data);

        var rect = cmd.ClipRect - clipOff;
        if (rect.X >= rect.Z || rect.Y >= rect.W)
            return;

        var w = (int)drawData.DisplaySize.X;
        var h = (int)drawData.DisplaySize.Y;
        if (w <= 0 || h <= 0)
            return;

        D3D11_TEXTURE2D_DESC rtDesc;
        renderTargetTexture->GetDesc(&rtDesc);
        if (!PrepareBackdropCapture(
                textures,
                new RECT(0, 0, w, h),
                renderTargetTexture,
                drawData,
                w,
                h,
                rtDesc.Format,
                clearRenderTarget,
                out var validBounds))
        {
            return;
        }

        RenderBackdropEffect(textures, in fx, rect, clipOff, validBounds, rtDesc.Format, renderTargetView, w, h);

        ID3D11ShaderResourceView* nullSrv     = null;
        ID3D11SamplerState*       nullSampler = null;
        context.Get()->PSSetShaderResources(0, 1, &nullSrv);
        context.Get()->PSSetShaderResources(1, 1, &nullSrv);
        context.Get()->PSSetSamplers(1, 1, &nullSampler);
        context.Get()->OMSetRenderTargets(1, &renderTargetView, null);

        SetupRenderState(drawData);
    }

    private void CopyBackdropRegion(BackdropTextures textures, ID3D11Texture2D* source, RECT region)
    {
        var box = new D3D11_BOX
        {
            left = (uint)region.left,
            top = (uint)region.top,
            right = (uint)region.right,
            bottom = (uint)region.bottom,
            back = 1,
        };
        context.Get()->CopySubresourceRegion(
            (ID3D11Resource*)textures.CaptureTexture.Get(), 0, box.left, box.top, 0,
            (ID3D11Resource*)source, 0, &box);
    }

    private bool PrepareBackdropCapture(
        BackdropTextures textures,
        RECT capture,
        ID3D11Texture2D* renderTargetTexture,
        ImDrawDataPtr drawData,
        int w,
        int h,
        DXGI_FORMAT format,
        bool clearRenderTarget,
        out RECT validBackdropBounds)
    {
        if (!clearRenderTarget)
        {
            EnsureBlurTextures(textures, w, h, format);

            ID3D11ShaderResourceView* nullSrv = null;
            for (uint s = 0; s < 8; s++)
                context.Get()->PSSetShaderResources(s, 1, &nullSrv);
            context.Get()->OMSetRenderTargets(0, null, null);

            CopyBackdropRegion(textures, renderTargetTexture, capture);
            validBackdropBounds = new RECT(0, 0, w, h);
        }
        else
        {
            // External viewport clears its own RT to transparent; sample overlapping region from main RT.
            var mainRt = mainViewport.RenderTarget;
            if (mainRt is null)
            {
                validBackdropBounds = default;
                return false;
            }

            D3D11_TEXTURE2D_DESC mainDesc;
            mainRt->GetDesc(&mainDesc);
            if (mainDesc.Format != format)
            {
                validBackdropBounds = default;
                return false;
            }

            var mainVp = ImGui.GetMainViewport();
            var vpX    = (int)MathF.Round(drawData.DisplayPos.X);
            var vpY    = (int)MathF.Round(drawData.DisplayPos.Y);
            var mainX  = (int)MathF.Round(mainVp.Pos.X);
            var mainY  = (int)MathF.Round(mainVp.Pos.Y);
            var mainW  = (int)mainDesc.Width;
            var mainH  = (int)mainDesc.Height;

            var ix0 = Math.Max(vpX + capture.left, mainX);
            var iy0 = Math.Max(vpY + capture.top, mainY);
            var ix1 = Math.Min(vpX + capture.right, mainX + mainW);
            var iy1 = Math.Min(vpY + capture.bottom, mainY + mainH);
            if (ix1 <= ix0 || iy1 <= iy0)
            {
                validBackdropBounds = default;
                return false;
            }

            EnsureBlurTextures(textures, w, h, format);

            ID3D11ShaderResourceView* nullSrv = null;
            for (uint s = 0; s < 8; s++)
                context.Get()->PSSetShaderResources(s, 1, &nullSrv);
            context.Get()->OMSetRenderTargets(0, null, null);

            CopyBackdropRegion(textures, renderTargetTexture, capture);

            var srcBox = new D3D11_BOX
            {
                left   = (uint)(ix0 - mainX),
                top    = (uint)(iy0 - mainY),
                front  = 0,
                right  = (uint)(ix1 - mainX),
                bottom = (uint)(iy1 - mainY),
                back   = 1,
            };
            context.Get()->CopySubresourceRegion(
                (ID3D11Resource*)textures.CaptureTexture.Get(),
                0,
                (uint)(ix0 - vpX),
                (uint)(iy0 - vpY),
                0,
                (ID3D11Resource*)mainRt,
                0,
                &srcBox);
            validBackdropBounds = new RECT(ix0 - vpX, iy0 - vpY, ix1 - vpX, iy1 - vpY);
        }

        context.Get()->RSSetState(rasterizerState);
        context.Get()->IASetInputLayout(null);
        context.Get()->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY.D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        context.Get()->VSSetShader(blurFullscreenVertexShader, null, 0);
        var blurCb = blurConstantBuffer.Get();
        context.Get()->PSSetConstantBuffers(0, 1, &blurCb);
        var clampSampler = blurClampSampler.Get();
        var wrapSampler  = sampler.Get();
        context.Get()->PSSetSamplers(0, 1, &clampSampler);
        context.Get()->PSSetSamplers(1, 1, &wrapSampler);
        context.Get()->OMSetBlendState(null, null, 0xffffffff);
        return true;
    }

    private void RenderBackdropEffect(
        BackdropTextures textures,
        in BackdropCallbackData fx,
        Vector4 rect,
        Vector4 clipOff,
        RECT validBounds,
        DXGI_FORMAT format,
        ID3D11RenderTargetView* renderTargetView,
        int w,
        int h)
    {
        if (fx.Kind == BackdropEffectKind.Gaussian)
        {
            RenderGaussianBackdrop(textures, in fx, rect, validBounds, format, renderTargetView, w, h);
            return;
        }

        var shader = fx.Kind == BackdropEffectKind.Glass
                         ? liquidGlassPixelShader.Get()
                         : ResolveCustomBackdropShader(fx.CustomEffectId);
        if (shader is null)
            return;

        var scComposite = IntersectRect(ClampScissorRect(rect, 2, w, h), validBounds);
        if (scComposite.left >= scComposite.right || scComposite.top >= scComposite.bottom)
            return;

        var localMouseX = fx.MousePos.X - clipOff.X;
        var localMouseY = fx.MousePos.Y - clipOff.Y;

        D3D11_MAPPED_SUBRESOURCE cbMap;
        context.Get()->Map(
                (ID3D11Resource*)blurConstantBuffer.Get(),
                0,
                D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                0,
                &cbMap)
            .ThrowOnError();
        {
            var cb = (float*)cbMap.pData;
            cb[0]  = w;
            cb[1]  = h;
            cb[2]  = rect.X;
            cb[3]  = rect.Y;
            cb[4]  = rect.Z;
            cb[5]  = rect.W;
            cb[6]  = localMouseX;
            cb[7]  = localMouseY;
            cb[8]  = fx.Rounding;
            cb[9]  = fx.Refraction;
            cb[10] = fx.Chroma;
            cb[11] = fx.EdgeWidth;
            cb[12] = fx.Time;
            cb[13] = fx.HoverAmount;
            cb[14] = fx.GlowStrength;
            cb[15] = fx.GlowRadius;
            cb[16] = fx.GlowColor.X;
            cb[17] = fx.GlowColor.Y;
            cb[18] = fx.GlowColor.Z;
            cb[19] = fx.GlowColor.W;
            cb[20] = fx.MaterialId;
            cb[21] = fx.LiquidWarp;
            cb[22] = fx.TintStrength;
            cb[23] = fx.BlurStrength;
            cb[24] = fx.TintColor.X;
            cb[25] = fx.TintColor.Y;
            cb[26] = fx.TintColor.Z;
            cb[27] = fx.TintColor.W;
        }

        context.Get()->Unmap((ID3D11Resource*)blurConstantBuffer.Get(), 0);

        var vpFull     = new D3D11_VIEWPORT(0, 0, w, h);
        var blendColor = default(Vector4);
        context.Get()->RSSetViewports(1, &vpFull);
        context.Get()->RSSetScissorRects(1, &scComposite);
        context.Get()->OMSetBlendState(blurBlendState, (float*)&blendColor, 0xffffffff);
        context.Get()->PSSetShader(shader, null, 0);
        var capSrv   = textures.CaptureSrv.Get();
        var noiseSrv = blurNoiseSrv.Get();
        context.Get()->PSSetShaderResources(0, 1, &capSrv);
        context.Get()->PSSetShaderResources(1, 1, &noiseSrv);
        context.Get()->OMSetRenderTargets(1, &renderTargetView, null);
        context.Get()->Draw(3, 0);
    }

    private void RenderGaussianBackdrop(
        BackdropTextures textures,
        in BackdropCallbackData fx,
        Vector4 rect,
        RECT validBounds,
        DXGI_FORMAT format,
        ID3D11RenderTargetView* renderTargetView,
        int w,
        int h)
    {
        var scVertical = IntersectRect(ClampScissorRect(rect, 2, w, h), validBounds);
        if (scVertical.left >= scVertical.right || scVertical.top >= scVertical.bottom)
            return;

        EnsureGaussianTempTexture(textures, w, h, format);

        var vpFull       = new D3D11_VIEWPORT(0, 0, w, h);
        var scHorizontal = IntersectRect(ClampScissorRect(rect, 20, w, h), validBounds);

        // Pass 1: horizontal blur into temp target without SDF corner discard.
        WriteGaussianConstantBuffer(rect, w, h, fx.Rounding, fx.Corners, fx.BlurStrength, 1f, 0f, 0f);
        context.Get()->RSSetViewports(1, &vpFull);
        context.Get()->RSSetScissorRects(1, &scHorizontal);
        context.Get()->PSSetShader(pureGaussianPixelShader, null, 0);
        var capSrv  = textures.CaptureSrv.Get();
        var tempRtv = textures.GaussianTempRtv.Get();
        context.Get()->PSSetShaderResources(0, 1, &capSrv);
        context.Get()->OMSetRenderTargets(1, &tempRtv, null);
        context.Get()->Draw(3, 0);

        ID3D11ShaderResourceView* nullSrv = null;
        context.Get()->OMSetRenderTargets(0, null, null);
        context.Get()->PSSetShaderResources(0, 1, &nullSrv);

        // Pass 2: vertical blur + rounded-box SDF composite onto active render target.
        WriteGaussianConstantBuffer(rect, w, h, fx.Rounding, fx.Corners, fx.BlurStrength, 0f, 1f, 1f);
        var blendColor = default(Vector4);
        context.Get()->RSSetScissorRects(1, &scVertical);
        context.Get()->OMSetBlendState(blurBlendState, (float*)&blendColor, 0xffffffff);
        var tempSrv = textures.GaussianTempSrv.Get();
        context.Get()->PSSetShaderResources(0, 1, &tempSrv);
        context.Get()->OMSetRenderTargets(1, &renderTargetView, null);
        context.Get()->Draw(3, 0);
    }

    private void WriteGaussianConstantBuffer(
        Vector4 rect,
        int w,
        int h,
        float rounding,
        int corners,
        float sigma,
        float dirX,
        float dirY,
        float applyMask)
    {
        D3D11_MAPPED_SUBRESOURCE cbMap;
        context.Get()->Map(
                (ID3D11Resource*)blurConstantBuffer.Get(),
                0,
                D3D11_MAP.D3D11_MAP_WRITE_DISCARD,
                0,
                &cbMap)
            .ThrowOnError();
        {
            var cb = (float*)cbMap.pData;
            cb[0]  = 1f / w;
            cb[1]  = 1f / h;
            cb[2]  = dirX;
            cb[3]  = dirY;
            cb[4]  = rect.X / w;
            cb[5]  = rect.Y / h;
            cb[6]  = rect.Z / w;
            cb[7]  = rect.W / h;
            cb[8]  = rounding;
            cb[9]  = sigma;
            cb[10] = applyMask;
            cb[11] = corners;
        }

        context.Get()->Unmap((ID3D11Resource*)blurConstantBuffer.Get(), 0);
    }

    private void EnsureGaussianTempTexture(BackdropTextures textures, int width, int height, DXGI_FORMAT format)
    {
        if (textures.GaussianTexWidth == width
            && textures.GaussianTexHeight == height
            && textures.GaussianTexFormat == format
            && !textures.GaussianTempRtv.IsEmpty())
        {
            return;
        }

        textures.GaussianTempTexture.Reset();
        textures.GaussianTempSrv.Reset();
        textures.GaussianTempRtv.Reset();

        textures.GaussianTexWidth  = width;
        textures.GaussianTexHeight = height;
        textures.GaussianTexFormat = format;

        var texDesc = new D3D11_TEXTURE2D_DESC
        {
            Width      = (uint)width,
            Height     = (uint)height,
            MipLevels  = 1,
            ArraySize  = 1,
            Format     = format,
            SampleDesc = new(1, 0),
            Usage      = D3D11_USAGE.D3D11_USAGE_DEFAULT,
            BindFlags  = (uint)(D3D11_BIND_FLAG.D3D11_BIND_SHADER_RESOURCE
                              | D3D11_BIND_FLAG.D3D11_BIND_RENDER_TARGET),
        };
        fixed (ID3D11Texture2D** pp = &textures.GaussianTempTexture.GetPinnableReference())
            device.Get()->CreateTexture2D(&texDesc, null, pp).ThrowOnError();

        var srvDesc = new D3D11_SHADER_RESOURCE_VIEW_DESC(
            textures.GaussianTempTexture,
            D3D_SRV_DIMENSION.D3D11_SRV_DIMENSION_TEXTURE2D);
        fixed (ID3D11ShaderResourceView** pp = &textures.GaussianTempSrv.GetPinnableReference())
            device.Get()->CreateShaderResourceView((ID3D11Resource*)textures.GaussianTempTexture.Get(), &srvDesc, pp)
                .ThrowOnError();

        fixed (ID3D11RenderTargetView** pp = &textures.GaussianTempRtv.GetPinnableReference())
            device.Get()->CreateRenderTargetView((ID3D11Resource*)textures.GaussianTempTexture.Get(), null, pp)
                .ThrowOnError();
    }

    private ID3D11PixelShader* ResolveCustomBackdropShader(int customEffectId)
    {
        var currentVersion = BackdropShaderRegistry.Version;
        if (this.syncedShaderVersion != currentVersion)
        {
            this.syncedShaderVersion = currentVersion;
            var staleIds = new List<int>();
            foreach (var id in this.customBackdropShaders.Keys)
            {
                if (!BackdropShaderRegistry.ContainsId(id))
                    staleIds.Add(id);
            }

            foreach (var id in staleIds)
            {
                if (this.customBackdropShaders.Remove(id, out var stalePtr) && stalePtr != 0)
                    ((ID3D11PixelShader*)stalePtr)->Release();
            }
        }

        if (customEffectId <= 0)
            return null;

        if (this.customBackdropShaders.TryGetValue(customEffectId, out var cachedPtr))
            return (ID3D11PixelShader*)cachedPtr;

        if (!BackdropShaderRegistry.TryGetBytecode(customEffectId, out var bytecode) || bytecode is null)
            return null;

        ID3D11PixelShader* created = null;
        fixed (byte* pBytecode = bytecode)
        {
            var hr = device.Get()->CreatePixelShader(pBytecode, (nuint)bytecode.Length, null, &created);
            if (hr.FAILED || created is null)
                return null;
        }

        this.customBackdropShaders[customEffectId] = (nint)created;
        return created;
    }

    private void ReleaseCustomBackdropShaders()
    {
        foreach (var ptr in this.customBackdropShaders.Values)
        {
            if (ptr != 0)
                ((ID3D11PixelShader*)ptr)->Release();
        }

        this.customBackdropShaders.Clear();
        this.syncedShaderVersion = 0;
    }

    private void LoadEmbeddedPixelShader(
        Assembly assembly,
        string resourceName,
        ref ComPtr<ID3D11PixelShader> target)
    {
        if (!target.IsEmpty())
            return;

        using var stream = assembly.GetManifestResourceStream(resourceName)!;
        var       array  = ArrayPool<byte>.Shared.Rent((int)stream.Length);
        try
        {
            stream.ReadExactly(array, 0, (int)stream.Length);
            fixed (byte* pArray = array)
            fixed (ID3D11PixelShader** ppShader = &target.GetPinnableReference())
                device.Get()->CreatePixelShader(pArray, (nuint)stream.Length, null, ppShader).ThrowOnError();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(array);
        }
    }
}
