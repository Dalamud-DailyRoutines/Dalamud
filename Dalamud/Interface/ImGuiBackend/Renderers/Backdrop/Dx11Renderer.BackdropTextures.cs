using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;

namespace Dalamud.Interface.ImGuiBackend.Renderers;

internal unsafe partial class Dx11Renderer
{
    // ViewportData owns one set. Resize, destruction and device teardown all call ResetBuffers.
    private sealed class BackdropTextures
    {
        public ComPtr<ID3D11Texture2D>            CaptureTexture;
        public ComPtr<ID3D11ShaderResourceView>   CaptureSrv;
        public ComPtr<ID3D11Texture2D>            HalfTexture;
        public ComPtr<ID3D11ShaderResourceView>   HalfSrv;
        public ComPtr<ID3D11RenderTargetView>     HalfRtv;
        public ComPtr<ID3D11Texture2D>            QuarterTexture;
        public ComPtr<ID3D11ShaderResourceView>   QuarterSrv;
        public ComPtr<ID3D11RenderTargetView>     QuarterRtv;
        public ComPtr<ID3D11Texture2D>            EighthTexture;
        public ComPtr<ID3D11ShaderResourceView>   EighthSrv;
        public ComPtr<ID3D11RenderTargetView>     EighthRtv;
        public int                                Width;
        public int                                Height;
        public DXGI_FORMAT                        Format;
        public ComPtr<ID3D11Texture2D>            GaussianTempTexture;
        public ComPtr<ID3D11ShaderResourceView>   GaussianTempSrv;
        public ComPtr<ID3D11RenderTargetView>     GaussianTempRtv;
        public int                                GaussianTexWidth;
        public int                                GaussianTexHeight;
        public DXGI_FORMAT                        GaussianTexFormat;

        public void Reset()
        {
            CaptureTexture.Reset();
            CaptureSrv.Reset();
            HalfTexture.Reset();
            HalfSrv.Reset();
            HalfRtv.Reset();
            QuarterTexture.Reset();
            QuarterSrv.Reset();
            QuarterRtv.Reset();
            EighthTexture.Reset();
            EighthSrv.Reset();
            EighthRtv.Reset();
            Width = default;
            Height = default;
            Format = default;
            GaussianTempTexture.Reset();
            GaussianTempSrv.Reset();
            GaussianTempRtv.Reset();
            GaussianTexWidth = default;
            GaussianTexHeight = default;
            GaussianTexFormat = default;
        }
    }
}
