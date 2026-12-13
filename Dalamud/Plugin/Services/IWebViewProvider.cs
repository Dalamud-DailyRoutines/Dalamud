using Dalamud.Interface.Textures.TextureWraps;
using Dalamud.Interface.WebView;
using Dalamud.IoC;

namespace Dalamud.Plugin.Services;

/// <summary>
/// Provides plugin-scoped access to Dalamud-managed WebView windows and embeddable surfaces.
/// </summary>
public interface IWebViewProvider : IDalamudService
{
    /// <summary>
    /// Inspects runtime capabilities and resolves which backend mode will be used.
    /// </summary>
    /// <param name="preferredMode">Requested mode or <see cref="WebViewRenderMode.Auto"/>.</param>
    /// <returns>Resolved backend capabilities for the current environment.</returns>
    WebViewBackendCapabilities GetCapabilities(WebViewRenderMode preferredMode = WebViewRenderMode.Auto);

    /// <summary>
    /// Creates a top-level WebView window managed by Dalamud.
    /// </summary>
    /// <param name="options">Window options and optional virtual host mapping.</param>
    /// <returns>A plugin-scoped <see cref="IWebWindow"/> handle.</returns>
    IWebWindow CreateWindow(WebWindowOptions options);

    /// <summary>
    /// Creates an embeddable off-screen WebView surface backed by an <see cref="IDalamudTextureWrap"/>.
    /// </summary>
    /// <param name="width">Initial surface width in pixels.</param>
    /// <param name="height">Initial surface height in pixels.</param>
    /// <param name="preferredMode">Requested mode or <see cref="WebViewRenderMode.Auto"/>.</param>
    /// <returns>A plugin-scoped <see cref="IWebSurface"/> handle.</returns>
    IWebSurface CreateSurface(
        int width,
        int height,
        WebViewRenderMode preferredMode = WebViewRenderMode.Auto);

    /// <summary>
    /// Registers a custom compiled DX11 pixel shader (<c>ps_5_0</c>) for use with
    /// <c>data-dalamud-material</c> in WebView overlays.
    /// Automatically unregistered when the plugin service scope is disposed.
    /// </summary>
    /// <param name="name">Custom material name referenced by DOM attributes.</param>
    /// <param name="pixelShaderBytecode">Compiled DXBC shader bytecode (<c>ps_5_0</c>).</param>
    void RegisterBackdropShader(string name, ReadOnlySpan<byte> pixelShaderBytecode);

    /// <summary>
    /// Unregisters a custom DX11 backdrop shader previously registered by this plugin.
    /// </summary>
    /// <param name="name">Custom material name to remove.</param>
    /// <returns><c>true</c> if a matching shader registered by this plugin was removed.</returns>
    bool UnregisterBackdropShader(string name);
}
