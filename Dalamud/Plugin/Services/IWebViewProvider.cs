using Dalamud.Interface.WebView;

namespace Dalamud.Plugin.Services;

/// <summary>
/// Provides plugin-scoped access to Dalamud-managed WebView windows.
/// </summary>
public interface IWebViewProvider : IDalamudService
{
    /// <summary>
    /// Inspects runtime capabilities for the CEF WebView backend.
    /// </summary>
    /// <returns>Resolved backend capabilities for the current environment.</returns>
    WebViewBackendCapabilities GetCapabilities();

    /// <summary>
    /// Creates a top-level WebView window managed by Dalamud.
    /// </summary>
    /// <param name="options">Window options and optional virtual host mapping.</param>
    /// <returns>A plugin-scoped <see cref="IWebWindow"/> handle.</returns>
    IWebWindow CreateWindow(WebWindowOptions options);
}
