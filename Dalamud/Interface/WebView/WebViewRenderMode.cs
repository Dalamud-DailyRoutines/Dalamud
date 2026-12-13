namespace Dalamud.Interface.WebView;

/// <summary>
/// Selects how Dalamud hosts and renders a plugin WebView window or surface.
/// </summary>
public enum WebViewRenderMode
{
    /// <summary>Automatically selects the active CEF DX11 backend.</summary>
    Auto = 0,

    /// <summary>Out-of-process CEF off-screen DX11 shared-texture rendering inside ImGui.</summary>
    InGameCef = 1,
}
