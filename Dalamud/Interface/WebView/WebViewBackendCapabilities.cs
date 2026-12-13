namespace Dalamud.Interface.WebView;

/// <summary>
/// Describes runtime capabilities resolved for a requested WebView render mode.
/// </summary>
/// <param name="ActiveMode">The resolved backend render mode.</param>
/// <param name="IsCefRuntimeInstalled">Whether the out-of-process CEF off-screen runtime is installed.</param>
/// <param name="SupportsDx11ZeroCopy">Whether GPU zero-copy shared textures are active.</param>
/// <param name="SupportsImGuiZOrder">Whether Z-order interleaves natively with Dalamud ImGui windows.</param>
public sealed record WebViewBackendCapabilities(
    WebViewRenderMode ActiveMode,
    bool IsCefRuntimeInstalled,
    bool SupportsDx11ZeroCopy,
    bool SupportsImGuiZOrder);
