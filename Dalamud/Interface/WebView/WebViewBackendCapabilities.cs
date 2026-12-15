namespace Dalamud.Interface.WebView;

/// <summary>
/// Describes runtime capabilities resolved for the CEF WebView backend.
/// </summary>
/// <param name="IsCEFRuntimeInstalled">Whether the out-of-process CEF off-screen runtime is installed.</param>
/// <param name="SupportsDX11ZeroCopy">Whether GPU zero-copy shared textures are active.</param>
/// <param name="SupportsImGuiZOrder">Whether Z-order interleaves natively with Dalamud ImGui windows.</param>
public sealed record WebViewBackendCapabilities
(
    bool IsCEFRuntimeInstalled,
    bool SupportsDX11ZeroCopy,
    bool SupportsImGuiZOrder
);
