namespace Dalamud.Interface.WebView;

/// <summary>
/// Describes an HTTP request routed to a custom resource handler registered on an <see cref="IWebWindow"/>.
/// </summary>
/// <param name="Path">Relative path after the matched handler prefix.</param>
/// <param name="Query">Raw query string including leading <c>?</c>, or empty when absent.</param>
/// <param name="Method">HTTP request method (for example <c>GET</c>).</param>
public sealed record WebResourceRequest
(
    string Path,
    string Query,
    string Method
);
