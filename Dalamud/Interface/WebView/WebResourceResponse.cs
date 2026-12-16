namespace Dalamud.Interface.WebView;

/// <summary>
/// Represents a response produced by a custom resource handler registered on an <see cref="IWebWindow"/>.
/// </summary>
/// <param name="Content">Response payload bytes.</param>
/// <param name="ContentType">MIME content type (for example <c>image/png</c> or <c>application/json</c>).</param>
/// <param name="StatusCode">HTTP status code; defaults to 200.</param>
/// <param name="CacheControl">Optional <c>Cache-Control</c> header value.</param>
public sealed record WebResourceResponse
(
    ReadOnlyMemory<byte> Content,
    string               ContentType  = "application/octet-stream",
    int                  StatusCode   = 200,
    string?              CacheControl = null
);
