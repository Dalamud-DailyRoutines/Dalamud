using System;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Represents a structured error thrown by a managed <see cref="IWebWindow"/> RPC command handler
/// and serialized to JavaScript with an explicit error code and optional details.
/// </summary>
public sealed class WebCommandException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="WebCommandException"/> class.
    /// </summary>
    /// <param name="code">Stable machine-readable error code (for example <c>INVALID_ARGS</c>).</param>
    /// <param name="message">Human-readable error description.</param>
    /// <param name="details">Optional JSON-serializable structured error details.</param>
    /// <param name="innerException">Optional inner exception.</param>
    public WebCommandException(
        string code,
        string message,
        object? details = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        this.Code = string.IsNullOrWhiteSpace(code) ? "COMMAND_ERROR" : code;
        this.Details = details;
    }

    /// <summary>Gets the stable machine-readable error code.</summary>
    public string Code { get; }

    /// <summary>Gets optional structured details forwarded to JavaScript.</summary>
    public object? Details { get; }
}
