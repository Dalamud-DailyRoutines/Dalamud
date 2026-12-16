using System.Text.Json;
using System.Threading.Tasks;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Bidirectional messaging, reactive state, binary stream, and RPC bridge for an <see cref="IWebWindow"/>.
/// </summary>
public interface IWebViewBridge
{
    /// <summary>Occurs when the web page posts a raw JSON message to managed code.</summary>
    event Action<string>? MessageReceived;

    /// <summary>Posts a raw JSON payload from managed code into the web document.</summary>
    /// <param name="json">JSON string payload.</param>
    void PostMessage(string json);

    /// <summary>Emits a stateless one-shot event to JavaScript listeners (<c>window.dalamud.events</c>).</summary>
    /// <param name="eventName">Event name.</param>
    /// <param name="payload">Optional JSON-serializable payload.</param>
    void Emit(string eventName, object? payload = null);

    /// <summary>Subscribes to stateless events emitted by JavaScript via <c>window.dalamud.events.emit</c>.</summary>
    /// <param name="eventName">Event name to listen for.</param>
    /// <param name="handler">Callback invoked with the cloned JSON payload.</param>
    /// <returns>An <see cref="IDisposable"/> handle that unsubscribes on disposal.</returns>
    IDisposable Listen(string eventName, Action<JsonElement> handler);

    /// <summary>Updates a named reactive state channel cached by the host and hydrated on reload.</summary>
    /// <param name="channel">Logical channel name exposed under <c>window.dalamud.state</c>.</param>
    /// <param name="value">JSON-serializable payload value, or null to clear the channel.</param>
    void SetState(string channel, object? value);

    /// <summary>Updates a named channel selecting either JSON IPC or binary Stream transport.</summary>
    /// <param name="channel">Logical channel name.</param>
    /// <param name="payload">UTF-8 JSON or raw binary payload bytes.</param>
    /// <param name="transport">Transport mechanism to use.</param>
    void SetState(string channel, ReadOnlySpan<byte> payload, WebStateTransport transport);

    /// <summary>Updates a binary shared-memory stream channel fetched via <c>window.dalamud.stream</c>.</summary>
    /// <param name="channel">Logical channel name.</param>
    /// <param name="payload">Raw binary payload bytes.</param>
    void PublishStream(string channel, ReadOnlySpan<byte> payload);

    /// <summary>Registers an async RPC command handler invoked via <c>window.dalamud.invoke</c>.</summary>
    /// <param name="name">Command name.</param>
    /// <param name="handler">Async handler returning an optional JSON-serializable result.</param>
    void RegisterCommand(string name, Func<JsonElement, Task<object?>> handler);

    /// <summary>Registers a synchronous RPC command handler invoked via <c>window.dalamud.invoke</c>.</summary>
    /// <param name="name">Command name.</param>
    /// <param name="handler">Synchronous handler returning an optional JSON-serializable result.</param>
    void RegisterCommand(string name, Func<JsonElement, object?> handler);

    /// <summary>Unregisters a previously registered RPC command handler.</summary>
    /// <param name="name">Command name to remove.</param>
    void UnregisterCommand(string name);
}
