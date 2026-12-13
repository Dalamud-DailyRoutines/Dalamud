namespace Dalamud.Interface.WebView;

/// <summary>
/// Selects the underlying transport channel used to replicate state updates to a WebView.
/// </summary>
public enum WebStateTransport
{
    /// <summary>JSON state snapshot delivered over the control NamedPipe / WebView message bridge.</summary>
    Ipc = 0,

    /// <summary>Binary payload written to shared memory and fetched via <c>https://dalamud.local/stream/</c>.</summary>
    Stream = 1,
}
