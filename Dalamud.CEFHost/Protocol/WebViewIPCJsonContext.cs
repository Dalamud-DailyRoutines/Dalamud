using System.Text.Json.Serialization;

namespace Dalamud.Interface.WebView.Protocol;

[JsonSourceGenerationOptions
(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
)]
[JsonSerializable(typeof(WebViewIPC.HostCommand))]
[JsonSerializable(typeof(WebViewIPC.HostEvent))]
internal sealed partial class WebViewIPCJsonContext : JsonSerializerContext;
