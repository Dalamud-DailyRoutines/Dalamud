using System;
using System.Text.Json;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Shared JSON payload readers and URL validation helpers for built-in WebUI bridge commands.
/// </summary>
internal static class WebUiBridgeJson
{
    public static string? ReadString(JsonElement payload, string prop) =>
        payload.ValueKind == JsonValueKind.Object &&
        payload.TryGetProperty(prop, out var el) &&
        el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    public static bool? ReadBool(JsonElement payload, string prop) =>
        payload.ValueKind == JsonValueKind.Object &&
        payload.TryGetProperty(prop, out var el) &&
        (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False)
            ? el.GetBoolean()
            : null;

    public static int ReadInt(JsonElement payload, string prop, int fallback) =>
        ReadIntNullable(payload, prop) ?? fallback;

    public static int? ReadIntNullable(JsonElement payload, string prop) =>
        payload.ValueKind == JsonValueKind.Object &&
        payload.TryGetProperty(prop, out var el) &&
        el.TryGetInt32(out var val)
            ? val
            : null;

    public static double? ReadDouble(JsonElement payload, string prop) =>
        payload.ValueKind == JsonValueKind.Object &&
        payload.TryGetProperty(prop, out var el) &&
        el.ValueKind == JsonValueKind.Number &&
        el.TryGetDouble(out var v) &&
        double.IsFinite(v)
            ? v
            : null;

    public static bool IsSafeHttpUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
            return false;

        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri))
            return false;

        return string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
    }
}
