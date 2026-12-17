using System;
using System.Text.Json;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Shared JSON payload readers and URL validation helpers for built-in WebUI bridge commands.
/// </summary>
internal static class WebUIBridgeJson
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

    public static bool TryReadBool(JsonElement value, out bool result)
    {
        if (value.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            result = value.GetBoolean();
            return true;
        }

        result = false;
        return false;
    }

    public static bool TryReadClampedFloat(JsonElement value, float min, float max, out float result)
    {
        if (value.ValueKind == JsonValueKind.Number &&
            value.TryGetSingle(out var raw) &&
            float.IsFinite(raw))
        {
            result = Math.Clamp(raw, min, max);
            return true;
        }

        result = 0f;
        return false;
    }

    public static bool TryReadClampedInt(JsonElement value, int min, int max, out int result)
    {
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var raw))
        {
            result = Math.Clamp(raw, min, max);
            return true;
        }

        result = 0;
        return false;
    }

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
