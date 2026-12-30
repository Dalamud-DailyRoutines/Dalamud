using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dalamud.Utility.JSON;

/// <summary>
/// 兼容字符串（如 <c>"True"</c> / <c>"False"</c> / <c>"1"</c> / <c>"0"</c>）与数值形式的 <see cref="bool"/> 转换器。
/// </summary>
internal sealed class LenientBooleanJSONConverter : JsonConverter<bool>
{
    /// <inheritdoc/>
    public override bool Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        switch (reader.TokenType)
        {
            case JsonTokenType.True:
                return true;

            case JsonTokenType.False:
                return false;

            case JsonTokenType.String:
            {
                var raw = reader.GetString()?.Trim();
                if (bool.TryParse(raw, out var parsed))
                    return parsed;

                return raw switch
                {
                    "1" => true,
                    "0" => false,
                    _   => throw new JsonException($"The JSON value '{raw}' could not be converted to System.Boolean.")
                };
            }

            case JsonTokenType.Number:
                if (reader.TryGetInt64(out var intValue))
                    return intValue != 0;

                if (reader.TryGetDouble(out var doubleValue))
                    return doubleValue != 0d;

                throw new JsonException("The JSON number could not be converted to System.Boolean.");

            default:
                throw new JsonException($"Unexpected token {reader.TokenType} when parsing System.Boolean.");
        }
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, bool value, JsonSerializerOptions options) =>
        writer.WriteBooleanValue(value);
}
