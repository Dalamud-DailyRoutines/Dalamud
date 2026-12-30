using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dalamud.Utility.JSON;

/// <summary>
/// 兼容空白字符与空字符串的 <see cref="Version"/> 转换器。
/// </summary>
internal sealed class LenientVersionJSONConverter : JsonConverter<Version?>
{
    /// <inheritdoc/>
    public override Version? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
            return null;

        if (reader.TokenType != JsonTokenType.String)
            throw new JsonException($"Unexpected token {reader.TokenType} when parsing Version.");

        var raw = reader.GetString();
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        return Version.TryParse(raw.Trim(), out var version) ?
                   version :
                   throw new JsonException($"Error parsing Version string: {raw}");
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, Version? value, JsonSerializerOptions options)
    {
        if (value is null)
            writer.WriteNullValue();
        else
            writer.WriteStringValue(value.ToString());
    }
}
