using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dalamud.Utility.JSON;

/// <summary>
/// <see cref="Vector2"/> 的 <see cref="System.Text.Json"/> 转换器。
/// </summary>
internal sealed class Vector2JSONConverter : JsonConverter<Vector2>
{
    /// <inheritdoc/>
    public override Vector2 Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new JsonException($"Expected StartObject for Vector2, got {reader.TokenType}.");

        var x = 0f;
        var y = 0f;

        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndObject)
                return new Vector2(x, y);

            if (reader.TokenType != JsonTokenType.PropertyName)
                throw new JsonException($"Expected PropertyName for Vector2, got {reader.TokenType}.");

            var propertyName = reader.GetString();

            if (!reader.Read())
                throw new JsonException("Unexpected end of JSON while reading Vector2.");

            if (string.Equals(propertyName, "X", StringComparison.OrdinalIgnoreCase))
                x = JsonSerializer.Deserialize<float>(ref reader, options);
            else if (string.Equals(propertyName, "Y", StringComparison.OrdinalIgnoreCase))
                y = JsonSerializer.Deserialize<float>(ref reader, options);
            else
                reader.Skip();
        }

        throw new JsonException("Unexpected end of JSON while reading Vector2.");
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, Vector2 value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        writer.WritePropertyName("X");
        JsonSerializer.Serialize(writer, value.X, options);
        writer.WritePropertyName("Y");
        JsonSerializer.Serialize(writer, value.Y, options);
        writer.WriteEndObject();
    }
}
