using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dalamud.Utility.JSON;

/// <summary>
/// <see cref="Vector4"/> 的 <see cref="System.Text.Json"/> 转换器。
/// </summary>
internal sealed class Vector4JSONConverter : JsonConverter<Vector4>
{
    /// <inheritdoc/>
    public override Vector4 Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new JsonException($"Expected StartObject for Vector4, got {reader.TokenType}.");

        var x = 0f;
        var y = 0f;
        var z = 0f;
        var w = 0f;

        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndObject)
                return new Vector4(x, y, z, w);

            if (reader.TokenType != JsonTokenType.PropertyName)
                throw new JsonException($"Expected PropertyName for Vector4, got {reader.TokenType}.");

            var propertyName = reader.GetString();

            if (!reader.Read())
                throw new JsonException("Unexpected end of JSON while reading Vector4.");

            if (string.Equals(propertyName, "X", StringComparison.OrdinalIgnoreCase))
                x = JsonSerializer.Deserialize<float>(ref reader, options);
            else if (string.Equals(propertyName, "Y", StringComparison.OrdinalIgnoreCase))
                y = JsonSerializer.Deserialize<float>(ref reader, options);
            else if (string.Equals(propertyName, "Z", StringComparison.OrdinalIgnoreCase))
                z = JsonSerializer.Deserialize<float>(ref reader, options);
            else if (string.Equals(propertyName, "W", StringComparison.OrdinalIgnoreCase))
                w = JsonSerializer.Deserialize<float>(ref reader, options);
            else
                reader.Skip();
        }

        throw new JsonException("Unexpected end of JSON while reading Vector4.");
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, Vector4 value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        writer.WritePropertyName("X");
        JsonSerializer.Serialize(writer, value.X, options);
        writer.WritePropertyName("Y");
        JsonSerializer.Serialize(writer, value.Y, options);
        writer.WritePropertyName("Z");
        JsonSerializer.Serialize(writer, value.Z, options);
        writer.WritePropertyName("W");
        JsonSerializer.Serialize(writer, value.W, options);
        writer.WriteEndObject();
    }
}
