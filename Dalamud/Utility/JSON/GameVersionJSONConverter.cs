using System.Text.Json;
using System.Text.Json.Serialization;
using Dalamud.Common.Game;

namespace Dalamud.Utility.JSON;

/// <summary>
/// <see cref="GameVersion"/> 的 <see cref="System.Text.Json"/> 字符串转换器。
/// </summary>
internal sealed class GameVersionJSONConverter : JsonConverter<GameVersion?>
{
    /// <inheritdoc/>
    public override GameVersion? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
            return null;

        if (reader.TokenType != JsonTokenType.String)
            throw new JsonException($"Unexpected token {reader.TokenType} when parsing GameVersion.");

        var raw = reader.GetString();
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        try
        {
            return new GameVersion(raw.Trim());
        }
        catch (Exception ex)
        {
            throw new JsonException($"Error parsing GameVersion string: {raw}", ex);
        }
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, GameVersion? value, JsonSerializerOptions options)
    {
        if (value is null)
            writer.WriteNullValue();
        else
            writer.WriteStringValue(value.ToString());
    }
}
