using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dalamud.Interface.FontIdentifier;

namespace Dalamud.Utility.JSON;

/// <summary>
/// <see cref="IFontSpec"/> 的显式多态 <see cref="System.Text.Json"/> 转换器。
/// </summary>
internal sealed class FontSpecJSONConverter : JsonConverter<IFontSpec?>
{
    /// <inheritdoc/>
    public override IFontSpec? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
            return null;

        using var document = JsonDocument.ParseValue(ref reader);
        var       root     = document.RootElement;

        if (root.ValueKind != JsonValueKind.Object)
            throw new JsonException($"Expected Object for IFontSpec, got {root.ValueKind}.");

        var kind = root.TryGetProperty(KIND_PROPERTY, out var kindElement) ?
                       kindElement.GetString() :
                       KIND_SINGLE;

        return kind switch
        {
            KIND_SINGLE or null => ReadSingleFontSpec(root, options),
            _                   => throw new JsonException($"Unsupported IFontSpec kind: {kind}")
        };
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, IFontSpec? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
            return;
        }

        if (value is not SingleFontSpec single)
            throw new JsonException($"Unsupported IFontSpec implementation: {value.GetType().FullName}");

        writer.WriteStartObject();
        writer.WriteString(KIND_PROPERTY, KIND_SINGLE);

        writer.WritePropertyName(nameof(SingleFontSpec.FontId));
        JsonSerializer.Serialize(writer, single.FontId, options);

        writer.WriteNumber(nameof(SingleFontSpec.SizePx),     single.SizePx);
        writer.WriteNumber(nameof(SingleFontSpec.LineHeight), single.LineHeight);

        writer.WritePropertyName(nameof(SingleFontSpec.GlyphOffset));
        JsonSerializer.Serialize(writer, single.GlyphOffset, options);

        writer.WriteNumber(nameof(SingleFontSpec.LetterSpacing), single.LetterSpacing);

        writer.WritePropertyName(nameof(SingleFontSpec.GlyphRanges));
        JsonSerializer.Serialize(writer, single.GlyphRanges, options);

        writer.WriteNumber(nameof(SingleFontSpec.FontNo), single.FontNo);
        writer.WriteEndObject();
    }

    private static SingleFontSpec ReadSingleFontSpec(JsonElement root, JsonSerializerOptions options)
    {
        IFontId?  fontID        = null;
        var       sizePx        = 16f;
        var       lineHeight    = 1f;
        var       glyphOffset   = Vector2.Zero;
        var       letterSpacing = 0f;
        ushort[]? glyphRanges   = null;
        var       fontNo        = 0;

        foreach (var property in root.EnumerateObject())
        {
            if (property.NameEquals(KIND_PROPERTY))
                continue;

            if (string.Equals(property.Name, nameof(SingleFontSpec.FontId), StringComparison.OrdinalIgnoreCase))
                fontID = property.Value.Deserialize<IFontId>(options);
            else if (string.Equals(property.Name, nameof(SingleFontSpec.SizePx), StringComparison.OrdinalIgnoreCase))
                sizePx = property.Value.Deserialize<float>(options);
            else if (string.Equals(property.Name, nameof(SingleFontSpec.LineHeight), StringComparison.OrdinalIgnoreCase))
                lineHeight = property.Value.Deserialize<float>(options);
            else if (string.Equals(property.Name, nameof(SingleFontSpec.GlyphOffset), StringComparison.OrdinalIgnoreCase))
                glyphOffset = property.Value.Deserialize<Vector2>(options);
            else if (string.Equals(property.Name, nameof(SingleFontSpec.LetterSpacing), StringComparison.OrdinalIgnoreCase))
                letterSpacing = property.Value.Deserialize<float>(options);
            else if (string.Equals(property.Name, nameof(SingleFontSpec.GlyphRanges), StringComparison.OrdinalIgnoreCase))
                glyphRanges = property.Value.Deserialize<ushort[]?>(options);
            else if (string.Equals(property.Name, nameof(SingleFontSpec.FontNo), StringComparison.OrdinalIgnoreCase))
                fontNo = property.Value.Deserialize<int>(options);
        }

        if (fontID is null)
            throw new JsonException("Missing required FontId property in SingleFontSpec.");

        return new SingleFontSpec
        {
            FontId        = fontID,
            SizePx        = sizePx,
            LineHeight    = lineHeight,
            GlyphOffset   = glyphOffset,
            LetterSpacing = letterSpacing,
            GlyphRanges   = glyphRanges,
            FontNo        = fontNo
        };
    }

    #region 常量

    private const string KIND_PROPERTY = "$fontSpec";
    private const string KIND_SINGLE   = "single";

    #endregion
}
