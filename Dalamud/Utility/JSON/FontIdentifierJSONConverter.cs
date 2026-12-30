using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.GameFonts;
using TerraFX.Interop.DirectX;

namespace Dalamud.Utility.JSON;

/// <summary>
/// <see cref="IFontId"/> 的显式多态 <see cref="System.Text.Json"/> 转换器。
/// </summary>
internal sealed class FontIdentifierJSONConverter : JsonConverter<IFontId?>
{
    /// <inheritdoc/>
    public override IFontId? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
            return null;

        using var document = JsonDocument.ParseValue(ref reader);
        var       root     = document.RootElement;

        if (root.ValueKind != JsonValueKind.Object)
            throw new JsonException($"Expected Object for IFontId, got {root.ValueKind}.");

        var kind = root.TryGetProperty(KIND_PROPERTY, out var kindElement) ?
                       kindElement.GetString() :
                       null;

        return kind switch
        {
            KIND_DEFAULT => DalamudDefaultFontAndFamilyId.Instance,
            KIND_ASSET   => ReadAssetFont(root, options),
            KIND_GAME    => ReadGameFont(root, options),
            KIND_SYSTEM  => ReadSystemFont(root, options),
            _            => throw new JsonException($"Unsupported IFontId kind: {kind}")
        };
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, IFontId? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();

        switch (value)
        {
            case DalamudDefaultFontAndFamilyId:
                writer.WriteString(KIND_PROPERTY, KIND_DEFAULT);
                break;

            case DalamudAssetFontAndFamilyId assetFont:
                writer.WriteString(KIND_PROPERTY, KIND_ASSET);
                writer.WritePropertyName(nameof(DalamudAssetFontAndFamilyId.Asset));
                JsonSerializer.Serialize(writer, assetFont.Asset, options);
                break;

            case GameFontAndFamilyId gameFont:
                writer.WriteString(KIND_PROPERTY, KIND_GAME);
                writer.WritePropertyName(nameof(GameFontAndFamilyId.GameFontFamily));
                JsonSerializer.Serialize(writer, gameFont.GameFontFamily, options);
                break;

            case SystemFontId systemFont:
                writer.WriteString(KIND_PROPERTY,                    KIND_SYSTEM);
                writer.WriteString(nameof(SystemFontId.EnglishName), systemFont.EnglishName);
                writer.WritePropertyName(nameof(SystemFontId.LocaleNames));
                JsonSerializer.Serialize(writer, systemFont.LocaleNames, options);
                writer.WritePropertyName(nameof(SystemFontId.Family));
                JsonSerializer.Serialize(writer, systemFont.Family, options);
                writer.WriteNumber(nameof(SystemFontId.Weight),  systemFont.Weight);
                writer.WriteNumber(nameof(SystemFontId.Stretch), systemFont.Stretch);
                writer.WriteNumber(nameof(SystemFontId.Style),   systemFont.Style);
                break;

            default:
                throw new JsonException($"Unsupported IFontId implementation: {value.GetType().FullName}");
        }

        writer.WriteEndObject();
    }

    private static DalamudAssetFontAndFamilyId ReadAssetFont(JsonElement root, JsonSerializerOptions options)
    {
        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, nameof(DalamudAssetFontAndFamilyId.Asset), StringComparison.OrdinalIgnoreCase))
                return new DalamudAssetFontAndFamilyId(property.Value.Deserialize<DalamudAsset>(options));
        }

        throw new JsonException("Missing Asset property in DalamudAssetFontAndFamilyId.");
    }

    private static GameFontAndFamilyId ReadGameFont(JsonElement root, JsonSerializerOptions options)
    {
        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, nameof(GameFontAndFamilyId.GameFontFamily), StringComparison.OrdinalIgnoreCase))
                return new GameFontAndFamilyId(property.Value.Deserialize<GameFontFamily>(options));
        }

        throw new JsonException("Missing GameFontFamily property in GameFontAndFamilyId.");
    }

    private static SystemFontId ReadSystemFont(JsonElement root, JsonSerializerOptions options)
    {
        var                         englishName = string.Empty;
        Dictionary<string, string>? localeNames = null;
        IFontFamilyId?              family      = null;
        var                         weight      = (int)DWRITE_FONT_WEIGHT.DWRITE_FONT_WEIGHT_NORMAL;
        var                         stretch     = (int)DWRITE_FONT_STRETCH.DWRITE_FONT_STRETCH_NORMAL;
        var                         style       = (int)DWRITE_FONT_STYLE.DWRITE_FONT_STYLE_NORMAL;

        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, nameof(SystemFontId.EnglishName), StringComparison.OrdinalIgnoreCase))
                englishName = property.Value.GetString() ?? string.Empty;
            else if (string.Equals(property.Name, nameof(SystemFontId.LocaleNames), StringComparison.OrdinalIgnoreCase))
                localeNames = property.Value.Deserialize<Dictionary<string, string>?>(options);
            else if (string.Equals(property.Name, nameof(SystemFontId.Family), StringComparison.OrdinalIgnoreCase))
                family = property.Value.Deserialize<IFontFamilyId>(options);
            else if (string.Equals(property.Name, nameof(SystemFontId.Weight), StringComparison.OrdinalIgnoreCase))
                weight = property.Value.Deserialize<int>(options);
            else if (string.Equals(property.Name, nameof(SystemFontId.Stretch), StringComparison.OrdinalIgnoreCase))
                stretch = property.Value.Deserialize<int>(options);
            else if (string.Equals(property.Name, nameof(SystemFontId.Style), StringComparison.OrdinalIgnoreCase))
                style = property.Value.Deserialize<int>(options);
        }

        if (family is null)
            throw new JsonException("Missing Family property in SystemFontId.");

        return new SystemFontId(englishName, localeNames ?? [], family)
        {
            Weight  = weight,
            Stretch = stretch,
            Style   = style
        };
    }

    #region 常量

    private const string KIND_PROPERTY = "$fontId";
    private const string KIND_DEFAULT  = "default";
    private const string KIND_ASSET    = "asset";
    private const string KIND_GAME     = "game";
    private const string KIND_SYSTEM   = "system";

    #endregion
}
