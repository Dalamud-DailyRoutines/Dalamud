using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.GameFonts;

namespace Dalamud.Utility.JSON;

/// <summary>
/// <see cref="IFontFamilyId"/> 的显式多态 <see cref="System.Text.Json"/> 转换器。
/// </summary>
internal sealed class FontFamilyJSONConverter : JsonConverter<IFontFamilyId?>
{
    /// <inheritdoc/>
    public override IFontFamilyId? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
            return null;

        using var document = JsonDocument.ParseValue(ref reader);
        var       root     = document.RootElement;

        if (root.ValueKind != JsonValueKind.Object)
            throw new JsonException($"Expected Object for IFontFamilyId, got {root.ValueKind}.");

        var kind = root.TryGetProperty(KIND_PROPERTY, out var kindElement) ?
                       kindElement.GetString() :
                       null;

        return kind switch
        {
            KIND_DEFAULT => DalamudDefaultFontAndFamilyId.Instance,
            KIND_ASSET   => ReadAssetFamily(root, options),
            KIND_GAME    => ReadGameFamily(root, options),
            KIND_SYSTEM  => ReadSystemFamily(root, options),
            _            => throw new JsonException($"Unsupported IFontFamilyId kind: {kind}")
        };
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, IFontFamilyId? value, JsonSerializerOptions options)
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

            case SystemFontFamilyId systemFamily:
                writer.WriteString(KIND_PROPERTY,                          KIND_SYSTEM);
                writer.WriteString(nameof(SystemFontFamilyId.EnglishName), systemFamily.EnglishName);
                writer.WritePropertyName(nameof(SystemFontFamilyId.LocaleNames));
                JsonSerializer.Serialize(writer, systemFamily.LocaleNames, options);
                break;

            default:
                throw new JsonException($"Unsupported IFontFamilyId implementation: {value.GetType().FullName}");
        }

        writer.WriteEndObject();
    }

    private static DalamudAssetFontAndFamilyId ReadAssetFamily(JsonElement root, JsonSerializerOptions options)
    {
        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, nameof(DalamudAssetFontAndFamilyId.Asset), StringComparison.OrdinalIgnoreCase))
                return new DalamudAssetFontAndFamilyId(property.Value.Deserialize<DalamudAsset>(options));
        }

        throw new JsonException("Missing Asset property in DalamudAssetFontAndFamilyId.");
    }

    private static GameFontAndFamilyId ReadGameFamily(JsonElement root, JsonSerializerOptions options)
    {
        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, nameof(GameFontAndFamilyId.GameFontFamily), StringComparison.OrdinalIgnoreCase))
                return new GameFontAndFamilyId(property.Value.Deserialize<GameFontFamily>(options));
        }

        throw new JsonException("Missing GameFontFamily property in GameFontAndFamilyId.");
    }

    private static SystemFontFamilyId ReadSystemFamily(JsonElement root, JsonSerializerOptions options)
    {
        var                         englishName = string.Empty;
        Dictionary<string, string>? localeNames = null;

        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, nameof(SystemFontFamilyId.EnglishName), StringComparison.OrdinalIgnoreCase))
                englishName = property.Value.GetString() ?? string.Empty;
            else if (string.Equals(property.Name, nameof(SystemFontFamilyId.LocaleNames), StringComparison.OrdinalIgnoreCase))
                localeNames = property.Value.Deserialize<Dictionary<string, string>?>(options);
        }

        return new SystemFontFamilyId(englishName, localeNames ?? []);
    }

    #region 常量

    private const string KIND_PROPERTY = "$fontFamilyId";
    private const string KIND_DEFAULT  = "default";
    private const string KIND_ASSET    = "asset";
    private const string KIND_GAME     = "game";
    private const string KIND_SYSTEM   = "system";

    #endregion
}
