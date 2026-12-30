using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dalamud.Utility.JSON;

/// <summary>
/// 内部模块共享的 <see cref="System.Text.Json"/> 序列化选项。
/// </summary>
internal static class InternalJSONOptions
{
    static InternalJSONOptions()
    {
        ConfigIndented   = CreateBaseOptions(writeIndented: true,  allowOutOfOrderMetadata: true,  includeFontConverters: true);
        StandardIndented = CreateBaseOptions(writeIndented: true,  allowOutOfOrderMetadata: false, includeFontConverters: false);
        Compact          = CreateBaseOptions(writeIndented: false, allowOutOfOrderMetadata: false, includeFontConverters: false);

        ConfigIndented.MakeReadOnly(populateMissingResolver: true);
        StandardIndented.MakeReadOnly(populateMissingResolver: true);
        Compact.MakeReadOnly(populateMissingResolver: true);
    }

    /// <summary>
    /// Gets 专用于主配置文件（含多态字体、样式与宽容元数据顺序）的缩进序列化选项。
    /// </summary>
    public static JsonSerializerOptions ConfigIndented { get; }

    /// <summary>
    /// Gets 适用于本地清单与排障导出等文件的标准缩进序列化选项。
    /// </summary>
    public static JsonSerializerOptions StandardIndented { get; }

    /// <summary>
    /// Gets 适用于网络请求、分享码与缓存文件的紧凑序列化选项。
    /// </summary>
    public static JsonSerializerOptions Compact { get; }

    private static JsonSerializerOptions CreateBaseOptions(bool writeIndented, bool allowOutOfOrderMetadata, bool includeFontConverters)
    {
        var options = new JsonSerializerOptions
        {
            WriteIndented                     = writeIndented,
            Encoder                           = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            PropertyNameCaseInsensitive       = true,
            ReadCommentHandling               = JsonCommentHandling.Skip,
            AllowTrailingCommas               = true,
            AllowOutOfOrderMetadataProperties = allowOutOfOrderMetadata,
            NumberHandling                    = JsonNumberHandling.AllowReadingFromString | JsonNumberHandling.AllowNamedFloatingPointLiterals
        };

        options.Converters.Add(new Vector2JSONConverter());
        options.Converters.Add(new Vector4JSONConverter());
        options.Converters.Add(new GameVersionJSONConverter());
        options.Converters.Add(new LenientVersionJSONConverter());
        options.Converters.Add(new LenientBooleanJSONConverter());
        options.Converters.Add(new LenientEnumJSONConverterFactory());

        if (includeFontConverters)
        {
            options.Converters.Add(new FontSpecJSONConverter());
            options.Converters.Add(new FontIdentifierJSONConverter());
            options.Converters.Add(new FontFamilyJSONConverter());
        }

        return options;
    }
}
