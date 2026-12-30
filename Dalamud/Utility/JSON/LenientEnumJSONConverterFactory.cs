using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Dalamud.Utility.JSON;

/// <summary>
/// 枚举的宽容 <see cref="System.Text.Json"/> 转换器工厂：写出时保持整数格式（与旧版 Newtonsoft.Json 一致），
/// 读取时同时兼容整数与大小写不敏感的枚举名称字符串（含 Flags 逗号组合）。
/// </summary>
internal sealed class LenientEnumJSONConverterFactory : JsonConverterFactory
{
    /// <inheritdoc/>
    public override bool CanConvert(Type typeToConvert) => typeToConvert.IsEnum;

    /// <inheritdoc/>
    public override JsonConverter CreateConverter(Type typeToConvert, JsonSerializerOptions options)
    {
        var converterType = typeof(LenientEnumJSONConverter<>).MakeGenericType(typeToConvert);
        return (JsonConverter)Activator.CreateInstance(converterType)!;
    }

    private sealed class LenientEnumJSONConverter<TEnum> : JsonConverter<TEnum>
        where TEnum : struct, Enum
    {
        private static readonly Type UnderlyingType = Enum.GetUnderlyingType(typeof(TEnum));

        /// <inheritdoc/>
        public override TEnum Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.Number:
                    return ReadFromNumber(ref reader);

                case JsonTokenType.String:
                {
                    var raw = reader.GetString()?.Trim();
                    if (string.IsNullOrEmpty(raw))
                        throw new JsonException($"Cannot convert empty string to enum {typeof(TEnum).Name}.");

                    return Enum.TryParse<TEnum>(raw, ignoreCase: true, out var parsed) ?
                               parsed :
                               throw new JsonException($"The JSON value '{raw}' could not be converted to enum {typeof(TEnum).Name}.");
                }

                default:
                    throw new JsonException($"Unexpected token {reader.TokenType} when parsing enum {typeof(TEnum).Name}.");
            }
        }

        /// <inheritdoc/>
        public override void Write(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options)
        {
            if (UnderlyingType == typeof(ulong))
            {
                writer.WriteNumberValue(Convert.ToUInt64(value, CultureInfo.InvariantCulture));
                return;
            }

            if (UnderlyingType == typeof(uint))
            {
                writer.WriteNumberValue(Convert.ToUInt32(value, CultureInfo.InvariantCulture));
                return;
            }

            if (UnderlyingType == typeof(ushort))
            {
                writer.WriteNumberValue(Convert.ToUInt16(value, CultureInfo.InvariantCulture));
                return;
            }

            if (UnderlyingType == typeof(byte))
            {
                writer.WriteNumberValue(Convert.ToByte(value, CultureInfo.InvariantCulture));
                return;
            }

            writer.WriteNumberValue(Convert.ToInt64(value, CultureInfo.InvariantCulture));
        }

        private static TEnum ReadFromNumber(ref Utf8JsonReader reader)
        {
            if (UnderlyingType == typeof(ulong))
                return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetUInt64());

            if (UnderlyingType == typeof(uint))
                return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetUInt32());

            if (UnderlyingType == typeof(ushort))
                return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetUInt16());

            if (UnderlyingType == typeof(byte))
                return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetByte());

            if (UnderlyingType == typeof(sbyte))
                return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetSByte());

            if (UnderlyingType == typeof(short))
                return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetInt16());

            if (UnderlyingType == typeof(int))
                return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetInt32());

            return (TEnum)Enum.ToObject(typeof(TEnum), reader.GetInt64());
        }
    }
}
