using System.Text.Json.Serialization;
using LegacyJsonPropertyAttribute = Newtonsoft.Json.JsonPropertyAttribute;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 角色与插件方案的一对一绑定数据。
/// </summary>
public sealed class CharacterProfileBinding
{
    /// <summary>
    /// Gets or sets 角色 Content ID。
    /// </summary>
    [JsonPropertyName("c")]
    [LegacyJsonProperty("c")]
    public ulong ContentID { get; set; }

    /// <summary>
    /// Gets or sets 角色显示名。
    /// </summary>
    [JsonPropertyName("d")]
    [LegacyJsonProperty("d")]
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 角色所属服务器名称。
    /// </summary>
    [JsonPropertyName("s")]
    [LegacyJsonProperty("s")]
    public string ServerName { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 绑定的方案唯一标识。
    /// </summary>
    [JsonPropertyName("p")]
    [LegacyJsonProperty("p")]
    public Guid ProfileGUID { get; set; }
}
