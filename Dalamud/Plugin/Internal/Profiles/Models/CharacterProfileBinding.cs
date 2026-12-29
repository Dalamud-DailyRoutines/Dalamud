using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 角色与插件方案的一对一绑定数据。
/// </summary>
public sealed class CharacterProfileBinding
{
    /// <summary>
    /// Gets or sets 角色 Content ID。
    /// </summary>
    [JsonProperty("c")]
    public ulong ContentID { get; set; }

    /// <summary>
    /// Gets or sets 角色显示名。
    /// </summary>
    [JsonProperty("d")]
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 角色所属服务器名称。
    /// </summary>
    [JsonProperty("s")]
    public string ServerName { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 绑定的方案唯一标识。
    /// </summary>
    [JsonProperty("p")]
    public Guid ProfileGUID { get; set; }
}
