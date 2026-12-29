using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 角色与插件方案的 1 对 1 绑定持久化模型。
/// </summary>
public sealed class CharacterProfileBindingModel
{
    /// <summary>
    /// Gets or sets 角色 ContentId。
    /// </summary>
    [JsonProperty("c")]
    public ulong ContentId { get; set; }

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
    public Guid ProfileGuid { get; set; }
}
