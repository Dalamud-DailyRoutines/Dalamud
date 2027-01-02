using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 旧版插件合集基类（仅保留用于历史配置单向迁移反序列化）。
/// </summary>
public abstract class ProfileModel
{
    /// <summary>
    /// Gets or sets 旧版合集 ID。
    /// </summary>
    [JsonProperty("id")]
    public Guid Guid { get; set; } = Guid.Empty;

    /// <summary>
    /// Gets or sets 旧版合集名称。
    /// </summary>
    [JsonProperty("n")]
    public string Name { get; set; } = string.Empty;
}
