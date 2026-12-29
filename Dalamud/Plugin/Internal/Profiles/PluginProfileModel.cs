using System.Collections.Generic;
using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 单个插件方案（套装）的持久化模型。
/// </summary>
public sealed class PluginProfileModel
{
    /// <summary>
    /// Gets or sets 方案唯一标识。
    /// </summary>
    [JsonProperty("id")]
    public Guid Guid { get; set; }

    /// <summary>
    /// Gets or sets 方案名称。
    /// </summary>
    [JsonProperty("n")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 该方案记录的插件状态列表。
    /// </summary>
    [JsonProperty("p")]
    public List<PluginProfileEntryModel> Plugins { get; set; } = [];
}
