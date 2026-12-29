using System.Collections.Generic;
using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 插件方案持久化数据。
/// </summary>
public sealed class PluginProfile
{
    /// <summary>
    /// Gets or sets 方案唯一标识。
    /// </summary>
    [JsonProperty("id")]
    public Guid GUID { get; set; }

    /// <summary>
    /// Gets or sets 方案名称。
    /// </summary>
    [JsonProperty("n")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 该方案记录的插件状态列表。
    /// </summary>
    [JsonProperty("p")]
    public List<PluginProfileEntry> Plugins { get; set; } = [];
}
