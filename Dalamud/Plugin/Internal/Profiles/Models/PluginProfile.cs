using System.Collections.Generic;
using System.Text.Json.Serialization;
using LegacyJsonPropertyAttribute = Newtonsoft.Json.JsonPropertyAttribute;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 插件方案持久化数据。
/// </summary>
public sealed class PluginProfile
{
    /// <summary>
    /// Gets or sets 方案唯一标识。
    /// </summary>
    [JsonPropertyName("id")]
    [LegacyJsonProperty("id")]
    public Guid GUID { get; set; }

    /// <summary>
    /// Gets or sets 方案名称。
    /// </summary>
    [JsonPropertyName("n")]
    [LegacyJsonProperty("n")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 该方案记录的插件状态列表。
    /// </summary>
    [JsonPropertyName("p")]
    [LegacyJsonProperty("p")]
    public List<PluginProfileEntry> Plugins { get; set; } = [];
}
