using System.Collections.Generic;
using System.Text.Json.Serialization;
using LegacyJsonPropertyAttribute = Newtonsoft.Json.JsonPropertyAttribute;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 自定义插件文件夹持久化数据。
/// </summary>
public sealed class PluginFolder
{
    /// <summary>
    /// Gets or sets 文件夹唯一标识。
    /// </summary>
    [JsonPropertyName("id")]
    [LegacyJsonProperty("id")]
    public Guid GUID { get; set; }

    /// <summary>
    /// Gets or sets 文件夹名称。
    /// </summary>
    [JsonPropertyName("n")]
    [LegacyJsonProperty("n")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 文件夹包含的插件条目列表。
    /// </summary>
    [JsonPropertyName("p")]
    [LegacyJsonProperty("p")]
    public List<PluginFolderEntry> Plugins { get; set; } = [];
}
