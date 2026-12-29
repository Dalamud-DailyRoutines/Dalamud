using System.Collections.Generic;
using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 自定义插件文件夹持久化数据。
/// </summary>
public sealed class PluginFolder
{
    /// <summary>
    /// Gets or sets 文件夹唯一标识。
    /// </summary>
    [JsonProperty("id")]
    public Guid GUID { get; set; }

    /// <summary>
    /// Gets or sets 文件夹名称。
    /// </summary>
    [JsonProperty("n")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 文件夹包含的插件条目列表。
    /// </summary>
    [JsonProperty("p")]
    public List<PluginFolderEntry> Plugins { get; set; } = [];
}
