using System.Collections.Generic;
using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles;

/// <summary>
/// 自定义插件文件夹的持久化模型。
/// </summary>
public sealed class PluginFolderModel
{
    /// <summary>
    /// Gets or sets 文件夹唯一标识。
    /// </summary>
    [JsonProperty("id")]
    public Guid Guid { get; set; }

    /// <summary>
    /// Gets or sets 文件夹名称。
    /// </summary>
    [JsonProperty("n")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 文件夹包含的插件条目列表。
    /// </summary>
    [JsonProperty("p")]
    public List<PluginFolderEntryModel> Plugins { get; set; } = [];
}
