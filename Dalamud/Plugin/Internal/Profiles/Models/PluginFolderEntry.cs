using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 自定义文件夹中的单个插件条目。
/// </summary>
public sealed class PluginFolderEntry
{
    /// <summary>
    /// Gets or sets 插件的工作实例 ID（未安装时为空）。
    /// </summary>
    [JsonProperty("id")]
    public Guid WorkingPluginID { get; set; }

    /// <summary>
    /// Gets or sets 插件的内部名称。
    /// </summary>
    [JsonProperty("n")]
    public string InternalName { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets 可选的推荐来源仓库地址（用于分享导入与缺失插件安装）。
    /// </summary>
    [JsonProperty("r", NullValueHandling = NullValueHandling.Ignore)]
    public string? RepoURL { get; set; }
}
