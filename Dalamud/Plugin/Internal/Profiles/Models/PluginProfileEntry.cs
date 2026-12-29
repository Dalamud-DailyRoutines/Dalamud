using Newtonsoft.Json;

namespace Dalamud.Plugin.Internal.Profiles.Models;

/// <summary>
/// 方案中单个插件的启用状态条目。
/// </summary>
public sealed class PluginProfileEntry
{
    /// <summary>
    /// Gets or sets 插件的内部名称。
    /// </summary>
    [JsonProperty("n")]
    public string? InternalName { get; set; }

    /// <summary>
    /// Gets or sets 插件的工作实例 ID。
    /// </summary>
    [JsonProperty("id")]
    public Guid WorkingPluginID { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether 该插件在此方案中处于启用状态。
    /// </summary>
    [JsonProperty("e")]
    public bool IsEnabled { get; set; }
}
