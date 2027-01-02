namespace Dalamud.Configuration.Internal;

/// <summary>
/// 插件安装器列表的排序方式。
/// </summary>
public enum PluginSortKind
{
    /// <summary>
    /// 按名称排序。
    /// </summary>
    Alphabetical = 0,

    /// <summary>
    /// 按下载次数排序。
    /// </summary>
    DownloadCount = 1,

    /// <summary>
    /// 按最近更新时间排序。
    /// </summary>
    LastUpdate = 2,

    /// <summary>
    /// 按启用状态排序。
    /// </summary>
    EnabledDisabled = 4
}
