namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件列表分组头的来源类型（仓库与自定义文件夹共享同一批量操作模型）。
/// </summary>
internal enum PluginListGroupKind
{
    /// <summary>
    /// 来源仓库分组。
    /// </summary>
    Repo,

    /// <summary>
    /// 用户自定义文件夹分组。
    /// </summary>
    Folder,

    /// <summary>
    /// 按文件夹分组时的未分类兜底组。
    /// </summary>
    Uncategorized
}
