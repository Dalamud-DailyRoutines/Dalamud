namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 本地开发版插件路径配置项的投影模型。
/// </summary>
/// <param name="Index">在配置列表中的索引。</param>
/// <param name="Path">完整 .dll 文件路径。</param>
/// <param name="FileName">文件名。</param>
/// <param name="IsEnabled">是否启用。</param>
/// <param name="FileExists">磁盘上对应文件是否存在。</param>
internal sealed record DevPluginLocationItem
(
    int    Index,
    string Path,
    string FileName,
    bool   IsEnabled,
    bool   FileExists
);
