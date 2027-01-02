namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 单个插件在指定自定义文件夹中的归属状态。
/// </summary>
internal sealed record PluginFolderMembership
(
    Guid   FolderGUID,
    string FolderName,
    bool   IsInFolder
);
