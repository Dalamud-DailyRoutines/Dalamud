namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 自定义插件文件夹摘要快照。
/// </summary>
internal sealed record PluginFolderItem
(
    Guid   GUID,
    string Name,
    int    InstalledCount,
    int    MissingCount
);
