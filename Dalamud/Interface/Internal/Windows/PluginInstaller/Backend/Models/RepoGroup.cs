namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 按仓库分组时的列表切片信息。
/// </summary>
internal sealed record RepoGroup
(
    string RepoURL,
    string DisplayName,
    int    StartIndex,
    int    Count,
    int    EnableableCount,
    int    DisableableCount,
    int    UpdatableCount
);
