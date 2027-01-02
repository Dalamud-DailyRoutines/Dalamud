namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 统一的插件列表分组与批量操作投影模型（仓库与自定义文件夹均投影为此模型）。
/// </summary>
internal sealed record PluginListGroup
(
    PluginListGroupKind Kind,
    string              Key,
    string              DisplayName,
    Guid?               FolderGUID,
    string?             RepoURL,
    int                 StartIndex,
    int                 Count,
    int                 EnableableCount,
    int                 DisableableCount,
    int                 UpdatableCount,
    int                 MissingCount = 0
);
