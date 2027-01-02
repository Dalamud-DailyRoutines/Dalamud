using Dalamud.Configuration.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件列表查询参数。
/// </summary>
internal readonly record struct PluginListQuery
(
    PluginCategoryManager.GroupKind    Group,
    PluginCategoryManager.CategoryKind Category,
    string                             SearchText,
    PluginSortKind                     SortKind,
    bool                               ShowInstalled,
    bool                               ShowUnsupported,
    bool                               ShowTesting,
    PluginGroupMode                    GroupMode
);
