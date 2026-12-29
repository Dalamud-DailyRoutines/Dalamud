using System.Collections.Generic;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Plugin.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 绘制插件列表所需的单帧上下文。
/// </summary>
/// <param name="Result">列表查询快照。</param>
/// <param name="Group">当前分组。</param>
/// <param name="Category">当前分类。</param>
/// <param name="SearchText">搜索文本。</param>
/// <param name="HasActiveFilters">是否启用了筛选。</param>
/// <param name="GroupMode">列表分组模式。</param>
/// <param name="SelectedPluginKey">当前选中的插件键。</param>
/// <param name="OperationsByPluginKey">按插件键索引的操作快照。</param>
/// <param name="BusyLockKeys">有进行中操作的锁键集合。</param>
/// <param name="SearchAllPlugins">切换到“全部插件”并保留搜索文本。</param>
/// <param name="OpenRepositories">打开插件仓库页。</param>
/// <param name="OpenLocalPluginSettings">打开本地插件路径设置页。</param>
internal readonly record struct PluginListContext
(
    PluginListResult                                     Result,
    PluginCategoryManager.GroupKind                      Group,
    PluginCategoryManager.CategoryKind                   Category,
    string                                               SearchText,
    bool                                                 HasActiveFilters,
    PluginGroupMode                                      GroupMode,
    string?                                              SelectedPluginKey,
    IReadOnlyDictionary<string, PluginOperationSnapshot> OperationsByPluginKey,
    IReadOnlySet<string>                                 BusyLockKeys,
    Action                                               SearchAllPlugins,
    Action                                               OpenRepositories,
    Action                                               OpenLocalPluginSettings
);
