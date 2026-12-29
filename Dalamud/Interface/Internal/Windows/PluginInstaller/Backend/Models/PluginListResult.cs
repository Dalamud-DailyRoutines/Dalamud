using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件列表查询结果快照。
/// </summary>
internal sealed record PluginListResult
(
    IReadOnlyList<RepoStatus>                                     Repos,
    IReadOnlyList<PluginRow>                                      Rows,
    IReadOnlyList<RepoGroup>?                                     RepoGroups,
    IReadOnlyList<PluginCategoryManager.CategoryKind>             HighlightedCategories,
    bool                                                          HasDevPlugins,
    bool                                                          HasHiddenPlugins,
    bool                                                          SafeMode,
    string?                                                       StaleDalamudNewVersion,
    int                                                           InstalledCount,
    int                                                           UpdatableCount,
    int                                                           EnabledCount,
    int                                                           DisabledCount,
    int                                                           IncompatibleCount,
    int                                                           FavoriteCount,
    int                                                           TestingCount,
    int                                                           DevCount,
    int                                                           ReadyUpdatableCount       = 0,
    int                                                           CrossViewSearchMatchCount = 0,
    int                                                           PresetCount               = 0,
    IReadOnlyDictionary<PluginCategoryManager.CategoryKind, int>? AvailableCategoryCounts   = null
);
