using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 仓库管理视图整体概览。
/// </summary>
internal sealed record RepoManagementOverview
(
    IReadOnlyList<RepoManagementItem> Repos,
    int                               TotalRepos,
    int                               EnabledRepos,
    int                               DisabledRepos,
    int                               FailedRepos,
    int                               RefreshingRepos,
    int                               TotalAvailablePlugins,
    int                               TotalInstalledFromRepos,
    int                               TotalEnabledFromRepos,
    int                               TotalUpdatablePlugins,
    int                               MissingPresetRepoCount
);
