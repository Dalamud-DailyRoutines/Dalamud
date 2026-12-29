using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 仓库管理视图中的单个仓库条目。
/// </summary>
internal sealed record RepoManagementItem
(
    string                URL,
    string                DisplayName,
    string?               CustomName,
    bool                  IsEnabled,
    PluginRepositoryState State,
    string?               LastError,
    DateTimeOffset?       LastSuccessfulRefresh,
    int                   AvailablePluginCount,
    int                   InstalledPluginCount,
    int                   EnabledPluginCount,
    int                   UpdatablePluginCount,
    bool                  IsPinnedTop,
    bool                  IsPinnedBottom,
    bool                  IsPreset
);
