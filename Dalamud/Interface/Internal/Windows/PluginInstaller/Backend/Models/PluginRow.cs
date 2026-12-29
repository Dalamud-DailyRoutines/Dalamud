using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件列表单行数据模型。
/// </summary>
/// <remarks>
/// <see cref="CanToggle"/>、<see cref="CanInstall"/>、<see cref="CanInstallTesting"/>、<see cref="CanUpdate"/> 与 <see cref="CanDelete"/>
/// 仅表达纯业务资格，不包含瞬时操作忙碌状态（忙碌状态由 UI 依据操作快照叠加）。
/// </remarks>
internal sealed record PluginRow
(
    string                        PluginKey,
    string                        LockKey,
    string                        InternalName,
    string                        DisplayName,
    string                        Author,
    string                        PunchlineFirstLine,
    string                        RepoURL,
    string?                       IconKey,
    string?                       IconURL,
    int                           DownloadCount,
    string                        VersionText,
    string?                       AvailableUpdateVersion,
    bool                          IsInstalled,
    bool                          IsLoaded,
    bool                          IsWantedByProfile,
    bool                          IsDev,
    bool                          IsTesting,
    bool                          HasTestingAvailable,
    bool                          IsTestingExclusive,
    bool                          IsNew,
    bool                          IsPinned,
    bool                          IsFavorite,
    bool                          IsHidden,
    bool                          IsOutdated,
    bool                          IsIncompatible,
    bool                          IsBanned,
    bool                          IsOrphaned,
    bool                          IsDecommissioned,
    bool                          ScheduledForDeletion,
    bool                          PolicyBlocked,
    PluginState?                  RuntimeState,
    bool                          HasWarning,
    bool                          IsToggleChecked,
    string?                       WarningText,
    string?                       ToggleDisabledReason,
    bool                          CanToggle,
    bool                          CanInstall,
    bool                          CanInstallTesting,
    bool                          CanUpdate,
    bool                          CanDelete,
    bool                          HasMainUI,
    bool                          HasConfigUI,
    string?                       DevNickname,
    RecentUpdateOutcome           RecentUpdate,
    string                        RepoDisplayName            = "",
    string?                       InstalledFromOtherRepoName = null,
    string?                       Dip17Channel               = null,
    string?                       DevPluginDirectory         = null,
    bool                          IsTestingOptIn             = false,
    bool                          CanStopAutoLoad            = false,
    Guid                          WorkingPluginID            = default,
    AutoUpdatePreference.OptKind? AutoUpdateOverride         = null
);
