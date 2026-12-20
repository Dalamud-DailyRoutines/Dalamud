using System.Collections.Generic;

using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
/// 插件列表排序方式。
/// </summary>
internal enum PluginSortKind
{
    Alphabetical,
    DownloadCount,
    LastUpdate,
    NewOrNot,
    EnabledDisabled,
    ProfileOrNot,
}

/// <summary>
/// 已安装插件列表筛选条件。
/// </summary>
internal enum InstalledPluginListFilter
{
    None,
    Testing,
    Updateable,
    Dev,
    Enabled,
    Disabled,
    Incompatible,
    Favorite,
}

/// <summary>
/// 仓库分组置顶/置底模式。
/// </summary>
internal enum RepoPinMode
{
    None,
    Top,
    Bottom,
}

/// <summary>
/// 插件最近一次更新的结果状态。
/// </summary>
internal enum RecentUpdateOutcome
{
    None,
    Succeeded,
    Failed,
}

/// <summary>
/// 插件纯业务操作资格快照（不包含瞬时操作忙碌状态）。
/// </summary>
internal readonly record struct PluginCapabilities(
    bool CanInstall,
    bool CanInstallTesting,
    bool CanUpdate,
    bool CanEnable,
    bool CanDisable,
    bool CanDelete,
    string? ToggleDisabledReason)
{
    /// <summary>
    /// Gets a value indicating whether the plugin can be toggled (enabled or disabled).
    /// </summary>
    public bool CanToggle => this.CanEnable || this.CanDisable;

    /// <summary>
    /// 计算已安装插件的纯业务操作资格（不包含瞬时操作忙碌状态）。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="plugin">本地插件实例。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="config">Dalamud 配置。</param>
    /// <returns>插件操作资格。</returns>
    public static PluginCapabilities ForInstalled(
        PluginCatalog catalog,
        LocalPlugin plugin,
        PluginManager pm,
        ProfileManager? prof,
        DalamudConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(plugin);
        ArgumentNullException.ThrowIfNull(pm);
        ArgumentNullException.ThrowIfNull(config);

        var update = plugin.IsDev ? null : catalog.UpdatesByPlugin.GetValueOrDefault(plugin);
        var summary = prof?.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId);
        var profileDisabledReason = pm.SafeMode ? "安全模式下无法启用插件" : summary?.DisabledReason;

        var isDevUnsupported = plugin.State is PluginState.UnloadError or PluginState.DependencyResolutionFailed &&
                               config.DevMode.GetValueOrDefault(false) &&
                               !plugin.IsOutdated;

        var canToggleBase = !(prof?.IsBusy ?? false) &&
                            !pm.SafeMode &&
                            !(plugin.IsOutdated && !plugin.IsDev) &&
                            !plugin.IsBanned &&
                            !(plugin.IsOrphaned && !plugin.IsLoaded) &&
                            plugin.State is not (PluginState.Loading or PluginState.Unloading) &&
                            !isDevUnsupported &&
                            profileDisabledReason == null;

        var isToggleChecked = IsPluginToggleChecked(plugin.State);
        var canEnable = canToggleBase && !isToggleChecked;
        var canDisable = canToggleBase && isToggleChecked;

        var canUpdate = !plugin.IsDev &&
                        update != null &&
                        !pm.SafeMode &&
                        !catalog.IsRepoRefreshing(update.UpdateManifest.SourceRepo.PluginMasterUrl);

        var canDelete = plugin.State != PluginState.Loaded;

        return new PluginCapabilities(
            CanInstall: false,
            CanInstallTesting: false,
            CanUpdate: canUpdate,
            CanEnable: canEnable,
            CanDisable: canDisable,
            CanDelete: canDelete,
            ToggleDisabledReason: profileDisabledReason);
    }

    /// <summary>
    /// 计算未安装远程插件的纯业务操作资格（不包含瞬时操作忙碌状态）。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="manifest">远程插件清单。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="useTestingOverride">可选显式指定是否按测试版或正式版校验；为空时跟随默认安装渠道。</param>
    /// <returns>插件操作资格。</returns>
    public static PluginCapabilities ForAvailable(
        PluginCatalog catalog,
        RemotePluginManifest manifest,
        PluginManager pm,
        bool? useTestingOverride = null)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(pm);

        var defaultUseTesting = useTestingOverride ?? GetDefaultUseTesting(manifest, pm);
        var canInstall = EvaluateAvailableVersionInstallable(catalog, manifest, pm, defaultUseTesting);
        var canInstallTesting = EvaluateAvailableVersionInstallable(catalog, manifest, pm, useTesting: true);

        return new PluginCapabilities(
            CanInstall: canInstall,
            CanInstallTesting: canInstallTesting,
            CanUpdate: false,
            CanEnable: false,
            CanDisable: false,
            CanDelete: false,
            ToggleDisabledReason: null);
    }

    /// <summary>
    /// 获取远程插件在当前测试版配置下的默认安装渠道。
    /// </summary>
    /// <param name="manifest">远程插件清单。</param>
    /// <param name="pm">插件管理器。</param>
    /// <returns>若默认应安装测试版则返回 <see langword="true"/>。</returns>
    public static bool GetDefaultUseTesting(RemotePluginManifest manifest, PluginManager pm)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(pm);

        return pm.UseTesting(manifest) || (pm.CanUseTesting(manifest) && manifest.IsTestingExclusive);
    }

    /// <summary>
    /// 判断插件运行状态在开关控件中是否应显示为勾选状态。
    /// </summary>
    /// <param name="state">插件运行状态。</param>
    /// <returns>应勾选时返回 <see langword="true"/>。</returns>
    public static bool IsPluginToggleChecked(PluginState state) =>
        state is PluginState.Loaded or PluginState.DependencyResolutionFailed;

    /// <summary>
    /// 判断远程插件指定版本的 API 等级是否低于当前 Dalamud。
    /// </summary>
    /// <param name="manifest">远程插件清单。</param>
    /// <param name="useTesting">是否按测试版判断。</param>
    /// <returns>若已过期则返回 <see langword="true"/>。</returns>
    public static bool IsAvailableManifestOutdated(RemotePluginManifest manifest, bool useTesting)
    {
        var effectiveApiLevel = useTesting && manifest.TestingDalamudApiLevel.HasValue
            ? manifest.TestingDalamudApiLevel.Value
            : manifest.DalamudApiLevel;

        return effectiveApiLevel < PluginManager.DalamudApiLevel;
    }

    /// <summary>
    /// 判断远程插件的最低 Dalamud 版本要求是否高于当前版本。
    /// </summary>
    /// <param name="manifest">远程插件清单。</param>
    /// <returns>若不兼容则返回 <see langword="true"/>。</returns>
    public static bool IsAvailableManifestIncompatible(RemotePluginManifest manifest) =>
        manifest.MinimumDalamudVersion != null && manifest.MinimumDalamudVersion > Versioning.GetAssemblyVersionParsed();

    /// <summary>
    /// 判断未安装远程插件是否应在隐藏不支持插件时被过滤掉。
    /// </summary>
    /// <param name="manifest">远程插件清单。</param>
    /// <param name="pm">插件管理器。</param>
    /// <returns>若正式版与可用的测试版均不支持则返回 <see langword="true"/>。</returns>
    public static bool IsAvailableManifestUnsupported(RemotePluginManifest manifest, PluginManager pm)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(pm);

        if (IsAvailableManifestIncompatible(manifest))
            return true;

        if (!IsAvailableManifestOutdated(manifest, GetDefaultUseTesting(manifest, pm)))
            return false;

        if (pm.CanUseTesting(manifest) &&
            manifest.TestingAssemblyVersion != null &&
            !IsAvailableManifestOutdated(manifest, useTesting: true))
        {
            return false;
        }

        return true;
    }

    /// <summary>
    /// 判断插件更新是否符合批量更新业务资格（不含安全模式与仓库刷新状态）。
    /// </summary>
    /// <param name="update">待检查的插件更新信息。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="includeDisabled">是否包含已禁用插件。</param>
    /// <returns>符合批量更新资格时返回 <see langword="true"/>。</returns>
    public static bool IsEligibleForBatchUpdate(
        AvailablePluginUpdate update,
        ProfileManager? prof,
        bool includeDisabled)
    {
        ArgumentNullException.ThrowIfNull(update);

        var plugin = update.InstalledPlugin;
        if (plugin.IsDev || plugin.Manifest.ScheduledForDeletion)
            return false;

        var isWanted = prof != null
            ? prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted
            : plugin.IsWantedByAnyProfile;

        return includeDisabled || isWanted;
    }

    /// <summary>
    /// 判断插件更新当前是否可立即加入批量更新执行队列。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="update">待检查的插件更新信息。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="includeDisabled">是否包含已禁用插件。</param>
    /// <returns>立即可执行批量更新时返回 <see langword="true"/>。</returns>
    public static bool IsReadyForBatchUpdate(
        PluginCatalog catalog,
        AvailablePluginUpdate update,
        PluginManager pm,
        ProfileManager? prof,
        bool includeDisabled)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(update);
        ArgumentNullException.ThrowIfNull(pm);

        return !pm.SafeMode &&
               IsEligibleForBatchUpdate(update, prof, includeDisabled) &&
               !catalog.IsRepoRefreshing(update.UpdateManifest.SourceRepo.PluginMasterUrl);
    }

    private static bool EvaluateAvailableVersionInstallable(
        PluginCatalog catalog,
        RemotePluginManifest manifest,
        PluginManager pm,
        bool useTesting)
    {
        var testingEligible = !useTesting || (pm.CanUseTesting(manifest) && manifest.TestingAssemblyVersion != null);
        var version = useTesting ? manifest.TestingAssemblyVersion : manifest.AssemblyVersion;

        return !pm.SafeMode &&
               testingEligible &&
               !IsAvailableManifestOutdated(manifest, useTesting) &&
               !IsAvailableManifestIncompatible(manifest) &&
               version != null &&
               !catalog.IsRepoRefreshing(manifest.SourceRepo.PluginMasterUrl);
    }
}

/// <summary>
/// 插件目录统计计数快照。
/// </summary>
internal readonly record struct PluginCatalogCounts(
    int Installed,
    int Updatable,
    int Enabled,
    int Disabled,
    int Incompatible,
    int Favorite,
    int Testing,
    int Dev,
    bool HasDevPlugins,
    bool HasHiddenPlugins,
    int ReadyUpdatable = 0);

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
    bool                               GroupByRepo
);

/// <summary>
/// 插件仓库状态摘要。
/// </summary>
internal sealed record RepoStatusDto
(
    string                RepoUrl,
    PluginRepositoryState State,
    DateTimeOffset?       LastSuccessUtc,
    string?               LastError,
    int                   PluginCount,
    RepoPinMode           PinMode
);

/// <summary>
/// 按仓库分组时的列表切片信息。
/// </summary>
internal sealed record RepoGroupDto
(
    string RepoUrl,
    int    StartIndex,
    int    Count,
    int    EnableableCount,
    int    DisableableCount,
    int    UpdatableCount
);

/// <summary>
/// 插件列表单行数据契约。
/// </summary>
/// <remarks>
/// <see cref="CanToggle"/>、<see cref="CanInstall"/>、<see cref="CanInstallTesting"/>、<see cref="CanUpdate"/> 与 <see cref="CanDelete"/>
/// 仅表达纯业务资格，不包含瞬时操作忙碌状态（忙碌状态由 UI 依据操作快照叠加）。
/// </remarks>
internal sealed record PluginRowDto
(
    string              PluginKey,
    string              LockKey,
    string              InternalName,
    string              DisplayName,
    string              Author,
    string              PunchlineFirstLine,
    string              RepoUrl,
    string?             IconKey,
    string?             IconUrl,
    int                 DownloadCount,
    string              VersionText,
    string?             AvailableUpdateVersion,
    bool                IsInstalled,
    bool                IsLoaded,
    bool                IsWantedByProfile,
    bool                IsDev,
    bool                IsTesting,
    bool                HasTestingAvailable,
    bool                IsTestingExclusive,
    bool                IsNew,
    bool                IsPinned,
    bool                IsFavorite,
    bool                IsHidden,
    bool                IsOutdated,
    bool                IsIncompatible,
    bool                IsBanned,
    bool                IsOrphaned,
    bool                IsDecommissioned,
    bool                ScheduledForDeletion,
    bool                PolicyBlocked,
    PluginState?        RuntimeState,
    bool                HasWarning,
    bool                IsToggleChecked,
    string?             WarningText,
    string?             ProfileDisabledReason,
    bool                CanToggle,
    bool                CanInstall,
    bool                CanInstallTesting,
    bool                CanUpdate,
    bool                CanDelete,
    bool                HasMainUi,
    bool                HasConfigUi,
    string?             DevNickname,
    RecentUpdateOutcome RecentUpdate,
    string?             Dip17Channel       = null,
    string?             DevPluginDirectory = null
);

/// <summary>
/// 插件列表查询结果快照。
/// </summary>
internal sealed record PluginListResult
(
    IReadOnlyList<RepoStatusDto>                      Repos,
    IReadOnlyList<PluginRowDto>                       Rows,
    IReadOnlyList<RepoGroupDto>?                      RepoGroups,
    IReadOnlyList<PluginCategoryManager.CategoryKind> HighlightedCategories,
    bool                                              HasDevPlugins,
    bool                                              HasHiddenPlugins,
    bool                                              SafeMode,
    string?                                           StaleDalamudNewVersion,
    int                                               InstalledCount,
    int                                               UpdatableCount,
    int                                               EnabledCount,
    int                                               DisabledCount,
    int                                               IncompatibleCount,
    int                                               FavoriteCount,
    int                                               TestingCount,
    int                                               DevCount,
    int                                               ReadyUpdatableCount = 0
);

/// <summary>
/// 插件命令摘要。
/// </summary>
internal sealed record PluginCommandDto
(
    string Command,
    string HelpMessage
);

/// <summary>
/// 开发插件校验问题摘要。
/// </summary>
/// <param name="TypeName">问题类型名称。</param>
/// <param name="Severity">严重级别：<c>"Fatal"</c>、<c>"Warning"</c> 或 <c>"Information"</c>。</param>
/// <param name="Description">问题描述。</param>
/// <param name="IsDismissed">是否已被忽略。</param>
internal sealed record PluginValidationIssueDto
(
    string TypeName,
    string Severity,
    string Description,
    bool   IsDismissed
);

/// <summary>
/// 插件在单个配置合集中的归属状态。
/// </summary>
internal sealed record PluginProfileMembershipDto
(
    Guid   ProfileGuid,
    string ProfileName,
    bool   IsProfileEnabled,
    bool   IsActiveForCurrentCharacter,
    bool   IsPluginEnabledInProfile
);

/// <summary>
/// 插件详情视图数据契约。
/// </summary>
internal sealed record PluginDetailDto
(
    PluginRowDto                              Summary,
    string?                                   Description,
    IReadOnlyList<string>                     ImageUrls,
    IReadOnlyList<PluginCommandDto>           Commands,
    IReadOnlyList<PluginValidationIssueDto>   DevIssues,
    string?                                   InstalledChangelog,
    string?                                   AvailableUpdateChangelog,
    string?                                   RepoHomeUrl,
    string?                                   DllPath,
    string?                                   WorkingPluginIdText,
    string?                                   SanitizedNamespace,
    bool                                      HasConfigFile,
    bool                                      HasConfigDir,
    bool                                      SupportsProfiles,
    bool                                      AcceptsFeedback,
    bool                                      TestingOptIn,
    bool                                      ShouldWarnOnDisableTesting,
    bool                                      DevStartOnBoot,
    bool                                      DevAutoReload,
    bool                                      DevNotifyErrors,
    bool                                      IsInDefaultProfile,
    IReadOnlyList<PluginProfileMembershipDto> Profiles,
    bool                                      HasLoadedCommands,
    string?                                   FeedbackMessage = null
);

/// <summary>
/// 安装器命令执行结果。
/// </summary>
internal sealed record CommandResult
(
    bool                Success,
    Guid?               OperationId          = null,
    PluginErrorCategory ErrorCategory        = PluginErrorCategory.None,
    string?             ErrorMessage         = null,
    bool                WarnTestingDowngrade = false
);

/// <summary>
/// 更新日志条目数据契约。
/// </summary>
internal sealed record ChangelogEntryDto
(
    bool     IsDalamud,
    string?  PluginKey,
    string   Title,
    string   Version,
    string?  Author,
    string   Text,
    DateTime DateUtc,
    string?  InternalName       = null,
    string?  IconUrl            = null,
    string?  Dip17Channel       = null,
    string?  DevPluginDirectory = null
);

/// <summary>
/// 设置插件测试版订阅状态的结果。
/// </summary>
internal sealed record SetTestingOptInResult
(
    bool    Success,
    bool    ShouldWarnDowngrade,
    string? ErrorMessage = null
);
