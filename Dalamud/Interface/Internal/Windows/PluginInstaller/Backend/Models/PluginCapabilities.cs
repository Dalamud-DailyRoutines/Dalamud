using System.Collections.Generic;
using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility;
using Dalamud.Utility.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件纯业务操作资格快照（不包含瞬时操作忙碌状态）。
/// </summary>
internal readonly record struct PluginCapabilities
(
    bool    CanInstall,
    bool    CanInstallTesting,
    bool    CanUpdate,
    bool    CanEnable,
    bool    CanDisable,
    bool    CanDelete,
    string? ToggleDisabledReason,
    bool    CanStopAutoLoad = false
)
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
    public static PluginCapabilities ForInstalled
    (
        PluginCatalog        catalog,
        LocalPlugin          plugin,
        PluginManager        pm,
        ProfileManager?      prof,
        DalamudConfiguration config
    )
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(plugin);
        ArgumentNullException.ThrowIfNull(pm);
        ArgumentNullException.ThrowIfNull(config);

        var update = plugin.IsDev ?
                         null :
                         catalog.UpdatesByPlugin.GetValueOrDefault(plugin);
        var toggleDisabledReason = pm.SafeMode ?
                                       "安全模式下无法启用插件。" :
                                       null;

        var isDevUnsupported = plugin.State is PluginState.UnloadError or PluginState.DependencyResolutionFailed &&
                               config.DevMode.GetValueOrDefault(false)                                           &&
                               !plugin.IsOutdated;

        var canToggleBase = !(prof?.IsBusy ?? false)                                           &&
                            !pm.SafeMode                                                       &&
                            !(plugin.IsOutdated && !plugin.IsDev)                              &&
                            !plugin.IsBanned                                                   &&
                            !(plugin.IsOrphaned && !plugin.IsLoaded)                           &&
                            plugin.State is not (PluginState.Loading or PluginState.Unloading) &&
                            !isDevUnsupported;

        var isToggleChecked = IsPluginToggleChecked(plugin.State);
        var canEnable       = canToggleBase && !isToggleChecked;
        var canDisable      = canToggleBase && isToggleChecked;

        var canUpdate = !plugin.IsDev  &&
                        update != null &&
                        !pm.SafeMode   &&
                        !catalog.IsRepoRefreshing(update.UpdateManifest.SourceRepo.PluginMasterUrl);

        var canDelete = plugin.IsDev ?
                            plugin.State is not (PluginState.Loading or PluginState.Unloading) :
                            plugin.State != PluginState.Loaded;

        var isWanted = prof?.GetWantStateFast(plugin.EffectiveWorkingPluginId) ?? false;
        var canStopAutoLoad = !plugin.IsDev             &&
                              isWanted                  &&
                              prof is { IsBusy: false } &&
                              plugin.State is not (PluginState.Loaded or PluginState.Loading or PluginState.Unloading);

        return new PluginCapabilities
        (
            CanInstall: false,
            CanInstallTesting: false,
            CanUpdate: canUpdate,
            CanEnable: canEnable,
            CanDisable: canDisable,
            CanDelete: canDelete,
            ToggleDisabledReason: toggleDisabledReason,
            CanStopAutoLoad: canStopAutoLoad
        );
    }

    /// <summary>
    /// 计算未安装远程插件的纯业务操作资格（不包含瞬时操作忙碌状态）。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="manifest">远程插件清单。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="useTestingOverride">可选显式指定是否按测试版或正式版校验；为空时跟随默认安装渠道。</param>
    /// <returns>插件操作资格。</returns>
    public static PluginCapabilities ForAvailable
    (
        PluginCatalog        catalog,
        RemotePluginManifest manifest,
        PluginManager        pm,
        bool?                useTestingOverride = null
    )
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(pm);

        var hasConflict       = FindConflictingInstalledRepoURL(catalog, manifest) != null;
        var defaultUseTesting = useTestingOverride ?? GetDefaultUseTesting(manifest, pm);
        var canInstall        = !hasConflict && EvaluateAvailableVersionInstallable(catalog, manifest, pm, defaultUseTesting);
        var canInstallTesting = !hasConflict && EvaluateAvailableVersionInstallable(catalog, manifest, pm, useTesting: true);

        return new PluginCapabilities
        (
            CanInstall: canInstall,
            CanInstallTesting: canInstallTesting,
            CanUpdate: false,
            CanEnable: false,
            CanDisable: false,
            CanDelete: false,
            ToggleDisabledReason: null
        );
    }

    /// <summary>
    /// 查找已安装的非开发插件中是否已存在同内部名但来自不同仓库的插件，返回其安装来源仓库地址。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="manifest">待校验的远程插件清单。</param>
    /// <returns>若存在跨源冲突则返回已安装来源仓库 URL；否则返回 <see langword="null"/>。</returns>
    public static string? FindConflictingInstalledRepoURL(PluginCatalog catalog, RemotePluginManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(manifest);

        var targetRepoURL = manifest.SourceRepo.PluginMasterUrl;

        foreach (var installed in catalog.Installed)
        {
            if (installed.IsDev)
                continue;

            if (string.Equals(installed.InternalName, manifest.InternalName, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(installed.Manifest.InstalledFromUrl, targetRepoURL, StringComparison.OrdinalIgnoreCase))
            {
                return installed.Manifest.InstalledFromUrl;
            }
        }

        return null;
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
        var effectiveAPILevel = useTesting && manifest.TestingDalamudApiLevel.HasValue ?
                                    manifest.TestingDalamudApiLevel.Value :
                                    manifest.DalamudApiLevel;

        return effectiveAPILevel != PluginManager.DalamudApiLevel;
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

        return !(pm.CanUseTesting(manifest)              &&
                 manifest.TestingAssemblyVersion != null &&
                 !IsAvailableManifestOutdated(manifest, useTesting: true));
    }

    /// <summary>
    /// 判断插件更新是否符合批量更新业务资格（不含安全模式与仓库刷新状态）。
    /// </summary>
    /// <param name="update">待检查的插件更新信息。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="includeDisabled">是否包含已禁用插件。</param>
    /// <returns>符合批量更新资格时返回 <see langword="true"/>。</returns>
    public static bool IsEligibleForBatchUpdate
    (
        AvailablePluginUpdate update,
        ProfileManager?       prof,
        bool                  includeDisabled
    )
    {
        ArgumentNullException.ThrowIfNull(update);

        var plugin = update.InstalledPlugin;
        if (plugin.IsDev || plugin.Manifest.ScheduledForDeletion)
            return false;

        var isWanted = prof != null ?
                           prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted :
                           plugin.IsWantedByAnyProfile;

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
    public static bool IsReadyForBatchUpdate
    (
        PluginCatalog         catalog,
        AvailablePluginUpdate update,
        PluginManager         pm,
        ProfileManager?       prof,
        bool                  includeDisabled
    )
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(update);
        ArgumentNullException.ThrowIfNull(pm);

        return !pm.SafeMode                                            &&
               IsEligibleForBatchUpdate(update, prof, includeDisabled) &&
               !catalog.IsRepoRefreshing(update.UpdateManifest.SourceRepo.PluginMasterUrl);
    }

    private static bool EvaluateAvailableVersionInstallable
    (
        PluginCatalog        catalog,
        RemotePluginManifest manifest,
        PluginManager        pm,
        bool                 useTesting
    )
    {
        var testingEligible = !useTesting || (pm.CanUseTesting(manifest) && manifest.TestingAssemblyVersion != null);
        var version = useTesting ?
                          manifest.TestingAssemblyVersion :
                          manifest.AssemblyVersion;

        return !pm.SafeMode                                       &&
               testingEligible                                    &&
               !IsAvailableManifestOutdated(manifest, useTesting) &&
               !IsAvailableManifestIncompatible(manifest)         &&
               version != null                                    &&
               !catalog.IsRepoRefreshing(manifest.SourceRepo.PluginMasterUrl);
    }
}
