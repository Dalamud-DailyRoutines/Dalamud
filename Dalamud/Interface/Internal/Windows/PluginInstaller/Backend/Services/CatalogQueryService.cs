using System.Collections.Generic;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 插件目录查询、分类元数据、详情快照与快捷信息构建服务。
/// </summary>
internal sealed class CatalogQueryService
{
    private readonly InstallerRuntimeContext runtime;

    /// <summary>
    /// Initializes a new instance of the <see cref="CatalogQueryService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    public CatalogQueryService(InstallerRuntimeContext runtime) =>
        this.runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));

    /// <summary>
    /// Gets a value indicating whether 插件管理器已就绪且已加载本地插件。
    /// </summary>
    public bool IsReady => this.runtime.IsReady;

    /// <summary>
    /// 获取分组元数据列表（只读视图）。
    /// </summary>
    /// <returns>分组定义集合。</returns>
    public IReadOnlyList<PluginCategoryManager.GroupInfo> GetGroups()
    {
        var pm = this.runtime.GetPluginManager();

        return this.runtime.WithLock
        (() =>
            {
                if (pm != null)
                    this.runtime.EnsureCatalogLocked(pm);

                return this.runtime.CatalogQuery.GetGroups();
            }
        );
    }

    /// <summary>
    /// 获取分类元数据列表（只读视图）。
    /// </summary>
    /// <returns>分类定义集合。</returns>
    public IReadOnlyList<PluginCategoryManager.CategoryInfo> GetCategories() =>
        this.runtime.WithLock(() => this.runtime.CatalogQuery.GetCategories());

    /// <summary>
    /// 获取指定分组的默认分类。
    /// </summary>
    /// <param name="groupKind">分组类型。</param>
    /// <returns>默认分类。</returns>
    public PluginCategoryManager.CategoryKind GetDefaultCategory(PluginCategoryManager.GroupKind groupKind) =>
        this.runtime.WithLock(() => this.runtime.CatalogQuery.GetDefaultCategory(groupKind));

    /// <summary>
    /// 判断指定的分组与分类组合是否有效。
    /// </summary>
    /// <param name="groupKind">分组类型。</param>
    /// <param name="categoryKind">分类类型。</param>
    /// <returns>组合有效时返回 <see langword="true"/>。</returns>
    public bool IsSelectionValid(PluginCategoryManager.GroupKind groupKind, PluginCategoryManager.CategoryKind categoryKind)
    {
        var pm = this.runtime.GetPluginManager();

        return this.runtime.WithLock
        (() =>
            {
                if (pm != null)
                    this.runtime.EnsureCatalogLocked(pm);

                return this.runtime.CatalogQuery.IsSelectionValid(groupKind, categoryKind);
            }
        );
    }

    /// <summary>
    /// 查询插件列表结果快照；无变更时直接返回缓存。
    /// </summary>
    /// <param name="query">列表查询条件。</param>
    /// <returns>插件列表查询结果。</returns>
    public PluginListResult QueryPlugins(in PluginListQuery query)
    {
        var pm = this.runtime.GetPluginManager();

        if (pm == null)
        {
            return new PluginListResult
            (
                [],
                [],
                null,
                [],
                false,
                false,
                false,
                this.runtime.StaleDalamudNewVersion,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            );
        }

        var prof      = this.runtime.GetProfileManager();
        var queryCopy = query;

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog => this.runtime.CatalogQuery.Query
            (
                currentCatalog,
                in queryCopy,
                pm,
                prof,
                this.runtime.Configuration,
                this.runtime.RecentUpdateResultsUnsafe,
                this.runtime.StaleDalamudNewVersion
            )
        );
    }

    /// <summary>
    /// 按需获取并缓存指定插件的详细信息。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <returns>插件详情 DTO，未找到时返回 <see langword="null"/>。</returns>
    public PluginDetail? GetPluginDetail(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return null;

        var prof = this.runtime.GetProfileManager();

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog => this.runtime.CatalogQuery.GetDetail
            (
                currentCatalog,
                pluginKey,
                pm,
                prof,
                this.runtime.Configuration,
                this.runtime.RecentUpdateResultsUnsafe
            )
        );
    }

    /// <summary>
    /// 构建指定插件的多行基础信息文本，用于列表或详情快捷复制（不修改详情单槽缓存）。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <returns>格式化后的插件信息文本，未找到时返回 <see langword="null"/>。</returns>
    public string? BuildPluginInfoText(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return null;

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                if (currentCatalog.InstalledByKey.TryGetValue(pluginKey, out var plugin))
                {
                    var update = plugin.IsDev ?
                                     null :
                                     currentCatalog.UpdatesByPlugin.GetValueOrDefault(plugin);
                    var channelLabel = GetInstalledChannelLabel(plugin.IsDev, plugin.IsTesting);
                    var sourceDisplay = plugin.IsDev ?
                                            "本地插件" :
                                            new RepoDisplayNames(this.runtime.Configuration).Resolve(plugin.Manifest.InstalledFromUrl);
                    var sourceURLOrPath = plugin.IsDev ?
                                              plugin.DllFile.FullName :
                                              plugin.Manifest.InstalledFromUrl;

                    return PluginInstallerFormatting.FormatPluginCopyInfo
                    (
                        plugin.Manifest.Name,
                        plugin.InternalName,
                        plugin.EffectiveVersion.ToString(),
                        update?.EffectiveVersion.ToString(),
                        channelLabel,
                        sourceDisplay,
                        sourceURLOrPath,
                        plugin.Manifest.DalamudApiLevel
                    );
                }

                if (currentCatalog.AvailableByKey.TryGetValue(pluginKey, out var manifest))
                {
                    var repoURL    = manifest.SourceRepo.PluginMasterUrl;
                    var useTesting = PluginCapabilities.GetDefaultUseTesting(manifest, pm);
                    var version = useTesting ?
                                      manifest.TestingAssemblyVersion :
                                      manifest.AssemblyVersion;
                    var versionText = version?.ToString() ?? string.Empty;
                    var channelLabel = useTesting ?
                                           "测试版" :
                                           "正式版";
                    var apiLevel = useTesting && manifest.TestingDalamudApiLevel.HasValue ?
                                       manifest.TestingDalamudApiLevel.Value :
                                       manifest.DalamudApiLevel;

                    return PluginInstallerFormatting.FormatPluginCopyInfo
                    (
                        manifest.Name,
                        manifest.InternalName,
                        versionText,
                        null,
                        channelLabel,
                        new RepoDisplayNames(this.runtime.Configuration).Resolve(repoURL),
                        repoURL,
                        apiLevel
                    );
                }

                return null;
            }
        );
    }

    /// <summary>
    /// 查询指定插件的纯业务操作资格（不包含瞬时操作忙碌状态）。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <returns>插件操作资格；未找到或管理器未就绪时返回全不可用资格。</returns>
    public PluginCapabilities GetPluginCapabilities(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return default;

        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return default;

        var prof = this.runtime.GetProfileManager();

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                if (currentCatalog.InstalledByKey.TryGetValue(pluginKey, out var installed))
                    return PluginCapabilities.ForInstalled(currentCatalog, installed, pm, prof, this.runtime.Configuration);

                return currentCatalog.AvailableByKey.TryGetValue(pluginKey, out var available) ?
                           PluginCapabilities.ForAvailable(currentCatalog, available, pm) :
                           default;
            }
        );
    }

    /// <summary>
    /// 在目录变更后将已安装成功的远程选中键迁移为对应的已安装插件键，避免详情跳动或选中丢失。
    /// </summary>
    /// <param name="currentSelectedKey">当前选中的插件键。</param>
    /// <returns>迁移后的插件键。</returns>
    public string? ResolvePluginKeyAfterCatalogChange(string? currentSelectedKey)
    {
        if (string.IsNullOrEmpty(currentSelectedKey) ||
            !currentSelectedKey.StartsWith("remote:", StringComparison.Ordinal))
            return currentSelectedKey;

        var pm = this.runtime.GetPluginManager();
        return pm == null ?
                   currentSelectedKey :
                   this.runtime.WithCatalog(pm, currentCatalog => currentCatalog.ResolvePluginKeyAfterCatalogChange(currentSelectedKey));
    }

    /// <summary>
    /// 通知后端界面偏好或配置已变更，使列表和详情缓存失效。
    /// </summary>
    public void NotifyUIPreferencesChanged() =>
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Preferences);

    /// <summary>
    /// 使当前详情缓存失效。
    /// </summary>
    public void InvalidateDetail() =>
        this.runtime.InvalidateDetail();

    private static string GetInstalledChannelLabel(bool isDev, bool isTesting)
    {
        if (isDev)
            return "本地插件";

        return isTesting ?
                   "测试版" :
                   "正式版";
    }
}
