using System.Collections.Generic;
using System.Linq;

using Dalamud.Configuration.Internal;
using Dalamud.Console;
using Dalamud.Game.Command;
using Dalamud.Game.Player;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Search;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
/// 负责插件目录的搜索、分类筛选、排序、分组、单插件资格计算与详情 DTO 构建及缓存。
/// </summary>
internal sealed class PluginCatalogQuery
{
    private readonly PluginSearchEngine searchEngine = new();
    private readonly PluginCategoryManager categoryManager = new();
    private readonly Dictionary<Guid, CachedCommandsEntry> commandsCache = [];
    private readonly Dictionary<Guid, CachedDevIssuesEntry> devIssuesCache = [];

    private PluginListQuery lastQuery;
    private bool lastIncludeDisabledInBatchUpdate;
    private bool hasLastQuery;
    private PluginListResult? lastResult;
    private bool listDirty = true;

    private string? lastDetailKey;
    private PluginDetailDto? lastDetailResult;
    private bool detailDirty = true;

    /// <summary>
    /// 构建插件在各个自定义合集中的归属状态列表。
    /// </summary>
    /// <param name="prof">合集管理器。</param>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称（用于在工作 ID 过期或为空时按内部名匹配）。</param>
    /// <param name="installedLookups">已安装插件查找表（与 <paramref name="internalName"/> 配合使用精确解析）。</param>
    /// <returns>合集归属列表。</returns>
    public static IReadOnlyList<PluginProfileMembershipDto> BuildProfileMemberships(
        ProfileManager prof,
        Guid workingPluginId,
        string internalName,
        (Dictionary<Guid, LocalPlugin> ById, Dictionary<string, List<LocalPlugin>> ByInternalName) installedLookups)
    {
        var contentId = Service<PlayerState>.GetNullable()?.ContentId ?? 0;
        var list = new List<PluginProfileMembershipDto>();

        foreach (var profile in prof.Profiles)
        {
            list.Add(new PluginProfileMembershipDto(
                profile.Guid,
                profile.Name,
                profile.EnableForCharacters,
                profile.CheckWantsActiveFromGameState(contentId),
                IsPluginInProfile(profile, workingPluginId, internalName, installedLookups)));
        }

        return list;
    }

    /// <summary>
    /// 构建仓库管理视图概览数据。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="config">Dalamud 配置。</param>
    /// <returns>仓库管理概览 DTO。</returns>
    public static RepoManagementOverviewDto BuildRepoManagementOverview(
        PluginCatalog catalog,
        PluginManager pm,
        ProfileManager? prof,
        DalamudConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(pm);
        ArgumentNullException.ThrowIfNull(config);

        var topPins = config.PinnedRepoUrls.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var bottomPins = config.BottomPinnedRepoUrls.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var presetSet = PluginRepository.PresetRepos.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var repoByUrl = new Dictionary<string, PluginRepository>(StringComparer.OrdinalIgnoreCase);
        foreach (var repo in pm.Repos)
            repoByUrl.TryAdd(repo.PluginMasterUrl, repo);

        var availableCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var manifest in catalog.Available)
        {
            if (PluginCapabilities.IsAvailableManifestUnsupported(manifest, pm))
                continue;

            var repoUrl = manifest.SourceRepo.PluginMasterUrl;
            if (string.IsNullOrWhiteSpace(repoUrl))
                continue;

            availableCountByRepo[repoUrl] = availableCountByRepo.GetValueOrDefault(repoUrl) + 1;
        }

        var installedCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var enabledCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var updatableCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var plugin in catalog.Installed)
        {
            if (plugin.IsDev)
                continue;

            var repoUrl = plugin.Manifest.InstalledFromUrl;
            if (string.IsNullOrWhiteSpace(repoUrl))
                continue;

            installedCountByRepo[repoUrl] = installedCountByRepo.GetValueOrDefault(repoUrl) + 1;

            var isWanted = prof != null
                ? prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted
                : plugin.IsWantedByAnyProfile;
            if (isWanted)
                enabledCountByRepo[repoUrl] = enabledCountByRepo.GetValueOrDefault(repoUrl) + 1;

            if (catalog.UpdatesByPlugin.ContainsKey(plugin))
                updatableCountByRepo[repoUrl] = updatableCountByRepo.GetValueOrDefault(repoUrl) + 1;
        }

        var repoNames = new RepoDisplayNames(config);
        var configuredUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<RepoManagementItemDto>(config.RepoList.Count);

        var enabledRepos = 0;
        var disabledRepos = 0;
        var failedRepos = 0;
        var refreshingRepos = 0;
        var totalAvailable = 0;
        var totalInstalled = 0;
        var totalEnabled = 0;
        var totalUpdatable = 0;

        foreach (var repoConfig in config.RepoList)
        {
            var url = repoConfig.Url?.Trim() ?? string.Empty;
            if (url.Length == 0)
                continue;

            configuredUrls.Add(url);
            repoByUrl.TryGetValue(url, out var runtimeRepo);

            var state = repoConfig.IsEnabled && runtimeRepo != null
                ? runtimeRepo.State
                : PluginRepositoryState.Unknown;
            var lastError = runtimeRepo?.LastError;
            var lastSuccess = runtimeRepo?.LastSuccessfulRefresh;
            var availableCount = repoConfig.IsEnabled
                ? availableCountByRepo.GetValueOrDefault(url)
                : 0;
            var installedCount = installedCountByRepo.GetValueOrDefault(url);
            var enabledCount = enabledCountByRepo.GetValueOrDefault(url);
            var updatableCount = updatableCountByRepo.GetValueOrDefault(url);

            if (repoConfig.IsEnabled)
            {
                enabledRepos++;
                if (state == PluginRepositoryState.Fail)
                    failedRepos++;
                else if (state == PluginRepositoryState.InProgress)
                    refreshingRepos++;
            }
            else
            {
                disabledRepos++;
            }

            totalAvailable += availableCount;
            totalInstalled += installedCount;
            totalEnabled += enabledCount;
            totalUpdatable += updatableCount;

            items.Add(new RepoManagementItemDto(
                url,
                repoNames.Resolve(url),
                repoNames.FindCustomName(url),
                repoConfig.IsEnabled,
                state,
                lastError,
                lastSuccess,
                availableCount,
                installedCount,
                enabledCount,
                updatableCount,
                topPins.Contains(url),
                bottomPins.Contains(url),
                presetSet.Contains(url)));
        }

        var missingPresetCount = 0;
        foreach (var presetUrl in PluginRepository.PresetRepos)
        {
            if (!configuredUrls.Contains(presetUrl))
                missingPresetCount++;
        }

        return new RepoManagementOverviewDto(
            items,
            items.Count,
            enabledRepos,
            disabledRepos,
            failedRepos,
            refreshingRepos,
            totalAvailable,
            totalInstalled,
            totalEnabled,
            totalUpdatable,
            missingPresetCount);
    }

    /// <summary>
    /// 构建自定义合集管理视图概览数据。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="prof">合集管理器。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="config">Dalamud 配置。</param>
    /// <returns>合集管理概览 DTO。</returns>
    public static PresetOverviewDto BuildPresetOverview(PluginCatalog catalog, ProfileManager prof, PluginManager pm, DalamudConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(prof);
        ArgumentNullException.ThrowIfNull(pm);
        ArgumentNullException.ThrowIfNull(config);

        var repoNames = new RepoDisplayNames(config);
        var player = Service<PlayerState>.GetNullable();
        var currentCid = ProfileManager.FindApplicableContentIdFromGameState() ?? 0;
        string? currentCharName = null;
        string? currentCharServerName = null;
        if (player is { IsLoaded: true })
        {
            if (!string.IsNullOrEmpty(player.CharacterName))
                currentCharName = player.CharacterName;

            if (player.HomeWorld.IsValid)
            {
                var worldName = player.HomeWorld.Value.Name.ExtractText();
                if (!string.IsNullOrEmpty(worldName))
                    currentCharServerName = worldName;
            }
        }

        var (installedById, installedByInternalName) = ProfileManager.BuildInstalledLookups(catalog.Installed);

        var availableByInternalName = new Dictionary<string, List<RemotePluginManifest>>(StringComparer.OrdinalIgnoreCase);
        foreach (var manifest in catalog.Available)
        {
            if (!availableByInternalName.TryGetValue(manifest.InternalName, out var list))
            {
                list = [];
                availableByInternalName[manifest.InternalName] = list;
            }

            list.Add(manifest);
        }

        var presets = new List<PresetItemDto>();
        foreach (var profile in prof.Profiles)
        {
            var autoApplyForCharacters = profile.EnableForCharacters;
            var enabledCharacters = profile.GetEnabledCharactersSnapshot()
                .Select(c => (c.ContentId, string.IsNullOrWhiteSpace(c.ServerName) ? c.DisplayName : $"{c.DisplayName}@{c.ServerName}"))
                .ToList();

            var rawEntries = profile.Plugins.ToList();
            var pluginItems = new List<PresetPluginItemDto>(rawEntries.Count);
            var missingItems = new List<MissingPresetPluginDto>();
            var declaredEnabledCount = 0;
            var installedEnabledCount = 0;
            var matchingRunningCount = 0;

            foreach (var entry in rawEntries)
            {
                if (entry.IsEnabled)
                    declaredEnabledCount++;

                var local = ProfileManager.ResolveInstalledPlugin(entry, installedById, installedByInternalName);
                var isInstalled = local != null;
                var isLoaded = local?.IsLoaded ?? false;
                var isWanted = local != null && prof.GetWantStateFast(local.EffectiveWorkingPluginId);

                if (entry.IsEnabled && isInstalled)
                {
                    installedEnabledCount++;
                    if (isLoaded)
                        matchingRunningCount++;
                }

                List<RemotePluginManifest>? matchingRemotes = null;
                if (!string.IsNullOrEmpty(entry.InternalName))
                    availableByInternalName.TryGetValue(entry.InternalName, out matchingRemotes);

                var displayName = local?.Manifest.Name
                                  ?? matchingRemotes?.FirstOrDefault()?.Name
                                  ?? entry.InternalName;

                pluginItems.Add(new PresetPluginItemDto(
                    local?.EffectiveWorkingPluginId ?? entry.WorkingPluginId,
                    entry.InternalName,
                    displayName,
                    entry.IsEnabled,
                    isInstalled,
                    isLoaded,
                    isWanted));

                if (!isInstalled && entry.IsEnabled)
                {
                    var candidates = new List<MissingPluginCandidateDto>();
                    if (matchingRemotes != null)
                    {
                        foreach (var m in matchingRemotes)
                        {
                            var useTesting = PluginCapabilities.GetDefaultUseTesting(m, pm);
                            var caps = PluginCapabilities.ForAvailable(catalog, m, pm, useTesting);
                            if (!caps.CanInstall)
                                continue;

                            var repoUrl = m.SourceRepo.PluginMasterUrl;
                            var version = useTesting
                                ? m.TestingAssemblyVersion ?? m.AssemblyVersion
                                : m.AssemblyVersion ?? m.TestingAssemblyVersion;
                            candidates.Add(new MissingPluginCandidateDto(
                                PluginOperationKeys.GetRemotePluginKey(repoUrl, m.InternalName),
                                repoUrl,
                                repoNames.Resolve(repoUrl),
                                version?.ToString() ?? string.Empty,
                                m.Name));
                        }
                    }

                    missingItems.Add(new MissingPresetPluginDto(
                        entry.InternalName,
                        entry.IsEnabled,
                        candidates));
                }
            }

            presets.Add(new PresetItemDto(
                profile.Guid,
                profile.Name,
                autoApplyForCharacters,
                enabledCharacters,
                pluginItems.Count,
                declaredEnabledCount,
                installedEnabledCount,
                matchingRunningCount,
                missingItems.Count,
                pluginItems,
                missingItems));
        }

        return new PresetOverviewDto(presets, prof.IsBusy, currentCid, currentCharName, currentCharServerName);
    }

    public IReadOnlyList<PluginCategoryManager.GroupInfo> GetGroups() => this.categoryManager.GroupList;

    public IReadOnlyList<PluginCategoryManager.CategoryInfo> GetCategories() => this.categoryManager.CategoryList;

    public PluginCategoryManager.CategoryKind GetDefaultCategory(PluginCategoryManager.GroupKind groupKind) =>
        this.categoryManager.GetDefaultCategory(groupKind);

    public bool IsSelectionValid(PluginCategoryManager.GroupKind groupKind, PluginCategoryManager.CategoryKind categoryKind) =>
        this.categoryManager.IsSelectionValid(groupKind, categoryKind);

    /// <summary>
    /// 当底层目录被整体替换时，重建搜索索引与分类映射并清空列表与详情缓存。
    /// </summary>
    /// <param name="catalog">新的只读目录实例。</param>
    public void OnCatalogReplaced(PluginCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);

        this.searchEngine.RebuildIndex(
            catalog.Available.Cast<IPluginManifest>()
                   .Concat(catalog.Installed.Select(p => p.Manifest)));

        this.categoryManager.BuildCategories(catalog.Available);

        this.hasLastQuery = false;
        this.lastResult = null;
        this.listDirty = true;

        this.lastDetailKey = null;
        this.lastDetailResult = null;
        this.detailDirty = true;
    }

    /// <summary>
    /// 清空与运行时插件实例关联的命令和开发校验问题缓存。
    /// </summary>
    public void ClearRuntimeCaches()
    {
        this.commandsCache.Clear();
        this.devIssuesCache.Clear();
    }

    public void InvalidateList() => this.listDirty = true;

    public void InvalidateDetail() => this.detailDirty = true;

    public void InvalidateAll()
    {
        this.listDirty = true;
        this.detailDirty = true;
    }

    /// <summary>
    /// 执行插件列表查询并利用单层查询缓存。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="query">列表查询条件。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="config">Dalamud 配置。</param>
    /// <param name="recentUpdateResults">最近更新结果字典（<see langword="true"/> 成功，<see langword="false"/> 失败）。</param>
    /// <param name="staleDalamudNewVersion">发现的 Dalamud 新版本号（如有）。</param>
    /// <returns>列表查询结果。</returns>
    public PluginListResult Query(
        PluginCatalog catalog,
        in PluginListQuery query,
        PluginManager pm,
        ProfileManager? prof,
        DalamudConfiguration config,
        IReadOnlyDictionary<string, bool> recentUpdateResults,
        string? staleDalamudNewVersion)
    {
        var includeDisabledInBatchUpdate = config.UpdateDisabledPluginsOnManualUpdate;
        if (this.hasLastQuery &&
            !this.listDirty &&
            this.lastQuery == query &&
            this.lastIncludeDisabledInBatchUpdate == includeDisabledInBatchUpdate &&
            this.lastResult != null)
        {
            return this.lastResult;
        }

        var repoNames = new RepoDisplayNames(config);
        var repos = BuildRepoStatuses(catalog, pm, config, repoNames);
        var hiddenNames = config.HiddenPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var pinnedNames = config.PinnedPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var favoriteNames = config.FavoritePluginInternalName.ToHashSet(StringComparer.Ordinal);
        var seenNames = config.SeenPluginInternalName.ToHashSet(StringComparer.Ordinal);

        this.searchEngine.SetQuery(query.SearchText);
        var highlightedCategories = this.ComputeHighlightedCategories(catalog, pm, query, hiddenNames);

        var rows = new List<PluginRowDto>();
        IReadOnlyList<RepoGroupDto>? repoGroups = null;

        if (query.Group == PluginCategoryManager.GroupKind.Available)
        {
            var proxies = this.GatherAvailableProxies(catalog, pm, prof, query, hiddenNames, pinnedNames, seenNames);
            foreach (var proxy in proxies)
            {
                rows.Add(proxy.LocalPlugin != null
                    ? BuildInstalledRow(catalog, pm, prof, config, recentUpdateResults, proxy.LocalPlugin, proxy.RemoteManifest, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames)
                    : BuildRemoteRow(catalog, pm, proxy.RemoteManifest!, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames));
            }
        }
        else if (query.Group == PluginCategoryManager.GroupKind.Installed &&
                 query.Category != PluginCategoryManager.CategoryKind.PluginProfiles)
        {
            var filter = MapCategoryToInstalledFilter(query.Group, query.Category);
            var entries = this.GatherInstalledEntries(catalog, pm, prof, filter, query, favoriteNames, pinnedNames, seenNames);
            foreach (var (plugin, remote) in entries)
            {
                rows.Add(BuildInstalledRow(catalog, pm, prof, config, recentUpdateResults, plugin, remote, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames));
            }
        }
        else if (query.Group == PluginCategoryManager.GroupKind.DevTools &&
                 query.Category == PluginCategoryManager.CategoryKind.DevInstalled)
        {
            var entries = this.GatherInstalledEntries(catalog, pm, prof, InstalledPluginListFilter.Dev, query, favoriteNames, pinnedNames, seenNames);
            foreach (var (plugin, remote) in entries)
            {
                rows.Add(BuildInstalledRow(catalog, pm, prof, config, recentUpdateResults, plugin, remote, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames));
            }
        }

        if (query.GroupByRepo && rows.Count > 0)
        {
            (rows, repoGroups) = GroupRowsByRepo(catalog, rows, pm, prof, config, repoNames);
        }

        var crossViewSearchMatchCount = 0;
        if (!string.IsNullOrWhiteSpace(query.SearchText) &&
            rows.Count == 0 &&
            !(query.Group == PluginCategoryManager.GroupKind.Available &&
              query.Category == PluginCategoryManager.CategoryKind.All))
        {
            foreach (var manifest in catalog.Available)
            {
                if (!hiddenNames.Contains(manifest.InternalName) && this.searchEngine.IsMatch(manifest))
                    crossViewSearchMatchCount++;
            }
        }

        var counts = ComputeCounts(catalog, pm, prof, favoriteNames, hiddenNames, includeDisabledInBatchUpdate);
        var presetCount = prof?.Profiles.Count ?? 0;
        var availableCategoryCounts = this.ComputeAvailableCategoryCounts(catalog, pm, hiddenNames, query.ShowUnsupported);
        var result = new PluginListResult(
            repos,
            rows,
            repoGroups,
            highlightedCategories,
            counts.HasDevPlugins,
            counts.HasHiddenPlugins,
            pm.SafeMode,
            staleDalamudNewVersion,
            counts.Installed,
            counts.Updatable,
            counts.Enabled,
            counts.Disabled,
            counts.Incompatible,
            counts.Favorite,
            counts.Testing,
            counts.Dev,
            counts.ReadyUpdatable,
            crossViewSearchMatchCount,
            presetCount,
            availableCategoryCounts);

        this.lastQuery = query;
        this.lastIncludeDisabledInBatchUpdate = includeDisabledInBatchUpdate;
        this.hasLastQuery = true;
        this.lastResult = result;
        this.listDirty = false;
        return result;
    }

    /// <summary>
    /// 按需获取并缓存指定插件的详情 DTO。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="config">Dalamud 配置。</param>
    /// <param name="recentUpdateResults">最近更新结果字典。</param>
    /// <returns>插件详情 DTO；未找到时返回 <see langword="null"/>。</returns>
    public PluginDetailDto? GetDetail(
        PluginCatalog catalog,
        string pluginKey,
        PluginManager pm,
        ProfileManager? prof,
        DalamudConfiguration config,
        IReadOnlyDictionary<string, bool> recentUpdateResults)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        if (!this.detailDirty && this.lastDetailKey == pluginKey && this.lastDetailResult != null)
            return this.lastDetailResult;

        var detail = this.BuildDetail(catalog, pluginKey, pm, prof, config, recentUpdateResults);
        this.lastDetailKey = pluginKey;
        this.lastDetailResult = detail;
        this.detailDirty = false;
        return detail;
    }

    private static List<RepoStatusDto> BuildRepoStatuses(PluginCatalog catalog, PluginManager pm, DalamudConfiguration config, RepoDisplayNames repoNames)
    {
        var topPins = config.PinnedRepoUrls.ToHashSet(StringComparer.Ordinal);
        var bottomPins = config.BottomPinnedRepoUrls.ToHashSet(StringComparer.Ordinal);
        var availableCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var manifest in catalog.Available)
        {
            if (PluginCapabilities.IsAvailableManifestUnsupported(manifest, pm))
                continue;

            var repoUrl = manifest.SourceRepo.PluginMasterUrl;
            if (string.IsNullOrWhiteSpace(repoUrl))
                continue;

            availableCountByRepo[repoUrl] = availableCountByRepo.GetValueOrDefault(repoUrl) + 1;
        }

        var result = new List<RepoStatusDto>(catalog.Repos.Count);

        foreach (var repo in catalog.Repos)
        {
            var pinMode = topPins.Contains(repo.PluginMasterUrl)
                ? RepoPinMode.Top
                : bottomPins.Contains(repo.PluginMasterUrl)
                    ? RepoPinMode.Bottom
                    : RepoPinMode.None;

            result.Add(new RepoStatusDto(
                repo.PluginMasterUrl,
                repoNames.Resolve(repo.PluginMasterUrl),
                repo.State,
                repo.LastSuccessfulRefresh,
                repo.LastError,
                availableCountByRepo.GetValueOrDefault(repo.PluginMasterUrl),
                pinMode));
        }

        return result;
    }

    private static PluginCatalogCounts ComputeCounts(
        PluginCatalog catalog,
        PluginManager pm,
        ProfileManager? prof,
        HashSet<string> favoriteNames,
        HashSet<string> hiddenNames,
        bool includeDisabledInBatchUpdate)
    {
        var hasHiddenPlugins = catalog.Available.Any(m => hiddenNames.Contains(m.InternalName));

        var hasDevPlugins = false;
        var updatableCount = 0;
        var readyUpdatableCount = 0;
        var enabledCount = 0;
        var disabledCount = 0;
        var incompatibleCount = 0;
        var favoriteCount = 0;
        var testingCount = 0;
        var devCount = 0;

        foreach (var plugin in catalog.Installed)
        {
            var isUnsupported = PluginCatalog.IsInstalledPluginUnsupported(plugin);
            var isWanted = prof != null
                ? prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted
                : plugin.IsWantedByAnyProfile;

            if (plugin.IsDev)
            {
                hasDevPlugins = true;
                devCount++;
            }

            if (pm.HasTestingOptIn(plugin.Manifest))
                testingCount++;

            if (!plugin.IsDev && catalog.UpdatesByPlugin.TryGetValue(plugin, out var update))
            {
                updatableCount++;
                if (PluginCapabilities.IsReadyForBatchUpdate(catalog, update, pm, prof, includeDisabledInBatchUpdate))
                    readyUpdatableCount++;
            }

            if (isUnsupported)
                incompatibleCount++;

            if (isWanted)
                enabledCount++;
            else
                disabledCount++;

            if (favoriteNames.Contains(plugin.InternalName))
                favoriteCount++;
        }

        return new PluginCatalogCounts(
            catalog.Installed.Count,
            updatableCount,
            enabledCount,
            disabledCount,
            incompatibleCount,
            favoriteCount,
            testingCount,
            devCount,
            hasDevPlugins,
            hasHiddenPlugins,
            readyUpdatableCount);
    }

    private static (List<PluginRowDto> Rows, List<RepoGroupDto> Groups) GroupRowsByRepo(
        PluginCatalog catalog,
        List<PluginRowDto> sourceRows,
        PluginManager pm,
        ProfileManager? prof,
        DalamudConfiguration config,
        RepoDisplayNames repoNames)
    {
        var pinnedOrder = new Dictionary<string, int>(StringComparer.Ordinal);
        var bottomOrder = new Dictionary<string, int>(StringComparer.Ordinal);

        for (var i = 0; i < config.PinnedRepoUrls.Count; i++)
            pinnedOrder[config.PinnedRepoUrls[i]] = i;

        for (var i = 0; i < config.BottomPinnedRepoUrls.Count; i++)
            bottomOrder[config.BottomPinnedRepoUrls[i]] = i;

        var installedByRepo = new Dictionary<string, List<LocalPlugin>>(StringComparer.OrdinalIgnoreCase);
        foreach (var plugin in catalog.Installed)
        {
            var repoKey = plugin.IsDev ? PluginInstallerBackend.DevPluginRepoKey : plugin.Manifest.InstalledFromUrl;
            if (!installedByRepo.TryGetValue(repoKey, out var list))
            {
                list = [];
                installedByRepo[repoKey] = list;
            }

            list.Add(plugin);
        }

        var grouped = sourceRows
                      .GroupBy(row => row.RepoUrl, StringComparer.Ordinal)
                      .OrderBy(group => group.Key switch
                      {
                          SpecialPluginSource.DevPlugin or PluginInstallerBackend.DevPluginRepoKey => -1,
                          _ when bottomOrder.ContainsKey(group.Key)                                => 2,
                          _ when pinnedOrder.ContainsKey(group.Key)                                => 0,
                          _                                                                        => 1,
                      })
                      .ThenBy(group => bottomOrder.GetValueOrDefault(group.Key, pinnedOrder.GetValueOrDefault(group.Key)))
                      .ThenBy(group => group.Key, StringComparer.Ordinal)
                      .ToList();

        var flattened = new List<PluginRowDto>(sourceRows.Count);
        var repoGroups = new List<RepoGroupDto>(grouped.Count);

        foreach (var group in grouped)
        {
            var startIndex = flattened.Count;
            flattened.AddRange(group);

            var enableable = 0;
            var disableable = 0;
            var updatable = 0;

            var lookupKey = group.Key == SpecialPluginSource.DevPlugin
                ? PluginInstallerBackend.DevPluginRepoKey
                : group.Key;

            if (installedByRepo.TryGetValue(lookupKey, out var repoPlugins))
            {
                foreach (var plugin in repoPlugins)
                {
                    var caps = PluginCapabilities.ForInstalled(catalog, plugin, pm, prof, config);
                    if (caps.CanEnable)
                        enableable++;
                    if (caps.CanDisable)
                        disableable++;
                    if (caps.CanUpdate)
                        updatable++;
                }
            }

            repoGroups.Add(new RepoGroupDto(
                group.Key,
                repoNames.Resolve(group.Key),
                startIndex,
                flattened.Count - startIndex,
                enableable,
                disableable,
                updatable));
        }

        return (flattened, repoGroups);
    }

    private static PluginRowDto BuildInstalledRow(
        PluginCatalog catalog,
        PluginManager pm,
        ProfileManager? prof,
        DalamudConfiguration config,
        IReadOnlyDictionary<string, bool> recentUpdateResults,
        LocalPlugin plugin,
        RemotePluginManifest? remote,
        HashSet<string> favoriteNames,
        HashSet<string> pinnedNames,
        HashSet<string> hiddenNames,
        HashSet<string> seenNames,
        RepoDisplayNames repoNames)
    {
        var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
        var lockKey = GetLockKey(plugin);
        var update = plugin.IsDev ? null : catalog.UpdatesByPlugin.GetValueOrDefault(plugin);

        var summary = prof?.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId);
        var isWanted = summary?.IsWanted ?? plugin.IsWantedByAnyProfile;
        var caps = PluginCapabilities.ForInstalled(catalog, plugin, pm, prof, config);

        var policyBlocked = !plugin.CheckPolicy();
        var hasWarning = plugin.IsOutdated ||
                         plugin.IsBanned ||
                         plugin.IsOrphaned ||
                         plugin.IsDecommissioned ||
                         policyBlocked ||
                         plugin.State is PluginState.LoadError or PluginState.UnloadError or PluginState.DependencyResolutionFailed;

        var updateVersionText = update != null
            ? (update.UseTesting ? update.UpdateManifest.TestingAssemblyVersion : update.UpdateManifest.AssemblyVersion)?.ToString()
            : null;

        var uiBuilder = plugin.State == PluginState.Loaded ? plugin.DalamudInterface?.LocalUiBuilder : null;
        var repoKey = plugin.IsDev ? PluginInstallerBackend.DevPluginRepoKey : plugin.Manifest.InstalledFromUrl;

        var recentUpdate = RecentUpdateOutcome.None;
        if (!plugin.IsDev && recentUpdateResults.TryGetValue(plugin.InternalName, out var recentSucceeded))
            recentUpdate = recentSucceeded ? RecentUpdateOutcome.Succeeded : RecentUpdateOutcome.Failed;

        return new PluginRowDto(
            pluginKey,
            lockKey,
            plugin.InternalName,
            plugin.Manifest.Name,
            plugin.Manifest.Author ?? string.Empty,
            PluginInstallerFormatting.ExtractFirstLine(plugin.Manifest.Punchline),
            repoKey,
            pluginKey,
            remote?.IconUrl ?? plugin.Manifest.IconUrl,
            (int)Math.Clamp(plugin.Manifest.DownloadCount, 0L, int.MaxValue),
            plugin.EffectiveVersion.ToString(),
            updateVersionText,
            IsInstalled: true,
            IsLoaded: plugin.IsLoaded,
            IsWantedByProfile: isWanted,
            IsDev: plugin.IsDev,
            IsTesting: plugin.IsTesting,
            HasTestingAvailable: remote?.IsAvailableForTesting == true,
            IsTestingExclusive: ShouldRenderAsTestingExclusive(remote),
            IsNew: !seenNames.Contains(plugin.InternalName),
            IsPinned: pinnedNames.Contains(plugin.InternalName),
            IsFavorite: favoriteNames.Contains(plugin.InternalName),
            IsHidden: hiddenNames.Contains(plugin.InternalName),
            IsOutdated: plugin.IsOutdated,
            IsIncompatible: false,
            IsBanned: plugin.IsBanned,
            IsOrphaned: plugin.IsOrphaned,
            IsDecommissioned: plugin.IsDecommissioned,
            ScheduledForDeletion: plugin.Manifest.ScheduledForDeletion,
            PolicyBlocked: policyBlocked,
            RuntimeState: plugin.State,
            HasWarning: hasWarning,
            IsToggleChecked: PluginCapabilities.IsPluginToggleChecked(plugin.State),
            WarningText: BuildWarningText(plugin, policyBlocked),
            ToggleDisabledReason: caps.ToggleDisabledReason,
            CanToggle: caps.CanToggle,
            CanInstall: caps.CanInstall,
            CanInstallTesting: caps.CanInstallTesting,
            CanUpdate: caps.CanUpdate,
            CanDelete: caps.CanDelete,
            HasMainUi: uiBuilder?.HasMainUi ?? false,
            HasConfigUi: uiBuilder?.HasConfigUi ?? false,
            DevNickname: plugin is LocalDevPlugin devPlugin ? devPlugin.Nickname : null,
            RecentUpdate: recentUpdate,
            RepoDisplayName: repoNames.Resolve(repoKey),
            InstalledFromOtherRepoName: null,
            Dip17Channel: plugin.Manifest.Dip17Channel ?? remote?.Dip17Channel,
            DevPluginDirectory: plugin.IsDev ? plugin.DllFile.DirectoryName : null,
            IsTestingOptIn: pm.HasTestingOptIn(plugin.Manifest),
            CanStopAutoLoad: caps.CanStopAutoLoad);
    }

    private static PluginRowDto BuildRemoteRow(
        PluginCatalog catalog,
        PluginManager pm,
        RemotePluginManifest manifest,
        HashSet<string> favoriteNames,
        HashSet<string> pinnedNames,
        HashSet<string> hiddenNames,
        HashSet<string> seenNames,
        RepoDisplayNames repoNames)
    {
        var repoUrl = manifest.SourceRepo.PluginMasterUrl;
        var pluginKey = PluginOperationKeys.GetRemotePluginKey(repoUrl, manifest.InternalName);
        var lockKey = PluginOperationKeys.GetLockKeyForRegular(manifest.InternalName);

        var useTesting = PluginCapabilities.GetDefaultUseTesting(manifest, pm);
        var canUseTesting = pm.CanUseTesting(manifest);
        var isOutdated = PluginCapabilities.IsAvailableManifestOutdated(manifest, useTesting);
        var isIncompatible = PluginCapabilities.IsAvailableManifestIncompatible(manifest);
        var version = useTesting ? manifest.TestingAssemblyVersion : manifest.AssemblyVersion;
        var caps = PluginCapabilities.ForAvailable(catalog, manifest, pm);
        var conflictingRepoUrl = PluginCapabilities.FindConflictingInstalledRepoUrl(catalog, manifest);
        var installedFromOtherRepoName = conflictingRepoUrl != null
            ? repoNames.Resolve(conflictingRepoUrl)
            : null;

        string? warningText = isIncompatible
            ? "与当前 Dalamud 版本不兼容"
            : isOutdated
                ? "API 版本不对应"
                : null;

        return new PluginRowDto(
            pluginKey,
            lockKey,
            manifest.InternalName,
            manifest.Name,
            manifest.Author ?? string.Empty,
            PluginInstallerFormatting.ExtractFirstLine(manifest.Punchline),
            repoUrl,
            pluginKey,
            manifest.IconUrl,
            (int)Math.Clamp(manifest.DownloadCount, 0L, int.MaxValue),
            version?.ToString() ?? string.Empty,
            AvailableUpdateVersion: null,
            IsInstalled: false,
            IsLoaded: false,
            IsWantedByProfile: false,
            IsDev: false,
            IsTesting: useTesting,
            HasTestingAvailable: canUseTesting || manifest.IsAvailableForTesting,
            IsTestingExclusive: ShouldRenderAsTestingExclusive(manifest),
            IsNew: !seenNames.Contains(manifest.InternalName),
            IsPinned: pinnedNames.Contains(manifest.InternalName),
            IsFavorite: favoriteNames.Contains(manifest.InternalName),
            IsHidden: hiddenNames.Contains(manifest.InternalName),
            IsOutdated: isOutdated,
            IsIncompatible: isIncompatible,
            IsBanned: false,
            IsOrphaned: false,
            IsDecommissioned: false,
            ScheduledForDeletion: false,
            PolicyBlocked: false,
            RuntimeState: null,
            HasWarning: isIncompatible || isOutdated,
            IsToggleChecked: false,
            WarningText: warningText,
            ToggleDisabledReason: caps.ToggleDisabledReason,
            CanToggle: caps.CanToggle,
            CanInstall: caps.CanInstall,
            CanInstallTesting: caps.CanInstallTesting,
            CanUpdate: caps.CanUpdate,
            CanDelete: caps.CanDelete,
            HasMainUi: false,
            HasConfigUi: false,
            DevNickname: null,
            RecentUpdate: RecentUpdateOutcome.None,
            RepoDisplayName: repoNames.Resolve(repoUrl),
            InstalledFromOtherRepoName: installedFromOtherRepoName,
            Dip17Channel: manifest.Dip17Channel,
            DevPluginDirectory: null);
    }

    private static string GetLockKey(LocalPlugin plugin) =>
        plugin.IsDev
            ? PluginOperationKeys.GetLockKeyForDev(plugin.EffectiveWorkingPluginId)
            : PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);

    private static bool ShouldRenderAsTestingExclusive(RemotePluginManifest? manifest)
    {
        if (manifest == null)
            return false;

        return manifest.IsTestingExclusive ||
               (manifest.TestingDalamudApiLevel == PluginManager.DalamudApiLevel &&
                manifest.TestingDalamudApiLevel != manifest.DalamudApiLevel);
    }

    private static bool IsAvailableProxyFiltered(
        PluginManager pm,
        RemotePluginManifest? remote,
        LocalPlugin? local,
        bool showInstalled,
        bool showUnsupported)
    {
        if (local != null)
        {
            if (!showInstalled)
                return true;

            if (!showUnsupported && PluginCatalog.IsInstalledPluginUnsupported(local))
                return true;
        }

        if (local == null && remote != null)
        {
            if (!showUnsupported && PluginCapabilities.IsAvailableManifestUnsupported(remote, pm))
                return true;
        }

        return false;
    }

    private static string? BuildWarningText(LocalPlugin plugin, bool policyBlocked)
    {
        if (plugin.IsBanned)
            return string.IsNullOrEmpty(plugin.BanReason) ? "插件已被自动禁用" : $"插件已被自动禁用：{plugin.BanReason}";

        if (plugin.IsOutdated)
            return "API 版本不对应";

        if (plugin.IsOrphaned)
            return "插件已脱离所属仓库";

        if (plugin.IsDecommissioned)
            return "插件已过时";

        if (plugin.State == PluginState.UnloadError)
            return "插件卸载失败，请重启游戏后重试";

        if (plugin.State is PluginState.LoadError or PluginState.DependencyResolutionFailed && policyBlocked)
            return "插件因策略限制已禁用";

        if (plugin.State is PluginState.LoadError or PluginState.DependencyResolutionFailed)
            return "插件加载失败";

        if (policyBlocked)
            return "插件因策略限制已禁用";

        return null;
    }

    private static InstalledPluginListFilter MapCategoryToInstalledFilter(
        PluginCategoryManager.GroupKind group,
        PluginCategoryManager.CategoryKind category)
    {
        if (group == PluginCategoryManager.GroupKind.DevTools)
            return InstalledPluginListFilter.Dev;

        return category switch
        {
            PluginCategoryManager.CategoryKind.IsTesting           => InstalledPluginListFilter.Testing,
            PluginCategoryManager.CategoryKind.UpdateablePlugins   => InstalledPluginListFilter.Updateable,
            PluginCategoryManager.CategoryKind.EnabledPlugins      => InstalledPluginListFilter.Enabled,
            PluginCategoryManager.CategoryKind.DisabledPlugins     => InstalledPluginListFilter.Disabled,
            PluginCategoryManager.CategoryKind.IncompatiblePlugins => InstalledPluginListFilter.Incompatible,
            PluginCategoryManager.CategoryKind.FavoritePlugins     => InstalledPluginListFilter.Favorite,
            _                                                      => InstalledPluginListFilter.None,
        };
    }

    private static List<RemotePluginManifest> SortAvailableManifests(
        PluginCatalog catalog,
        PluginSortKind sortKind,
        HashSet<string> pinnedNames,
        HashSet<string> seenNames)
    {
        var list = new List<RemotePluginManifest>(catalog.Available);

        switch (sortKind)
        {
            case PluginSortKind.Alphabetical:
            case PluginSortKind.ProfileOrNot:
                list.Sort((p1, p2) => StringComparer.CurrentCulture.Compare(p1.Name, p2.Name));
                break;
            case PluginSortKind.DownloadCount:
                list.Sort((p1, p2) => p2.DownloadCount.CompareTo(p1.DownloadCount));
                break;
            case PluginSortKind.LastUpdate:
                list.Sort((p1, p2) => p2.LastUpdate.CompareTo(p1.LastUpdate));
                break;
            case PluginSortKind.NewOrNot:
                list.Sort((p1, p2) => seenNames.Contains(p1.InternalName).CompareTo(seenNames.Contains(p2.InternalName)));
                break;
            case PluginSortKind.EnabledDisabled:
                var installedNames = catalog.Installed.Select(p => p.InternalName).ToHashSet(StringComparer.Ordinal);
                list.Sort((p1, p2) => installedNames.Contains(p2.InternalName).CompareTo(installedNames.Contains(p1.InternalName)));
                break;
        }

        return [.. list.OrderByDescending(p => pinnedNames.Contains(p.InternalName))];
    }

    private static List<LocalPlugin> SortInstalledPlugins(
        PluginCatalog catalog,
        ProfileManager? prof,
        PluginSortKind sortKind,
        HashSet<string> pinnedNames,
        HashSet<string> seenNames)
    {
        var list = new List<LocalPlugin>(catalog.Installed);

        switch (sortKind)
        {
            case PluginSortKind.Alphabetical:
                list.Sort((p1, p2) => StringComparer.CurrentCulture.Compare(p1.Manifest.Name, p2.Manifest.Name));
                break;
            case PluginSortKind.DownloadCount:
                list.Sort((p1, p2) => p2.Manifest.DownloadCount.CompareTo(p1.Manifest.DownloadCount));
                break;
            case PluginSortKind.LastUpdate:
                list.Sort((p1, p2) =>
                {
                    IPluginManifest m1 = catalog.FindAvailableManifest(p1) ?? (IPluginManifest)p1.Manifest;
                    IPluginManifest m2 = catalog.FindAvailableManifest(p2) ?? (IPluginManifest)p2.Manifest;
                    return m2.LastUpdate.CompareTo(m1.LastUpdate);
                });
                break;
            case PluginSortKind.NewOrNot:
                list.Sort((p1, p2) => seenNames.Contains(p1.Manifest.InternalName).CompareTo(seenNames.Contains(p2.Manifest.InternalName)));
                break;
            case PluginSortKind.EnabledDisabled:
                list.Sort((p1, p2) => (p2.State == PluginState.Loaded).CompareTo(p1.State == PluginState.Loaded));
                break;
            case PluginSortKind.ProfileOrNot:
                if (prof != null)
                {
                    list.Sort((p1, p2) =>
                        prof.IsInAnyCustomProfile(p2.EffectiveWorkingPluginId)
                            .CompareTo(prof.IsInAnyCustomProfile(p1.EffectiveWorkingPluginId)));
                }

                break;
        }

        return [.. list.OrderByDescending(p => pinnedNames.Contains(p.Manifest.InternalName))];
    }

    private Dictionary<PluginCategoryManager.CategoryKind, int> ComputeAvailableCategoryCounts(
        PluginCatalog catalog,
        PluginManager pm,
        HashSet<string> hiddenNames,
        bool showUnsupported)
    {
        var consumed = new HashSet<LocalPlugin>();
        var visibleNonHidden = new List<PluginManifest>();
        var hiddenCount = 0;

        foreach (var manifest in catalog.Available)
        {
            var source = manifest.SourceRepo.PluginMasterUrl;
            var installed = catalog.InstalledBySource.GetValueOrDefault(new PluginSourceKey(source, manifest.InternalName));
            if (installed != null &&
                ReferenceEquals(catalog.FindAvailableManifest(installed), manifest) &&
                !consumed.Contains(installed))
            {
                consumed.Add(installed);
            }
            else
            {
                installed = null;
            }

            if (IsAvailableProxyFiltered(pm, manifest, installed, showInstalled: true, showUnsupported))
                continue;

            if (hiddenNames.Contains(manifest.InternalName))
                hiddenCount++;
            else
                visibleNonHidden.Add(manifest);
        }

        foreach (var plugin in catalog.Installed)
        {
            if (consumed.Contains(plugin) || plugin.Manifest is not PluginManifest pmManifest)
                continue;

            if (IsAvailableProxyFiltered(pm, null, plugin, showInstalled: true, showUnsupported))
                continue;

            if (hiddenNames.Contains(plugin.InternalName))
                hiddenCount++;
            else
                visibleNonHidden.Add(pmManifest);
        }

        var counts = new Dictionary<PluginCategoryManager.CategoryKind, int>
        {
            [PluginCategoryManager.CategoryKind.All] = visibleNonHidden.Count,
            [PluginCategoryManager.CategoryKind.Hidden] = hiddenCount,
        };

        foreach (var group in this.categoryManager.GroupList)
        {
            if (group.GroupKind != PluginCategoryManager.GroupKind.Available)
                continue;

            foreach (var cat in group.Categories)
            {
                if (cat is PluginCategoryManager.CategoryKind.All or PluginCategoryManager.CategoryKind.Hidden)
                    continue;

                counts[cat] = this.categoryManager
                                  .GetCategoryContent(visibleNonHidden, PluginCategoryManager.GroupKind.Available, cat)
                                  .Count;
            }

            break;
        }

        return counts;
    }

    private IReadOnlyList<PluginCategoryManager.CategoryKind> ComputeHighlightedCategories(
        PluginCatalog catalog,
        PluginManager pm,
        in PluginListQuery query,
        HashSet<string> hiddenNames)
    {
        if (!this.searchEngine.HasActiveSearch)
            return [];

        var matched = new List<RemotePluginManifest>();
        foreach (var rm in catalog.Available)
        {
            if (hiddenNames.Contains(rm.InternalName) || !this.searchEngine.IsMatch(rm))
                continue;

            var installed = catalog.InstalledBySource.GetValueOrDefault(new PluginSourceKey(rm.SourceRepo.PluginMasterUrl, rm.InternalName));
            if (IsAvailableProxyFiltered(pm, rm, installed, query.ShowInstalled, query.ShowUnsupported))
                continue;

            matched.Add(rm);
        }

        return this.categoryManager.ComputeCategoryHighlights(matched);
    }

    private List<(RemotePluginManifest? RemoteManifest, LocalPlugin? LocalPlugin)> GatherAvailableProxies(
        PluginCatalog catalog,
        PluginManager pm,
        ProfileManager? prof,
        in PluginListQuery query,
        HashSet<string> hiddenNames,
        HashSet<string> pinnedNames,
        HashSet<string> seenNames)
    {
        var showHidden = query.Category == PluginCategoryManager.CategoryKind.Hidden;
        var sortedAvailable = SortAvailableManifests(catalog, query.SortKind, pinnedNames, seenNames);
        var sortedInstalled = SortInstalledPlugins(catalog, prof, query.SortKind, pinnedNames, seenNames);

        var filteredAvailable = sortedAvailable.Where(m => !this.searchEngine.HasActiveSearch || this.searchEngine.IsMatch(m));
        var consumed = new HashSet<LocalPlugin>();
        var proxies = new List<(RemotePluginManifest? RemoteManifest, LocalPlugin? LocalPlugin)>();

        foreach (var manifest in this.categoryManager.GetCategoryContent(filteredAvailable, query.Group, query.Category).Cast<RemotePluginManifest>())
        {
            var source = manifest.SourceRepo.PluginMasterUrl;
            var installed = catalog.InstalledBySource.GetValueOrDefault(new PluginSourceKey(source, manifest.InternalName));
            if (installed != null &&
                ReferenceEquals(catalog.FindAvailableManifest(installed), manifest) &&
                !consumed.Contains(installed))
            {
                consumed.Add(installed);
            }
            else
            {
                installed = null;
            }

            if (hiddenNames.Contains(manifest.InternalName) == showHidden &&
                !IsAvailableProxyFiltered(pm, manifest, installed, query.ShowInstalled, query.ShowUnsupported))
            {
                proxies.Add((manifest, installed));
            }
        }

        var unmatchedByManifest = new Dictionary<PluginManifest, LocalPlugin>(ReferenceEqualityComparer.Instance);
        foreach (var plugin in sortedInstalled)
        {
            if (consumed.Contains(plugin))
                continue;

            if (this.searchEngine.HasActiveSearch && !this.searchEngine.IsMatch(plugin.Manifest))
                continue;

            if (plugin.Manifest is PluginManifest pmManifest)
                unmatchedByManifest.TryAdd(pmManifest, plugin);
        }

        foreach (var manifest in this.categoryManager.GetCategoryContent(unmatchedByManifest.Keys, query.Group, query.Category))
        {
            var plugin = unmatchedByManifest[(PluginManifest)manifest];
            if (hiddenNames.Contains(plugin.InternalName) == showHidden &&
                !IsAvailableProxyFiltered(pm, null, plugin, query.ShowInstalled, query.ShowUnsupported))
            {
                proxies.Add((null, plugin));
            }
        }

        return this.searchEngine.SortMatched(
            proxies,
            proxy => (IPluginManifest?)proxy.RemoteManifest ?? proxy.LocalPlugin!.Manifest);
    }

    private List<(LocalPlugin Plugin, RemotePluginManifest? Remote)> GatherInstalledEntries(
        PluginCatalog catalog,
        PluginManager pm,
        ProfileManager? prof,
        InstalledPluginListFilter filter,
        in PluginListQuery query,
        HashSet<string> favoriteNames,
        HashSet<string> pinnedNames,
        HashSet<string> seenNames)
    {
        var sortedInstalled = SortInstalledPlugins(catalog, prof, query.SortKind, pinnedNames, seenNames);
        var entries = new List<(LocalPlugin Plugin, RemotePluginManifest? Remote)>();

        foreach (var plugin in sortedInstalled)
        {
            if (filter is not (InstalledPluginListFilter.Dev
                    or InstalledPluginListFilter.Enabled
                    or InstalledPluginListFilter.Disabled
                    or InstalledPluginListFilter.Incompatible) &&
                !query.ShowUnsupported &&
                PluginCatalog.IsInstalledPluginUnsupported(plugin))
            {
                continue;
            }

            var isWanted = prof != null
                ? prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted
                : plugin.IsWantedByAnyProfile;

            var matches = filter switch
            {
                InstalledPluginListFilter.None         => true,
                InstalledPluginListFilter.Testing      => pm.HasTestingOptIn(plugin.Manifest),
                InstalledPluginListFilter.Updateable   => catalog.UpdatesByPlugin.ContainsKey(plugin),
                InstalledPluginListFilter.Dev          => plugin.IsDev,
                InstalledPluginListFilter.Enabled      => isWanted,
                InstalledPluginListFilter.Disabled     => !isWanted,
                InstalledPluginListFilter.Incompatible => PluginCatalog.IsInstalledPluginUnsupported(plugin),
                InstalledPluginListFilter.Favorite     => favoriteNames.Contains(plugin.InternalName),
                _                                      => true,
            };

            if (!matches)
                continue;

            var remote = catalog.FindAvailableManifest(plugin);
            entries.Add((plugin, remote));
        }

        return this.searchEngine.FilterAndSort(entries, entry => entry.Plugin.Manifest);
    }

    private PluginDetailDto? BuildDetail(
        PluginCatalog catalog,
        string pluginKey,
        PluginManager pm,
        ProfileManager? prof,
        DalamudConfiguration config,
        IReadOnlyDictionary<string, bool> recentUpdateResults)
    {
        var favoriteNames = config.FavoritePluginInternalName.ToHashSet(StringComparer.Ordinal);
        var pinnedNames = config.PinnedPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var hiddenNames = config.HiddenPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var seenNames = config.SeenPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var repoNames = new RepoDisplayNames(config);

        if (catalog.InstalledByKey.TryGetValue(pluginKey, out var plugin))
        {
            var remote = catalog.FindAvailableManifest(plugin);
            var update = plugin.IsDev ? null : catalog.UpdatesByPlugin.GetValueOrDefault(plugin);
            var row = BuildInstalledRow(catalog, pm, prof, config, recentUpdateResults, plugin, remote, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames);

            var imageUrls = (remote?.ImageUrls is { Count: > 0 } ? remote.ImageUrls : plugin.Manifest.ImageUrls) ?? [];
            var commands = this.GetOrBuildCommands(plugin);
            var devIssues = plugin is LocalDevPlugin devPlugin ? this.GetOrBuildDevIssues(devPlugin) : [];

            var installedChangelog = plugin.IsTesting
                ? remote?.TestingChangelog ?? plugin.Manifest.Changelog
                : remote?.Changelog ?? plugin.Manifest.Changelog;
            var availableUpdateChangelog = update != null
                ? (update.UseTesting ? update.UpdateManifest.TestingChangelog : update.UpdateManifest.Changelog)
                : null;

            var configFile = pm.PluginConfigs.GetConfigFile(plugin.InternalName);
            var configDir = pm.PluginConfigs.GetConfigDirectory(plugin.InternalName);

            var testingOptIn = pm.HasTestingOptIn(plugin.Manifest);
            var shouldWarnDisableTesting = testingOptIn &&
                                           remote?.TestingAssemblyVersion != null &&
                                           remote.AssemblyVersion != null &&
                                           remote.TestingAssemblyVersion > remote.AssemblyVersion;

            var profiles = prof != null
                ? BuildProfileMemberships(
                    prof,
                    plugin.EffectiveWorkingPluginId,
                    plugin.Manifest.InternalName,
                    ProfileManager.BuildInstalledLookups(catalog.Installed))
                : [];
            var memberPresetNames = profiles
                .Where(p => p.IsPluginEnabledInProfile)
                .Select(p => p.ProfileName)
                .ToArray();
            var channelLabel = plugin.IsDev
                ? "本地插件"
                : plugin.IsTesting
                    ? "测试版"
                    : "正式版";

            return new PluginDetailDto(
                row,
                plugin.Manifest.Description,
                imageUrls,
                commands,
                devIssues,
                installedChangelog,
                availableUpdateChangelog,
                plugin.Manifest.RepoUrl ?? remote?.RepoUrl,
                plugin.DllFile.FullName,
                plugin.EffectiveWorkingPluginId.ToString(),
                ConsoleManagerPluginUtil.GetSanitizedNamespaceName(plugin.InternalName),
                configFile.Exists,
                configDir.Exists,
                plugin.Manifest.SupportsProfiles,
                remote?.AcceptsFeedback ?? false,
                testingOptIn,
                shouldWarnDisableTesting,
                plugin is LocalDevPlugin d1 && d1.StartOnBoot,
                plugin is LocalDevPlugin d2 && d2.AutomaticReload,
                plugin is LocalDevPlugin d3 && d3.NotifyForErrors,
                memberPresetNames,
                profiles,
                plugin.IsLoaded && commands.Count > 0,
                row.RepoDisplayName,
                channelLabel,
                row.InstalledFromOtherRepoName,
                remote?.FeedbackMessage,
                Tags: NormalizeTags(plugin.Manifest.Tags) ?? NormalizeTags(remote?.Tags));
        }

        if (catalog.AvailableByKey.TryGetValue(pluginKey, out var available))
        {
            var row = BuildRemoteRow(catalog, pm, available, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames);
            var testingOptIn = pm.HasTestingOptIn(available);
            var isOutdated = row.IsOutdated;
            var channelLabel = row.IsTesting ? "测试版" : "正式版";

            return new PluginDetailDto(
                row,
                available.Description,
                available.ImageUrls ?? [],
                [],
                [],
                available.Changelog,
                null,
                available.RepoUrl,
                null,
                null,
                null,
                HasConfigFile: false,
                HasConfigDir: false,
                available.SupportsProfiles,
                available.AcceptsFeedback && !isOutdated,
                testingOptIn,
                ShouldWarnOnDisableTesting: false,
                DevStartOnBoot: false,
                DevAutoReload: false,
                DevNotifyErrors: false,
                [],
                [],
                HasLoadedCommands: false,
                row.RepoDisplayName,
                channelLabel,
                row.InstalledFromOtherRepoName,
                available.FeedbackMessage,
                Tags: NormalizeTags(available.Tags));
        }

        return null;
    }

    private static string[]? NormalizeTags(IReadOnlyCollection<string>? rawTags)
    {
        if (rawTags is not { Count: > 0 })
            return null;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>(rawTags.Count);
        foreach (var tag in rawTags)
        {
            if (string.IsNullOrWhiteSpace(tag))
                continue;

            var trimmed = tag.Trim();
            if (seen.Add(trimmed))
                result.Add(trimmed);
        }

        return result.Count > 0 ? result.ToArray() : null;
    }

    private static bool IsPluginInProfile(
        Profile profile,
        Guid workingPluginId,
        string internalName,
        (Dictionary<Guid, LocalPlugin> ById, Dictionary<string, List<LocalPlugin>> ByInternalName) installedLookups)
    {
        if (profile.WantsPlugin(workingPluginId) != null)
            return true;

        if (string.IsNullOrEmpty(internalName))
            return false;

        var (byId, byInternalName) = installedLookups;
        foreach (var entry in profile.Plugins)
        {
            var resolved = ProfileManager.ResolveInstalledPlugin(entry, byId, byInternalName);
            if (resolved != null && resolved.EffectiveWorkingPluginId == workingPluginId)
                return true;
        }

        return false;
    }

    private IReadOnlyList<PluginCommandDto> GetOrBuildCommands(LocalPlugin plugin)
    {
        var id = plugin.EffectiveWorkingPluginId;
        if (!plugin.IsLoaded)
        {
            this.commandsCache.Remove(id);
            return [];
        }

        if (this.commandsCache.TryGetValue(id, out var cached) &&
            ReferenceEquals(cached.PluginInstance, plugin) &&
            cached.Version == plugin.EffectiveVersion &&
            cached.IsLoaded == plugin.IsLoaded)
        {
            return cached.Commands;
        }

        var cmdManager = Service<CommandManager>.GetNullable();
        if (cmdManager == null)
            return [];

        var commands = cmdManager.Commands
                                 .Where(cInfo =>
                                     cInfo.Value is { ShowInHelp: true } &&
                                     cmdManager.GetHandlerAssemblyName(cInfo.Key, cInfo.Value) == plugin.Manifest.InternalName)
                                 .OrderBy(cInfo => cInfo.Value.DisplayOrder)
                                 .ThenBy(cInfo => cInfo.Key, StringComparer.Ordinal)
                                 .Select(cInfo => new PluginCommandDto(cInfo.Key, cInfo.Value.HelpMessage))
                                 .ToArray();

        this.commandsCache[id] = new CachedCommandsEntry(plugin, plugin.EffectiveVersion, plugin.IsLoaded, commands);
        return commands;
    }

    private IReadOnlyList<PluginValidationIssueDto> GetOrBuildDevIssues(LocalDevPlugin devPlugin)
    {
        var id = devPlugin.EffectiveWorkingPluginId;
        if (!devPlugin.IsLoaded)
        {
            this.devIssuesCache.Remove(id);
            return [];
        }

        if (!this.devIssuesCache.TryGetValue(id, out var cached) ||
            !ReferenceEquals(cached.PluginInstance, devPlugin) ||
            cached.Version != devPlugin.EffectiveVersion ||
            cached.IsLoaded != devPlugin.IsLoaded)
        {
            var rawProblems = PluginValidator.CheckForProblems(devPlugin)
                                             .Select(p => (
                                                 TypeName: p.GetType().Name,
                                                 Severity: p.Severity.ToString(),
                                                 Description: p.GetLocalizedDescription()))
                                             .ToArray();

            cached = new CachedDevIssuesEntry(devPlugin, devPlugin.EffectiveVersion, devPlugin.IsLoaded, rawProblems);
            this.devIssuesCache[id] = cached;
        }

        if (cached.Problems.Length == 0)
            return [];

        var dismissed = devPlugin.DismissedValidationProblems;
        var result = new PluginValidationIssueDto[cached.Problems.Length];
        for (var i = 0; i < cached.Problems.Length; i++)
        {
            var (typeName, severity, description) = cached.Problems[i];
            result[i] = new PluginValidationIssueDto(
                typeName,
                severity,
                description,
                dismissed.Contains(typeName));
        }

        return result;
    }

    private sealed record CachedCommandsEntry(
        LocalPlugin PluginInstance,
        Version Version,
        bool IsLoaded,
        IReadOnlyList<PluginCommandDto> Commands);

    private sealed record CachedDevIssuesEntry(
        LocalDevPlugin PluginInstance,
        Version Version,
        bool IsLoaded,
        (string TypeName, string Severity, string Description)[] Problems);
}
