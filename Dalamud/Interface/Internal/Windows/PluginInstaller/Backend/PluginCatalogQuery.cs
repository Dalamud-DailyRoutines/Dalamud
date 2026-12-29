using System.Collections.Generic;
using System.Linq;
using Dalamud.Configuration.Internal;
using Dalamud.Console;
using Dalamud.Game.Command;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Search;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
///     负责插件目录的搜索、分类筛选、排序、分组、单插件资格计算与详情 DTO 构建及缓存。
/// </summary>
internal sealed class PluginCatalogQuery
{
    private readonly PluginSearchEngine                    searchEngine    = new();
    private readonly PluginCategoryManager                 categoryManager = new();
    private readonly Dictionary<Guid, CachedCommandsEntry> commandsCache   = [];

    private PluginListQuery   lastQuery;
    private bool              lastIncludeDisabledInBatchUpdate;
    private bool              hasLastQuery;
    private PluginListResult? lastResult;
    private bool              listDirty = true;

    private string?       lastDetailKey;
    private PluginDetail? lastDetailResult;
    private bool          detailDirty = true;

    /// <summary>
    ///     构建插件在各个自定义文件夹中的归属状态列表。
    /// </summary>
    /// <param name="prof">方案与文件夹管理器。</param>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="installedIds">当前已安装插件工作 ID 集合。</param>
    /// <returns>文件夹归属列表。</returns>
    public static IReadOnlyList<PluginFolderMembership> BuildFolderMemberships
    (
        ProfileManager      prof,
        Guid                workingPluginId,
        string              internalName,
        IReadOnlySet<Guid>? installedIds
    )
    {
        var folders = prof.Folders;
        var list    = new List<PluginFolderMembership>(folders.Count);

        foreach (var folder in folders)
            list.Add(new PluginFolderMembership(folder.Guid, folder.Name, folder.ContainsPlugin(workingPluginId, internalName, installedIds)));

        return list;
    }

    public IReadOnlyList<PluginCategoryManager.CategoryInfo> GetCategories() => categoryManager.CategoryList;

    public PluginCategoryManager.CategoryKind GetDefaultCategory(PluginCategoryManager.GroupKind groupKind) =>
        categoryManager.GetDefaultCategory(groupKind);

    public bool IsSelectionValid(PluginCategoryManager.GroupKind groupKind, PluginCategoryManager.CategoryKind categoryKind) =>
        categoryManager.IsSelectionValid(groupKind, categoryKind);

    /// <summary>
    ///     当底层目录被整体替换时，重建搜索索引并清空列表与详情缓存。
    /// </summary>
    /// <param name="catalog">新的只读目录实例。</param>
    public void OnCatalogReplaced(PluginCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);

        searchEngine.RebuildIndex
        (
            catalog.Available.Cast<IPluginManifest>()
                   .Concat(catalog.Installed.Select(p => p.Manifest))
        );

        hasLastQuery = false;
        lastResult   = null;
        listDirty    = true;

        lastDetailKey    = null;
        lastDetailResult = null;
        detailDirty      = true;
    }

    /// <summary>
    ///     清空与运行时插件实例关联的命令缓存。
    /// </summary>
    public void ClearRuntimeCaches() =>
        commandsCache.Clear();

    public void InvalidateList() => listDirty = true;

    public void InvalidateDetail() => detailDirty = true;

    public void InvalidateAll()
    {
        listDirty   = true;
        detailDirty = true;
    }

    /// <summary>
    ///     执行插件列表查询并利用单层查询缓存。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="query">列表查询条件。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="config">Dalamud 配置。</param>
    /// <param name="recentUpdateResults">最近更新结果字典（<see langword="true" /> 成功，<see langword="false" /> 失败）。</param>
    /// <param name="staleDalamudNewVersion">发现的 Dalamud 新版本号（如有）。</param>
    /// <returns>列表查询结果。</returns>
    public PluginListResult Query
    (
        PluginCatalog                     catalog,
        in PluginListQuery                query,
        PluginManager                     pm,
        ProfileManager?                   prof,
        DalamudConfiguration              config,
        IReadOnlyDictionary<string, bool> recentUpdateResults,
        string?                           staleDalamudNewVersion
    )
    {
        var includeDisabledInBatchUpdate = config.UpdateDisabledPluginsOnManualUpdate;

        if (hasLastQuery                                                     &&
            !listDirty                                                       &&
            lastQuery                        == query                        &&
            lastIncludeDisabledInBatchUpdate == includeDisabledInBatchUpdate &&
            lastResult                       != null)
            return lastResult;

        var repoNames     = new RepoDisplayNames(config);
        var repos         = BuildRepoStatuses(catalog, pm, config, repoNames);
        var hiddenNames   = config.HiddenPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var pinnedNames   = config.PinnedPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var favoriteNames = config.FavoritePluginInternalName.ToHashSet(StringComparer.Ordinal);
        var seenNames     = config.SeenPluginInternalName.ToHashSet(StringComparer.Ordinal);

        searchEngine.SetQuery(query.SearchText);

        var                             rows   = new List<PluginRow>();
        IReadOnlyList<PluginListGroup>? groups = null;

        switch (query.Group)
        {
            case PluginCategoryManager.GroupKind.Available:
            {
                var proxies = GatherAvailableProxies(catalog, pm, query, hiddenNames, pinnedNames, seenNames);

                foreach (var proxy in proxies)
                {
                    rows.Add
                    (
                        proxy.LocalPlugin != null ?
                            BuildInstalledRow
                            (
                                catalog,
                                pm,
                                prof,
                                config,
                                recentUpdateResults,
                                proxy.LocalPlugin,
                                proxy.RemoteManifest,
                                favoriteNames,
                                pinnedNames,
                                hiddenNames,
                                seenNames,
                                repoNames
                            ) :
                            BuildRemoteRow(catalog, pm, proxy.RemoteManifest!, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames)
                    );
                }

                break;
            }
            case PluginCategoryManager.GroupKind.Installed:
            {
                var filter  = MapCategoryToInstalledFilter(query.Category);
                var entries = GatherInstalledEntries(catalog, pm, prof, filter, query, favoriteNames, pinnedNames, seenNames);

                foreach (var (plugin, remote) in entries)
                {
                    rows.Add
                    (
                        BuildInstalledRow
                            (catalog, pm, prof, config, recentUpdateResults, plugin, remote, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames)
                    );
                }

                break;
            }
        }

        (rows, groups) = query.GroupMode switch
        {
            PluginGroupMode.ByRepo when rows.Count > 0 =>
                GroupRowsByRepo(catalog, rows, pm, prof, config, repoNames),
            PluginGroupMode.ByFolder when prof != null &&
                                          (rows.Count > 0 ||
                                           (query is
                                            {
                                                Group: PluginCategoryManager.GroupKind.Installed,
                                                Category: PluginCategoryManager.CategoryKind.All
                                            } &&
                                            string.IsNullOrWhiteSpace(query.SearchText))) =>
                GroupRowsByFolder(catalog, rows, pm, prof, config, query),
            _ => (rows, groups)
        };

        var crossViewSearchMatchCount = 0;

        if (!string.IsNullOrWhiteSpace(query.SearchText) &&
            rows.Count == 0                              &&
            query is not { Group: PluginCategoryManager.GroupKind.Available, Category: PluginCategoryManager.CategoryKind.All })
        {
            foreach (var manifest in catalog.Available)
            {
                if (!hiddenNames.Contains(manifest.InternalName) && searchEngine.IsMatch(manifest))
                    crossViewSearchMatchCount++;
            }
        }

        var counts                  = ComputeCounts(catalog, pm, prof, favoriteNames, hiddenNames, includeDisabledInBatchUpdate);
        var availableCategoryCounts = ComputeAvailableCategoryCounts(catalog, pm, hiddenNames, query.ShowUnsupported, query.ShowTesting);
        var result = new PluginListResult
        (
            repos,
            rows,
            groups,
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
            counts.Dev,
            counts.ReadyUpdatable,
            crossViewSearchMatchCount,
            availableCategoryCounts
        );

        lastQuery                        = query;
        lastIncludeDisabledInBatchUpdate = includeDisabledInBatchUpdate;
        hasLastQuery                     = true;
        lastResult                       = result;
        listDirty                        = false;
        return result;
    }

    /// <summary>
    ///     按需获取并缓存指定插件的详情 DTO。
    /// </summary>
    /// <param name="catalog">当前目录。</param>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <param name="pm">插件管理器。</param>
    /// <param name="prof">合集管理器（可为空）。</param>
    /// <param name="config">Dalamud 配置。</param>
    /// <param name="recentUpdateResults">最近更新结果字典。</param>
    /// <returns>插件详情 DTO；未找到时返回 <see langword="null" />。</returns>
    public PluginDetail? GetDetail
    (
        PluginCatalog                     catalog,
        string                            pluginKey,
        PluginManager                     pm,
        ProfileManager?                   prof,
        DalamudConfiguration              config,
        IReadOnlyDictionary<string, bool> recentUpdateResults
    )
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        if (!detailDirty && lastDetailKey == pluginKey && lastDetailResult != null)
            return lastDetailResult;

        var detail = BuildDetail(catalog, pluginKey, pm, prof, config, recentUpdateResults);
        lastDetailKey    = pluginKey;
        lastDetailResult = detail;
        detailDirty      = false;
        return detail;
    }

    private static List<RepoStatus> BuildRepoStatuses(PluginCatalog catalog, PluginManager pm, DalamudConfiguration config, RepoDisplayNames repoNames)
    {
        var topPins              = config.PinnedRepoUrls.ToHashSet(StringComparer.Ordinal);
        var bottomPins           = config.BottomPinnedRepoUrls.ToHashSet(StringComparer.Ordinal);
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

        var result = new List<RepoStatus>(catalog.Repos.Count);

        foreach (var repo in catalog.Repos)
        {
            var pinMode = topPins.Contains(repo.PluginMasterUrl)      ? RepoPinMode.Top
                          : bottomPins.Contains(repo.PluginMasterUrl) ? RepoPinMode.Bottom
                                                                        : RepoPinMode.None;

            result.Add
            (
                new RepoStatus
                (
                    repo.PluginMasterUrl,
                    repoNames.Resolve(repo.PluginMasterUrl),
                    repo.State,
                    repo.LastSuccessfulRefresh,
                    repo.LastError,
                    availableCountByRepo.GetValueOrDefault(repo.PluginMasterUrl),
                    pinMode
                )
            );
        }

        return result;
    }

    private static PluginCatalogCounts ComputeCounts
    (
        PluginCatalog   catalog,
        PluginManager   pm,
        ProfileManager? prof,
        HashSet<string> favoriteNames,
        HashSet<string> hiddenNames,
        bool            includeDisabledInBatchUpdate
    )
    {
        var hasHiddenPlugins = catalog.Available.Any(m => hiddenNames.Contains(m.InternalName));

        var hasDevPlugins       = false;
        var updatableCount      = 0;
        var readyUpdatableCount = 0;
        var enabledCount        = 0;
        var disabledCount       = 0;
        var incompatibleCount   = 0;
        var favoriteCount       = 0;
        var devCount            = 0;

        foreach (var plugin in catalog.Installed)
        {
            var isUnsupported = PluginCatalog.IsInstalledPluginUnsupported(plugin);
            var isWanted = prof != null ?
                               prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted :
                               plugin.IsWantedByAnyProfile;

            if (plugin.IsDev)
            {
                hasDevPlugins = true;
                devCount++;
            }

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

        return new PluginCatalogCounts
        (
            catalog.Installed.Count,
            updatableCount,
            enabledCount,
            disabledCount,
            incompatibleCount,
            favoriteCount,
            devCount,
            hasDevPlugins,
            hasHiddenPlugins,
            readyUpdatableCount
        );
    }

    private static (List<PluginRow> Rows, List<PluginListGroup> Groups) GroupRowsByRepo
    (
        PluginCatalog        catalog,
        List<PluginRow>      sourceRows,
        PluginManager        pm,
        ProfileManager?      prof,
        DalamudConfiguration config,
        RepoDisplayNames     repoNames
    )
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
            var repoKey = plugin.IsDev ?
                              PluginCatalog.DEV_PLUGIN_REPO_KEY :
                              plugin.Manifest.InstalledFromUrl;

            if (!installedByRepo.TryGetValue(repoKey, out var list))
            {
                list                     = [];
                installedByRepo[repoKey] = list;
            }

            list.Add(plugin);
        }

        var grouped = sourceRows
                      .GroupBy(row => row.RepoURL, StringComparer.Ordinal)
                      .OrderBy
                      (group => group.Key switch
                          {
                              SpecialPluginSource.DevPlugin or PluginCatalog.DEV_PLUGIN_REPO_KEY => -1,
                              _ when bottomOrder.ContainsKey(group.Key)                          => 2,
                              _ when pinnedOrder.ContainsKey(group.Key)                          => 0,
                              _                                                                  => 1
                          }
                      )
                      .ThenBy(group => bottomOrder.GetValueOrDefault(group.Key, pinnedOrder.GetValueOrDefault(group.Key)))
                      .ThenBy(group => group.Key, StringComparer.Ordinal)
                      .ToList();

        var flattened  = new List<PluginRow>(sourceRows.Count);
        var repoGroups = new List<PluginListGroup>(grouped.Count);

        foreach (var group in grouped)
        {
            var startIndex = flattened.Count;
            flattened.AddRange(group);

            var enableable  = 0;
            var disableable = 0;
            var updatable   = 0;

            var lookupKey = group.Key == SpecialPluginSource.DevPlugin ?
                                PluginCatalog.DEV_PLUGIN_REPO_KEY :
                                group.Key;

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

            repoGroups.Add
            (
                new PluginListGroup
                (
                    PluginListGroupKind.Repo,
                    group.Key,
                    repoNames.Resolve(group.Key),
                    null,
                    group.Key,
                    startIndex,
                    flattened.Count - startIndex,
                    enableable,
                    disableable,
                    updatable
                )
            );
        }

        return (flattened, repoGroups);
    }

    private static (List<PluginRow> Rows, List<PluginListGroup> Groups) GroupRowsByFolder
    (
        PluginCatalog        catalog,
        List<PluginRow>      sourceRows,
        PluginManager        pm,
        ProfileManager       prof,
        DalamudConfiguration config,
        in PluginListQuery   query
    )
    {
        var folders = prof.Folders;
        var (byId, byName) = ProfileManager.BuildInstalledLookups(catalog.Installed);
        var flattened        = new List<PluginRow>(sourceRows.Count);
        var groups           = new List<PluginListGroup>(folders.Count + 1);
        var assignedRowIndex = new HashSet<int>();
        var showEmptyFolders = query is
                               {
                                   Group: PluginCategoryManager.GroupKind.Installed,
                                   Category: PluginCategoryManager.CategoryKind.All
                               } &&
                               string.IsNullOrWhiteSpace(query.SearchText);

        foreach (var folder in folders)
        {
            var folderPluginIds = new HashSet<Guid>();
            var folderPlugins   = new List<LocalPlugin>();
            var missingCount    = 0;

            foreach (var entry in folder.GetEntriesSnapshot())
            {
                var resolved = ProfileManager.ResolveInstalledPlugin(entry.WorkingPluginId, entry.InternalName, byId, byName);

                if (resolved != null)
                {
                    if (folderPluginIds.Add(resolved.EffectiveWorkingPluginId))
                        folderPlugins.Add(resolved);
                }
                else
                {
                    missingCount++;
                }
            }

            var startIndex = flattened.Count;

            for (var i = 0; i < sourceRows.Count; i++)
            {
                var row = sourceRows[i];

                if (row.WorkingPluginID != Guid.Empty && folderPluginIds.Contains(row.WorkingPluginID))
                {
                    flattened.Add(row);
                    assignedRowIndex.Add(i);
                }
            }

            var count = flattened.Count - startIndex;
            if (count == 0 && !showEmptyFolders)
                continue;

            var enableable  = 0;
            var disableable = 0;
            var updatable   = 0;

            foreach (var plugin in folderPlugins)
            {
                var caps = PluginCapabilities.ForInstalled(catalog, plugin, pm, prof, config);
                if (caps.CanEnable)
                    enableable++;
                if (caps.CanDisable)
                    disableable++;
                if (caps.CanUpdate)
                    updatable++;
            }

            groups.Add
            (
                new PluginListGroup
                (
                    PluginListGroupKind.Folder,
                    folder.Guid.ToString("N"),
                    folder.Name,
                    folder.Guid,
                    null,
                    startIndex,
                    count,
                    enableable,
                    disableable,
                    updatable,
                    missingCount
                )
            );
        }

        var uncatStart   = flattened.Count;
        var uncatPlugins = new List<LocalPlugin>();

        for (var i = 0; i < sourceRows.Count; i++)
        {
            if (assignedRowIndex.Contains(i))
                continue;

            var row = sourceRows[i];
            flattened.Add(row);
            if (row.WorkingPluginID != Guid.Empty && byId.TryGetValue(row.WorkingPluginID, out var local))
                uncatPlugins.Add(local);
        }

        var uncatCount = flattened.Count - uncatStart;

        if (uncatCount > 0)
        {
            var enableable  = 0;
            var disableable = 0;
            var updatable   = 0;

            foreach (var plugin in uncatPlugins)
            {
                var caps = PluginCapabilities.ForInstalled(catalog, plugin, pm, prof, config);
                if (caps.CanEnable)
                    enableable++;
                if (caps.CanDisable)
                    disableable++;
                if (caps.CanUpdate)
                    updatable++;
            }

            groups.Add
            (
                new PluginListGroup
                (
                    PluginListGroupKind.Uncategorized,
                    "uncategorized",
                    "未分类",
                    null,
                    null,
                    uncatStart,
                    uncatCount,
                    enableable,
                    disableable,
                    updatable
                )
            );
        }

        return (flattened, groups);
    }

    private static PluginRow BuildInstalledRow
    (
        PluginCatalog                     catalog,
        PluginManager                     pm,
        ProfileManager?                   prof,
        DalamudConfiguration              config,
        IReadOnlyDictionary<string, bool> recentUpdateResults,
        LocalPlugin                       plugin,
        RemotePluginManifest?             remote,
        HashSet<string>                   favoriteNames,
        HashSet<string>                   pinnedNames,
        HashSet<string>                   hiddenNames,
        HashSet<string>                   seenNames,
        RepoDisplayNames                  repoNames
    )
    {
        var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
        var lockKey   = GetLockKey(plugin);
        var update = plugin.IsDev ?
                         null :
                         catalog.UpdatesByPlugin.GetValueOrDefault(plugin);

        var summary  = prof?.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId);
        var isWanted = summary?.IsWanted ?? plugin.IsWantedByAnyProfile;
        var caps     = PluginCapabilities.ForInstalled(catalog, plugin, pm, prof, config);

        var policyBlocked = !plugin.CheckPolicy();
        var hasWarning = plugin.IsOutdated       ||
                         plugin.IsBanned         ||
                         plugin.IsOrphaned       ||
                         plugin.IsDecommissioned ||
                         policyBlocked           ||
                         plugin.State is PluginState.LoadError or PluginState.UnloadError or PluginState.DependencyResolutionFailed;

        var updateVersionText = update != null ?
                                    (update.UseTesting ?
                                         update.UpdateManifest.TestingAssemblyVersion :
                                         update.UpdateManifest.AssemblyVersion)?.ToString() :
                                    null;

        var uiBuilder = plugin.State == PluginState.Loaded ?
                            plugin.DalamudInterface?.LocalUiBuilder :
                            null;
        var repoKey = plugin.IsDev ?
                          PluginCatalog.DEV_PLUGIN_REPO_KEY :
                          plugin.Manifest.InstalledFromUrl;

        var recentUpdate = RecentUpdateOutcome.None;

        if (!plugin.IsDev && recentUpdateResults.TryGetValue(plugin.InternalName, out var recentSucceeded))
        {
            recentUpdate = recentSucceeded ?
                               RecentUpdateOutcome.Succeeded :
                               RecentUpdateOutcome.Failed;
        }

        return new PluginRow
        (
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
            true,
            plugin.IsLoaded,
            isWanted,
            plugin.IsDev,
            plugin.IsTesting,
            remote?.IsAvailableForTesting == true,
            ShouldRenderAsTestingExclusive(remote),
            !seenNames.Contains(plugin.InternalName),
            pinnedNames.Contains(plugin.InternalName),
            favoriteNames.Contains(plugin.InternalName),
            hiddenNames.Contains(plugin.InternalName),
            plugin.IsOutdated,
            false,
            plugin.IsBanned,
            plugin.IsOrphaned,
            plugin.IsDecommissioned,
            plugin.Manifest.ScheduledForDeletion,
            policyBlocked,
            plugin.State,
            hasWarning,
            PluginCapabilities.IsPluginToggleChecked(plugin.State),
            BuildWarningText(plugin, policyBlocked),
            caps.ToggleDisabledReason,
            caps.CanToggle,
            caps.CanInstall,
            caps.CanInstallTesting,
            caps.CanUpdate,
            caps.CanDelete,
            uiBuilder?.HasMainUi   ?? false,
            uiBuilder?.HasConfigUi ?? false,
            plugin is LocalDevPlugin devPlugin ?
                devPlugin.Nickname :
                null,
            recentUpdate,
            repoNames.Resolve(repoKey),
            null,
            plugin.Manifest.Dip17Channel ?? remote?.Dip17Channel,
            plugin.IsDev ?
                plugin.DllFile.DirectoryName :
                null,
            pm.HasTestingOptIn(plugin.Manifest),
            caps.CanStopAutoLoad,
            plugin.EffectiveWorkingPluginId,
            ResolveAutoUpdateOverride(config, plugin)
        );
    }

    private static AutoUpdatePreference.OptKind? ResolveAutoUpdateOverride(DalamudConfiguration config, LocalPlugin plugin)
    {
        if (plugin.IsDev)
            return null;

        var id = plugin.EffectiveWorkingPluginId;
        if (id == Guid.Empty)
            return null;

        foreach (var pref in config.PluginAutoUpdatePreferences)
        {
            if (pref.WorkingPluginId == id)
                return pref.Kind;
        }

        return null;
    }

    private static PluginRow BuildRemoteRow
    (
        PluginCatalog        catalog,
        PluginManager        pm,
        RemotePluginManifest manifest,
        HashSet<string>      favoriteNames,
        HashSet<string>      pinnedNames,
        HashSet<string>      hiddenNames,
        HashSet<string>      seenNames,
        RepoDisplayNames     repoNames
    )
    {
        var repoUrl   = manifest.SourceRepo.PluginMasterUrl;
        var pluginKey = PluginOperationKeys.GetRemotePluginKey(repoUrl, manifest.InternalName);
        var lockKey   = PluginOperationKeys.GetLockKeyForRegular(manifest.InternalName);

        var useTesting     = PluginCapabilities.GetDefaultUseTesting(manifest, pm);
        var canUseTesting  = pm.CanUseTesting(manifest);
        var isOutdated     = PluginCapabilities.IsAvailableManifestOutdated(manifest, useTesting);
        var isIncompatible = PluginCapabilities.IsAvailableManifestIncompatible(manifest);
        var version = useTesting ?
                          manifest.TestingAssemblyVersion :
                          manifest.AssemblyVersion;
        var caps               = PluginCapabilities.ForAvailable(catalog, manifest, pm);
        var conflictingRepoUrl = PluginCapabilities.FindConflictingInstalledRepoURL(catalog, manifest);
        var installedFromOtherRepoName = conflictingRepoUrl != null ?
                                             repoNames.Resolve(conflictingRepoUrl) :
                                             null;

        var warningText = (isIncompatible, isOutdated) switch
        {
            (true, _) => "与当前 Dalamud 版本不兼容。",
            (_, true) => "API 版本不匹配。",
            _         => null
        };

        return new PluginRow
        (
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
            null,
            false,
            false,
            false,
            false,
            useTesting,
            canUseTesting || manifest.IsAvailableForTesting,
            ShouldRenderAsTestingExclusive(manifest),
            !seenNames.Contains(manifest.InternalName),
            pinnedNames.Contains(manifest.InternalName),
            favoriteNames.Contains(manifest.InternalName),
            hiddenNames.Contains(manifest.InternalName),
            isOutdated,
            isIncompatible,
            false,
            false,
            false,
            false,
            false,
            null,
            isIncompatible || isOutdated,
            false,
            warningText,
            caps.ToggleDisabledReason,
            caps.CanToggle,
            caps.CanInstall,
            caps.CanInstallTesting,
            caps.CanUpdate,
            caps.CanDelete,
            false,
            false,
            null,
            RecentUpdateOutcome.None,
            repoNames.Resolve(repoUrl),
            installedFromOtherRepoName,
            manifest.Dip17Channel
        );
    }

    private static string GetLockKey(LocalPlugin plugin) =>
        plugin.IsDev ?
            PluginOperationKeys.GetLockKeyForDev(plugin.EffectiveWorkingPluginId) :
            PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);

    private static bool ShouldRenderAsTestingExclusive(RemotePluginManifest? manifest)
    {
        if (manifest == null)
            return false;

        return manifest.IsTestingExclusive ||
               (manifest.TestingDalamudApiLevel == PluginManager.DalamudApiLevel &&
                manifest.TestingDalamudApiLevel != manifest.DalamudApiLevel);
    }

    private static bool IsAvailableProxyFiltered
    (
        PluginManager         pm,
        RemotePluginManifest? remote,
        LocalPlugin?          local,
        bool                  showInstalled,
        bool                  showUnsupported,
        bool                  showTesting
    )
    {
        if (local != null)
        {
            if (!showInstalled)
                return true;

            if (!showUnsupported && PluginCatalog.IsInstalledPluginUnsupported(local))
                return true;

            if (!showTesting && local.IsTesting)
                return true;
        }

        if (local == null && remote != null)
        {
            if (!showUnsupported && PluginCapabilities.IsAvailableManifestUnsupported(remote, pm))
                return true;

            if (!showTesting && ShouldRenderAsTestingExclusive(remote))
                return true;
        }

        return false;
    }

    private static string? BuildWarningText(LocalPlugin plugin, bool policyBlocked)
    {
        if (plugin.IsBanned)
        {
            return string.IsNullOrEmpty(plugin.BanReason) ?
                       "插件被自动禁用了。" :
                       $"插件被自动禁用了：{plugin.BanReason}";
        }

        if (plugin.IsOutdated)
            return "API 版本不匹配。";

        if (plugin.IsOrphaned)
            return "插件脱离了所属仓库。";

        if (plugin.IsDecommissioned)
            return "插件已过时。";

        return plugin.State switch
        {
            PluginState.UnloadError                                                            => "插件卸载失败，请重启游戏后重试。",
            PluginState.LoadError or PluginState.DependencyResolutionFailed when policyBlocked => "插件因策略限制被禁用了。",
            PluginState.LoadError or PluginState.DependencyResolutionFailed                    => "插件加载失败。",
            _ => policyBlocked ?
                     "插件因策略限制被禁用了。" :
                     null
        };
    }

    private static InstalledPluginListFilter MapCategoryToInstalledFilter(PluginCategoryManager.CategoryKind category) => category switch
    {
        PluginCategoryManager.CategoryKind.UpdateablePlugins   => InstalledPluginListFilter.Updateable,
        PluginCategoryManager.CategoryKind.DevInstalled        => InstalledPluginListFilter.Dev,
        PluginCategoryManager.CategoryKind.EnabledPlugins      => InstalledPluginListFilter.Enabled,
        PluginCategoryManager.CategoryKind.DisabledPlugins     => InstalledPluginListFilter.Disabled,
        PluginCategoryManager.CategoryKind.IncompatiblePlugins => InstalledPluginListFilter.Incompatible,
        PluginCategoryManager.CategoryKind.FavoritePlugins     => InstalledPluginListFilter.Favorite,
        _                                                      => InstalledPluginListFilter.None
    };

    private static List<RemotePluginManifest> SortAvailableManifests
    (
        PluginCatalog   catalog,
        PluginSortKind  sortKind,
        HashSet<string> pinnedNames,
        HashSet<string> seenNames
    )
    {
        var list = new List<RemotePluginManifest>(catalog.Available);

        switch (sortKind)
        {
            case PluginSortKind.Alphabetical:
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

    private static List<LocalPlugin> SortInstalledPlugins
    (
        PluginCatalog   catalog,
        PluginSortKind  sortKind,
        HashSet<string> pinnedNames,
        HashSet<string> seenNames
    )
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
                list.Sort
                ((p1, p2) =>
                    {
                        var m1 = catalog.FindAvailableManifest(p1) ?? (IPluginManifest)p1.Manifest;
                        var m2 = catalog.FindAvailableManifest(p2) ?? (IPluginManifest)p2.Manifest;
                        return m2.LastUpdate.CompareTo(m1.LastUpdate);
                    }
                );
                break;
            case PluginSortKind.NewOrNot:
                list.Sort((p1, p2) => seenNames.Contains(p1.Manifest.InternalName).CompareTo(seenNames.Contains(p2.Manifest.InternalName)));
                break;
            case PluginSortKind.EnabledDisabled:
                list.Sort((p1, p2) => (p2.State == PluginState.Loaded).CompareTo(p1.State == PluginState.Loaded));
                break;
        }

        return [.. list.OrderByDescending(p => pinnedNames.Contains(p.Manifest.InternalName))];
    }

    private static Dictionary<PluginCategoryManager.CategoryKind, int> ComputeAvailableCategoryCounts
    (
        PluginCatalog   catalog,
        PluginManager   pm,
        HashSet<string> hiddenNames,
        bool            showUnsupported,
        bool            showTesting
    )
    {
        var consumed         = new HashSet<LocalPlugin>();
        var visibleNonHidden = new List<PluginManifest>();
        var hiddenCount      = 0;

        foreach (var manifest in catalog.Available)
        {
            var source    = manifest.SourceRepo.PluginMasterUrl;
            var installed = catalog.InstalledBySource.GetValueOrDefault(new PluginSourceKey(source, manifest.InternalName));

            if (installed == null                                                    ||
                !ReferenceEquals(catalog.FindAvailableManifest(installed), manifest) ||
                !consumed.Add(installed))
                installed = null;

            if (IsAvailableProxyFiltered(pm, manifest, installed, true, showUnsupported, showTesting))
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

            if (IsAvailableProxyFiltered(pm, null, plugin, true, showUnsupported, showTesting))
                continue;

            if (hiddenNames.Contains(plugin.InternalName))
                hiddenCount++;
            else
                visibleNonHidden.Add(pmManifest);
        }

        return new Dictionary<PluginCategoryManager.CategoryKind, int>
        {
            [PluginCategoryManager.CategoryKind.All]    = visibleNonHidden.Count,
            [PluginCategoryManager.CategoryKind.Hidden] = hiddenCount
        };
    }

    private List<(RemotePluginManifest? RemoteManifest, LocalPlugin? LocalPlugin)> GatherAvailableProxies
    (
        PluginCatalog      catalog,
        PluginManager      pm,
        in PluginListQuery query,
        HashSet<string>    hiddenNames,
        HashSet<string>    pinnedNames,
        HashSet<string>    seenNames
    )
    {
        var showHidden      = query.Category == PluginCategoryManager.CategoryKind.Hidden;
        var sortedAvailable = SortAvailableManifests(catalog, query.SortKind, pinnedNames, seenNames);
        var sortedInstalled = SortInstalledPlugins(catalog, query.SortKind, pinnedNames, seenNames);

        var filteredAvailable = sortedAvailable.Where(m => !searchEngine.HasActiveSearch || searchEngine.IsMatch(m));
        var consumed          = new HashSet<LocalPlugin>();
        var proxies           = new List<(RemotePluginManifest? RemoteManifest, LocalPlugin? LocalPlugin)>();

        foreach (var manifest in categoryManager.GetCategoryContent(filteredAvailable, query.Group, query.Category).Cast<RemotePluginManifest>())
        {
            var source    = manifest.SourceRepo.PluginMasterUrl;
            var installed = catalog.InstalledBySource.GetValueOrDefault(new PluginSourceKey(source, manifest.InternalName));

            if (installed == null                                                    ||
                !ReferenceEquals(catalog.FindAvailableManifest(installed), manifest) ||
                !consumed.Add(installed))
                installed = null;

            if (hiddenNames.Contains(manifest.InternalName) == showHidden &&
                !IsAvailableProxyFiltered(pm, manifest, installed, query.ShowInstalled, query.ShowUnsupported, query.ShowTesting))
                proxies.Add((manifest, installed));
        }

        var unmatchedByManifest = new Dictionary<PluginManifest, LocalPlugin>(ReferenceEqualityComparer.Instance);

        foreach (var plugin in sortedInstalled)
        {
            if (consumed.Contains(plugin))
                continue;

            if (searchEngine.HasActiveSearch && !searchEngine.IsMatch(plugin.Manifest))
                continue;

            if (plugin.Manifest is PluginManifest pmManifest)
                unmatchedByManifest.TryAdd(pmManifest, plugin);
        }

        foreach (var manifest in categoryManager.GetCategoryContent(unmatchedByManifest.Keys, query.Group, query.Category))
        {
            var plugin = unmatchedByManifest[(PluginManifest)manifest];

            if (hiddenNames.Contains(plugin.InternalName) == showHidden &&
                !IsAvailableProxyFiltered(pm, null, plugin, query.ShowInstalled, query.ShowUnsupported, query.ShowTesting))
                proxies.Add((null, plugin));
        }

        return searchEngine.SortMatched
        (
            proxies,
            proxy => (IPluginManifest?)proxy.RemoteManifest ?? proxy.LocalPlugin!.Manifest
        );
    }

    private List<(LocalPlugin Plugin, RemotePluginManifest? Remote)> GatherInstalledEntries
    (
        PluginCatalog             catalog,
        PluginManager             pm,
        ProfileManager?           prof,
        InstalledPluginListFilter filter,
        in PluginListQuery        query,
        HashSet<string>           favoriteNames,
        HashSet<string>           pinnedNames,
        HashSet<string>           seenNames
    )
    {
        var sortedInstalled = SortInstalledPlugins(catalog, query.SortKind, pinnedNames, seenNames);
        var entries         = new List<(LocalPlugin Plugin, RemotePluginManifest? Remote)>();

        foreach (var plugin in sortedInstalled)
        {
            if (filter is not (InstalledPluginListFilter.Dev
                    or InstalledPluginListFilter.Enabled
                    or InstalledPluginListFilter.Disabled
                    or InstalledPluginListFilter.Incompatible) &&
                !query.ShowUnsupported                         &&
                PluginCatalog.IsInstalledPluginUnsupported(plugin))
                continue;

            if (filter != InstalledPluginListFilter.Dev &&
                !query.ShowTesting                      &&
                (plugin.IsTesting || pm.HasTestingOptIn(plugin.Manifest)))
                continue;

            var isWanted = prof != null ?
                               prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted :
                               plugin.IsWantedByAnyProfile;

            var matches = filter switch
            {
                InstalledPluginListFilter.None         => true,
                InstalledPluginListFilter.Updateable   => catalog.UpdatesByPlugin.ContainsKey(plugin),
                InstalledPluginListFilter.Dev          => plugin.IsDev,
                InstalledPluginListFilter.Enabled      => isWanted,
                InstalledPluginListFilter.Disabled     => !isWanted,
                InstalledPluginListFilter.Incompatible => PluginCatalog.IsInstalledPluginUnsupported(plugin),
                InstalledPluginListFilter.Favorite     => favoriteNames.Contains(plugin.InternalName),
                _                                      => true
            };

            if (!matches)
                continue;

            var remote = catalog.FindAvailableManifest(plugin);
            entries.Add((plugin, remote));
        }

        return searchEngine.FilterAndSort(entries, entry => entry.Plugin.Manifest);
    }

    private PluginDetail? BuildDetail
    (
        PluginCatalog                     catalog,
        string                            pluginKey,
        PluginManager                     pm,
        ProfileManager?                   prof,
        DalamudConfiguration              config,
        IReadOnlyDictionary<string, bool> recentUpdateResults
    )
    {
        var favoriteNames = config.FavoritePluginInternalName.ToHashSet(StringComparer.Ordinal);
        var pinnedNames   = config.PinnedPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var hiddenNames   = config.HiddenPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var seenNames     = config.SeenPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var repoNames     = new RepoDisplayNames(config);

        if (catalog.InstalledByKey.TryGetValue(pluginKey, out var plugin))
        {
            var remote = catalog.FindAvailableManifest(plugin);
            var update = plugin.IsDev ?
                             null :
                             catalog.UpdatesByPlugin.GetValueOrDefault(plugin);
            var row = BuildInstalledRow
                (catalog, pm, prof, config, recentUpdateResults, plugin, remote, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames);

            var imageUrls = (remote?.ImageUrls is { Count: > 0 } ?
                                 remote.ImageUrls :
                                 plugin.Manifest.ImageUrls) ??
                            [];
            var commands = GetOrBuildCommands(plugin);

            var installedChangelog = plugin.IsTesting ?
                                         remote?.TestingChangelog ?? plugin.Manifest.Changelog :
                                         remote?.Changelog        ?? plugin.Manifest.Changelog;
            var availableUpdateChangelog = update != null ?
                                               update.UseTesting ?
                                                   update.UpdateManifest.TestingChangelog :
                                                   update.UpdateManifest.Changelog :
                                               null;

            var configFile = pm.PluginConfigs.GetConfigFile(plugin.InternalName);
            var configDir  = pm.PluginConfigs.GetConfigDirectory(plugin.InternalName);

            var testingOptIn = pm.HasTestingOptIn(plugin.Manifest);
            var shouldWarnDisableTesting = testingOptIn                           &&
                                           remote?.TestingAssemblyVersion != null &&
                                           remote.AssemblyVersion         != null &&
                                           remote.TestingAssemblyVersion  > remote.AssemblyVersion;

            var installedIds = catalog.Installed.Select(p => p.EffectiveWorkingPluginId).Where(id => id != Guid.Empty).ToHashSet();
            var folders = prof != null ?
                              BuildFolderMemberships(prof, plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, installedIds) :
                              [];
            var channelLabel = plugin.IsDev       ? "本地插件"
                               : plugin.IsTesting ? "测试版"
                                                    : "正式版";

            return new PluginDetail
            (
                row,
                plugin.Manifest.Description,
                imageUrls,
                commands,
                installedChangelog,
                availableUpdateChangelog,
                plugin.Manifest.RepoUrl ?? remote?.RepoUrl,
                plugin.DllFile.FullName,
                plugin.EffectiveWorkingPluginId.ToString(),
                ConsoleManagerPluginUtil.GetSanitizedNamespaceName(plugin.InternalName),
                configFile.Exists,
                configDir.Exists,
                testingOptIn,
                shouldWarnDisableTesting,
                plugin is LocalDevPlugin { StartOnBoot: true },
                plugin is LocalDevPlugin { AutomaticReload: true },
                plugin is LocalDevPlugin { NotifyForErrors: true },
                folders,
                plugin.IsLoaded && commands.Count > 0,
                row.RepoDisplayName,
                channelLabel,
                row.InstalledFromOtherRepoName,
                NormalizeTags(plugin.Manifest.Tags) ?? NormalizeTags(remote?.Tags)
            );
        }

        if (catalog.AvailableByKey.TryGetValue(pluginKey, out var available))
        {
            var row          = BuildRemoteRow(catalog, pm, available, favoriteNames, pinnedNames, hiddenNames, seenNames, repoNames);
            var testingOptIn = pm.HasTestingOptIn(available);
            var channelLabel = row.IsTesting ?
                                   "测试版" :
                                   "正式版";

            return new PluginDetail
            (
                row,
                available.Description,
                available.ImageUrls ?? [],
                [],
                available.Changelog,
                null,
                available.RepoUrl,
                null,
                null,
                null,
                false,
                false,
                testingOptIn,
                false,
                false,
                false,
                false,
                [],
                false,
                row.RepoDisplayName,
                channelLabel,
                row.InstalledFromOtherRepoName,
                NormalizeTags(available.Tags)
            );
        }

        return null;
    }

    private static string[]? NormalizeTags(List<string>? rawTags)
    {
        if (rawTags is not { Count: > 0 })
            return null;

        var seen   = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>(rawTags.Count);

        foreach (var tag in rawTags)
        {
            if (string.IsNullOrWhiteSpace(tag))
                continue;

            var trimmed = tag.Trim();
            if (seen.Add(trimmed))
                result.Add(trimmed);
        }

        return result.Count > 0 ?
                   [.. result] :
                   null;
    }

    private IReadOnlyList<PluginCommand> GetOrBuildCommands(LocalPlugin plugin)
    {
        var id = plugin.EffectiveWorkingPluginId;

        if (!plugin.IsLoaded)
        {
            commandsCache.Remove(id);
            return [];
        }

        if (commandsCache.TryGetValue(id, out var cached)  &&
            ReferenceEquals(cached.PluginInstance, plugin) &&
            cached.Version  == plugin.EffectiveVersion     &&
            cached.IsLoaded == plugin.IsLoaded)
            return cached.Commands;

        var cmdManager = Service<CommandManager>.GetNullable();
        if (cmdManager == null)
            return [];

        var commands = cmdManager.Commands
                                 .Where
                                 (cInfo =>
                                      cInfo.Value is { ShowInHelp: true } &&
                                      cmdManager.GetHandlerAssemblyName(cInfo.Key, cInfo.Value) == plugin.Manifest.InternalName
                                 )
                                 .OrderBy(cInfo => cInfo.Value.DisplayOrder)
                                 .ThenBy(cInfo => cInfo.Key, StringComparer.Ordinal)
                                 .Select(cInfo => new PluginCommand(cInfo.Key, cInfo.Value.HelpMessage))
                                 .ToArray();

        commandsCache[id] = new CachedCommandsEntry(plugin, plugin.EffectiveVersion, plugin.IsLoaded, commands);
        return commands;
    }

    private sealed record CachedCommandsEntry
    (
        LocalPlugin                  PluginInstance,
        Version                      Version,
        bool                         IsLoaded,
        IReadOnlyList<PluginCommand> Commands
    );
}
