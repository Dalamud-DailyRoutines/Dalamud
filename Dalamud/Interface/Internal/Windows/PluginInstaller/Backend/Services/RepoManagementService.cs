using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;
using Dalamud.Utility.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 插件仓库管理服务（概览投影、增删改与来源迁移、启停、预置补回、刷新与置顶/置底）。
/// </summary>
internal sealed class RepoManagementService : IDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<RepoManagementService>();

    private readonly InstallerRuntimeContext runtime;

    /// <summary>
    /// Initializes a new instance of the <see cref="RepoManagementService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    public RepoManagementService(InstallerRuntimeContext runtime)
    {
        this.runtime              =  runtime ?? throw new ArgumentNullException(nameof(runtime));
        this.runtime.StateChanged += this.OnRuntimeStateChanged;
    }

    /// <summary>
    /// 当仓库配置、刷新状态或目录计数变化导致仓库管理概览需要刷新时触发。
    /// </summary>
    public event Action? OverviewChanged;

    /// <summary>
    /// Gets a value indicating whether 仓库至少完成过一次加载。
    /// </summary>
    public bool HasLoadedRepos => this.runtime.HasLoadedRepos;

    /// <summary>
    /// Gets a value indicating whether 所有已启用仓库当前均处于空闲状态。
    /// </summary>
    public bool ReposReady => this.runtime.ReposReady;

    /// <inheritdoc/>
    public void Dispose() =>
        this.runtime.StateChanged -= this.OnRuntimeStateChanged;

    /// <summary>
    /// 获取仓库管理视图概览数据。
    /// </summary>
    /// <returns>仓库管理概览 DTO。</returns>
    public RepoManagementOverview GetOverview()
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return new RepoManagementOverview([], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

        var prof = this.runtime.GetProfileManager();

        return this.runtime.WithCatalog
        (
            pm,
            currentCatalog => BuildOverview(currentCatalog, pm, prof, this.runtime.Configuration)
        );
    }

    /// <summary>
    /// 刷新所有插件仓库。
    /// </summary>
    /// <param name="force">是否强制重新下载。</param>
    public void RefreshAllRepos(bool force = true)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return;

        _ = pm.ReloadAllReposAsync(force);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog);
    }

    /// <summary>
    /// 刷新单个插件仓库。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    public void RefreshSingleRepo(string url)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null || string.IsNullOrWhiteSpace(url))
            return;

        var repo = pm.Repos.FirstOrDefault(r => string.Equals(r.PluginMasterUrl, url, StringComparison.OrdinalIgnoreCase));
        if (repo == null)
            return;

        _ = pm.ReloadRepoAsync(repo);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog);
    }

    /// <summary>
    /// 重试所有当前处于失败状态的已启用插件仓库。
    /// </summary>
    public void RetryAllFailedRepos()
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return;

        var failedRepos = pm.Repos.Where(r => r.State == PluginRepositoryState.Fail).ToArray();

        if (failedRepos.Length == 0)
        {
            InstallerRuntimeContext.NotifyUser("当前没有刷新失败的插件仓库。", "插件仓库", NotificationType.Info);
            return;
        }

        foreach (var repo in failedRepos)
            _ = pm.ReloadRepoAsync(repo);

        InstallerRuntimeContext.NotifyUser($"重新请求刷新了{failedRepos.Length}个失败仓库。", "插件仓库", NotificationType.Info);
        this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog);
    }

    /// <summary>
    /// 添加新的插件仓库并同步。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult AddRepo(string url)
    {
        if (!TryValidateRepoURL(url, out var normalizedURL, out var error))
            return CommandResult.Fail(error);

        var added = this.runtime.MutateConfiguration
        (
            config =>
            {
                var exists = config.RepoList.Any
                    (r => string.Equals(r.Url?.Trim(), normalizedURL, StringComparison.OrdinalIgnoreCase));
                if (exists)
                    return false;

                config.RepoList.Add
                (
                    new PluginRepoSettings
                    {
                        Url       = normalizedURL,
                        IsEnabled = true
                    }
                );
                return true;
            },
            InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog,
            markCatalogDirty: true
        );

        if (!added)
            return CommandResult.Fail("该仓库地址已存在。");

        this.SyncReposAndNotify();
        return CommandResult.Ok();
    }

    /// <summary>
    /// 修改指定插件仓库的名称与地址，并同步置顶/置底引用。
    /// </summary>
    /// <param name="oldURL">原仓库地址。</param>
    /// <param name="newURL">新仓库地址。</param>
    /// <param name="name">仓库名称；留空则清除名称，界面改为显示仓库地址。</param>
    /// <param name="migrateInstalledPlugins">是否将原仓库下已安装的非开发版插件更新来源迁移到新地址。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult UpdateRepo(string oldURL, string newURL, string? name, bool migrateInstalledPlugins = false)
    {
        if (!TryValidateRepoURL(newURL, out var normalizedNewURL, out var error))
            return CommandResult.Fail(error);

        var trimmedOld = oldURL?.Trim() ?? string.Empty;
        if (trimmedOld.Length == 0)
            return CommandResult.Fail("原仓库地址不能为空。");

        var newName = string.IsNullOrWhiteSpace(name) ?
                          null :
                          name.Trim();

        var validationError = this.runtime.WithLock
        (() =>
            {
                var config = this.runtime.Configuration;
                var target = config.RepoList.FirstOrDefault
                    (r => string.Equals(r.Url?.Trim(), trimmedOld, StringComparison.OrdinalIgnoreCase));
                if (target == null)
                    return "未找到要修改的仓库。";

                var urlChanged = !string.Equals(trimmedOld, normalizedNewURL, StringComparison.OrdinalIgnoreCase);

                if (urlChanged)
                {
                    if (config.RepoList.Any
                        (r => !ReferenceEquals(r, target) &&
                              string.Equals(r.Url?.Trim(), normalizedNewURL, StringComparison.OrdinalIgnoreCase)
                        ))
                        return "目标仓库地址已存在。";

                    if (this.runtime.HasActiveOperations)
                        return "当前有插件操作正在进行，请等待完成后再修改仓库地址。";
                }

                return null;
            }
        );

        if (validationError != null)
            return CommandResult.Fail(validationError);

        var          urlChangedOutside = !string.Equals(trimmedOld, normalizedNewURL, StringComparison.OrdinalIgnoreCase);
        var          migrated          = 0;
        List<string> failedNames       = [];

        if (urlChangedOutside && migrateInstalledPlugins)
        {
            var pm = this.runtime.GetPluginManager();

            if (pm != null)
            {
                var matchingPlugins = pm.InstalledPlugins
                                        .Where
                                        (p => !p.IsDev &&
                                              string.Equals(p.Manifest.InstalledFromUrl?.Trim(), trimmedOld, StringComparison.OrdinalIgnoreCase)
                                        )
                                        .ToList();

                foreach (var plugin in matchingPlugins)
                {
                    try
                    {
                        plugin.UpdateInstalledFromUrl(normalizedNewURL);
                        migrated++;
                    }
                    catch (Exception ex)
                    {
                        Log.Warning(ex, "迁移插件 {InternalName} 更新来源失败", plugin.Manifest.InternalName);
                        failedNames.Add(plugin.Manifest.Name);
                    }
                }

                if (failedNames.Count > 0 && migrated == 0)
                {
                    var failMsg = $"以下插件来源保存失败，未修改仓库地址：{string.Join("、", failedNames)}。";
                    InstallerRuntimeContext.NotifyUser(failMsg, "仓库地址未修改", NotificationType.Error);
                    return CommandResult.Fail(failMsg);
                }
            }
        }

        var urlEdited   = false;
        var keptOldRepo = false;

        this.runtime.WithLock
        (() =>
            {
                var config = this.runtime.Configuration;
                var target = config.RepoList.FirstOrDefault
                    (r => string.Equals(r.Url?.Trim(), trimmedOld, StringComparison.OrdinalIgnoreCase));
                if (target == null)
                    return;

                urlEdited = !string.Equals(target.Url, normalizedNewURL, StringComparison.Ordinal);

                if (failedNames.Count > 0)
                {
                    keptOldRepo = true;
                    config.RepoList.Add
                    (
                        new PluginRepoSettings
                        {
                            Url       = normalizedNewURL,
                            Name      = newName,
                            IsEnabled = target.IsEnabled
                        }
                    );
                }
                else
                {
                    target.Url  = normalizedNewURL;
                    target.Name = newName;
                    ReplaceRepoURLInList(config.PinnedRepoUrls,       trimmedOld, normalizedNewURL);
                    ReplaceRepoURLInList(config.BottomPinnedRepoUrls, trimmedOld, normalizedNewURL);
                }
            }
        );

        if (keptOldRepo)
        {
            InstallerRuntimeContext.NotifyUser
            (
                $"迁移了{migrated}个插件并保留了原仓库配置；以下插件来源保存失败：{string.Join("、", failedNames)}。",
                "仓库地址部分迁移",
                NotificationType.Warning
            );
        }
        else if (migrated > 0)
        {
            InstallerRuntimeContext.NotifyUser($"将{migrated}个已安装插件的更新来源迁移到了新地址。", "仓库地址已修改", NotificationType.Info);
        }

        this.runtime.Configuration.QueueSave();

        if (urlEdited)
        {
            this.runtime.MarkCatalogDirty(InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog);
            this.SyncReposAndNotify();
        }
        else
        {
            this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog);
        }

        return CommandResult.Ok();
    }

    /// <summary>
    /// 移除指定插件仓库并清理置顶/置底引用。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult RemoveRepo(string url)
    {
        var trimmed = url?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            return CommandResult.Fail("仓库地址不能为空。");

        var removed = this.runtime.MutateConfiguration
        (
            config =>
            {
                var count = config.RepoList.RemoveAll
                    (r => string.Equals(r.Url?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase));
                if (count == 0)
                    return false;

                RemoveRepoURLFromList(config.PinnedRepoUrls,       trimmed);
                RemoveRepoURLFromList(config.BottomPinnedRepoUrls, trimmed);
                return true;
            },
            InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog,
            markCatalogDirty: true
        );

        if (!removed)
            return CommandResult.Fail("未找到要移除的仓库。");

        this.SyncReposAndNotify();
        return CommandResult.Ok();
    }

    /// <summary>
    /// 启用或禁用指定插件仓库。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult SetRepoEnabled(string url, bool enabled)
    {
        var trimmed = url?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            return CommandResult.Fail("仓库地址不能为空。");

        var found = false;
        var changed = this.runtime.MutateConfiguration
        (
            config =>
            {
                var target = config.RepoList.FirstOrDefault
                    (r => string.Equals(r.Url?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase));
                if (target == null)
                    return false;

                found = true;
                if (target.IsEnabled == enabled)
                    return false;

                target.IsEnabled = enabled;
                return true;
            },
            InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog,
            markCatalogDirty: true
        );

        if (!found)
            return CommandResult.Fail("未找到指定仓库。");

        if (changed)
            this.SyncReposAndNotify();

        return CommandResult.Ok();
    }

    /// <summary>
    /// 补回缺失的预置插件仓库并触发增量同步。
    /// </summary>
    /// <returns>实际新增的预置仓库数量。</returns>
    public int RestoreMissingPresetRepos()
    {
        var added = 0;

        this.runtime.MutateConfiguration
        (
            config =>
            {
                var existing = config.RepoList
                                     .Select(r => r.Url?.Trim() ?? string.Empty)
                                     .Where(u => u.Length > 0)
                                     .ToHashSet(StringComparer.OrdinalIgnoreCase);

                foreach (var presetUrl in PluginRepository.PresetRepos)
                {
                    if (existing.Add(presetUrl))
                    {
                        config.RepoList.Add
                        (
                            new PluginRepoSettings
                            {
                                Url       = presetUrl,
                                IsEnabled = true
                            }
                        );
                        added++;
                    }
                }

                return added > 0;
            },
            InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog,
            markCatalogDirty: true
        );

        if (added > 0)
        {
            this.SyncReposAndNotify();
            InstallerRuntimeContext.NotifyUser($"补回了{added}个预置插件仓库。", "插件仓库", NotificationType.Success);
        }
        else
        {
            InstallerRuntimeContext.NotifyUser("所有预置插件仓库均已存在。", "插件仓库", NotificationType.Info);
        }

        return added;
    }

    /// <summary>
    /// 设置仓库置顶/置底模式（置顶与置底互斥）。
    /// </summary>
    /// <param name="repoURL">仓库地址。</param>
    /// <param name="mode">置顶模式。</param>
    public void SetRepoPin(string repoURL, RepoPinMode mode)
    {
        if (string.IsNullOrEmpty(repoURL))
            return;

        this.runtime.MutateConfiguration
        (
            config =>
            {
                switch (mode)
                {
                    case RepoPinMode.None:
                        var removedTop    = config.PinnedRepoUrls.Remove(repoURL);
                        var removedBottom = config.BottomPinnedRepoUrls.Remove(repoURL);
                        return removedTop || removedBottom;
                    case RepoPinMode.Top:
                        var addedTop = false;

                        if (!config.PinnedRepoUrls.Contains(repoURL))
                        {
                            config.PinnedRepoUrls.Add(repoURL);
                            addedTop = true;
                        }

                        var clearedBottom = config.BottomPinnedRepoUrls.Remove(repoURL);
                        return addedTop || clearedBottom;
                    case RepoPinMode.Bottom:
                        var addedBottom = false;

                        if (!config.BottomPinnedRepoUrls.Contains(repoURL))
                        {
                            config.BottomPinnedRepoUrls.Add(repoURL);
                            addedBottom = true;
                        }

                        var clearedTop = config.PinnedRepoUrls.Remove(repoURL);
                        return addedBottom || clearedTop;
                    default:
                        throw new ArgumentOutOfRangeException(nameof(mode), mode, null);
                }
            },
            InstallerStateChangeKind.Repos | InstallerStateChangeKind.Preferences,
            invalidateListOnly: true
        );
    }

    private static RepoManagementOverview BuildOverview
    (
        PluginCatalog        catalog,
        PluginManager        pm,
        ProfileManager?      prof,
        DalamudConfiguration config
    )
    {
        var topPins    = config.PinnedRepoUrls.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var bottomPins = config.BottomPinnedRepoUrls.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var presetSet  = PluginRepository.PresetRepos.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var repoByURL = new Dictionary<string, PluginRepository>(StringComparer.OrdinalIgnoreCase);
        foreach (var repo in pm.Repos)
            repoByURL.TryAdd(repo.PluginMasterUrl, repo);

        var availableCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var manifest in catalog.Available)
        {
            if (PluginCapabilities.IsAvailableManifestUnsupported(manifest, pm))
                continue;

            var repoURL = manifest.SourceRepo.PluginMasterUrl;
            if (string.IsNullOrWhiteSpace(repoURL))
                continue;

            availableCountByRepo[repoURL] = availableCountByRepo.GetValueOrDefault(repoURL) + 1;
        }

        var installedCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var enabledCountByRepo   = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var updatableCountByRepo = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var plugin in catalog.Installed)
        {
            if (plugin.IsDev)
                continue;

            var repoURL = plugin.Manifest.InstalledFromUrl;
            if (string.IsNullOrWhiteSpace(repoURL))
                continue;

            installedCountByRepo[repoURL] = installedCountByRepo.GetValueOrDefault(repoURL) + 1;

            var isWanted = prof != null ?
                               prof.GetPluginProfileSummary(plugin.EffectiveWorkingPluginId).IsWanted :
                               plugin.IsWantedByAnyProfile;
            if (isWanted)
                enabledCountByRepo[repoURL] = enabledCountByRepo.GetValueOrDefault(repoURL) + 1;

            if (catalog.UpdatesByPlugin.ContainsKey(plugin))
                updatableCountByRepo[repoURL] = updatableCountByRepo.GetValueOrDefault(repoURL) + 1;
        }

        var repoNames      = new RepoDisplayNames(config);
        var configuredURLs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items          = new List<RepoManagementItem>(config.RepoList.Count);

        var enabledRepos    = 0;
        var disabledRepos   = 0;
        var failedRepos     = 0;
        var refreshingRepos = 0;
        var totalAvailable  = 0;
        var totalInstalled  = 0;
        var totalEnabled    = 0;
        var totalUpdatable  = 0;

        foreach (var repoConfig in config.RepoList)
        {
            var url = repoConfig.Url?.Trim() ?? string.Empty;
            if (url.Length == 0)
                continue;

            configuredURLs.Add(url);
            repoByURL.TryGetValue(url, out var runtimeRepo);

            var state = repoConfig.IsEnabled && runtimeRepo != null ?
                            runtimeRepo.State :
                            PluginRepositoryState.Unknown;
            var lastError   = runtimeRepo?.LastError;
            var lastSuccess = runtimeRepo?.LastSuccessfulRefresh;
            var availableCount = repoConfig.IsEnabled ?
                                     availableCountByRepo.GetValueOrDefault(url) :
                                     0;
            var installedCount = installedCountByRepo.GetValueOrDefault(url);
            var enabledCount   = enabledCountByRepo.GetValueOrDefault(url);
            var updatableCount = updatableCountByRepo.GetValueOrDefault(url);

            if (repoConfig.IsEnabled)
            {
                enabledRepos++;

                switch (state)
                {
                    case PluginRepositoryState.Fail:
                        failedRepos++;
                        break;
                    case PluginRepositoryState.InProgress:
                        refreshingRepos++;
                        break;
                }
            }
            else
            {
                disabledRepos++;
            }

            totalAvailable += availableCount;
            totalInstalled += installedCount;
            totalEnabled   += enabledCount;
            totalUpdatable += updatableCount;

            items.Add
            (
                new RepoManagementItem
                (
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
                    presetSet.Contains(url)
                )
            );
        }

        var missingPresetCount = 0;

        foreach (var presetUrl in PluginRepository.PresetRepos)
        {
            if (!configuredURLs.Contains(presetUrl))
                missingPresetCount++;
        }

        return new RepoManagementOverview
        (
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
            missingPresetCount
        );
    }

    private static bool TryValidateRepoURL(string? rawURL, out string normalizedURL, out string errorMessage)
    {
        normalizedURL = rawURL?.Trim() ?? string.Empty;

        if (normalizedURL.Length == 0)
        {
            errorMessage = "仓库地址不能为空。";
            return false;
        }

        if (!Uri.TryCreate(normalizedURL, UriKind.Absolute, out var uri) ||
            (!string.Equals(uri.Scheme, Uri.UriSchemeHttp,  StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            errorMessage = "仓库地址必须是有效的 HTTP 或 HTTPS 链接。";
            return false;
        }

        errorMessage = string.Empty;
        return true;
    }

    private static void ReplaceRepoURLInList(List<string> list, string oldURL, string newURL)
    {
        var updated = false;

        for (var i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i], oldURL, StringComparison.OrdinalIgnoreCase))
            {
                list[i] = newURL;
                updated = true;
            }
        }

        if (!updated)
            return;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        list.RemoveAll(item => !seen.Add(item));
    }

    private static void RemoveRepoURLFromList(List<string> list, string url) =>
        list.RemoveAll(item => string.Equals(item, url, StringComparison.OrdinalIgnoreCase));

    private void SyncReposAndNotify()
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return;

        var syncTask = pm.SyncReposFromConfigAsync();
        _ = this.ObserveSyncReposTaskAsync(syncTask);
    }

    private async Task ObserveSyncReposTaskAsync(Task syncTask)
    {
        try
        {
            await syncTask.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "同步插件仓库配置失败");
            InstallerRuntimeContext.NotifyUser("同步插件仓库失败，请查看日志。", "插件仓库", NotificationType.Error);
        }
        finally
        {
            this.runtime.MarkCatalogDirty(InstallerStateChangeKind.Repos | InstallerStateChangeKind.Catalog);
        }
    }

    private void OnRuntimeStateChanged(InstallerStateChangeKind changeKind)
    {
        if ((changeKind & (InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos)) != 0)
            this.OverviewChanged?.InvokeSafely();
    }
}
