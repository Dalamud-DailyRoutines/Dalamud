using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Exceptions;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Support;
using Dalamud.Utility;
using Dalamud.Utility.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
///     插件安装器后端门面服务（无 ImGui/UI 渲染依赖）。
/// </summary>
internal sealed class PluginInstallerBackend : IDisposable
{
    /// <summary>
    ///     开发版插件在仓库分组中的固定键名。
    /// </summary>
    public const string DEV_PLUGIN_REPO_KEY = "开发版插件";

    private static readonly ModuleLog Log = ModuleLog.Create<PluginInstallerBackend>();

    private readonly DalamudConfiguration     configuration;
    private readonly PluginCatalogQuery       catalogQuery        = new();
    private readonly Lock                     stateLock           = new();
    private readonly Dictionary<string, bool> recentUpdateResults = new(StringComparer.Ordinal);

    private PluginCatalog catalog      = PluginCatalog.Empty;
    private bool          catalogDirty = true;

    private PluginManager?           pluginManager;
    private ProfileManager?          profileManager;
    private DalamudChangelogManager? changelogManager;
    private bool                     disposed;
    private bool                     dalamudUpdateCheckStarted;
    private bool                     changelogLoadingStarted;
    private int                      checkingUpdatesAll;
    private string?                  staleDalamudNewVersion;

    /// <summary>
    ///     Initializes a new instance of the <see cref="PluginInstallerBackend" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public PluginInstallerBackend(DalamudConfiguration configuration)
    {
        this.configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        AttachServicesAsync();
    }

    /// <summary>
    ///     当目录、筛选计数、仓库状态或操作结果变化时触发。
    /// </summary>
    public event Action? StateChanged;

    /// <summary>
    ///     当插件操作队列或进度发生变化时触发（不触发目录/列表/详情重建）。
    /// </summary>
    public event Action? OperationsChanged;

    /// <summary>
    ///     Gets a value indicating whether the plugin manager service is ready and installed plugins are loaded.
    /// </summary>
    public bool IsReady => GetPluginManager() is { PluginsReady: true };

    /// <summary>
    ///     Gets a value indicating whether repositories have completed at least one load cycle.
    /// </summary>
    public bool HasLoadedRepos => GetPluginManager() is { HasLoadedRepos: true };

    /// <summary>
    ///     Gets a value indicating whether all enabled repositories are currently idle.
    /// </summary>
    public bool ReposReady => GetPluginManager() is { ReposReady: true };

    /// <summary>
    ///     Gets a value indicating whether safe mode is active.
    /// </summary>
    public bool SafeMode => GetPluginManager() is { SafeMode: true };

    /// <summary>
    ///     Gets a value indicating whether the profile manager is busy applying profiles.
    /// </summary>
    public bool ProfilesBusy => GetProfileManager() is { IsBusy: true };

    /// <summary>
    ///     Gets a value indicating whether any tracked plugin operation is currently active.
    /// </summary>
    public bool HasActiveOperations => OperationTracker is { HasActiveOperations: true };

    /// <summary>
    ///     Gets the plugin operation tracker if <see cref="PluginManager" /> is available.
    /// </summary>
    public PluginOperationTracker? OperationTracker => GetPluginManager()?.OperationTracker;

    /// <summary>
    ///     Gets a value indicating whether an all-plugin update check refresh is currently in progress.
    /// </summary>
    public bool IsCheckingUpdatesAll => Volatile.Read(ref checkingUpdatesAll) != 0;

    /// <summary>
    ///     Gets the newer Dalamud version discovered on the active track, if any.
    /// </summary>
    public string? StaleDalamudNewVersion => Volatile.Read(ref staleDalamudNewVersion);

    /// <inheritdoc />
    public void Dispose()
    {
        PluginManager?  pm;
        ProfileManager? prof;

        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            Volatile.Write(ref disposed, true);
            pm             = pluginManager;
            prof           = profileManager;
            pluginManager  = null;
            profileManager = null;
            catalogQuery.ClearRuntimeCaches();
        }

        if (pm != null)
        {
            pm.AvailablePluginsChanged            -= HandleAvailablePluginsChanged;
            pm.InstalledPluginsChanged            -= HandleInstalledPluginsChanged;
            pm.OnPluginRuntimeStateChanged        -= HandlePluginRuntimeStateChanged;
            pm.OperationTracker.OperationsChanged -= HandleOperationsChanged;
        }

        if (prof != null)
            prof.OnProfilesChanged -= HandleProfilesChanged;
    }

    /// <summary>
    ///     获取分组元数据列表（只读视图）。
    /// </summary>
    /// <returns>分组定义集合。</returns>
    public IReadOnlyList<PluginCategoryManager.GroupInfo> GetGroups()
    {
        var pm = GetPluginManager();

        using (stateLock.EnterScope())
        {
            if (pm != null)
                EnsureCatalogLocked(pm);

            return catalogQuery.GetGroups();
        }
    }

    /// <summary>
    ///     获取分类元数据列表（只读视图）。
    /// </summary>
    /// <returns>分类定义集合。</returns>
    public IReadOnlyList<PluginCategoryManager.CategoryInfo> GetCategories()
    {
        using (stateLock.EnterScope())
            return catalogQuery.GetCategories();
    }

    /// <summary>
    ///     获取指定分组的默认分类。
    /// </summary>
    /// <param name="groupKind">分组类型。</param>
    /// <returns>默认分类。</returns>
    public PluginCategoryManager.CategoryKind GetDefaultCategory(PluginCategoryManager.GroupKind groupKind)
    {
        using (stateLock.EnterScope())
            return catalogQuery.GetDefaultCategory(groupKind);
    }

    /// <summary>
    ///     判断指定的分组与分类组合是否有效。
    /// </summary>
    /// <param name="groupKind">分组类型。</param>
    /// <param name="categoryKind">分类类型。</param>
    /// <returns>组合有效时返回 <see langword="true" />。</returns>
    public bool IsSelectionValid(PluginCategoryManager.GroupKind groupKind, PluginCategoryManager.CategoryKind categoryKind)
    {
        var pm = GetPluginManager();

        using (stateLock.EnterScope())
        {
            if (pm != null)
                EnsureCatalogLocked(pm);

            return catalogQuery.IsSelectionValid(groupKind, categoryKind);
        }
    }

    /// <summary>
    ///     查询插件列表结果快照；无变更时直接返回缓存。
    /// </summary>
    /// <param name="query">列表查询条件。</param>
    /// <returns>插件列表查询结果。</returns>
    public PluginListResult QueryPlugins(in PluginListQuery query)
    {
        var pm = GetPluginManager();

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
                StaleDalamudNewVersion,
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

        var prof = GetProfileManager();

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return catalogQuery.Query
            (
                currentCatalog,
                in query,
                pm,
                prof,
                configuration,
                recentUpdateResults,
                StaleDalamudNewVersion
            );
        }
    }

    /// <summary>
    ///     按需获取并缓存指定插件的详细信息。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <returns>插件详情 DTO，未找到时返回 <see langword="null" />。</returns>
    public PluginDetailDto? GetPluginDetail(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = GetPluginManager();
        if (pm == null)
            return null;

        var prof = GetProfileManager();

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return catalogQuery.GetDetail
            (
                currentCatalog,
                pluginKey,
                pm,
                prof,
                configuration,
                recentUpdateResults
            );
        }
    }

    /// <summary>
    ///     构建指定插件的多行基础信息文本，用于列表或详情快捷复制（不修改详情单槽缓存）。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <returns>格式化后的插件信息文本，未找到时返回 <see langword="null" />。</returns>
    public string? BuildPluginInfoText(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = GetPluginManager();
        if (pm == null)
            return null;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);

            if (currentCatalog.InstalledByKey.TryGetValue(pluginKey, out var plugin))
            {
                var update = plugin.IsDev ?
                                 null :
                                 currentCatalog.UpdatesByPlugin.GetValueOrDefault(plugin);
                var channelLabel = plugin.IsDev       ? "本地插件"
                                   : plugin.IsTesting ? "测试版"
                                                        : "正式版";
                var sourceDisplay = plugin.IsDev ?
                                        "本地插件" :
                                        new RepoDisplayNames(configuration).Resolve(plugin.Manifest.InstalledFromUrl);
                var sourceUrlOrPath = plugin.IsDev ?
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
                    sourceUrlOrPath,
                    plugin.Manifest.DalamudApiLevel
                );
            }

            if (currentCatalog.AvailableByKey.TryGetValue(pluginKey, out var manifest))
            {
                var repoUrl    = manifest.SourceRepo.PluginMasterUrl;
                var useTesting = PluginCapabilities.GetDefaultUseTesting(manifest, pm);
                var version = useTesting ?
                                  manifest.TestingAssemblyVersion :
                                  manifest.AssemblyVersion;
                var versionText = version?.ToString() ?? string.Empty;
                var channelLabel = useTesting ?
                                       "测试版" :
                                       "正式版";
                var apiLevel = (useTesting ?
                                    manifest.TestingDalamudApiLevel :
                                    null) ??
                               manifest.DalamudApiLevel;

                return PluginInstallerFormatting.FormatPluginCopyInfo
                (
                    manifest.Name,
                    manifest.InternalName,
                    versionText,
                    null,
                    channelLabel,
                    new RepoDisplayNames(configuration).Resolve(repoUrl),
                    repoUrl,
                    apiLevel
                );
            }
        }

        return null;
    }

    /// <summary>
    ///     查询指定插件的纯业务操作资格（不包含瞬时操作忙碌状态）。
    /// </summary>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <returns>插件操作资格；未找到或管理器未就绪时返回全不可用资格。</returns>
    public PluginCapabilities GetPluginCapabilities(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return default;

        var pm = GetPluginManager();
        if (pm == null)
            return default;

        var prof = GetProfileManager();

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            if (currentCatalog.InstalledByKey.TryGetValue(pluginKey, out var installed))
                return PluginCapabilities.ForInstalled(currentCatalog, installed, pm, prof, configuration);

            if (currentCatalog.AvailableByKey.TryGetValue(pluginKey, out var available))
                return PluginCapabilities.ForAvailable(currentCatalog, available, pm);
        }

        return default;
    }

    /// <summary>
    ///     在目录变更后将已安装成功的远程选中键迁移为对应的已安装插件键，避免详情跳动或选中丢失。
    /// </summary>
    /// <param name="currentSelectedKey">当前选中的插件键。</param>
    /// <returns>迁移后的插件键。</returns>
    public string? ResolvePluginKeyAfterCatalogChange(string? currentSelectedKey)
    {
        if (string.IsNullOrEmpty(currentSelectedKey) ||
            !currentSelectedKey.StartsWith("remote:", StringComparison.Ordinal))
            return currentSelectedKey;

        var pm = GetPluginManager();
        if (pm == null)
            return currentSelectedKey;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return currentCatalog.ResolvePluginKeyAfterCatalogChange(currentSelectedKey);
        }
    }

    /// <summary>
    ///     获取当前所有进行中及最近完成的操作快照。
    /// </summary>
    /// <returns>操作快照列表。</returns>
    public IReadOnlyList<PluginOperationSnapshot> GetOperations()
    {
        var tracker = OperationTracker;
        return tracker == null ?
                   [] :
                   tracker.GetSnapshots();
    }

    /// <summary>
    ///     获取指定锁键当前正在进行的操作快照。
    /// </summary>
    /// <param name="lockKey">操作互斥锁键。</param>
    /// <returns>活动快照，若无活动操作则返回 <see langword="null" />。</returns>
    public PluginOperationSnapshot? GetOperationForPlugin(string lockKey)
    {
        var tracker = OperationTracker;
        if (tracker == null || string.IsNullOrEmpty(lockKey))
            return null;

        return tracker.TryGetActiveSnapshot(lockKey, out var snapshot) ?
                   snapshot :
                   null;
    }

    /// <summary>
    ///     查询更新日志条目。
    /// </summary>
    /// <param name="includeDalamud">是否包含 Dalamud 日志。</param>
    /// <param name="includePlugins">是否包含插件日志。</param>
    /// <param name="searchText">按标题模糊过滤的关键词。</param>
    /// <returns>按时间倒序排列的更新日志列表。</returns>
    public IReadOnlyList<ChangelogEntryDto> QueryChangelogs(bool includeDalamud, bool includePlugins, string searchText)
    {
        if (!includeDalamud && !includePlugins)
            return [];

        var entries        = new List<ChangelogEntryDto>();
        var seenPluginKeys = new HashSet<string>(StringComparer.Ordinal);
        var hasSearch      = !string.IsNullOrWhiteSpace(searchText);
        var matcher = new FuzzyMatcher
        (
            hasSearch ?
                searchText.ToLowerInvariant() :
                string.Empty,
            MatchMode.FuzzyParts
        );

        IReadOnlyList<IChangelogEntry>? managedEntries;
        PluginCatalog                   catalogSnapshot;
        DalamudChangelogManager?        changelogMgrToLoad = null;

        var pm = GetPluginManager();

        using (stateLock.EnterScope())
        {
            catalogSnapshot = pm != null ?
                                  EnsureCatalogLocked(pm) :
                                  catalog;

            managedEntries = changelogManager?.Changelogs;

            if (managedEntries == null && changelogManager != null && !changelogLoadingStarted)
            {
                changelogLoadingStarted = true;
                changelogMgrToLoad      = changelogManager;
            }
        }

        if (changelogMgrToLoad != null)
        {
            _ = Task.Run
            (async () =>
                {
                    try
                    {
                        await changelogMgrToLoad.ReloadChangelogAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        Log.Error(ex, "加载更新日志失败");
                    }
                    finally
                    {
                        RaiseStateChanged();
                    }
                }
            );
        }

        if (managedEntries != null)
        {
            foreach (var entry in managedEntries)
            {
                switch (entry)
                {
                    case DalamudChangelogEntry when includeDalamud:
                        entries.Add
                        (
                            new ChangelogEntryDto
                            (
                                true,
                                null,
                                entry.Title,
                                entry.Version,
                                entry.Author,
                                entry.Text,
                                NormalizeUtc(entry.Date)
                            )
                        );
                        break;
                    case PluginChangelogEntry pluginLog when includePlugins:
                        var plugin    = pluginLog.Plugin;
                        var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
                        seenPluginKeys.Add(pluginKey);
                        var remote = catalogSnapshot.FindAvailableManifest(plugin);
                        entries.Add
                        (
                            new ChangelogEntryDto
                            (
                                false,
                                pluginKey,
                                pluginLog.Title,
                                pluginLog.Version,
                                pluginLog.Author,
                                pluginLog.Text,
                                NormalizeUtc(pluginLog.Date),
                                plugin.InternalName,
                                remote?.IconUrl              ?? plugin.Manifest.IconUrl,
                                plugin.Manifest.Dip17Channel ?? remote?.Dip17Channel,
                                plugin.IsDev ?
                                    plugin.DllFile.DirectoryName :
                                    null
                            )
                        );
                        break;
                }
            }
        }

        if (includePlugins)
        {
            foreach (var plugin in catalogSnapshot.Installed)
            {
                var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
                if (seenPluginKeys.Contains(pluginKey))
                    continue;

                var remote = catalogSnapshot.FindAvailableManifest(plugin);
                var changelogText = plugin.IsTesting ?
                                        remote?.TestingChangelog  ?? plugin.Manifest.Changelog :
                                        plugin.Manifest.Changelog ?? remote?.Changelog;

                if (changelogText.IsNullOrWhitespace())
                    continue;

                entries.Add
                (
                    new ChangelogEntryDto
                    (
                        false,
                        pluginKey,
                        plugin.Manifest.Name,
                        plugin.EffectiveVersion.ToString(),
                        plugin.Manifest.Author,
                        changelogText,
                        SafeUnixTimeSecondsToUtc(plugin.Manifest.LastUpdate),
                        plugin.InternalName,
                        remote?.IconUrl              ?? plugin.Manifest.IconUrl,
                        plugin.Manifest.Dip17Channel ?? remote?.Dip17Channel,
                        plugin.IsDev ?
                            plugin.DllFile.DirectoryName :
                            null
                    )
                );
            }
        }

        entries.Sort((a, b) => b.DateUtc.CompareTo(a.DateUtc));
        if (!hasSearch)
            return entries;

        var filtered = new List<ChangelogEntryDto>(entries.Count);

        foreach (var dto in entries)
        {
            if (matcher.Matches(dto.Title.ToLowerInvariant()) > 0)
                filtered.Add(dto);
        }

        return filtered;
    }

    /// <summary>
    ///     提交远程插件安装任务。
    /// </summary>
    /// <param name="repoUrl">仓库地址。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="useTesting">是否安装测试版。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitInstall(string repoUrl, string internalName, bool useTesting)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return FailPrecondition("插件管理器尚未就绪");

        if (pm.SafeMode)
            return FailPrecondition("安全模式下无法安装插件");

        if (string.IsNullOrWhiteSpace(repoUrl) || string.IsNullOrWhiteSpace(internalName))
            return FailPrecondition("插件信息不完整");

        RemotePluginManifest? manifest;
        PluginCapabilities    caps;
        string?               conflictingRepoUrl;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            manifest = currentCatalog.AvailableBySource.GetValueOrDefault(new PluginSourceKey(repoUrl, internalName));
            if (manifest == null)
                return FailPrecondition("未找到该插件，请刷新仓库后重试");

            if (currentCatalog.IsRepoRefreshing(repoUrl))
                return FailPrecondition("该仓库正在刷新，请稍候");

            conflictingRepoUrl = PluginCapabilities.FindConflictingInstalledRepoUrl(currentCatalog, manifest);
            caps               = PluginCapabilities.ForAvailable(currentCatalog, manifest, pm, useTesting);
        }

        if (conflictingRepoUrl != null)
        {
            var sourceName = new RepoDisplayNames(configuration).Resolve(conflictingRepoUrl);
            return FailPrecondition($"已从“{sourceName}”安装同名插件，请先卸载后再从其他仓库安装");
        }

        if (pm.InstalledPlugins.Any(p => !p.IsDev && string.Equals(p.Manifest.InternalName, internalName, StringComparison.OrdinalIgnoreCase)))
            return FailPrecondition($"插件“{manifest.Name}”已安装");

        if (!caps.CanInstall)
            return FailPrecondition("当前无法安装此插件版本");

        return ExecuteInstall(pm, manifest, repoUrl, internalName, useTesting);
    }

    /// <summary>
    ///     提交单个已安装插件的更新任务。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUpdate(string pluginKey) => SubmitUpdateCore(pluginKey, false);

    /// <summary>
    ///     提交单个已安装插件的更新任务，并在更新成功后自动启用该插件。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUpdateAndEnable(string pluginKey) => SubmitUpdateCore(pluginKey, true);

    private CommandResult SubmitUpdateCore(string pluginKey, bool enableAfterUpdate)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return FailPrecondition("插件管理器尚未就绪");

        if (pm.SafeMode)
            return FailPrecondition("安全模式下无法更新插件");

        LocalPlugin?           plugin;
        AvailablePluginUpdate? update;
        var                    repoRefreshing = false;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            plugin = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
            update = plugin != null ?
                         currentCatalog.UpdatesByPlugin.GetValueOrDefault(plugin) :
                         null;
            if (update != null)
                repoRefreshing = currentCatalog.IsRepoRefreshing(update.UpdateManifest.SourceRepo.PluginMasterUrl);
        }

        if (plugin == null || plugin.IsDev)
            return FailPrecondition("未找到可更新的插件");

        if (update == null)
            return FailPrecondition("此插件当前没有可用更新");

        if (repoRefreshing)
            return FailPrecondition("该仓库正在刷新，请稍候");

        var lockKey = PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);
        if (!pm.OperationTracker.TryBegin
            (
                lockKey,
                pluginKey,
                plugin.Name,
                PluginOperationKind.Update,
                null,
                _ =>
                {
                    EnsureRetrySubmitted(SubmitUpdateCore(pluginKey, enableAfterUpdate), "重试更新失败", "更新失败");

                    return Task.CompletedTask;
                },
                out var handle
            ))
            return FailPrecondition("此插件正在操作中");

        var opHandle    = handle!;
        var operationId = opHandle.OperationId;
        _ = Task.Run
        (async () =>
            {
                using (opHandle)
                {
                    try
                    {
                        var result = await pm.UpdateSinglePluginAsync
                                             (
                                                 update,
                                                 true,
                                                 false,
                                                 opHandle,
                                                 opHandle.Token,
                                                 enableAfterUpdate
                                             )
                                             .ConfigureAwait(false);

                        using (stateLock.EnterScope())
                        {
                            switch (result.Status)
                            {
                                case PluginUpdateStatus.StatusKind.Success:
                                    recentUpdateResults[plugin.InternalName] = true;
                                    catalogDirty                             = true;
                                    break;
                                case PluginUpdateStatus.StatusKind.Canceled:
                                    recentUpdateResults.Remove(plugin.InternalName);
                                    catalogQuery.InvalidateAll();
                                    break;
                                case PluginUpdateStatus.StatusKind.AlreadyUpToDate:
                                    catalogQuery.InvalidateAll();
                                    break;
                                default:
                                    recentUpdateResults[plugin.InternalName] = false;
                                    catalogQuery.InvalidateAll();
                                    break;
                            }
                        }

                        if (result.Status == PluginUpdateStatus.StatusKind.Success)
                        {
                            if (result.EnableAfterUpdateFailed)
                                Notify($"已更新“{plugin.Name}”，但启用失败。", "启用失败", NotificationType.Warning);
                            else if (result.EnabledAfterUpdate)
                                Notify($"已更新并启用“{plugin.Name}”。", "插件已更新并启用", NotificationType.Success);
                            else
                                Notify($"已更新“{plugin.Name}”。", "插件已更新", NotificationType.Success);
                        }
                        else if (result.Status == PluginUpdateStatus.StatusKind.AlreadyUpToDate)
                            Notify($"“{plugin.Name}”已是最新版本。", "无需更新", NotificationType.Info);
                        else if (result.Status == PluginUpdateStatus.StatusKind.Canceled)
                            Notify($"已取消更新“{plugin.Name}”。", "已取消", NotificationType.Info);
                        else
                            Notify($"更新“{plugin.Name}”失败（{GetUpdateStatusText(result.Status)}）。", "更新失败", NotificationType.Error);

                        RaiseStateChanged();
                    }
                    catch (OperationCanceledException)
                    {
                        opHandle.MarkCanceled();

                        using (stateLock.EnterScope())
                        {
                            recentUpdateResults.Remove(plugin.InternalName);
                            catalogQuery.InvalidateAll();
                        }

                        RaiseStateChanged();
                    }
                    catch (Exception ex)
                    {
                        Log.Error(ex, "更新插件 {InternalName} 失败", plugin.InternalName);
                        var (category, message) = PluginOperationTracker.ClassifyException(ex);
                        opHandle.MarkFailed(category, message);

                        using (stateLock.EnterScope())
                        {
                            recentUpdateResults[plugin.InternalName] = false;
                            catalogQuery.InvalidateAll();
                        }

                        Notify($"更新“{plugin.Name}”失败：{message}", "更新失败", NotificationType.Error);
                        RaiseStateChanged();
                    }
                }
            }
        );

        return new CommandResult(true, operationId);
    }

    /// <summary>
    ///     提交全部可更新插件的批量更新任务；若当前无就绪更新，则先定向刷新已安装插件所属仓库后再检查并更新。
    /// </summary>
    /// <param name="includeDisabled">是否包含已禁用插件。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUpdateAll(bool includeDisabled)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return FailPrecondition("插件管理器尚未就绪");

        if (pm.SafeMode)
            return FailPrecondition("安全模式下无法更新插件");

        var                         prof = GetProfileManager();
        List<AvailablePluginUpdate> toUpdate;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            toUpdate = currentCatalog.Updatable
                                     .Where(u => PluginCapabilities.IsEligibleForBatchUpdate(u, prof, includeDisabled))
                                     .Where(u => PluginCapabilities.IsReadyForBatchUpdate(currentCatalog, u, pm, prof, includeDisabled))
                                     .ToList();
        }

        if (toUpdate.Count > 0)
        {
            RunBatchUpdate(pm, toUpdate, true);
            return new CommandResult(true);
        }

        if (Interlocked.CompareExchange(ref checkingUpdatesAll, 1, 0) != 0)
            return new CommandResult(true);

        RaiseStateChanged();

        _ = Task.Run
        (async () =>
            {
                try
                {
                    var installedRepoUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    foreach (var plugin in pm.InstalledPlugins)
                    {
                        if (plugin.IsDev)
                            continue;

                        var url = plugin.Manifest.InstalledFromUrl;
                        if (!string.IsNullOrWhiteSpace(url))
                            installedRepoUrls.Add(url);
                    }

                    var targetRepos = new List<PluginRepository>();

                    foreach (var repo in pm.Repos)
                    {
                        if (repo.IsEnabled && installedRepoUrls.Contains(repo.PluginMasterUrl))
                            targetRepos.Add(repo);
                    }

                    if (targetRepos.Count == 0)
                    {
                        Notify("暂无可检查更新的已安装插件仓库", "检查更新", NotificationType.Info);
                        return;
                    }

                    await pm.ReloadReposAsync(targetRepos).ConfigureAwait(false);
                    var failedRepoCount = targetRepos.Count(r => r.State == PluginRepositoryState.Fail || !string.IsNullOrEmpty(r.LastError));

                    List<AvailablePluginUpdate> eligible;
                    List<AvailablePluginUpdate> readyUpdates;

                    using (stateLock.EnterScope())
                    {
                        catalogDirty = true;
                        catalogQuery.InvalidateAll();
                        var refreshedCatalog = EnsureCatalogLocked(pm);
                        eligible = refreshedCatalog.Updatable
                                                   .Where(u => PluginCapabilities.IsEligibleForBatchUpdate(u, prof, includeDisabled))
                                                   .ToList();

                        readyUpdates = eligible
                                       .Where(u => PluginCapabilities.IsReadyForBatchUpdate(refreshedCatalog, u, pm, prof, includeDisabled))
                                       .ToList();
                    }

                    if (readyUpdates.Count > 0)
                    {
                        RunBatchUpdate(pm, readyUpdates, true);
                        if (failedRepoCount > 0)
                            Notify($"有 {failedRepoCount} 个仓库刷新失败，已先更新其余可更新插件", "检查更新", NotificationType.Warning);
                    }
                    else if (eligible.Count > 0)
                    {
                        var anyBusy = eligible.Any
                        (u =>
                             pm.OperationTracker.IsPluginBusy(PluginOperationKeys.GetLockKeyForRegular(u.InstalledPlugin.InternalName))
                        );
                        if (anyBusy)
                            Notify($"发现 {eligible.Count} 个可用更新，但对应插件正在操作中，请稍后重试", "检查更新", NotificationType.Info);
                        else
                            Notify($"发现 {eligible.Count} 个可用更新，但当前无法执行更新", "检查更新", NotificationType.Warning);
                    }
                    else if (failedRepoCount == targetRepos.Count)
                        Notify("所有仓库刷新失败，无法检查更新", "检查更新", NotificationType.Error);
                    else if (failedRepoCount > 0)
                        Notify($"有 {failedRepoCount} 个仓库刷新失败，其余仓库插件均为最新版本", "检查更新", NotificationType.Warning);
                    else
                        Notify("所有插件均已是最新版本", "检查更新", NotificationType.Info);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "检查并更新全部插件失败");
                    var (_, message) = PluginOperationTracker.ClassifyException(ex);
                    Notify($"检查更新失败：{message}", "检查更新", NotificationType.Error);
                }
                finally
                {
                    Interlocked.Exchange(ref checkingUpdatesAll, 0);
                    RaiseStateChanged();
                }
            }
        );

        return new CommandResult(true);
    }

    /// <summary>
    ///     提交启用或禁用单个插件的任务。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitSetEnabled(string pluginKey, bool enabled)
    {
        var pm   = GetPluginManager();
        var prof = GetProfileManager();
        if (pm == null || prof == null)
            return FailPrecondition("插件管理器尚未就绪");

        LocalPlugin?       plugin;
        PluginCapabilities caps;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            plugin = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
            if (plugin == null)
                return FailPrecondition("未找到指定插件");

            caps = PluginCapabilities.ForInstalled(currentCatalog, plugin, pm, prof, configuration);
        }

        if (enabled ?
                !caps.CanEnable :
                !caps.CanDisable)
        {
            return FailPrecondition
            (
                caps.ToggleDisabledReason ??
                (enabled ?
                     "当前无法启用此插件" :
                     "当前无法禁用此插件")
            );
        }

        var lockKey = GetLockKey(plugin);
        var kind = enabled ?
                       PluginOperationKind.Enable :
                       PluginOperationKind.Disable;

        if (!pm.OperationTracker.TryBegin
            (
                lockKey,
                pluginKey,
                plugin.Name,
                kind,
                null,
                null,
                out var handle
            ))
            return FailPrecondition("此插件正在操作中");

        var opHandle    = handle!;
        var operationId = opHandle.OperationId;

        _ = Task.Run
        (async () =>
            {
                using (opHandle)
                {
                    try
                    {
                        var applied = await SetPluginEnabledCoreAsync(pm, prof, plugin, enabled, opHandle, null)
                                          .ConfigureAwait(false);

                        if (applied)
                        {
                            opHandle.MarkCompleted();
                            Notify
                            (
                                enabled ?
                                    $"启用了“{plugin.Manifest.Name}”" :
                                    $"禁用了“{plugin.Manifest.Name}”",
                                enabled ?
                                    "插件已启用" :
                                    "插件已禁用",
                                NotificationType.Success
                            );
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        opHandle.MarkCanceled();
                    }
                    catch (Exception ex)
                    {
                        Log.Error
                        (
                            ex,
                            "{Action}插件 {InternalName} 失败",
                            enabled ?
                                "启用" :
                                "禁用",
                            plugin.InternalName
                        );
                        var (category, message) = PluginOperationTracker.ClassifyException(ex);
                        opHandle.MarkFailed(category, message);
                        Notify($"{(enabled ? "启用" : "禁用")}“{plugin.Name}”失败：{message}", "操作失败", NotificationType.Error);
                    }
                    finally
                    {
                        InvalidateListAndDetail();
                        RaiseStateChanged();
                    }
                }
            }
        );

        return new CommandResult(true, operationId);
    }

    /// <summary>
    ///     清除未运行插件的启用状态，使其不再于启动时自动加载。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult StopAutoLoad(string pluginKey)
    {
        var pm   = GetPluginManager();
        var prof = GetProfileManager();
        if (pm == null || prof == null)
            return FailPrecondition("插件管理器尚未就绪");

        var plugin = FindLocalPlugin(pluginKey);
        if (plugin == null)
            return FailPrecondition("未找到指定插件");

        if (!pm.OperationTracker.TryBegin
            (
                GetLockKey(plugin),
                pluginKey,
                plugin.Name,
                PluginOperationKind.Disable,
                null,
                null,
                out var handle
            ))
            return FailPrecondition("此插件正在操作中");

        using var opHandle = handle!;

        // 持有操作锁后再检查，避免与进行中的加载竞争。
        if (!GetPluginCapabilities(pluginKey).CanStopAutoLoad)
        {
            const string MESSAGE = "插件正在运行，或未设置为自动加载。";
            opHandle.MarkFailed(PluginErrorCategory.PreconditionFailed, MESSAGE);
            return FailPrecondition(MESSAGE);
        }

        // apply 为 false 时只写入状态，不会等待任何异步操作。
        prof.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false)
            .GetAwaiter()
            .GetResult();
        opHandle.MarkCompleted();

        InvalidateListAndDetail();
        RaiseStateChanged();
        return new CommandResult(true, opHandle.OperationId);
    }

    /// <summary>
    ///     卸载或切换指定插件的计划删除状态。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUninstall(string pluginKey)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return FailPrecondition("插件管理器尚未就绪");

        var plugin = FindLocalPlugin(pluginKey);

        switch (plugin)
        {
            case null:
                return FailPrecondition("未找到指定插件");
            case LocalDevPlugin { State: PluginState.Loading or PluginState.Unloading }:
                return FailPrecondition("本地插件正在加载或卸载，请稍候");
            case LocalDevPlugin devPlugin:
            {
                var devLockKey = GetLockKey(devPlugin);
                if (!pm.OperationTracker.TryBegin
                    (
                        devLockKey,
                        pluginKey,
                        devPlugin.Name,
                        PluginOperationKind.Uninstall,
                        null,
                        null,
                        out var devHandle
                    ))
                    return FailPrecondition("此插件正在操作中");

                var devOpHandle = devHandle!;
                _ = Task.Run
                (async () =>
                    {
                        using (devOpHandle)
                        {
                            try
                            {
                                await pm.RemoveDevPluginAsync(devPlugin).ConfigureAwait(false);
                                devOpHandle.MarkCompleted();
                                MarkCatalogDirty();
                                RaiseStateChanged();
                                Notify($"已移除本地插件“{devPlugin.Name}”。", "已移除", NotificationType.Info);
                            }
                            catch (Exception ex)
                            {
                                Log.Error(ex, "移除本地插件 {InternalName} 失败", devPlugin.InternalName);
                                var (category, message) = PluginOperationTracker.ClassifyException(ex);
                                devOpHandle.MarkFailed(category, message);
                                RaiseStateChanged();
                                Notify($"移除本地插件“{devPlugin.Name}”失败：{message}", "移除失败", NotificationType.Error);
                            }
                        }
                    }
                );

                return new CommandResult(true, devOpHandle.OperationId);
            }
        }

        if (plugin.State == PluginState.Loaded)
            return FailPrecondition("请先禁用此插件再删除");

        var lockKey = GetLockKey(plugin);
        if (!pm.OperationTracker.TryBegin
            (
                lockKey,
                pluginKey,
                plugin.Name,
                PluginOperationKind.Uninstall,
                null,
                null,
                out var handle
            ))
            return FailPrecondition("此插件正在操作中");

        using (var opHandle = handle!)
        {
            try
            {
                if (plugin.State is PluginState.Unloaded or PluginState.DependencyResolutionFailed)
                    plugin.ScheduleDeletion();
                else
                    plugin.ScheduleDeletion(!plugin.Manifest.ScheduledForDeletion);

                if (plugin.State is PluginState.Unloaded or PluginState.DependencyResolutionFailed)
                    pm.RemovePlugin(plugin);

                opHandle.MarkCompleted();
                MarkCatalogDirty();
                RaiseStateChanged();
                return new CommandResult(true, opHandle.OperationId);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "删除插件 {InternalName} 失败", plugin.InternalName);
                var (category, message) = PluginOperationTracker.ClassifyException(ex);
                opHandle.MarkFailed(category, message);
                return new CommandResult(false, opHandle.OperationId, category, message);
            }
        }
    }

    /// <summary>
    ///     重置插件配置并在已安装时重载插件。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitResetConfig(string pluginKey)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return FailPrecondition("插件管理器尚未就绪");

        LocalPlugin?          localPlugin;
        RemotePluginManifest? remoteManifest;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            localPlugin = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
            remoteManifest = localPlugin == null ?
                                 currentCatalog.AvailableByKey.GetValueOrDefault(pluginKey) :
                                 null;
        }

        if (localPlugin == null && remoteManifest == null)
            return FailPrecondition("未找到指定插件");

        var displayName  = localPlugin?.Name         ?? remoteManifest!.Name;
        var internalName = localPlugin?.InternalName ?? remoteManifest!.InternalName;
        var lockKey = localPlugin != null ?
                          GetLockKey(localPlugin) :
                          PluginOperationKeys.GetLockKeyForRegular(internalName);

        if (!pm.OperationTracker.TryBegin
            (
                lockKey,
                pluginKey,
                displayName,
                PluginOperationKind.ResetConfig,
                null,
                null,
                out var handle
            ))
            return FailPrecondition("此插件正在操作中");

        var opHandle    = handle!;
        var operationId = opHandle.OperationId;

        _ = Task.Run
        (async () =>
            {
                using (opHandle)
                {
                    try
                    {
                        if (localPlugin != null)
                        {
                            opHandle.UpdateStage(PluginOperationStage.Unloading);
                            await pm.DeleteConfigurationAsync(localPlugin).ConfigureAwait(false);
                        }
                        else
                        {
                            opHandle.UpdateStage(PluginOperationStage.Installing);
                            pm.PluginConfigs.Delete(internalName);
                            var dir = pm.PluginConfigs.GetDirectory(internalName);
                            if (Directory.Exists(dir))
                                Directory.Delete(dir, true);
                        }

                        opHandle.MarkCompleted();
                        Notify($"重置了“{displayName}”的配置。", "配置已重置", NotificationType.Success);
                    }
                    catch (Exception ex)
                    {
                        Log.Error(ex, "重置插件 {InternalName} 配置失败", internalName);
                        var (category, message) = PluginOperationTracker.ClassifyException(ex);
                        opHandle.MarkFailed(category, message);
                        Notify($"重置“{displayName}”的配置时失败：{message}", "配置重置失败", NotificationType.Error);
                    }
                    finally
                    {
                        InvalidateListAndDetail();
                        RaiseStateChanged();
                    }
                }
            }
        );

        return new CommandResult(true, operationId);
    }

    /// <summary>
    ///     按仓库批量启用或禁用已安装插件。
    /// </summary>
    /// <param name="repoUrl">仓库地址或 <see cref="DEV_PLUGIN_REPO_KEY" />。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitBatchSetEnabledByRepo(string repoUrl, bool enabled)
    {
        var pm   = GetPluginManager();
        var prof = GetProfileManager();
        if (pm == null || prof == null)
            return FailPrecondition("插件管理器尚未就绪");

        if (pm.SafeMode)
            return FailPrecondition("安全模式下无法更改插件状态");

        if (prof.IsBusy)
            return FailPrecondition("合集正在应用中，请稍候");

        List<LocalPlugin> targets = [];

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);

            foreach (var plugin in currentCatalog.Installed)
            {
                if (!MatchesRepoKey(plugin, repoUrl))
                    continue;

                var caps = PluginCapabilities.ForInstalled(currentCatalog, plugin, pm, prof, configuration);
                if (enabled ?
                        caps.CanEnable :
                        caps.CanDisable)
                    targets.Add(plugin);
            }
        }

        if (targets.Count == 0)
            return FailPrecondition
            (
                enabled ?
                    "该来源没有可启用的插件" :
                    "该来源没有可禁用的插件"
            );

        var batchId = Guid.NewGuid();
        _ = Task.Run
        (async () =>
            {
                var succeeded = 0;
                var failed    = 0;
                var skipped   = 0;

                foreach (var plugin in targets)
                {
                    var lockKey   = GetLockKey(plugin);
                    var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
                    var kind = enabled ?
                                   PluginOperationKind.Enable :
                                   PluginOperationKind.Disable;

                    if (!pm.OperationTracker.TryBegin(lockKey, pluginKey, plugin.Name, kind, batchId, null, out var handle))
                    {
                        skipped++;
                        continue;
                    }

                    using (handle!)
                    {
                        try
                        {
                            var applied = await SetPluginEnabledCoreAsync(pm, prof, plugin, enabled, handle, batchId)
                                              .ConfigureAwait(false);

                            if (applied)
                            {
                                handle.MarkCompleted();
                                succeeded++;
                            }
                        }
                        catch (OperationCanceledException)
                        {
                            handle.MarkCanceled();
                        }
                        catch (Exception ex)
                        {
                            Log.Error
                            (
                                ex,
                                "批量{Action}插件 {InternalName} 失败",
                                enabled ?
                                    "启用" :
                                    "禁用",
                                plugin.InternalName
                            );
                            var (category, message) = PluginOperationTracker.ClassifyException(ex);
                            handle.MarkFailed(category, message);
                            failed++;
                        }
                    }
                }

                InvalidateListAndDetail();
                RaiseStateChanged();

                var title = enabled ?
                                "批量启用" :
                                "批量禁用";
                if (failed > 0 || skipped > 0)
                    Notify($"已{(enabled ? "启用" : "禁用")} {succeeded} 个插件，{failed} 个失败，{skipped} 个因正在操作中而跳过", title, NotificationType.Warning);
                else
                    Notify($"已{(enabled ? "启用" : "禁用")} {succeeded} 个插件", title, NotificationType.Success);
            }
        );

        return new CommandResult(true);
    }

    /// <summary>
    ///     按仓库批量更新可更新的已安装插件（仅检查目标仓库自身的刷新状态）。
    /// </summary>
    /// <param name="repoUrl">仓库地址或 <see cref="DEV_PLUGIN_REPO_KEY" />。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitBatchUpdateByRepo(string repoUrl)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return FailPrecondition("插件管理器尚未就绪");

        if (pm.SafeMode)
            return FailPrecondition("安全模式下无法更新插件");

        var                         isDevRepo = repoUrl == DEV_PLUGIN_REPO_KEY || repoUrl == SpecialPluginSource.DevPlugin;
        var                         prof      = GetProfileManager();
        List<AvailablePluginUpdate> targets   = [];

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            if (!isDevRepo && currentCatalog.IsRepoRefreshing(repoUrl))
                return FailPrecondition("该仓库正在刷新，请稍候");

            foreach (var plugin in currentCatalog.Installed)
            {
                if (!MatchesRepoKey(plugin, repoUrl))
                    continue;

                var caps = PluginCapabilities.ForInstalled(currentCatalog, plugin, pm, prof, configuration);
                if (caps.CanUpdate && currentCatalog.UpdatesByPlugin.TryGetValue(plugin, out var update))
                    targets.Add(update);
            }
        }

        if (targets.Count == 0)
            return FailPrecondition("该来源没有可更新的插件");

        RunBatchUpdate(pm, targets, false);
        return new CommandResult(true);
    }

    /// <summary>
    ///     提交指定插件的用户反馈。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="isTesting">是否为测试版反馈。</param>
    /// <param name="body">反馈正文。</param>
    /// <param name="contact">联系方式。</param>
    /// <param name="includeException">是否附带最近异常。</param>
    public void SubmitFeedback(string pluginKey, bool isTesting, string body, string contact, bool includeException)
    {
        var pm = GetPluginManager();

        if (pm == null || string.IsNullOrEmpty(pluginKey))
        {
            Notify("无法发送反馈：未找到目标插件", "发送反馈", NotificationType.Error);
            return;
        }

        RemotePluginManifest? manifest;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            manifest = currentCatalog.FindRemoteManifestForFeedback(pluginKey);
        }

        if (manifest == null)
        {
            Notify("无法发送反馈：未找到目标插件的仓库信息", "发送反馈", NotificationType.Error);
            return;
        }

        _ = Task.Run(() => BugBait.SendFeedback(manifest, isTesting, body, contact, includeException))
                .ContinueWith
                (task =>
                    {
                        if (task.IsCanceled || task.IsFaulted)
                        {
                            if (task.Exception != null)
                                Log.Error(task.Exception, "发送插件反馈失败");

                            Notify("无法发送反馈", "发送反馈", NotificationType.Error);
                        }
                        else
                            Notify("反馈已成功发送", "发送反馈", NotificationType.Success);
                    }
                );
    }

    /// <summary>
    ///     取消指定操作。
    /// </summary>
    /// <param name="operationId">操作 ID。</param>
    /// <returns>是否成功触发取消。</returns>
    public bool CancelOperation(Guid operationId) => OperationTracker?.Cancel(operationId) ?? false;

    /// <summary>
    ///     重试指定失败操作。
    /// </summary>
    /// <param name="operationId">操作 ID。</param>
    /// <returns>是否成功发起重试。</returns>
    public bool RetryOperation(Guid operationId) => OperationTracker?.TryRetry(operationId) ?? false;

    /// <summary>
    ///     清理所有已结束的操作记录。
    /// </summary>
    public void ClearFinishedOperations() => OperationTracker?.ClearFinished();

    /// <summary>
    ///     刷新所有插件仓库。
    /// </summary>
    /// <param name="force">是否强制重新下载。</param>
    public void RefreshAllRepos(bool force = true)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return;

        _ = pm.ReloadAllReposAsync(force);
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     获取仓库管理视图概览数据。
    /// </summary>
    /// <returns>仓库管理概览 DTO。</returns>
    public RepoManagementOverviewDto GetRepoManagementOverview()
    {
        var pm = GetPluginManager();
        if (pm == null)
            return new RepoManagementOverviewDto([], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

        var prof = GetProfileManager();

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return PluginCatalogQuery.BuildRepoManagementOverview(currentCatalog, pm, prof, configuration);
        }
    }

    /// <summary>
    ///     添加新的插件仓库并同步。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult AddRepo(string url)
    {
        if (!TryValidateRepoUrl(url, out var normalizedUrl, out var error))
            return FailPrecondition(error);

        var exists = configuration.RepoList.Any
        (r =>
             string.Equals(r.Url?.Trim(), normalizedUrl, StringComparison.OrdinalIgnoreCase)
        );
        if (exists)
            return FailPrecondition("该仓库地址已存在");

        configuration.RepoList.Add
        (
            new PluginRepoSettings
            {
                Url       = normalizedUrl,
                IsEnabled = true
            }
        );
        configuration.QueueSave();
        MarkCatalogDirty();
        RaiseStateChanged();
        SyncReposAndNotify();
        return new CommandResult(true);
    }

    /// <summary>
    ///     修改指定插件仓库的名称与地址，并同步置顶/置底引用。
    /// </summary>
    /// <param name="oldUrl">原仓库地址。</param>
    /// <param name="newUrl">新仓库地址。</param>
    /// <param name="name">仓库名称；留空则清除名称，界面改为显示仓库地址。</param>
    /// <param name="migrateInstalledPlugins">是否将原仓库下已安装的非开发版插件更新来源迁移到新地址。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult UpdateRepo(string oldUrl, string newUrl, string? name, bool migrateInstalledPlugins = false)
    {
        if (!TryValidateRepoUrl(newUrl, out var normalizedNewUrl, out var error))
            return FailPrecondition(error);

        var trimmedOld = oldUrl?.Trim() ?? string.Empty;
        if (trimmedOld.Length == 0)
            return FailPrecondition("原仓库地址不能为空");

        var target = configuration.RepoList.FirstOrDefault
        (r =>
             string.Equals(r.Url?.Trim(), trimmedOld, StringComparison.OrdinalIgnoreCase)
        );
        if (target == null)
            return FailPrecondition("未找到要修改的仓库");

        var urlChanged = !string.Equals(trimmedOld, normalizedNewUrl, StringComparison.OrdinalIgnoreCase);
        var urlEdited  = !string.Equals(target.Url, normalizedNewUrl, StringComparison.Ordinal);
        var newName = string.IsNullOrWhiteSpace(name) ?
                          null :
                          name.Trim();
        var keepsOldRepo = false;
        if (urlChanged &&
            configuration.RepoList.Any
            (r =>
                 !ReferenceEquals(r, target) &&
                 string.Equals(r.Url?.Trim(), normalizedNewUrl, StringComparison.OrdinalIgnoreCase)
            ))
            return FailPrecondition("目标仓库地址已存在");

        if (urlChanged && HasActiveOperations)
            return FailPrecondition("当前有插件操作正在进行，请等待完成后再修改仓库地址");

        if (urlChanged && migrateInstalledPlugins)
        {
            var pm = GetPluginManager();

            if (pm != null)
            {
                var matchingPlugins = pm.InstalledPlugins
                                        .Where
                                        (p => !p.IsDev &&
                                              string.Equals(p.Manifest.InstalledFromUrl?.Trim(), trimmedOld, StringComparison.OrdinalIgnoreCase)
                                        )
                                        .ToList();

                var migrated    = 0;
                var failedNames = new List<string>();

                foreach (var plugin in matchingPlugins)
                {
                    try
                    {
                        plugin.UpdateInstalledFromUrl(normalizedNewUrl);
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
                    var failMsg = $"以下插件来源保存失败，未修改仓库地址：{string.Join("、", failedNames)}";
                    Notify(failMsg, "仓库地址未修改", NotificationType.Error);
                    return FailPrecondition(failMsg);
                }

                if (failedNames.Count > 0)
                {
                    keepsOldRepo = true;

                    // 保留原仓库配置使失败插件仍有有效来源，并追加新仓库配置覆盖已迁移插件。
                    configuration.RepoList.Add
                    (
                        new PluginRepoSettings
                        {
                            Url       = normalizedNewUrl,
                            Name      = newName,
                            IsEnabled = target.IsEnabled
                        }
                    );
                    Notify
                    (
                        $"已迁移 {migrated} 个插件并保留原仓库配置；以下插件来源保存失败：{string.Join("、", failedNames)}",
                        "仓库地址部分迁移",
                        NotificationType.Warning
                    );
                }
                else
                {
                    target.Url = normalizedNewUrl;
                    ReplaceRepoUrlInList(configuration.PinnedRepoUrls,       trimmedOld, normalizedNewUrl);
                    ReplaceRepoUrlInList(configuration.BottomPinnedRepoUrls, trimmedOld, normalizedNewUrl);
                    if (migrated > 0)
                        Notify($"已将 {migrated} 个已安装插件的更新来源迁移到新地址", "仓库地址已修改", NotificationType.Info);
                }
            }
            else
            {
                target.Url = normalizedNewUrl;
                ReplaceRepoUrlInList(configuration.PinnedRepoUrls,       trimmedOld, normalizedNewUrl);
                ReplaceRepoUrlInList(configuration.BottomPinnedRepoUrls, trimmedOld, normalizedNewUrl);
            }
        }
        else
        {
            target.Url = normalizedNewUrl;
            ReplaceRepoUrlInList(configuration.PinnedRepoUrls,       trimmedOld, normalizedNewUrl);
            ReplaceRepoUrlInList(configuration.BottomPinnedRepoUrls, trimmedOld, normalizedNewUrl);
        }

        if (!keepsOldRepo)
            target.Name = newName;

        configuration.QueueSave();

        if (urlEdited)
        {
            MarkCatalogDirty();
            RaiseStateChanged();
            SyncReposAndNotify();
        }
        else
        {
            InvalidateListAndDetail();
            RaiseStateChanged();
        }

        return new CommandResult(true);
    }

    /// <summary>
    ///     移除指定插件仓库并清理置顶/置底引用。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult RemoveRepo(string url)
    {
        var trimmed = url?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            return FailPrecondition("仓库地址不能为空");

        var removedCount = configuration.RepoList.RemoveAll
        (r =>
             string.Equals(r.Url?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase)
        );
        if (removedCount == 0)
            return FailPrecondition("未找到要移除的仓库");

        RemoveRepoUrlFromList(configuration.PinnedRepoUrls,       trimmed);
        RemoveRepoUrlFromList(configuration.BottomPinnedRepoUrls, trimmed);

        configuration.QueueSave();
        MarkCatalogDirty();
        RaiseStateChanged();
        SyncReposAndNotify();
        return new CommandResult(true);
    }

    /// <summary>
    ///     启用或禁用指定插件仓库。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>命令执行结果。</returns>
    public CommandResult SetRepoEnabled(string url, bool enabled)
    {
        var trimmed = url?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
            return FailPrecondition("仓库地址不能为空");

        var target = configuration.RepoList.FirstOrDefault
        (r =>
             string.Equals(r.Url?.Trim(), trimmed, StringComparison.OrdinalIgnoreCase)
        );
        if (target == null)
            return FailPrecondition("未找到指定仓库");

        if (target.IsEnabled == enabled)
            return new CommandResult(true);

        target.IsEnabled = enabled;
        configuration.QueueSave();
        MarkCatalogDirty();
        RaiseStateChanged();
        SyncReposAndNotify();
        return new CommandResult(true);
    }

    /// <summary>
    ///     补回缺失的预置插件仓库并触发增量同步。
    /// </summary>
    /// <returns>实际新增的预置仓库数量。</returns>
    public int RestoreMissingPresetRepos()
    {
        var existing = configuration.RepoList
                                    .Select(r => r.Url?.Trim() ?? string.Empty)
                                    .Where(u => u.Length > 0)
                                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var added = 0;

        foreach (var presetUrl in PluginRepository.PresetRepos)
        {
            if (existing.Add(presetUrl))
            {
                configuration.RepoList.Add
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

        if (added > 0)
        {
            configuration.QueueSave();
            MarkCatalogDirty();
            RaiseStateChanged();
            SyncReposAndNotify();
            Notify($"已补回 {added} 个预置插件仓库", "插件仓库", NotificationType.Success);
        }
        else
            Notify("所有预置插件仓库均已存在", "插件仓库", NotificationType.Info);

        return added;
    }

    /// <summary>
    ///     刷新单个插件仓库。
    /// </summary>
    /// <param name="url">仓库地址。</param>
    public void RefreshSingleRepo(string url)
    {
        var pm = GetPluginManager();
        if (pm == null || string.IsNullOrWhiteSpace(url))
            return;

        var repo = pm.Repos.FirstOrDefault(r => string.Equals(r.PluginMasterUrl, url, StringComparison.OrdinalIgnoreCase));
        if (repo == null)
            return;

        _ = pm.ReloadRepoAsync(repo);
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     重试所有当前处于失败状态的已启用插件仓库。
    /// </summary>
    public void RetryAllFailedRepos()
    {
        var pm = GetPluginManager();
        if (pm == null)
            return;

        var failedRepos = pm.Repos.Where(r => r.State == PluginRepositoryState.Fail).ToArray();

        if (failedRepos.Length == 0)
        {
            Notify("当前没有失败的插件仓库", "插件仓库", NotificationType.Info);
            return;
        }

        foreach (var repo in failedRepos)
            _ = pm.ReloadRepoAsync(repo);

        Notify($"已重新请求刷新 {failedRepos.Length} 个失败仓库", "插件仓库", NotificationType.Info);
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     重新扫描本地开发版插件目录。发现新插件时总会通知。
    /// </summary>
    /// <param name="isUserInitiated">是否由用户主动触发；自动扫描没有结果时不通知，失败时只写日志。</param>
    public void ScanDevPlugins(bool isUserInitiated)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return;

        _ = Task.Run
        (async () =>
            {
                try
                {
                    var result = await pm.ScanDevPluginsAsync().ConfigureAwait(false);
                    if (result.AddedCount > 0)
                        Notify($"发现 {result.AddedCount} 个新的本地插件", "扫描本地插件", NotificationType.Success);
                    else if (!isUserInitiated)
                        return;
                    else if (!result.HasConfiguredPaths)
                        Notify("尚未配置本地插件路径，请在“设置 → 插件 → 本地插件”中添加 .dll 路径", "扫描本地插件", NotificationType.Info);
                    else
                        Notify("未发现新的本地插件", "扫描本地插件", NotificationType.Info);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "扫描本地开发版插件失败");
                    if (isUserInitiated)
                        Notify("扫描本地插件失败，请查看日志。", "扫描本地插件", NotificationType.Error);
                }
                finally
                {
                    InvalidateListAndDetail();
                    RaiseStateChanged();
                }
            }
        );
    }

    /// <summary>
    ///     设置指定插件是否接收测试版更新。
    ///     仅触发本地目录重算，不发起全仓库网络刷新。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="optIn">是否订阅测试版。</param>
    /// <returns>操作结果及是否需要提示降级。</returns>
    public SetTestingOptInResult SetTestingOptIn(string pluginKey, bool optIn)
    {
        var pm = GetPluginManager();
        if (pm == null)
            return new SetTestingOptInResult(false, false, "插件管理器尚未就绪");

        LocalPlugin?          localPlugin;
        RemotePluginManifest? remoteManifest;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            localPlugin = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
            remoteManifest = localPlugin != null ?
                                 currentCatalog.FindAvailableManifest(localPlugin) :
                                 currentCatalog.AvailableByKey.GetValueOrDefault(pluginKey);
        }

        var internalName = localPlugin?.InternalName ?? remoteManifest?.InternalName;
        if (string.IsNullOrEmpty(internalName))
            return new SetTestingOptInResult(false, false, "未找到指定插件");

        var shouldWarnDowngrade = !optIn                                         &&
                                  remoteManifest?.TestingAssemblyVersion != null &&
                                  remoteManifest.AssemblyVersion         != null &&
                                  remoteManifest.TestingAssemblyVersion  > remoteManifest.AssemblyVersion;

        pm.SetTestingOptIn(internalName, optIn);
        pm.NotifyLocalCatalogChanged();
        MarkCatalogDirty();
        RaiseStateChanged();

        return new SetTestingOptInResult(true, shouldWarnDowngrade);
    }

    /// <summary>
    ///     设置插件置顶状态。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="pinned">是否置顶。</param>
    public void SetPluginPinned(string pluginKey, bool pinned)
    {
        var internalName = ResolveInternalName(pluginKey);
        if (string.IsNullOrEmpty(internalName))
            return;

        UpdateStringList(configuration.PinnedPluginInternalName, internalName, pinned);
        configuration.QueueSave();
        NotifyUiPreferencesChanged();
    }

    /// <summary>
    ///     设置插件收藏状态。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="favorite">是否收藏。</param>
    public void SetPluginFavorite(string pluginKey, bool favorite)
    {
        var internalName = ResolveInternalName(pluginKey);
        if (string.IsNullOrEmpty(internalName))
            return;

        UpdateStringList(configuration.FavoritePluginInternalName, internalName, favorite);
        configuration.QueueSave();
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     设置插件隐藏状态。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="hidden">是否隐藏。</param>
    public void SetPluginHidden(string pluginKey, bool hidden)
    {
        var internalName = ResolveInternalName(pluginKey);
        if (string.IsNullOrEmpty(internalName))
            return;

        UpdateStringList(configuration.HiddenPluginInternalName, internalName, hidden);
        configuration.QueueSave();
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     将指定插件标记为已查看。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    public void SetPluginSeen(string pluginKey)
    {
        var internalName = ResolveInternalName(pluginKey);
        if (string.IsNullOrEmpty(internalName))
            return;

        if (!configuration.SeenPluginInternalName.Contains(internalName))
        {
            configuration.SeenPluginInternalName.Add(internalName);
            configuration.QueueSave();
            NotifyUiPreferencesChanged();
        }
    }

    /// <summary>
    ///     将所有可用插件标记为已查看。
    /// </summary>
    public void MarkAllSeen()
    {
        var          pm = GetPluginManager();
        List<string> names;

        using (stateLock.EnterScope())
        {
            var currentCatalog = pm != null ?
                                     EnsureCatalogLocked(pm) :
                                     catalog;
            names = [.. currentCatalog.Available.Select(x => x.InternalName)];
        }

        var existing = configuration.SeenPluginInternalName.ToHashSet(StringComparer.Ordinal);
        var changed  = false;

        foreach (var name in names)
        {
            if (existing.Add(name))
            {
                configuration.SeenPluginInternalName.Add(name);
                changed = true;
            }
        }

        if (changed)
        {
            configuration.QueueSave();
            NotifyUiPreferencesChanged();
        }
    }

    /// <summary>
    ///     设置仓库置顶/置底模式（置顶与置底互斥）。
    /// </summary>
    /// <param name="repoUrl">仓库地址。</param>
    /// <param name="mode">置顶模式。</param>
    public void SetRepoPin(string repoUrl, RepoPinMode mode)
    {
        if (string.IsNullOrEmpty(repoUrl))
            return;

        switch (mode)
        {
            case RepoPinMode.None:
                configuration.PinnedRepoUrls.Remove(repoUrl);
                configuration.BottomPinnedRepoUrls.Remove(repoUrl);
                break;
            case RepoPinMode.Top:
                if (!configuration.PinnedRepoUrls.Contains(repoUrl))
                    configuration.PinnedRepoUrls.Add(repoUrl);
                configuration.BottomPinnedRepoUrls.Remove(repoUrl);
                break;
            case RepoPinMode.Bottom:
                if (!configuration.BottomPinnedRepoUrls.Contains(repoUrl))
                    configuration.BottomPinnedRepoUrls.Add(repoUrl);
                configuration.PinnedRepoUrls.Remove(repoUrl);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mode), mode, null);
        }

        configuration.QueueSave();
        using (stateLock.EnterScope())
            catalogQuery.InvalidateList();

        RaiseStateChanged();
    }

    /// <summary>
    ///     更新开发版插件选项。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="startOnBoot">启动时自动加载。</param>
    /// <param name="autoReload">文件变更时自动重载。</param>
    /// <param name="notifyErrors">错误通知。</param>
    public void SetDevPluginOptions
    (
        string pluginKey,
        bool?  startOnBoot  = null,
        bool?  autoReload   = null,
        bool?  notifyErrors = null
    )
    {
        if (FindLocalPlugin(pluginKey) is not LocalDevPlugin devPlugin)
            return;

        var changed = false;

        if (startOnBoot.HasValue && devPlugin.StartOnBoot != startOnBoot.Value)
        {
            devPlugin.StartOnBoot = startOnBoot.Value;
            changed               = true;
        }

        if (autoReload.HasValue && devPlugin.AutomaticReload != autoReload.Value)
        {
            devPlugin.AutomaticReload = autoReload.Value;
            changed                   = true;
        }

        if (notifyErrors.HasValue && devPlugin.NotifyForErrors != notifyErrors.Value)
        {
            devPlugin.NotifyForErrors = notifyErrors.Value;
            changed                   = true;
        }

        if (changed)
        {
            configuration.QueueSave();
            InvalidateDetail();
        }
    }

    /// <summary>
    ///     通知后端界面偏好或配置已变更，使列表和详情缓存失效。
    /// </summary>
    public void NotifyUiPreferencesChanged()
    {
        using (stateLock.EnterScope())
            catalogQuery.InvalidateAll();

        RaiseStateChanged();
    }

    /// <summary>
    ///     使当前详情缓存失效。
    /// </summary>
    public void InvalidateDetail()
    {
        using (stateLock.EnterScope())
            catalogQuery.InvalidateDetail();

        RaiseStateChanged();
    }

    /// <summary>
    ///     清空最近一次批量或单个更新的成功/失败标记。
    /// </summary>
    public void ResetRecentUpdateResults()
    {
        var hadAny = false;

        using (stateLock.EnterScope())
        {
            if (recentUpdateResults.Count > 0)
            {
                recentUpdateResults.Clear();
                catalogQuery.InvalidateAll();
                hadAny = true;
            }
        }

        if (hadAny)
            RaiseStateChanged();
    }

    /// <summary>
    ///     检查当前跟踪分支上是否存在较新的 Dalamud 版本（仅查询一次）。
    /// </summary>
    public void CheckDalamudUpdateAsync()
    {
        using (stateLock.EnterScope())
        {
            if (dalamudUpdateCheckStarted || staleDalamudNewVersion != null)
                return;

            dalamudUpdateCheckStarted = true;
        }

        if (Versioning.GetActiveTrack().IsNullOrEmpty())
            return;

        var releases = Service<DalamudReleases>.GetNullable();
        if (releases == null)
            return;

        _ = releases.GetVersionForCurrentTrack().ContinueWith
        (t =>
            {
                if (!t.IsCompletedSuccessfully)
                {
                    // Try again the next time the installer is opened.
                    using (stateLock.EnterScope())
                        dalamudUpdateCheckStarted = false;

                    return;
                }

                var versionInfo = t.Result;

                if (versionInfo.AssemblyVersion != Versioning.GetScmVersion())
                {
                    Volatile.Write(ref staleDalamudNewVersion, versionInfo.AssemblyVersion);
                    using (stateLock.EnterScope())
                        catalogQuery.InvalidateList();

                    RaiseStateChanged();
                }
            }
        );
    }

    /// <summary>
    ///     打开指定插件的主界面。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>是否成功调用打开回调。</returns>
    public bool OpenPluginMainUi(string pluginKey)
    {
        if (FindLocalPlugin(pluginKey) is not { State: PluginState.Loaded } plugin)
            return false;

        var uiBuilder = plugin.DalamudInterface?.LocalUiBuilder;
        if (uiBuilder is not { HasMainUi: true })
            return false;

        try
        {
            uiBuilder.OpenMain();
            return true;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "打开“{PluginName}”的主界面失败。", plugin.Name);
            return false;
        }
    }

    /// <summary>
    ///     打开指定插件的配置界面。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>是否成功调用打开回调。</returns>
    public bool OpenPluginConfigUi(string pluginKey)
    {
        if (FindLocalPlugin(pluginKey) is not { State: PluginState.Loaded } plugin)
            return false;

        var uiBuilder = plugin.DalamudInterface?.LocalUiBuilder;
        if (uiBuilder is not { HasConfigUi: true })
            return false;

        try
        {
            uiBuilder.OpenConfig();
            return true;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "打开“{PluginName}”的配置界面失败。", plugin.Name);
            return false;
        }
    }

    /// <summary>
    ///     打开指定插件相关目录或配置文件。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="kind">目标类型：<c>"plugin"</c>、<c>"configFile"</c> 或 <c>"configDir"</c>。</param>
    /// <returns>是否成功发起打开。</returns>
    public bool OpenPluginFolder(string pluginKey, string kind)
    {
        var pm     = GetPluginManager();
        var plugin = FindLocalPlugin(pluginKey);
        if (pm == null || plugin == null)
            return false;

        try
        {
            switch (kind)
            {
                case "plugin":
                    if (plugin.DllFile.Directory is { Exists: true } pluginDir)
                    {
                        Util.OpenLink(pluginDir.FullName);
                        return true;
                    }

                    return false;
                case "configFile":
                    var configFile = pm.PluginConfigs.GetConfigFile(plugin.InternalName);

                    if (configFile.Exists)
                    {
                        Util.OpenLink(configFile.FullName);
                        return true;
                    }

                    return false;
                case "configDir":
                    var configDir = pm.PluginConfigs.GetConfigDirectory(plugin.InternalName);

                    if (configDir.Exists)
                    {
                        Util.OpenLink(configDir.FullName);
                        return true;
                    }

                    return false;
                default:
                    return false;
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "打开插件 {InternalName} 路径失败（{Kind}）", plugin.InternalName, kind);
            return false;
        }
    }

    /// <summary>
    ///     获取所有自定义合集及缺失插件候选概览。
    /// </summary>
    /// <returns>合集管理概览 DTO。</returns>
    public PresetOverviewDto GetPresetOverview()
    {
        var pm   = GetPluginManager();
        var prof = GetProfileManager();
        if (pm == null || prof == null)
            return new PresetOverviewDto([], false, 0, null, null);

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return PluginCatalogQuery.BuildPresetOverview(currentCatalog, prof, pm, configuration);
        }
    }

    /// <summary>
    ///     获取供合集编辑器使用的已安装插件摘要列表（不影响主列表单槽查询缓存）。
    /// </summary>
    /// <returns>按显示名排序的已安装插件摘要列表。</returns>
    public IReadOnlyList<PresetInstalledPluginDto> GetInstalledPluginsForPresets()
    {
        var pm = GetPluginManager();
        if (pm == null)
            return [];

        var prof = GetProfileManager();

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            var list           = new List<PresetInstalledPluginDto>(currentCatalog.Installed.Count);

            foreach (var plugin in currentCatalog.Installed)
            {
                var isWanted = prof?.GetWantStateFast(plugin.EffectiveWorkingPluginId) ?? plugin.IsWantedByAnyProfile;

                list.Add
                (
                    new PresetInstalledPluginDto
                    (
                        plugin.EffectiveWorkingPluginId,
                        plugin.InternalName,
                        plugin.Manifest.Name,
                        plugin.Manifest.Author ?? string.Empty,
                        plugin.EffectiveVersion.ToString(),
                        plugin.IsLoaded,
                        isWanted,
                        plugin.IsDev
                    )
                );
            }

            list.Sort((a, b) => StringComparer.CurrentCulture.Compare(a.DisplayName, b.DisplayName));
            return list;
        }
    }

    /// <summary>
    ///     导出指定合集的分享码字符串。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <returns>分享码字符串；未找到合集时返回 <see langword="null" />。</returns>
    public string? ExportProfileShareCode(Guid presetGuid)
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;
        return profile?.Model.SerializeForShare();
    }

    /// <summary>
    ///     获取全局合集功能总开关状态。
    /// </summary>
    /// <returns>若已启用则返回 <see langword="true" />。</returns>
    public bool GetProfilesEnabled() => configuration.ProfilesEnabled;

    /// <summary>
    ///     设置全局合集功能总开关状态。
    /// </summary>
    /// <param name="enabled">是否启用合集功能。</param>
    public void SetProfilesEnabled(bool enabled)
    {
        if (configuration.ProfilesEnabled == enabled)
            return;

        configuration.ProfilesEnabled = enabled;
        configuration.QueueSave();
        RaiseStateChanged();
    }

    /// <summary>
    ///     创建一个新的空白合集。
    /// </summary>
    /// <param name="name">可选合集名称。</param>
    /// <returns>新建合集的 GUID；管理器未就绪时返回 <see langword="null" />。</returns>
    public Guid? CreateBlankPreset(string? name = null)
    {
        var prof = GetProfileManager();
        if (prof == null)
            return null;

        var created = prof.AddNewProfile(name);
        InvalidateListAndDetail();
        RaiseStateChanged();
        return created.Guid;
    }

    /// <summary>
    ///     根据当前期望启用的已安装插件创建合集快照。
    /// </summary>
    /// <param name="name">可选合集名称。</param>
    /// <returns>新建合集的 GUID；管理器未就绪时返回 <see langword="null" />。</returns>
    public Guid? CreatePresetFromCurrentlyEnabled(string? name = null)
    {
        var pm   = GetPluginManager();
        var prof = GetProfileManager();
        if (pm == null || prof == null)
            return null;

        List<(Guid WorkingPluginId, string? InternalName, bool IsEnabled)> snapshot = [];

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);

            foreach (var plugin in currentCatalog.Installed)
            {
                if (prof.GetWantStateFast(plugin.EffectiveWorkingPluginId))
                    snapshot.Add((plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, true));
            }
        }

        var created = prof.CreateProfileFromPlugins(name, snapshot);
        InvalidateListAndDetail();
        RaiseStateChanged();
        return created.Guid;
    }

    /// <summary>
    ///     手动应用指定合集。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="exclusive">是否以独占模式应用（禁用合集外的插件）。</param>
    /// <param name="onError">可选错误回调；未提供时发送通知。</param>
    public void ApplyPreset(Guid presetGuid, bool exclusive = false, Action<string>? onError = null) =>
        RunProfileMutation
        (
            async prof =>
            {
                var profile     = FindProfile(prof, presetGuid) ?? throw new InvalidOperationException("未找到指定合集");
                var applyResult = await prof.ApplyProfileAsync(profile, exclusive, "ApplyPreset").ConfigureAwait(false);

                if (applyResult.Failed > 0 || applyResult.Skipped > 0)
                {
                    Notify
                    (
                        $"合集“{profile.Name}”已部分应用（成功 {applyResult.Succeeded}，跳过 {applyResult.Skipped}，失败 {applyResult.Failed}）。",
                        "合集已部分应用",
                        NotificationType.Warning
                    );
                }
                else if (applyResult.Succeeded > 0)
                {
                    Notify
                    (
                        $"已应用合集“{profile.Name}”，变更 {applyResult.Succeeded} 个插件。",
                        "合集已应用",
                        NotificationType.Success
                    );
                }
                else
                {
                    Notify
                    (
                        $"已应用合集“{profile.Name}”，相关插件已处于目标状态。",
                        "合集已应用",
                        NotificationType.Info
                    );
                }
            },
            "应用合集",
            "无法应用合集",
            onError
        );

    /// <summary>
    ///     停用指定合集声明的插件。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="onError">可选错误回调；未提供时发送通知。</param>
    public void DeactivatePreset(Guid presetGuid, Action<string>? onError = null) =>
        RunProfileMutation
        (
            async prof =>
            {
                var profile     = FindProfile(prof, presetGuid) ?? throw new InvalidOperationException("未找到指定合集");
                var applyResult = await prof.DeactivateProfileAsync(profile, "DeactivatePreset").ConfigureAwait(false);

                if (applyResult.Failed > 0 || applyResult.Skipped > 0)
                {
                    Notify
                    (
                        $"合集“{profile.Name}”已部分停用（成功 {applyResult.Succeeded}，跳过 {applyResult.Skipped}，失败 {applyResult.Failed}）。",
                        "合集已部分停用",
                        NotificationType.Warning
                    );
                }
                else
                    Notify($"已停用合集“{profile.Name}”。", "合集已停用", NotificationType.Info);
            },
            "停用合集",
            "无法停用合集",
            onError
        );

    /// <summary>
    ///     为指定合集批量提交缺失插件的安装任务。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="selectedPluginKeyByInternalName">可选的内部名到所选来源插件键映射。</param>
    public void InstallMissingPluginsForPreset
    (
        Guid                                 presetGuid,
        IReadOnlyDictionary<string, string>? selectedPluginKeyByInternalName = null
    )
    {
        var pm   = GetPluginManager();
        var prof = GetProfileManager();

        if (pm == null || prof == null)
        {
            Notify("插件管理器尚未就绪", "安装缺失插件", NotificationType.Error);
            return;
        }

        if (pm.SafeMode)
        {
            Notify("安全模式下无法安装插件", "安装缺失插件", NotificationType.Error);
            return;
        }

        var selectedLookup = selectedPluginKeyByInternalName != null ?
                                 new Dictionary<string, string>(selectedPluginKeyByInternalName, StringComparer.OrdinalIgnoreCase) :
                                 null;

        PresetItemDto?           preset;
        Dictionary<string, bool> defaultUseTestingByKey = new(StringComparer.Ordinal);

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            preset = PluginCatalogQuery.BuildPresetOverview(currentCatalog, prof, pm, configuration)
                                       .Presets
                                       .FirstOrDefault(p => p.Guid == presetGuid);

            if (preset != null)
            {
                foreach (var missing in preset.MissingPlugins)
                {
                    foreach (var candidate in missing.Candidates)
                    {
                        if (currentCatalog.AvailableByKey.TryGetValue(candidate.PluginKey, out var manifest))
                            defaultUseTestingByKey[candidate.PluginKey] = PluginCapabilities.GetDefaultUseTesting(manifest, pm);
                    }
                }
            }
        }

        if (preset == null)
        {
            Notify("未找到指定合集", "安装缺失插件", NotificationType.Error);
            return;
        }

        var submitted = 0;
        var skipped   = 0;

        foreach (var missing in preset.MissingPlugins)
        {
            if (missing.Candidates.Count == 0)
            {
                skipped++;
                continue;
            }

            MissingPluginCandidateDto? chosen = null;

            if (missing.Candidates.Count == 1)
            {
                if (selectedLookup != null &&
                    selectedLookup.TryGetValue(missing.InternalName, out var selectedKey))
                {
                    chosen = missing.Candidates.FirstOrDefault
                    (c =>
                         string.Equals(c.PluginKey, selectedKey, StringComparison.Ordinal)
                    );
                }
                else
                    chosen = missing.Candidates[0];
            }
            else if (selectedLookup != null &&
                     selectedLookup.TryGetValue(missing.InternalName, out var selectedKey))
            {
                chosen = missing.Candidates.FirstOrDefault
                (c =>
                     string.Equals(c.PluginKey, selectedKey, StringComparison.Ordinal)
                );
            }

            if (chosen == null)
            {
                skipped++;
                continue;
            }

            var useTesting = defaultUseTestingByKey.GetValueOrDefault(chosen.PluginKey);
            var cmd        = SubmitInstall(chosen.RepoUrl, missing.InternalName, useTesting);
            if (cmd.Success)
                submitted++;
            else
                skipped++;
        }

        if (submitted > 0 && skipped > 0)
            Notify($"已提交 {submitted} 个缺失插件安装任务，跳过 {skipped} 个。", "安装缺失插件", NotificationType.Warning);
        else if (submitted > 0)
            Notify($"已提交 {submitted} 个缺失插件安装任务。", "安装缺失插件", NotificationType.Success);
        else
            Notify("没有可安装的缺失插件。", "安装缺失插件", NotificationType.Info);
    }

    /// <summary>
    ///     将插件加入或移出指定自定义合集。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="profileGuid">目标合集 GUID。</param>
    /// <param name="add">是否加入。</param>
    public void TogglePluginInProfile(string pluginKey, Guid profileGuid, bool add)
    {
        var prof   = GetProfileManager();
        var plugin = FindLocalPlugin(pluginKey);
        if (prof == null || plugin == null)
            return;

        var targetProfile = FindProfile(prof, profileGuid);
        if (targetProfile == null)
            return;

        var (installedIds, _) = GetInstalledIdSetAndName(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName);
        if (add)
            targetProfile.AddOrUpdatePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, true, installedIds);
        else
            targetProfile.RemovePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, installedIds);

        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     将指定插件从所有自定义合集中移除。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    public void RemovePluginFromAllCustomProfiles(string pluginKey)
    {
        var prof   = GetProfileManager();
        var plugin = FindLocalPlugin(pluginKey);
        if (prof == null || plugin == null)
            return;

        var (installedIds, _) = GetInstalledIdSetAndName(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName);
        foreach (var profile in prof.Profiles)
            profile.RemovePlugin(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, installedIds);

        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     设置指定合集的角色登录自动应用开关。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="enabled">是否启用角色登录自动应用。</param>
    /// <param name="onError">可选错误回调。</param>
    public void SetProfileCharacterAutoApply(Guid presetGuid, bool enabled, Action<string>? onError = null)
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法修改自动应用设置", onError);
            return;
        }

        profile.SetCharacterAutoApply(enabled);
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     设置指定合集内某插件的目标启用状态（若尚未在合集中则自动添加）。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="enabled">在合集中的目标启用状态。</param>
    /// <param name="onError">可选错误回调。</param>
    public void SetProfilePluginState
    (
        Guid            presetGuid,
        Guid            workingPluginId,
        string?         internalName,
        bool            enabled,
        Action<string>? onError = null
    )
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法更新合集插件", onError);
            return;
        }

        var (installedIds, resolvedInternalName) = GetInstalledIdSetAndName(workingPluginId, internalName);
        profile.AddOrUpdatePlugin(workingPluginId, resolvedInternalName, enabled, installedIds);
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     从指定合集中移除插件（不触发全局运行态应用）。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="workingPluginId">插件工作 ID。</param>
    /// <param name="onError">可选错误回调。</param>
    /// <param name="internalName">可选插件内部名称（用于同时清理过期工作 ID 的条目）。</param>
    public void RemovePluginFromProfile
    (
        Guid            presetGuid,
        Guid            workingPluginId,
        Action<string>? onError      = null,
        string?         internalName = null
    )
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法移除插件", onError);
            return;
        }

        var (installedIds, resolvedInternalName) = GetInstalledIdSetAndName(workingPluginId, internalName);
        profile.RemovePlugin(workingPluginId, resolvedInternalName, installedIds);
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     删除指定自定义合集。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="onError">可选错误回调。</param>
    public void DeleteProfile(Guid presetGuid, Action<string>? onError = null)
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法删除合集", onError);
            return;
        }

        prof.DeleteProfile(profile);
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     重命名指定合集。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="newName">新名称。</param>
    /// <param name="onError">可选错误回调。</param>
    public void RenameProfile(Guid presetGuid, string newName, Action<string>? onError = null)
    {
        var trimmed = newName?.Trim() ?? string.Empty;

        if (trimmed.Length == 0)
        {
            ReportProfileError("合集名称不能为空", "无法重命名合集", onError);
            return;
        }

        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法重命名合集", onError);
            return;
        }

        profile.Name = trimmed;
        InvalidateListAndDetail();
        RaiseStateChanged();
    }

    /// <summary>
    ///     复制指定合集。
    /// </summary>
    /// <param name="presetGuid">源合集 GUID。</param>
    /// <param name="onError">可选错误回调。</param>
    /// <returns>新合集 GUID；失败时返回 <see langword="null" />。</returns>
    public Guid? CloneProfile(Guid presetGuid, Action<string>? onError = null)
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法复制合集", onError);
            return null;
        }

        var cloned = prof.CloneProfile(profile);
        InvalidateListAndDetail();
        RaiseStateChanged();
        return cloned.Guid;
    }

    /// <summary>
    ///     从序列化字符串导入合集。
    /// </summary>
    /// <param name="data">合集导出数据。</param>
    /// <param name="onError">可选错误回调。</param>
    /// <returns>导入后的合集 GUID；失败时返回 <see langword="null" />。</returns>
    public Guid? ImportProfile(string data, Action<string>? onError = null)
    {
        var prof = GetProfileManager();

        if (prof == null)
        {
            ReportProfileError("合集管理器尚未就绪", "无法导入合集", onError);
            return null;
        }

        var imported = prof.ImportProfile(data);

        if (imported == null)
        {
            ReportProfileError("导入数据无效或不受支持", "无法导入合集", onError);
            return null;
        }

        InvalidateListAndDetail();
        RaiseStateChanged();
        return imported.Guid;
    }

    /// <summary>
    ///     向指定合集的角色限制列表添加角色。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="characterName">角色名。</param>
    /// <param name="contentId">角色 ContentId。</param>
    /// <param name="serverName">服务器名。</param>
    /// <param name="onError">可选错误回调。</param>
    public void AddProfileCharacter
    (
        Guid            presetGuid,
        string          characterName,
        ulong           contentId,
        string          serverName,
        Action<string>? onError = null
    )
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法添加角色", onError);
            return;
        }

        if (profile.AddEnabledCharacter(characterName, contentId, serverName))
        {
            InvalidateListAndDetail();
            RaiseStateChanged();
        }
    }

    /// <summary>
    ///     从指定合集的角色限制列表移除角色。
    /// </summary>
    /// <param name="presetGuid">目标合集 GUID。</param>
    /// <param name="contentId">角色 ContentId。</param>
    /// <param name="onError">可选错误回调。</param>
    public void RemoveProfileCharacter
    (
        Guid            presetGuid,
        ulong           contentId,
        Action<string>? onError = null
    )
    {
        var prof = GetProfileManager();
        var profile = prof != null ?
                          FindProfile(prof, presetGuid) :
                          null;

        if (prof == null || profile == null)
        {
            ReportProfileError("未找到指定合集", "无法移除角色", onError);
            return;
        }

        if (profile.RemoveEnabledCharacter(contentId))
        {
            InvalidateListAndDetail();
            RaiseStateChanged();
        }
    }

    private static async Task<bool> SetPluginEnabledCoreAsync
    (
        PluginManager                          pm,
        ProfileManager                         prof,
        LocalPlugin                            plugin,
        bool                                   enabled,
        PluginOperationTracker.OperationHandle handle,
        Guid?                                  batchId
    )
    {
        if (enabled)
        {
            await prof.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, true)
                      .ConfigureAwait(false);
            return await pm.ApplyPluginRunningStateAsync
                           (
                               plugin,
                               true,
                               PluginLoadReason.Installer,
                               handle,
                               batchId,
                               handle.Token
                           )
                           .ConfigureAwait(false);
        }

        var applied = await pm.ApplyPluginRunningStateAsync
                              (
                                  plugin,
                                  false,
                                  PluginLoadReason.Installer,
                                  handle,
                                  batchId,
                                  handle.Token
                              )
                              .ConfigureAwait(false);

        if (applied)
        {
            await prof.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false)
                      .ConfigureAwait(false);
        }

        return applied;
    }

    private static bool TryValidateRepoUrl(string? rawUrl, out string normalizedUrl, out string errorMessage)
    {
        normalizedUrl = rawUrl?.Trim() ?? string.Empty;

        if (normalizedUrl.Length == 0)
        {
            errorMessage = "仓库地址不能为空";
            return false;
        }

        if (!Uri.TryCreate(normalizedUrl, UriKind.Absolute, out var uri) ||
            (!string.Equals(uri.Scheme, Uri.UriSchemeHttp,  StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            errorMessage = "仓库地址必须是有效的 HTTP 或 HTTPS URL";
            return false;
        }

        errorMessage = string.Empty;
        return true;
    }

    private static void ReplaceRepoUrlInList(List<string> list, string oldUrl, string newUrl)
    {
        var updated = false;

        for (var i = 0; i < list.Count; i++)
            if (string.Equals(list[i], oldUrl, StringComparison.OrdinalIgnoreCase))
            {
                list[i] = newUrl;
                updated = true;
            }

        if (!updated)
            return;

        // 去重（保持原有顺序）
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        list.RemoveAll(item => !seen.Add(item));
    }

    private static void RemoveRepoUrlFromList(List<string> list, string url) =>
        list.RemoveAll(item => string.Equals(item, url, StringComparison.OrdinalIgnoreCase));

    private static void ReportProfileError(string message, string title, Action<string>? onError)
    {
        if (onError != null)
            onError(message);
        else
            Notify(message, title, NotificationType.Error);
    }

    private void SyncReposAndNotify()
    {
        var pm = GetPluginManager();
        if (pm == null)
            return;

        var syncTask = pm.SyncReposFromConfigAsync();
        _ = ObserveSyncReposTaskAsync(syncTask);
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
            Notify("同步插件仓库失败，请查看日志。", "插件仓库", NotificationType.Error);
        }
        finally
        {
            MarkCatalogDirty();
            RaiseStateChanged();
        }
    }

    private static Profile? FindProfile(ProfileManager prof, Guid profileGuid) =>
        prof.Profiles.FirstOrDefault(p => p.Guid == profileGuid);

    private static string GetLockKey(LocalPlugin plugin) =>
        plugin.IsDev ?
            PluginOperationKeys.GetLockKeyForDev(plugin.EffectiveWorkingPluginId) :
            PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);

    private static bool MatchesRepoKey(LocalPlugin plugin, string repoUrl)
    {
        if (repoUrl == DEV_PLUGIN_REPO_KEY || repoUrl == SpecialPluginSource.DevPlugin)
            return plugin.IsDev;

        return !plugin.IsDev && string.Equals(plugin.Manifest.InstalledFromUrl, repoUrl, StringComparison.OrdinalIgnoreCase);
    }

    private static string GetUpdateStatusText(PluginUpdateStatus.StatusKind status) => status switch
    {
        PluginUpdateStatus.StatusKind.Pending         => "等待更新",
        PluginUpdateStatus.StatusKind.FailedDownload  => "下载失败",
        PluginUpdateStatus.StatusKind.FailedUnload    => "卸载失败",
        PluginUpdateStatus.StatusKind.FailedLoad      => "加载失败",
        PluginUpdateStatus.StatusKind.AlreadyUpToDate => "已是最新版本",
        PluginUpdateStatus.StatusKind.Canceled        => "已取消",
        PluginUpdateStatus.StatusKind.Success         => "更新成功",
        _                                             => "未知状态"
    };

    private static CommandResult FailPrecondition(string message) =>
        new(false, ErrorCategory: PluginErrorCategory.PreconditionFailed, ErrorMessage: message);

    /// <summary>
    ///     Reports a retry that could not be submitted. Throws so that the tracker keeps the failed operation around,
    ///     allowing the user to retry again once the precondition is met.
    /// </summary>
    private static void EnsureRetrySubmitted(CommandResult result, string message, string title)
    {
        if (result.Success)
            return;

        Notify($"{message}：{result.ErrorMessage}", title, NotificationType.Error);
        throw new PluginPreconditionFailedException(result.ErrorMessage ?? message);
    }

    private static void Notify(string content, string title, NotificationType type) =>
        Service<NotificationManager>.GetNullable()?.AddNotification(content, title, type);

    private static void UpdateStringList(List<string> list, string value, bool present)
    {
        if (present)
        {
            if (!list.Contains(value))
                list.Add(value);
        }
        else
            list.Remove(value);
    }

    private static DateTime NormalizeUtc(DateTime dateTime) =>
        dateTime.Kind == DateTimeKind.Utc ?
            dateTime :
            DateTime.SpecifyKind(dateTime, DateTimeKind.Utc);

    private static DateTime SafeUnixTimeSecondsToUtc(long unixSeconds)
    {
        try
        {
            return DateTimeOffset.FromUnixTimeSeconds(unixSeconds).UtcDateTime;
        }
        catch (ArgumentOutOfRangeException)
        {
            return DateTimeOffset.FromUnixTimeSeconds(0).UtcDateTime;
        }
    }

    private CommandResult ExecuteInstall
    (
        PluginManager        pm,
        RemotePluginManifest manifest,
        string               repoUrl,
        string               internalName,
        bool                 useTesting
    )
    {
        var effectiveUseTesting = useTesting || manifest.IsTestingExclusive;
        var lockKey             = PluginOperationKeys.GetLockKeyForRegular(internalName);
        var pluginKey           = PluginOperationKeys.GetRemotePluginKey(repoUrl, internalName);

        if (!pm.OperationTracker.TryBegin
            (
                lockKey,
                pluginKey,
                manifest.Name,
                PluginOperationKind.Install,
                null,
                _ =>
                {
                    EnsureRetrySubmitted(SubmitInstall(repoUrl, internalName, effectiveUseTesting), "重试安装失败", "安装失败");

                    return Task.CompletedTask;
                },
                out var handle
            ))
            return FailPrecondition("此插件正在操作中");

        var opHandle    = handle!;
        var operationId = opHandle.OperationId;

        _ = Task.Run
        (async () =>
            {
                using (opHandle)
                {
                    try
                    {
                        var installed = await pm.InstallPluginAsync
                                                (
                                                    manifest,
                                                    effectiveUseTesting,
                                                    PluginLoadReason.Installer,
                                                    opHandle,
                                                    opHandle.Token
                                                )
                                                .ConfigureAwait(false);

                        if (installed.State is PluginState.Loaded or PluginState.Unloaded)
                            Notify($"安装了“{manifest.Name}”。", "插件已安装", NotificationType.Success);
                        else
                            Notify($"已安装“{manifest.Name}”，但加载失败，请查看日志。", "插件加载失败", NotificationType.Error);
                    }
                    catch (OperationCanceledException)
                    {
                        opHandle.MarkCanceled();
                    }
                    catch (Exception ex)
                    {
                        Log.Error(ex, "安装插件 {InternalName} 失败", internalName);
                        var opSnapshot = opHandle.GetSnapshot();

                        if (opSnapshot.Stage == PluginOperationStage.Failed)
                        {
                            if (opSnapshot.ErrorCategory == PluginErrorCategory.LoadFailed)
                                Notify($"已安装“{manifest.Name}”，但加载失败，请查看日志。", "插件加载失败", NotificationType.Error);
                            else
                            {
                                var message = string.IsNullOrWhiteSpace(opSnapshot.ErrorMessage) ?
                                                  "发生未知错误" :
                                                  opSnapshot.ErrorMessage;
                                Notify($"安装“{manifest.Name}”失败：{message}", "插件未安装", NotificationType.Error);
                            }
                        }
                        else
                        {
                            var (category, message) = PluginOperationTracker.ClassifyException(ex, opSnapshot.Stage);
                            opHandle.MarkFailed(category, message);
                            Notify($"安装“{manifest.Name}”失败：{message}", "插件未安装", NotificationType.Error);
                        }
                    }
                }
            }
        );

        return new CommandResult(true, operationId);
    }

    private void RunBatchUpdate(PluginManager pm, List<AvailablePluginUpdate> toUpdate, bool printChatLog) =>
        _ = Task.Run
        (async () =>
            {
                try
                {
                    var results   = (await pm.UpdatePluginsAsync(toUpdate, false).ConfigureAwait(false)).ToList();
                    var successes = results.Where(r => r.Status == PluginUpdateStatus.StatusKind.Success).ToList();
                    var canceled  = results.Where(r => r.Status == PluginUpdateStatus.StatusKind.Canceled).ToList();
                    var failures = results.Where
                                          (r => r.Status != PluginUpdateStatus.StatusKind.Success         &&
                                                r.Status != PluginUpdateStatus.StatusKind.AlreadyUpToDate &&
                                                r.Status != PluginUpdateStatus.StatusKind.Canceled
                                          )
                                          .ToList();

                    using (stateLock.EnterScope())
                    {
                        foreach (var s in successes)
                            recentUpdateResults[s.AffectedPlugin.InternalName] = true;

                        foreach (var c in canceled)
                            recentUpdateResults.Remove(c.AffectedPlugin.InternalName);

                        foreach (var f in failures)
                            recentUpdateResults[f.AffectedPlugin.InternalName] = false;

                        catalogDirty = true;
                        catalogQuery.InvalidateAll();
                    }

                    if (successes.Count > 0)
                    {
                        if (printChatLog)
                            pm.PrintUpdatedPlugins(successes, "更新了插件。");

                        Notify
                        (
                            $"更新了 {successes.Count} 个插件。\n\n{string.Join("，", successes.Select(x => x.AffectedPlugin.InternalName))}",
                            "更新已安装",
                            NotificationType.Success
                        );
                    }

                    if (failures.Count > 0)
                    {
                        Notify
                        (
                            $"有 {failures.Count} 个插件更新失败：\n{string.Join("，", failures.Select(x => x.AffectedPlugin.InternalName))}",
                            "部分插件更新失败",
                            NotificationType.Error
                        );
                    }
                    else if (successes.Count == 0 && canceled.Count == 0)
                        Notify("没有插件需要更新", "批量更新", NotificationType.Info);

                    RaiseStateChanged();
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "批量更新插件失败");
                    var (_, message) = PluginOperationTracker.ClassifyException(ex);
                    Notify($"更新插件失败：{message}", "更新失败", NotificationType.Error);
                    RaiseStateChanged();
                }
            }
        );

    private void AttachServicesAsync()
    {
        _ = Service<PluginManager>.GetAsync().ContinueWith
        (task =>
            {
                if (!task.IsCompletedSuccessfully)
                {
                    Log.Error(task.Exception, "插件管理器初始化失败");
                    return;
                }

                var  pm = task.Result;
                bool attached;

                using (stateLock.EnterScope())
                {
                    if (disposed)
                        return;

                    pluginManager    = pm;
                    changelogManager = new DalamudChangelogManager(pm);
                    catalogDirty     = true;
                    catalogQuery.InvalidateAll();
                    attached = true;
                }

                if (attached)
                {
                    pm.AvailablePluginsChanged            += HandleAvailablePluginsChanged;
                    pm.InstalledPluginsChanged            += HandleInstalledPluginsChanged;
                    pm.OnPluginRuntimeStateChanged        += HandlePluginRuntimeStateChanged;
                    pm.OperationTracker.OperationsChanged += HandleOperationsChanged;

                    var disposedAfterSubscribe = false;

                    using (stateLock.EnterScope())
                    {
                        if (disposed)
                        {
                            pluginManager          = null;
                            disposedAfterSubscribe = true;
                        }
                    }

                    if (disposedAfterSubscribe)
                    {
                        pm.AvailablePluginsChanged            -= HandleAvailablePluginsChanged;
                        pm.InstalledPluginsChanged            -= HandleInstalledPluginsChanged;
                        pm.OnPluginRuntimeStateChanged        -= HandlePluginRuntimeStateChanged;
                        pm.OperationTracker.OperationsChanged -= HandleOperationsChanged;
                        return;
                    }

                    RaiseOperationsChanged();
                    RaiseStateChanged();
                }
            }
        );

        _ = Service<ProfileManager>.GetAsync().ContinueWith
        (task =>
            {
                if (!task.IsCompletedSuccessfully)
                    return;

                var  prof = task.Result;
                bool attached;

                using (stateLock.EnterScope())
                {
                    if (disposed)
                        return;

                    profileManager = prof;
                    catalogQuery.InvalidateAll();
                    attached = true;
                }

                if (attached)
                {
                    prof.OnProfilesChanged += HandleProfilesChanged;

                    var disposedAfterSubscribe = false;

                    using (stateLock.EnterScope())
                    {
                        if (disposed)
                        {
                            profileManager         = null;
                            disposedAfterSubscribe = true;
                        }
                    }

                    if (disposedAfterSubscribe)
                    {
                        prof.OnProfilesChanged -= HandleProfilesChanged;
                        return;
                    }

                    RaiseStateChanged();
                }
            }
        );
    }

    private PluginCatalog EnsureCatalogLocked(PluginManager pm)
    {
        if (catalogDirty)
        {
            catalog = PluginCatalog.Build(pm);
            catalogQuery.OnCatalogReplaced(catalog);
            catalogDirty = false;
        }

        return catalog;
    }

    private (HashSet<Guid>? InstalledIds, string? InternalName) GetInstalledIdSetAndName
    (
        Guid    workingPluginId,
        string? internalName
    )
    {
        var pm = GetPluginManager();
        if (pm == null)
            return (null, internalName);

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            var ids            = new HashSet<Guid>(currentCatalog.Installed.Count);
            var resolvedName   = internalName;

            foreach (var plugin in currentCatalog.Installed)
            {
                ids.Add(plugin.EffectiveWorkingPluginId);
                if (resolvedName                    == null       &&
                    workingPluginId                 != Guid.Empty &&
                    plugin.EffectiveWorkingPluginId == workingPluginId)
                    resolvedName = plugin.Manifest.InternalName;
            }

            return (ids, resolvedName);
        }
    }

    private LocalPlugin? FindLocalPlugin(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = GetPluginManager();
        if (pm == null)
            return null;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
        }
    }

    private string? ResolveInternalName(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = GetPluginManager();
        if (pm == null)
            return null;

        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return currentCatalog.ResolveInternalName(pluginKey);
        }
    }

    private PluginManager? GetPluginManager() =>
        Volatile.Read(ref pluginManager) ?? Service<PluginManager>.GetNullable();

    private ProfileManager? GetProfileManager() =>
        Volatile.Read(ref profileManager) ?? Service<ProfileManager>.GetNullable();

    private void HandleAvailablePluginsChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            catalogDirty = true;
        }

        RaiseStateChanged();
    }

    private void HandleInstalledPluginsChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            catalogDirty = true;
            catalogQuery.ClearRuntimeCaches();
        }

        RaiseStateChanged();
    }

    private void HandlePluginRuntimeStateChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            catalogQuery.ClearRuntimeCaches();
            catalogQuery.InvalidateAll();
        }

        RaiseStateChanged();
    }

    private void HandleProfilesChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            catalogQuery.InvalidateAll();
        }

        RaiseStateChanged();
    }

    private void HandleOperationsChanged()
    {
        if (Volatile.Read(ref disposed))
            return;

        RaiseOperationsChanged();
    }

    private void RunProfileMutation
    (
        Func<ProfileManager, Task> action,
        string                     logAction,
        string                     defaultErrorTitle,
        Action<string>?            onError
    )
    {
        var prof = GetProfileManager();

        if (prof == null)
        {
            const string MESSAGE = "合集管理器尚未就绪。";
            if (onError != null)
                onError(MESSAGE);
            else
                Notify(MESSAGE, defaultErrorTitle, NotificationType.Error);

            return;
        }

        _ = Task.Run
        (async () =>
            {
                try
                {
                    await action(prof).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "{Action}失败", logAction);
                    var (_, message) = PluginOperationTracker.ClassifyException(ex);
                    var fullMessage = $"{defaultErrorTitle}：{message}";
                    if (onError != null)
                        onError(fullMessage);
                    else
                        Notify(fullMessage, defaultErrorTitle, NotificationType.Error);
                }
                finally
                {
                    InvalidateListAndDetail();
                    RaiseStateChanged();
                }
            }
        );
    }

    private void InvalidateListAndDetail()
    {
        using (stateLock.EnterScope())
            catalogQuery.InvalidateAll();
    }

    private void MarkCatalogDirty()
    {
        using (stateLock.EnterScope())
            catalogDirty = true;
    }

    private void RaiseStateChanged() => StateChanged?.InvokeSafely();

    private void RaiseOperationsChanged() => OperationsChanged?.InvokeSafely();
}
