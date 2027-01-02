using System.Collections.Generic;
using System.Threading;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;
using Dalamud.Utility.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;

/// <summary>
///     插件安装器后端共享运行时上下文：集中管理服务生命周期、目录快照、锁边界、更新结果表与细粒度事件分发。
/// </summary>
internal sealed class InstallerRuntimeContext : IDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<InstallerRuntimeContext>();

    private readonly Lock                     stateLock           = new();
    private readonly Dictionary<string, bool> recentUpdateResults = new(StringComparer.Ordinal);

    private PluginCatalog catalog      = PluginCatalog.Empty;
    private bool          catalogDirty = true;

    private PluginManager?           pluginManager;
    private ProfileManager?          profileManager;
    private DalamudChangelogManager? changelogManager;
    private bool                     disposed;
    private string?                  staleDalamudNewVersion;

    /// <summary>
    ///     Initializes a new instance of the <see cref="InstallerRuntimeContext" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="catalogQuery">目录查询与缓存引擎。</param>
    public InstallerRuntimeContext(DalamudConfiguration configuration, PluginCatalogQuery catalogQuery)
    {
        Configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        CatalogQuery  = catalogQuery  ?? throw new ArgumentNullException(nameof(catalogQuery));

        AttachServicesAsync();
    }

    /// <summary>
    ///     当目录、仓库、合集、偏好或更新日志状态发生变化时触发。
    /// </summary>
    public event Action<InstallerStateChangeKind>? StateChanged;

    /// <summary>
    ///     当插件操作队列或进度发生变化时触发（不触发目录或详情缓存重建）。
    /// </summary>
    public event Action? OperationsChanged;

    /// <summary>
    ///     Gets Dalamud 配置实例。
    /// </summary>
    public DalamudConfiguration Configuration { get; }

    /// <summary>
    ///     Gets 目录查询与缓存引擎。
    /// </summary>
    public PluginCatalogQuery CatalogQuery { get; }

    /// <summary>
    ///     Gets 最近更新结果只读视图（仅应在持锁上下文内访问）。
    /// </summary>
    public IReadOnlyDictionary<string, bool> RecentUpdateResultsUnsafe => recentUpdateResults;

    /// <summary>
    ///     Gets a value indicating whether 插件管理器已就绪且已加载本地插件。
    /// </summary>
    public bool IsReady => GetPluginManager() is { PluginsReady: true };

    /// <summary>
    ///     Gets a value indicating whether 仓库至少完成过一次加载。
    /// </summary>
    public bool HasLoadedRepos => GetPluginManager() is { HasLoadedRepos: true };

    /// <summary>
    ///     Gets a value indicating whether 所有已启用仓库当前均处于空闲状态。
    /// </summary>
    public bool ReposReady => GetPluginManager() is { ReposReady: true };

    /// <summary>
    ///     Gets a value indicating whether 当前处于安全模式。
    /// </summary>
    public bool SafeMode => GetPluginManager() is { SafeMode: true };

    /// <summary>
    ///     Gets a value indicating whether 合集管理器正在应用合集。
    /// </summary>
    public bool ProfilesBusy => GetProfileManager() is { IsBusy: true };

    /// <summary>
    ///     Gets a value indicating whether 存在活跃的插件操作。
    /// </summary>
    public bool HasActiveOperations => OperationTracker is { HasActiveOperations: true };

    /// <summary>
    ///     Gets 插件操作跟踪器（若插件管理器已就绪）。
    /// </summary>
    public PluginOperationTracker? OperationTracker => GetPluginManager()?.OperationTracker;

    /// <summary>
    ///     Gets 当前跟踪分支发现的新版 Dalamud 版本号。
    /// </summary>
    public string? StaleDalamudNewVersion => Volatile.Read(ref staleDalamudNewVersion);

    /// <summary>
    ///     发送桌面通知。
    /// </summary>
    /// <param name="content">通知正文。</param>
    /// <param name="title">通知标题。</param>
    /// <param name="type">通知级别。</param>
    public static void NotifyUser(string content, string title, NotificationType type) =>
        Service<NotificationManager>.GetNullable()?.AddNotification(content, title, type);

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
            CatalogQuery.ClearRuntimeCaches();
        }

        if (pm != null)
        {
            pm.AvailablePluginsChanged          -= HandleAvailablePluginsChanged;
            pm.InstalledPluginsChanged          -= HandleInstalledPluginsChanged;
            pm.OnPluginRuntimeStateChanged        -= HandlePluginRuntimeStateChanged;
            pm.OperationTracker.OperationsChanged -= HandleOperationsChanged;
        }

        if (prof != null)
            prof.OnProfilesChanged -= HandleProfilesChanged;
    }

    /// <summary>
    ///     获取插件管理器实例（若尚未初始化则返回 <see langword="null" />）。
    /// </summary>
    /// <returns>插件管理器或空。</returns>
    public PluginManager? GetPluginManager() =>
        Volatile.Read(ref pluginManager) ?? Service<PluginManager>.GetNullable();

    /// <summary>
    ///     获取合集管理器实例（若尚未初始化则返回 <see langword="null" />）。
    /// </summary>
    /// <returns>合集管理器或空。</returns>
    public ProfileManager? GetProfileManager() =>
        Volatile.Read(ref profileManager) ?? Service<ProfileManager>.GetNullable();

    /// <summary>
    ///     在状态锁内执行操作。
    /// </summary>
    /// <param name="action">要执行的操作。</param>
    public void WithLock(Action action)
    {
        using (stateLock.EnterScope())
            action();
    }

    /// <summary>
    ///     在状态锁内执行函数并返回结果。
    /// </summary>
    /// <typeparam name="T">返回值类型。</typeparam>
    /// <param name="func">要执行的函数。</param>
    /// <returns>函数结果。</returns>
    public T WithLock<T>(Func<T> func)
    {
        using (stateLock.EnterScope())
            return func();
    }

    /// <summary>
    ///     在状态锁内确保目录快照最新并执行查询函数。
    /// </summary>
    /// <typeparam name="T">返回值类型。</typeparam>
    /// <param name="pm">插件管理器。</param>
    /// <param name="func">接收最新目录快照的函数。</param>
    /// <returns>函数结果。</returns>
    public T WithCatalog<T>(PluginManager pm, Func<PluginCatalog, T> func)
    {
        using (stateLock.EnterScope())
        {
            var currentCatalog = EnsureCatalogLocked(pm);
            return func(currentCatalog);
        }
    }

    /// <summary>
    ///     在状态锁内获取当前目录快照（插件管理器未就绪时返回已有缓存快照）及更新日志管理器。
    /// </summary>
    /// <param name="pm">可选插件管理器。</param>
    /// <returns>目录快照与更新日志管理器。</returns>
    public (PluginCatalog Catalog, DalamudChangelogManager? ChangelogManager) GetCatalogAndChangelogManager(PluginManager? pm)
    {
        using (stateLock.EnterScope())
        {
            var snapshot = pm != null ?
                               EnsureCatalogLocked(pm) :
                               catalog;
            return (snapshot, changelogManager);
        }
    }

    /// <summary>
    ///     在状态锁内安全修改配置并保存。
    /// </summary>
    /// <param name="mutate">配置变更委托；返回 <see langword="true" /> 表示有实质修改。</param>
    /// <param name="changeKind">触发的变更类别。</param>
    /// <param name="markCatalogDirty">是否标记目录快照需要重建。</param>
    /// <param name="invalidateListOnly">是否仅使列表缓存失效。</param>
    /// <returns>是否发生了修改。</returns>
    public bool MutateConfiguration
    (
        Func<DalamudConfiguration, bool> mutate,
        InstallerStateChangeKind         changeKind,
        bool                             markCatalogDirty   = false,
        bool                             invalidateListOnly = false
    )
    {
        using (stateLock.EnterScope())
        {
            var changed = mutate(Configuration);
            if (!changed)
                return false;

            if (markCatalogDirty)
                catalogDirty = true;
            else if (invalidateListOnly)
                CatalogQuery.InvalidateList();
            else
                CatalogQuery.InvalidateAll();
        }

        Configuration.QueueSave();
        RaiseStateChanged(changeKind);
        return true;
    }

    /// <summary>
    ///     在状态锁内记录单个插件的最近更新结果并按需失效目录或缓存。
    /// </summary>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="succeeded">是否更新成功；为 <see langword="null" /> 时移除记录。</param>
    /// <param name="markCatalogDirty">是否标记目录需要重建。</param>
    public void RecordRecentUpdateResult(string internalName, bool? succeeded, bool markCatalogDirty)
    {
        using (stateLock.EnterScope())
        {
            if (succeeded.HasValue)
                recentUpdateResults[internalName] = succeeded.Value;
            else
                recentUpdateResults.Remove(internalName);

            if (markCatalogDirty)
                catalogDirty = true;
            else
                CatalogQuery.InvalidateAll();
        }
    }

    /// <summary>
    ///     在状态锁内批量记录更新结果并标记目录重建。
    /// </summary>
    /// <param name="succeededNames">更新成功的内部名称集合。</param>
    /// <param name="canceledNames">被取消的内部名称集合。</param>
    /// <param name="failedNames">更新失败的内部名称集合。</param>
    public void RecordBatchUpdateResults
    (
        IEnumerable<string> succeededNames,
        IEnumerable<string> canceledNames,
        IEnumerable<string> failedNames
    )
    {
        using (stateLock.EnterScope())
        {
            foreach (var name in succeededNames)
                recentUpdateResults[name] = true;

            foreach (var name in canceledNames)
                recentUpdateResults.Remove(name);

            foreach (var name in failedNames)
                recentUpdateResults[name] = false;

            catalogDirty = true;
            CatalogQuery.InvalidateAll();
        }
    }

    /// <summary>
    ///     清空最近更新结果记录。
    /// </summary>
    public void ResetRecentUpdateResults()
    {
        var hadAny = false;

        using (stateLock.EnterScope())
        {
            if (recentUpdateResults.Count > 0)
            {
                recentUpdateResults.Clear();
                CatalogQuery.InvalidateAll();
                hadAny = true;
            }
        }

        if (hadAny)
            RaiseStateChanged(InstallerStateChangeKind.Preferences);
    }

    /// <summary>
    ///     记录发现的较新 Dalamud 版本并通知列表缓存失效。
    /// </summary>
    /// <param name="newVersion">新版本号。</param>
    public void SetStaleDalamudNewVersion(string newVersion)
    {
        Volatile.Write(ref staleDalamudNewVersion, newVersion);

        using (stateLock.EnterScope())
            CatalogQuery.InvalidateList();

        RaiseStateChanged(InstallerStateChangeKind.Changelogs | InstallerStateChangeKind.Catalog);
    }

    /// <summary>
    ///     标记目录快照需要重建并广播状态变更。
    /// </summary>
    /// <param name="changeKind">变更类别。</param>
    public void MarkCatalogDirty(InstallerStateChangeKind changeKind = InstallerStateChangeKind.Catalog)
    {
        using (stateLock.EnterScope())
            catalogDirty = true;

        RaiseStateChanged(changeKind);
    }

    /// <summary>
    ///     使列表与详情缓存失效并广播状态变更。
    /// </summary>
    /// <param name="changeKind">变更类别。</param>
    public void InvalidateListAndDetail(InstallerStateChangeKind changeKind)
    {
        using (stateLock.EnterScope())
            CatalogQuery.InvalidateAll();

        RaiseStateChanged(changeKind);
    }

    /// <summary>
    ///     仅使详情缓存失效并广播状态变更。
    /// </summary>
    /// <param name="changeKind">变更类别。</param>
    public void InvalidateDetail(InstallerStateChangeKind changeKind = InstallerStateChangeKind.Preferences)
    {
        using (stateLock.EnterScope())
            CatalogQuery.InvalidateDetail();

        RaiseStateChanged(changeKind);
    }

    /// <summary>
    ///     仅触发状态变更通知而不修改目录或查询缓存。
    /// </summary>
    /// <param name="changeKind">变更类别。</param>
    public void NotifyStateChanged(InstallerStateChangeKind changeKind) =>
        RaiseStateChanged(changeKind);

    /// <summary>
    ///     按插件键查找已安装的本地插件。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>本地插件实例或空。</returns>
    public LocalPlugin? FindLocalPlugin(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = GetPluginManager();
        return pm == null ?
                   null :
                   WithCatalog(pm, currentCatalog => currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey));
    }

    /// <summary>
    ///     按插件键解析内部名称。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>插件内部名称或空。</returns>
    public string? ResolveInternalName(string pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        var pm = GetPluginManager();
        return pm == null ?
                   null :
                   WithCatalog(pm, currentCatalog => currentCatalog.ResolveInternalName(pluginKey));
    }

    /// <summary>
    ///     获取当前已安装插件的工作 ID 集合，并在缺失内部名时补全。
    /// </summary>
    /// <param name="workingPluginID">目标插件工作 ID。</param>
    /// <param name="internalName">已知内部名称（可为空）。</param>
    /// <returns>已安装工作 ID 集合与解析后的内部名称。</returns>
    public (HashSet<Guid>? InstalledIDs, string? InternalName) GetInstalledIDSetAndName
    (
        Guid    workingPluginID,
        string? internalName
    )
    {
        var pm = GetPluginManager();
        if (pm == null)
            return (null, internalName);

        return WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var ids          = new HashSet<Guid>(currentCatalog.Installed.Count);
                var resolvedName = internalName;

                foreach (var plugin in currentCatalog.Installed)
                {
                    ids.Add(plugin.EffectiveWorkingPluginId);

                    if (resolvedName                    == null       &&
                        workingPluginID                 != Guid.Empty &&
                        plugin.EffectiveWorkingPluginId == workingPluginID)
                        resolvedName = plugin.Manifest.InternalName;
                }

                return (ids, resolvedName);
            }
        );
    }

    /// <summary>
    ///     须在持有 <see cref="stateLock" /> 时调用：确保目录快照最新并返回。
    /// </summary>
    /// <param name="pm">插件管理器。</param>
    /// <returns>最新目录快照。</returns>
    public PluginCatalog EnsureCatalogLocked(PluginManager pm)
    {
        if (catalogDirty)
        {
            catalog = PluginCatalog.Build(pm);
            CatalogQuery.OnCatalogReplaced(catalog);
            catalogDirty = false;
        }

        return catalog;
    }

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
                    changelogManager = new DalamudChangelogManager();
                    catalogDirty     = true;
                    CatalogQuery.InvalidateAll();
                    attached = true;
                }

                if (!attached)
                    return;

                pm.AvailablePluginsChanged          += HandleAvailablePluginsChanged;
                pm.InstalledPluginsChanged          += HandleInstalledPluginsChanged;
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
                    pm.AvailablePluginsChanged          -= HandleAvailablePluginsChanged;
                    pm.InstalledPluginsChanged          -= HandleInstalledPluginsChanged;
                    pm.OnPluginRuntimeStateChanged        -= HandlePluginRuntimeStateChanged;
                    pm.OperationTracker.OperationsChanged -= HandleOperationsChanged;
                    return;
                }

                RaiseOperationsChanged();
                RaiseStateChanged(InstallerStateChangeKind.All);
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
                    CatalogQuery.InvalidateAll();
                    attached = true;
                }

                if (!attached)
                    return;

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

                RaiseStateChanged(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
            }
        );
    }

    private void HandleAvailablePluginsChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            catalogDirty = true;
        }

        RaiseStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos);
    }

    private void HandleInstalledPluginsChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            catalogDirty = true;
            CatalogQuery.ClearRuntimeCaches();
        }

        RaiseStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos | InstallerStateChangeKind.Profiles);
    }

    private void HandlePluginRuntimeStateChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            CatalogQuery.ClearRuntimeCaches();
            CatalogQuery.InvalidateAll();
        }

        RaiseStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Profiles);
    }

    private void HandleProfilesChanged()
    {
        using (stateLock.EnterScope())
        {
            if (disposed)
                return;

            CatalogQuery.InvalidateAll();
        }

        RaiseStateChanged(InstallerStateChangeKind.Profiles | InstallerStateChangeKind.Catalog);
    }

    private void HandleOperationsChanged()
    {
        if (Volatile.Read(ref disposed))
            return;

        RaiseOperationsChanged();
    }

    private void RaiseStateChanged(InstallerStateChangeKind changeKind) =>
        StateChanged?.InvokeSafely(changeKind);

    private void RaiseOperationsChanged() =>
        OperationsChanged?.InvokeSafely();
}
