using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Support;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 插件生命周期操作与任务队列管理服务（安装、更新、启停、卸载、重置配置、批量操作、反馈与队列控制）。
/// </summary>
internal sealed class PluginOperationService
{
    private static readonly ModuleLog Log = ModuleLog.Create<PluginOperationService>();

    private readonly InstallerRuntimeContext runtime;
    private readonly PluginOperationRunner   runner;
    private readonly CatalogQueryService     catalogQuery;

    private int checkingUpdatesAll;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginOperationService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    /// <param name="runner">操作执行管线。</param>
    /// <param name="catalogQuery">目录查询服务。</param>
    public PluginOperationService
    (
        InstallerRuntimeContext runtime,
        PluginOperationRunner   runner,
        CatalogQueryService     catalogQuery
    )
    {
        this.runtime      = runtime      ?? throw new ArgumentNullException(nameof(runtime));
        this.runner       = runner       ?? throw new ArgumentNullException(nameof(runner));
        this.catalogQuery = catalogQuery ?? throw new ArgumentNullException(nameof(catalogQuery));
    }

    /// <summary>
    /// 当插件操作队列或进度发生变化时触发。
    /// </summary>
    public event Action? OperationsChanged
    {
        add => this.runtime.OperationsChanged += value;
        remove => this.runtime.OperationsChanged -= value;
    }

    /// <summary>
    /// Gets a value indicating whether 存在活跃的插件操作。
    /// </summary>
    public bool HasActiveOperations => this.runtime.HasActiveOperations;

    /// <summary>
    /// Gets a value indicating whether 全量更新检查刷新正在进行。
    /// </summary>
    public bool IsCheckingUpdatesAll => Volatile.Read(ref this.checkingUpdatesAll) != 0;

    /// <summary>
    /// 获取当前所有进行中及最近完成的操作快照。
    /// </summary>
    /// <returns>操作快照列表。</returns>
    public IReadOnlyList<PluginOperationSnapshot> GetOperations()
    {
        var tracker = this.runtime.OperationTracker;
        return tracker == null ?
                   [] :
                   tracker.GetSnapshots();
    }

    /// <summary>
    /// 获取指定锁键当前正在进行的操作快照。
    /// </summary>
    /// <param name="lockKey">操作互斥锁键。</param>
    /// <returns>活动快照，若无活动操作则返回 <see langword="null"/>。</returns>
    public PluginOperationSnapshot? GetOperationForPlugin(string lockKey)
    {
        var tracker = this.runtime.OperationTracker;
        if (tracker == null || string.IsNullOrEmpty(lockKey))
            return null;

        return tracker.TryGetActiveSnapshot(lockKey, out var snapshot) ?
                   snapshot :
                   null;
    }

    /// <summary>
    /// 取消指定操作。
    /// </summary>
    /// <param name="operationID">操作 ID。</param>
    /// <returns>是否成功触发取消。</returns>
    public bool CancelOperation(Guid operationID) =>
        this.runtime.OperationTracker?.Cancel(operationID) ?? false;

    /// <summary>
    /// 重试指定失败操作。
    /// </summary>
    /// <param name="operationID">操作 ID。</param>
    /// <returns>是否成功发起重试。</returns>
    public bool RetryOperation(Guid operationID) =>
        this.runtime.OperationTracker?.TryRetry(operationID) ?? false;

    /// <summary>
    /// 清理所有已结束的操作记录。
    /// </summary>
    public void ClearFinishedOperations() =>
        this.runtime.OperationTracker?.ClearFinished();

    /// <summary>
    /// 清空最近一次批量或单个更新的成功/失败标记。
    /// </summary>
    public void ResetRecentUpdateResults() =>
        this.runtime.ResetRecentUpdateResults();

    /// <summary>
    /// 提交远程插件安装任务。
    /// </summary>
    /// <param name="repoURL">仓库地址。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="useTesting">是否安装测试版。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitInstall(string repoURL, string internalName, bool useTesting)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        if (pm.SafeMode)
            return CommandResult.Fail("安全模式下无法安装插件");

        if (string.IsNullOrWhiteSpace(repoURL) || string.IsNullOrWhiteSpace(internalName))
            return CommandResult.Fail("插件信息不完整");

        var (manifest, repoRefreshing, conflictingRepoURL, caps) = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var found = currentCatalog.AvailableBySource.GetValueOrDefault(new PluginSourceKey(repoURL, internalName));
                if (found == null)
                    return ((RemotePluginManifest?)null, false, (string?)null, default(PluginCapabilities));

                var refreshing   = currentCatalog.IsRepoRefreshing(repoURL);
                var conflict     = PluginCapabilities.FindConflictingInstalledRepoURL(currentCatalog, found);
                var capabilities = PluginCapabilities.ForAvailable(currentCatalog, found, pm, useTesting);
                return (found, refreshing, conflict, capabilities);
            }
        );

        if (manifest == null)
            return CommandResult.Fail("未找到该插件，请刷新仓库后重试");

        if (repoRefreshing)
            return CommandResult.Fail("该仓库正在刷新，请稍候");

        if (conflictingRepoURL != null)
        {
            var sourceName = new RepoDisplayNames(this.runtime.Configuration).Resolve(conflictingRepoURL);
            return CommandResult.Fail($"已从“{sourceName}”安装同名插件，请先卸载后再从其他仓库安装");
        }

        if (pm.InstalledPlugins.Any(p => !p.IsDev && string.Equals(p.Manifest.InternalName, internalName, StringComparison.OrdinalIgnoreCase)))
            return CommandResult.Fail($"插件“{manifest.Name}”已安装");

        if (!caps.CanInstall)
            return CommandResult.Fail("当前无法安装此插件版本");

        var effectiveUseTesting = useTesting || manifest.IsTestingExclusive;
        var lockKey             = PluginOperationKeys.GetLockKeyForRegular(internalName);
        var pluginKey           = PluginOperationKeys.GetRemotePluginKey(repoURL, internalName);

        return this.runner.TrySubmitAsync
        (
            pm,
            lockKey,
            pluginKey,
            manifest.Name,
            PluginOperationKind.Install,
            async opHandle =>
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
                    InstallerRuntimeContext.NotifyUser($"安装了“{manifest.Name}”。", "插件已安装", NotificationType.Success);
                else
                    InstallerRuntimeContext.NotifyUser($"已安装“{manifest.Name}”，但加载失败，请查看日志。", "插件加载失败", NotificationType.Error);
            },
            (opHandle, ex) =>
            {
                var opSnapshot = opHandle.GetSnapshot();

                if (opSnapshot.Stage == PluginOperationStage.Failed)
                {
                    if (opSnapshot.ErrorCategory == PluginErrorCategory.LoadFailed)
                        InstallerRuntimeContext.NotifyUser($"已安装“{manifest.Name}”，但加载失败，请查看日志。", "插件加载失败", NotificationType.Error);
                    else
                    {
                        var message = string.IsNullOrWhiteSpace(opSnapshot.ErrorMessage) ?
                                          "发生未知错误" :
                                          opSnapshot.ErrorMessage;
                        InstallerRuntimeContext.NotifyUser($"安装“{manifest.Name}”失败：{message}", "插件未安装", NotificationType.Error);
                    }
                }
                else
                {
                    var (category, message) = PluginOperationTracker.ClassifyException(ex, opSnapshot.Stage);
                    opHandle.MarkFailed(category, message);
                    InstallerRuntimeContext.NotifyUser($"安装“{manifest.Name}”失败：{message}", "插件未安装", NotificationType.Error);
                }
            },
            retryHandler: _ =>
            {
                PluginOperationRunner.EnsureRetrySubmitted
                (
                    this.SubmitInstall(repoURL, internalName, effectiveUseTesting),
                    "重试安装失败",
                    "安装失败"
                );
                return Task.CompletedTask;
            }
        );
    }

    /// <summary>
    /// 提交单个已安装插件的更新任务。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUpdate(string pluginKey) =>
        this.SubmitUpdateCore(pluginKey, false);

    /// <summary>
    /// 提交单个已安装插件的更新任务，并在更新成功后自动启用该插件。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUpdateAndEnable(string pluginKey) =>
        this.SubmitUpdateCore(pluginKey, true);

    /// <summary>
    /// 提交全部可更新插件的批量更新任务；若当前无就绪更新，则先定向刷新已安装插件所属仓库后再检查并更新。
    /// </summary>
    /// <param name="includeDisabled">是否包含已禁用插件。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUpdateAll(bool includeDisabled)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        if (pm.SafeMode)
            return CommandResult.Fail("安全模式下无法更新插件");

        var prof = this.runtime.GetProfileManager();
        var toUpdate = this.runtime.WithCatalog
        (
            pm,
            currentCatalog => currentCatalog.Updatable
                                            .Where(u => PluginCapabilities.IsEligibleForBatchUpdate(u, prof, includeDisabled))
                                            .Where(u => PluginCapabilities.IsReadyForBatchUpdate(currentCatalog, u, pm, prof, includeDisabled))
                                            .ToList()
        );

        if (toUpdate.Count > 0)
        {
            this.RunBatchUpdate(pm, toUpdate, true);
            return CommandResult.Ok();
        }

        if (Interlocked.CompareExchange(ref this.checkingUpdatesAll, 1, 0) != 0)
            return CommandResult.Ok();

        this.runtime.NotifyStateChanged(InstallerStateChangeKind.Repos);

        _ = Task.Run
        (async () =>
            {
                try
                {
                    var installedRepoURLs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    foreach (var plugin in pm.InstalledPlugins)
                    {
                        if (plugin.IsDev)
                            continue;

                        var url = plugin.Manifest.InstalledFromUrl;
                        if (!string.IsNullOrWhiteSpace(url))
                            installedRepoURLs.Add(url);
                    }

                    var targetRepos = new List<PluginRepository>();

                    foreach (var repo in pm.Repos)
                    {
                        if (repo.IsEnabled && installedRepoURLs.Contains(repo.PluginMasterUrl))
                            targetRepos.Add(repo);
                    }

                    if (targetRepos.Count == 0)
                    {
                        InstallerRuntimeContext.NotifyUser("暂无可检查更新的已安装插件仓库", "检查更新", NotificationType.Info);
                        return;
                    }

                    await pm.ReloadReposAsync(targetRepos).ConfigureAwait(false);
                    var failedRepoCount = targetRepos.Count(r => r.State == PluginRepositoryState.Fail || !string.IsNullOrEmpty(r.LastError));

                    var (eligible, readyUpdates) = this.runtime.WithLock
                    (() =>
                        {
                            var refreshedCatalog = this.runtime.EnsureCatalogLocked(pm);
                            var allEligible = refreshedCatalog.Updatable
                                                              .Where(u => PluginCapabilities.IsEligibleForBatchUpdate(u, prof, includeDisabled))
                                                              .ToList();
                            var allReady = allEligible
                                           .Where(u => PluginCapabilities.IsReadyForBatchUpdate(refreshedCatalog, u, pm, prof, includeDisabled))
                                           .ToList();
                            return (allEligible, allReady);
                        }
                    );

                    this.runtime.MarkCatalogDirty(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos);

                    if (readyUpdates.Count > 0)
                    {
                        this.RunBatchUpdate(pm, readyUpdates, true);
                        if (failedRepoCount > 0)
                            InstallerRuntimeContext.NotifyUser($"有 {failedRepoCount} 个仓库刷新失败，已先更新其余可更新插件", "检查更新", NotificationType.Warning);
                    }
                    else if (eligible.Count > 0)
                    {
                        var anyBusy = eligible.Any
                            (u => pm.OperationTracker.IsPluginBusy(PluginOperationKeys.GetLockKeyForRegular(u.InstalledPlugin.InternalName)));
                        if (anyBusy)
                            InstallerRuntimeContext.NotifyUser($"发现 {eligible.Count} 个可用更新，但对应插件正在操作中，请稍后重试", "检查更新", NotificationType.Info);
                        else
                            InstallerRuntimeContext.NotifyUser($"发现 {eligible.Count} 个可用更新，但当前无法执行更新", "检查更新", NotificationType.Warning);
                    }
                    else if (failedRepoCount == targetRepos.Count)
                        InstallerRuntimeContext.NotifyUser("所有仓库刷新失败，无法检查更新", "检查更新", NotificationType.Error);
                    else if (failedRepoCount > 0)
                        InstallerRuntimeContext.NotifyUser($"有 {failedRepoCount} 个仓库刷新失败，其余仓库插件均为最新版本", "检查更新", NotificationType.Warning);
                    else
                        InstallerRuntimeContext.NotifyUser("所有插件均已是最新版本", "检查更新", NotificationType.Info);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "检查并更新全部插件失败");
                    var (_, message) = PluginOperationTracker.ClassifyException(ex);
                    InstallerRuntimeContext.NotifyUser($"检查更新失败：{message}", "检查更新", NotificationType.Error);
                }
                finally
                {
                    Interlocked.Exchange(ref this.checkingUpdatesAll, 0);
                    this.runtime.NotifyStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos);
                }
            }
        );

        return CommandResult.Ok();
    }

    /// <summary>
    /// 提交启用或禁用单个插件的任务。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitSetEnabled(string pluginKey, bool enabled)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        var (plugin, caps) = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var found = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
                return found == null ?
                           ((LocalPlugin?)null, default(PluginCapabilities)) :
                           (found, PluginCapabilities.ForInstalled(currentCatalog, found, pm, prof, this.runtime.Configuration));
            }
        );

        if (plugin == null)
            return CommandResult.Fail("未找到指定插件");

        if (enabled ?
                !caps.CanEnable :
                !caps.CanDisable)
        {
            return CommandResult.Fail
            (
                caps.ToggleDisabledReason ??
                (enabled ?
                     "当前无法启用此插件" :
                     "当前无法禁用此插件")
            );
        }

        var kind = enabled ?
                       PluginOperationKind.Enable :
                       PluginOperationKind.Disable;

        return this.runner.TrySubmitAsync
        (
            pm,
            PluginOperationRunner.GetLockKey(plugin),
            pluginKey,
            plugin.Name,
            kind,
            async opHandle =>
            {
                var applied = await SetPluginEnabledCoreAsync(pm, prof, plugin, enabled, opHandle, null)
                                  .ConfigureAwait(false);

                if (applied)
                {
                    opHandle.MarkCompleted();
                    InstallerRuntimeContext.NotifyUser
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
            },
            (opHandle, ex) => this.runner.FailAndNotify
            (
                opHandle,
                ex,
                $"{(enabled ? "启用" : "禁用")}“{plugin.Name}”失败",
                "操作失败"
            ),
            onFinally: () => this.runner.CompleteWithInvalidation(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Profiles)
        );
    }

    /// <summary>
    /// 清除未运行插件的启用状态，使其不再于启动时自动加载。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult StopAutoLoad(string pluginKey)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        var plugin = this.runtime.FindLocalPlugin(pluginKey);
        if (plugin == null)
            return CommandResult.Fail("未找到指定插件");

        if (!this.catalogQuery.GetPluginCapabilities(pluginKey).CanStopAutoLoad)
            return CommandResult.Fail("插件正在运行，或未设置为自动加载。");

        return this.runner.TrySubmitAsync
        (
            pm,
            PluginOperationRunner.GetLockKey(plugin),
            pluginKey,
            plugin.Name,
            PluginOperationKind.Disable,
            async opHandle =>
            {
                // 持有操作锁后再检查，避免与进行中的加载竞争。
                if (!this.catalogQuery.GetPluginCapabilities(pluginKey).CanStopAutoLoad)
                {
                    const string MESSAGE = "插件正在运行，或未设置为自动加载。";
                    opHandle.MarkFailed(PluginErrorCategory.PreconditionFailed, MESSAGE);
                    InstallerRuntimeContext.NotifyUser(MESSAGE, "操作失败", NotificationType.Error);
                    return;
                }

                await prof.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false)
                          .ConfigureAwait(false);
                opHandle.MarkCompleted();
                InstallerRuntimeContext.NotifyUser($"{plugin.Manifest.Name} 已不再自动加载，重新启用即可恢复", "插件安装器", NotificationType.Success);
            },
            (opHandle, ex) => this.runner.FailAndNotify(opHandle, ex, $"取消“{plugin.Name}”自动加载失败", "操作失败"),
            onFinally: () => this.runner.CompleteWithInvalidation(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Profiles)
        );
    }

    /// <summary>
    /// 卸载或切换指定插件的计划删除状态。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitUninstall(string pluginKey)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        var plugin = this.runtime.FindLocalPlugin(pluginKey);

        switch (plugin)
        {
            case null:
                return CommandResult.Fail("未找到指定插件");
            case LocalDevPlugin { State: PluginState.Loading or PluginState.Unloading }:
                return CommandResult.Fail("本地插件正在加载或卸载，请稍候");
            case LocalDevPlugin devPlugin:
                return this.runner.TrySubmitAsync
                (
                    pm,
                    PluginOperationRunner.GetLockKey(devPlugin),
                    pluginKey,
                    devPlugin.Name,
                    PluginOperationKind.Uninstall,
                    async opHandle =>
                    {
                        await pm.RemoveDevPluginAsync(devPlugin).ConfigureAwait(false);
                        opHandle.MarkCompleted();
                        this.runtime.MarkCatalogDirty(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Profiles);
                        InstallerRuntimeContext.NotifyUser($"已移除本地插件“{devPlugin.Name}”。", "已移除", NotificationType.Info);
                    },
                    (opHandle, ex) =>
                    {
                        this.runner.FailAndNotify(opHandle, ex, $"移除本地插件“{devPlugin.Name}”失败", "移除失败");
                        this.runtime.NotifyStateChanged(InstallerStateChangeKind.Catalog);
                    }
                );
        }

        if (plugin.State == PluginState.Loaded)
            return CommandResult.Fail("请先禁用此插件再删除");

        if (!pm.OperationTracker.TryBegin
            (
                PluginOperationRunner.GetLockKey(plugin),
                pluginKey,
                plugin.Name,
                PluginOperationKind.Uninstall,
                null,
                null,
                out var handle
            ))
            return CommandResult.Fail("此插件正在操作中");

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
                this.runtime.MarkCatalogDirty(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos | InstallerStateChangeKind.Profiles);
                return CommandResult.Ok(opHandle.OperationId);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "删除插件 {InternalName} 失败", plugin.InternalName);
                var (category, message) = PluginOperationTracker.ClassifyException(ex);
                opHandle.MarkFailed(category, message);
                return CommandResult.Fail(message, category, opHandle.OperationId);
            }
        }
    }

    /// <summary>
    /// 重置插件配置并在已安装时重载插件。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitResetConfig(string pluginKey)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        var (localPlugin, remoteManifest) = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var local = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
                var remote = local == null ?
                                 currentCatalog.AvailableByKey.GetValueOrDefault(pluginKey) :
                                 null;
                return (local, remote);
            }
        );

        if (localPlugin == null && remoteManifest == null)
            return CommandResult.Fail("未找到指定插件");

        var displayName  = localPlugin?.Name         ?? remoteManifest!.Name;
        var internalName = localPlugin?.InternalName ?? remoteManifest!.InternalName;
        var lockKey = localPlugin != null ?
                          PluginOperationRunner.GetLockKey(localPlugin) :
                          PluginOperationKeys.GetLockKeyForRegular(internalName);

        return this.runner.TrySubmitAsync
        (
            pm,
            lockKey,
            pluginKey,
            displayName,
            PluginOperationKind.ResetConfig,
            async opHandle =>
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
                InstallerRuntimeContext.NotifyUser($"重置了“{displayName}”的配置。", "配置已重置", NotificationType.Success);
            },
            (opHandle, ex) => this.runner.FailAndNotify(opHandle, ex, $"重置“{displayName}”的配置时失败", "配置重置失败"),
            onFinally: () => this.runner.CompleteWithInvalidation()
        );
    }

    /// <summary>
    /// 按仓库批量启用或禁用已安装插件。
    /// </summary>
    /// <param name="repoURL">仓库地址或开发版固定键。</param>
    /// <param name="enabled">目标启用状态。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitBatchSetEnabledByRepo(string repoURL, bool enabled)
    {
        var pm   = this.runtime.GetPluginManager();
        var prof = this.runtime.GetProfileManager();
        if (pm == null || prof == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        if (pm.SafeMode)
            return CommandResult.Fail("安全模式下无法更改插件状态");

        if (prof.IsBusy)
            return CommandResult.Fail("合集正在应用中，请稍候");

        var targets = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                List<LocalPlugin> matched = [];

                foreach (var plugin in currentCatalog.Installed)
                {
                    if (!PluginOperationRunner.MatchesRepoKey(plugin, repoURL))
                        continue;

                    var caps = PluginCapabilities.ForInstalled(currentCatalog, plugin, pm, prof, this.runtime.Configuration);
                    if (enabled ?
                            caps.CanEnable :
                            caps.CanDisable)
                        matched.Add(plugin);
                }

                return matched;
            }
        );

        if (targets.Count == 0)
            return CommandResult.Fail
            (
                enabled ?
                    "该来源没有可启用的插件" :
                    "该来源没有可禁用的插件"
            );

        var batchID = Guid.NewGuid();
        _ = Task.Run
        (async () =>
            {
                var succeeded = 0;
                var failed    = 0;
                var skipped   = 0;

                foreach (var plugin in targets)
                {
                    var lockKey   = PluginOperationRunner.GetLockKey(plugin);
                    var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
                    var kind = enabled ?
                                   PluginOperationKind.Enable :
                                   PluginOperationKind.Disable;

                    if (!pm.OperationTracker.TryBegin(lockKey, pluginKey, plugin.Name, kind, batchID, null, out var handle))
                    {
                        skipped++;
                        continue;
                    }

                    using (handle!)
                    {
                        try
                        {
                            var applied = await SetPluginEnabledCoreAsync(pm, prof, plugin, enabled, handle, batchID)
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

                this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Profiles);

                var title = enabled ?
                                "批量启用" :
                                "批量禁用";
                if (failed > 0 || skipped > 0)
                    InstallerRuntimeContext.NotifyUser
                        ($"已{(enabled ? "启用" : "禁用")} {succeeded} 个插件，{failed} 个失败，{skipped} 个因正在操作中而跳过", title, NotificationType.Warning);
                else
                    InstallerRuntimeContext.NotifyUser($"已{(enabled ? "启用" : "禁用")} {succeeded} 个插件", title, NotificationType.Success);
            }
        );

        return CommandResult.Ok();
    }

    /// <summary>
    /// 按仓库批量更新可更新的已安装插件（仅检查目标仓库自身的刷新状态）。
    /// </summary>
    /// <param name="repoURL">仓库地址或开发版固定键。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult SubmitBatchUpdateByRepo(string repoURL)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        if (pm.SafeMode)
            return CommandResult.Fail("安全模式下无法更新插件");

        var isDevRepo = repoURL is PluginCatalog.DEV_PLUGIN_REPO_KEY or SpecialPluginSource.DevPlugin;
        var prof      = this.runtime.GetProfileManager();

        var (repoRefreshing, targets) = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                if (!isDevRepo && currentCatalog.IsRepoRefreshing(repoURL))
                    return (true, new List<AvailablePluginUpdate>());

                List<AvailablePluginUpdate> list = [];

                foreach (var plugin in currentCatalog.Installed)
                {
                    if (!PluginOperationRunner.MatchesRepoKey(plugin, repoURL))
                        continue;

                    var caps = PluginCapabilities.ForInstalled(currentCatalog, plugin, pm, prof, this.runtime.Configuration);
                    if (caps.CanUpdate && currentCatalog.UpdatesByPlugin.TryGetValue(plugin, out var update))
                        list.Add(update);
                }

                return (false, list);
            }
        );

        if (repoRefreshing)
            return CommandResult.Fail("该仓库正在刷新，请稍候");

        if (targets.Count == 0)
            return CommandResult.Fail("该来源没有可更新的插件");

        this.RunBatchUpdate(pm, targets, false);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 提交指定插件的用户反馈。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="isTesting">是否为测试版反馈。</param>
    /// <param name="body">反馈正文。</param>
    /// <param name="contact">联系方式。</param>
    /// <param name="includeException">是否附带最近异常。</param>
    public void SubmitFeedback(string pluginKey, bool isTesting, string body, string contact, bool includeException)
    {
        var pm = this.runtime.GetPluginManager();

        if (pm == null || string.IsNullOrEmpty(pluginKey))
        {
            InstallerRuntimeContext.NotifyUser("无法发送反馈：未找到目标插件", "发送反馈", NotificationType.Error);
            return;
        }

        var manifest = this.runtime.WithCatalog(pm, currentCatalog => currentCatalog.FindRemoteManifestForFeedback(pluginKey));

        if (manifest == null)
        {
            InstallerRuntimeContext.NotifyUser("无法发送反馈：未找到目标插件的仓库信息", "发送反馈", NotificationType.Error);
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

                            InstallerRuntimeContext.NotifyUser("无法发送反馈", "发送反馈", NotificationType.Error);
                        }
                        else
                        {
                            InstallerRuntimeContext.NotifyUser("反馈已成功发送", "发送反馈", NotificationType.Success);
                        }
                    }
                );
    }

    private static async Task<bool> SetPluginEnabledCoreAsync
    (
        PluginManager                          pm,
        ProfileManager                         prof,
        LocalPlugin                            plugin,
        bool                                   enabled,
        PluginOperationTracker.OperationHandle handle,
        Guid?                                  batchID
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
                               batchID,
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
                                  batchID,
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

    private CommandResult SubmitUpdateCore(string pluginKey, bool enableAfterUpdate)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return CommandResult.Fail("插件管理器尚未就绪");

        if (pm.SafeMode)
            return CommandResult.Fail("安全模式下无法更新插件");

        var (plugin, update, repoRefreshing) = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var found = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
                var foundUpdate = found != null ?
                                      currentCatalog.UpdatesByPlugin.GetValueOrDefault(found) :
                                      null;
                var refreshing = foundUpdate != null && currentCatalog.IsRepoRefreshing(foundUpdate.UpdateManifest.SourceRepo.PluginMasterUrl);
                return (found, foundUpdate, refreshing);
            }
        );

        if (plugin == null || plugin.IsDev)
            return CommandResult.Fail("未找到可更新的插件");

        if (update == null)
            return CommandResult.Fail("此插件当前没有可用更新");

        if (repoRefreshing)
            return CommandResult.Fail("该仓库正在刷新，请稍候");

        var lockKey = PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);

        return this.runner.TrySubmitAsync
        (
            pm,
            lockKey,
            pluginKey,
            plugin.Name,
            PluginOperationKind.Update,
            async opHandle =>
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

                switch (result.Status)
                {
                    case PluginUpdateStatus.StatusKind.Success:
                        this.runtime.RecordRecentUpdateResult(plugin.InternalName, true, markCatalogDirty: true);
                        break;
                    case PluginUpdateStatus.StatusKind.Canceled:
                    case PluginUpdateStatus.StatusKind.AlreadyUpToDate:
                        this.runtime.RecordRecentUpdateResult(plugin.InternalName, null, markCatalogDirty: false);
                        break;
                    default:
                        this.runtime.RecordRecentUpdateResult(plugin.InternalName, false, markCatalogDirty: false);
                        break;
                }

                switch (result.Status)
                {
                    case PluginUpdateStatus.StatusKind.Success:
                        if (result.EnableAfterUpdateFailed)
                            InstallerRuntimeContext.NotifyUser($"已更新“{plugin.Name}”，但启用失败。", "启用失败", NotificationType.Warning);
                        else if (result.EnabledAfterUpdate)
                            InstallerRuntimeContext.NotifyUser($"已更新并启用“{plugin.Name}”。", "插件已更新并启用", NotificationType.Success);
                        else
                            InstallerRuntimeContext.NotifyUser($"已更新“{plugin.Name}”。", "插件已更新", NotificationType.Success);
                        break;
                    case PluginUpdateStatus.StatusKind.AlreadyUpToDate:
                        InstallerRuntimeContext.NotifyUser($"“{plugin.Name}”已是最新版本。", "无需更新", NotificationType.Info);
                        break;
                    case PluginUpdateStatus.StatusKind.Canceled:
                        InstallerRuntimeContext.NotifyUser($"已取消更新“{plugin.Name}”。", "已取消", NotificationType.Info);
                        break;
                    default:
                        InstallerRuntimeContext.NotifyUser
                            ($"更新“{plugin.Name}”失败（{PluginOperationRunner.GetUpdateStatusText(result.Status)}）。", "更新失败", NotificationType.Error);
                        break;
                }

                this.runtime.NotifyStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos | InstallerStateChangeKind.Preferences);
            },
            (opHandle, ex) =>
            {
                this.runner.FailAndNotify(opHandle, ex, $"更新“{plugin.Name}”失败", "更新失败");
                this.runtime.RecordRecentUpdateResult(plugin.InternalName, false, markCatalogDirty: false);
                this.runtime.NotifyStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Preferences);
            },
            onCanceled: _ =>
            {
                this.runtime.RecordRecentUpdateResult(plugin.InternalName, null, markCatalogDirty: false);
                this.runtime.NotifyStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Preferences);
            },
            retryHandler: _ =>
            {
                PluginOperationRunner.EnsureRetrySubmitted
                (
                    this.SubmitUpdateCore(pluginKey, enableAfterUpdate),
                    "重试更新失败",
                    "更新失败"
                );
                return Task.CompletedTask;
            }
        );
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

                    this.runtime.RecordBatchUpdateResults
                    (
                        successes.Select(s => s.AffectedPlugin.InternalName),
                        canceled.Select(c => c.AffectedPlugin.InternalName),
                        failures.Select(f => f.AffectedPlugin.InternalName)
                    );

                    if (successes.Count > 0)
                    {
                        if (printChatLog)
                            pm.PrintUpdatedPlugins(successes, "更新了插件。");

                        InstallerRuntimeContext.NotifyUser
                        (
                            $"更新了 {successes.Count} 个插件。\n\n{string.Join("，", successes.Select(x => x.AffectedPlugin.InternalName))}",
                            "更新已安装",
                            NotificationType.Success
                        );
                    }

                    if (failures.Count > 0)
                    {
                        InstallerRuntimeContext.NotifyUser
                        (
                            $"有 {failures.Count} 个插件更新失败：\n{string.Join("，", failures.Select(x => x.AffectedPlugin.InternalName))}",
                            "部分插件更新失败",
                            NotificationType.Error
                        );
                    }
                    else if (successes.Count == 0 && canceled.Count == 0)
                        InstallerRuntimeContext.NotifyUser("没有插件需要更新", "批量更新", NotificationType.Info);

                    this.runtime.NotifyStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos | InstallerStateChangeKind.Preferences);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "批量更新插件失败");
                    var (_, message) = PluginOperationTracker.ClassifyException(ex);
                    InstallerRuntimeContext.NotifyUser($"更新插件失败：{message}", "更新失败", NotificationType.Error);
                    this.runtime.NotifyStateChanged(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Repos);
                }
            }
        );
}
