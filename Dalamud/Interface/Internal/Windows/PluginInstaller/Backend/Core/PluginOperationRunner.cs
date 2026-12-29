using System.Threading;
using System.Threading.Tasks;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Exceptions;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;

/// <summary>
///     统一封装插件后台操作的锁获取、异步调度、取消/异常分类与完成通知骨架。
/// </summary>
internal sealed class PluginOperationRunner
{
    private static readonly ModuleLog Log = ModuleLog.Create<PluginOperationRunner>();

    private readonly InstallerRuntimeContext runtime;

    /// <summary>
    ///     Initializes a new instance of the <see cref="PluginOperationRunner" /> class.
    /// </summary>
    /// <param name="inRuntime">共享运行时上下文。</param>
    public PluginOperationRunner(InstallerRuntimeContext inRuntime) =>
        runtime = inRuntime ?? throw new ArgumentNullException(nameof(inRuntime));

    /// <summary>
    ///     获取本地插件的操作互斥锁键。
    /// </summary>
    /// <param name="plugin">本地插件。</param>
    /// <returns>互斥锁键。</returns>
    public static string GetLockKey(LocalPlugin plugin) =>
        plugin.IsDev ?
            PluginOperationKeys.GetLockKeyForDev(plugin.EffectiveWorkingPluginId) :
            PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);

    /// <summary>
    ///     判断本地插件是否匹配指定仓库键（包含开发版插件固定键）。
    /// </summary>
    /// <param name="plugin">本地插件。</param>
    /// <param name="repoURL">仓库地址或开发版固定键。</param>
    /// <returns>匹配时返回 <see langword="true" />。</returns>
    public static bool MatchesRepoKey(LocalPlugin plugin, string repoURL)
    {
        if (repoURL is PluginCatalog.DEV_PLUGIN_REPO_KEY or SpecialPluginSource.DevPlugin)
            return plugin.IsDev;

        return !plugin.IsDev && string.Equals(plugin.Manifest.InstalledFromUrl, repoURL, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    ///     校验重试提交结果；若前置条件不满足则发通知并抛出异常以保留失败项供后续再次重试。
    /// </summary>
    /// <param name="result">重试提交结果。</param>
    /// <param name="message">失败前缀文案。</param>
    /// <param name="title">通知标题。</param>
    public static void EnsureRetrySubmitted(CommandResult result, string message, string title)
    {
        if (result.Success)
            return;

        InstallerRuntimeContext.NotifyUser($"{message}：{result.ErrorMessage}", title, NotificationType.Error);
        throw new PluginPreconditionFailedException(result.ErrorMessage ?? message);
    }

    /// <summary>
    ///     获取插件更新状态对应的中文说明文本。
    /// </summary>
    /// <param name="status">更新状态。</param>
    /// <returns>中文状态说明。</returns>
    public static string GetUpdateStatusText(PluginUpdateStatus.StatusKind status) => status switch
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

    /// <summary>
    ///     提交一个受 <see cref="PluginOperationTracker" /> 跟踪的单插件后台异步任务。
    /// </summary>
    /// <param name="pm">插件管理器。</param>
    /// <param name="lockKey">互斥锁键。</param>
    /// <param name="pluginKey">插件唯一键。</param>
    /// <param name="displayName">显示名称。</param>
    /// <param name="kind">操作类型。</param>
    /// <param name="executeAsync">后台执行逻辑。</param>
    /// <param name="onError">发生未处理异常时的收尾回调。</param>
    /// <param name="onCanceled">取消时的可选回调。</param>
    /// <param name="onFinally">无论成败均执行的收尾回调。</param>
    /// <param name="retryHandler">可选重试委托。</param>
    /// <returns>命令提交结果。</returns>
    public CommandResult TrySubmitAsync
    (
        PluginManager                                             pm,
        string                                                    lockKey,
        string                                                    pluginKey,
        string                                                    displayName,
        PluginOperationKind                                       kind,
        Func<PluginOperationTracker.OperationHandle, Task>        executeAsync,
        Action<PluginOperationTracker.OperationHandle, Exception> onError,
        Action<PluginOperationTracker.OperationHandle>?           onCanceled   = null,
        Action?                                                   onFinally    = null,
        Func<CancellationToken, Task>?                            retryHandler = null
    )
    {
        if (!pm.OperationTracker.TryBegin
            (
                lockKey,
                pluginKey,
                displayName,
                kind,
                null,
                retryHandler,
                out var handle
            ))
            return CommandResult.Fail("此插件正在操作中。");

        var opHandle    = handle!;
        var operationID = opHandle.OperationId;

        _ = Task.Run
        (async () =>
            {
                using (opHandle)
                {
                    try
                    {
                        await executeAsync(opHandle).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        opHandle.MarkCanceled();
                        onCanceled?.Invoke(opHandle);
                    }
                    catch (Exception ex)
                    {
                        Log.Error(ex, "插件操作 {Kind}（{DisplayName}）失败", kind, displayName);
                        onError(opHandle, ex);
                    }
                    finally
                    {
                        onFinally?.Invoke();
                    }
                }
            }
        );

        return CommandResult.Ok(operationID);
    }

    /// <summary>
    ///     标记失败并发送通用错误通知。
    /// </summary>
    /// <param name="opHandle">操作句柄。</param>
    /// <param name="ex">异常实例。</param>
    /// <param name="messagePrefix">通知正文前缀（如“禁用“XXX”失败”）。</param>
    /// <param name="notificationTitle">通知标题。</param>
    public void FailAndNotify
    (
        PluginOperationTracker.OperationHandle opHandle,
        Exception                              ex,
        string                                 messagePrefix,
        string                                 notificationTitle
    )
    {
        var (category, message) = PluginOperationTracker.ClassifyException(ex);
        opHandle.MarkFailed(category, message);
        InstallerRuntimeContext.NotifyUser($"{messagePrefix}：{message}", notificationTitle, NotificationType.Error);
    }

    /// <summary>
    ///     在完成常规变更后刷新列表与详情缓存并通知状态变更。
    /// </summary>
    /// <param name="changeKind">变更类别。</param>
    public void CompleteWithInvalidation(InstallerStateChangeKind changeKind = InstallerStateChangeKind.Catalog) =>
        runtime.InvalidateListAndDetail(changeKind);
}
