using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Exceptions;
using Dalamud.Utility.Internal;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// Tracks active and recent plugin operations, enforces per-plugin mutual exclusion,
/// and limits concurrent downloads.
/// </summary>
internal sealed class PluginOperationTracker
{
    private const int MaxRecentOperations      = 50;
    private const int DownloadNotifyThrottleMs = 100;

    private static readonly ModuleLog Log = ModuleLog.Create<PluginOperationTracker>();

    private readonly SemaphoreSlim                                  downloadSemaphore;
    private readonly ConcurrentDictionary<string, TrackedOperation> activeByLockKey  = new(StringComparer.Ordinal);
    private readonly Lock                                           recentLock       = new();
    private readonly List<RecentOperation>                          recentOperations = [];

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginOperationTracker"/> class.
    /// </summary>
    /// <param name="maxConcurrentDownloads">Maximum number of concurrent downloads allowed.</param>
    public PluginOperationTracker(int maxConcurrentDownloads = 3)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxConcurrentDownloads, 1);
        this.downloadSemaphore = new SemaphoreSlim(maxConcurrentDownloads, maxConcurrentDownloads);
    }

    /// <summary>
    /// Raised when any tracked operation is started, updated, completed, canceled, or cleared.
    /// Always invoked outside internal locks.
    /// </summary>
    public event Action? OperationsChanged;

    /// <summary>
    /// Gets a value indicating whether any plugin operation is currently active.
    /// </summary>
    public bool HasActiveOperations => !this.activeByLockKey.IsEmpty;

    /// <summary>
    /// Classifies an exception into a <see cref="PluginErrorCategory"/> and localized user-facing message.
    /// </summary>
    /// <param name="ex">The exception to classify.</param>
    /// <param name="stage">Optional lifecycle stage where the exception occurred.</param>
    /// <returns>The error category and message.</returns>
    public static (PluginErrorCategory Category, string Message) ClassifyException(Exception ex, PluginOperationStage? stage = null) =>
        ex switch
        {
            OperationCanceledException => (PluginErrorCategory.Canceled, "已取消"),
            TimeoutException           => (PluginErrorCategory.NetworkTimeout, "下载超时，请检查网络或稍后重试"),
            HttpRequestException { StatusCode: HttpStatusCode.NotFound } =>
                (PluginErrorCategory.HttpNotFound, "下载文件不存在，可能是仓库链接已失效"),
            HttpRequestException hre when hre.StatusCode is { } statusCode =>
                (PluginErrorCategory.HttpError, $"下载失败（HTTP {(int)statusCode}），请检查网络或稍后重试"),
            HttpRequestException =>
                (PluginErrorCategory.HttpError, "下载失败，发生网络错误，请检查网络或稍后重试"),
            InvalidDataException              => (PluginErrorCategory.CorruptArchive, "插件包损坏，请重新下载"),
            IOException ioEx                  => ClassifyIoException(ioEx, stage),
            PluginPreconditionFailedException => (PluginErrorCategory.PreconditionFailed, ex.Message),
            _ => (PluginErrorCategory.Unknown, string.IsNullOrWhiteSpace(ex.Message) ?
                                                   "发生未知错误" :
                                                   ex.Message),
        };

    private static (PluginErrorCategory Category, string Message) ClassifyIoException(IOException ioEx, PluginOperationStage? stage)
    {
        var hr = ioEx.HResult;
        if (hr is unchecked((int)0x80070070) or unchecked((int)0x80070027))
            return (PluginErrorCategory.IoError, "磁盘空间不足，无法完成操作");

        if (hr is unchecked((int)0x80070020) or unchecked((int)0x80070021))
            return (PluginErrorCategory.FileInUse, "插件文件正在使用，无法完成操作");

        if (stage == PluginOperationStage.Downloading || HasInnerException<SocketException>(ioEx))
            return (PluginErrorCategory.HttpError, "下载连接中断，请检查网络或稍后重试");

        return (
                   PluginErrorCategory.IoError,
                   string.IsNullOrWhiteSpace(ioEx.Message) ?
                       "文件读写失败，请检查磁盘权限或空间" :
                       $"文件读写失败：{ioEx.Message}");
    }

    private static bool HasInnerException<TException>(Exception ex)
        where TException : Exception
    {
        var current = ex.InnerException;

        while (current != null)
        {
            if (current is TException)
                return true;
            current = current.InnerException;
        }

        return false;
    }

    /// <summary>
    /// Acquires a download concurrency slot. Dispose the returned handle when the download finishes.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token while waiting for a slot.</param>
    /// <returns>A disposable handle that releases the slot.</returns>
    public async Task<IDisposable> AcquireDownloadSlotAsync(CancellationToken cancellationToken = default)
    {
        await this.downloadSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new SemaphoreReleaser(this.downloadSemaphore);
    }

    /// <summary>
    /// Attempts to begin tracking a new operation for <paramref name="lockKey"/>.
    /// Fails if another operation with the same lock key is already active.
    /// </summary>
    /// <param name="lockKey">Canonical mutual-exclusion lock key.</param>
    /// <param name="pluginKey">Plugin identity key for UI association.</param>
    /// <param name="displayName">Display name shown in operation summaries.</param>
    /// <param name="kind">Operation kind.</param>
    /// <param name="batchId">Optional batch identifier.</param>
    /// <param name="retryAction">
    /// Optional retry delegate invoked by <see cref="TryRetry"/>. The delegate is responsible for
    /// initiating a new tracked operation (e.g., via <see cref="TryBegin"/> or <see cref="PluginManager"/>).
    /// </param>
    /// <param name="handle">The created operation handle when successful.</param>
    /// <returns><see langword="true"/> if the operation was registered; otherwise <see langword="false"/>.</returns>
    public bool TryBegin
    (
        string                         lockKey,
        string                         pluginKey,
        string                         displayName,
        PluginOperationKind            kind,
        Guid?                          batchId,
        Func<CancellationToken, Task>? retryAction,
        out OperationHandle?           handle
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(lockKey);

        var operation = new TrackedOperation
        (
            Guid.NewGuid(),
            batchId,
            lockKey,
            pluginKey,
            displayName,
            kind,
            retryAction
        );

        if (!this.activeByLockKey.TryAdd(lockKey, operation))
        {
            operation.Cts.Dispose();
            handle = null;
            return false;
        }

        handle = new OperationHandle(this, operation);
        this.RaiseOperationsChanged();
        return true;
    }

    /// <summary>
    /// Cancels an active operation if it exists and is currently in a cancellable stage.
    /// </summary>
    /// <param name="operationId">Operation ID to cancel.</param>
    /// <returns><see langword="true"/> if cancellation was triggered; otherwise <see langword="false"/>.</returns>
    public bool Cancel(Guid operationId)
    {
        var target = this.activeByLockKey.Values.FirstOrDefault(op => op.OperationId == operationId);
        if (target == null)
            return false;

        if (!target.TryCancel())
            return false;

        this.RaiseOperationsChanged();
        return true;
    }

    /// <summary>
    /// Requests cancellation of every active operation that is still in a cancellable stage.
    /// </summary>
    public void CancelAll()
    {
        var hadAny = false;
        foreach (var operation in this.activeByLockKey.Values)
            hadAny |= operation.TryCancel();

        if (hadAny)
            this.RaiseOperationsChanged();
    }

    /// <summary>
    /// Attempts to retry a failed operation from recent history if its plugin is not currently busy.
    /// </summary>
    /// <param name="operationId">Failed operation ID to retry.</param>
    /// <returns><see langword="true"/> if a background retry was started; otherwise <see langword="false"/>.</returns>
    public bool TryRetry(Guid operationId)
    {
        RecentOperation?               removedEntry = null;
        Func<CancellationToken, Task>? retryAction  = null;

        using (this.recentLock.EnterScope())
        {
            var index = this.recentOperations.FindIndex(r => r.Snapshot.OperationId == operationId);
            if (index < 0)
                return false;

            var entry = this.recentOperations[index];
            if (entry.Snapshot.Stage != PluginOperationStage.Failed || entry.RetryAction == null)
                return false;

            if (this.activeByLockKey.ContainsKey(entry.Snapshot.LockKey))
                return false;

            removedEntry = entry;
            retryAction  = entry.RetryAction;
            this.recentOperations.RemoveAt(index);
        }

        this.RaiseOperationsChanged();

        var retryStartedAtUtc = DateTimeOffset.UtcNow;
        _ = Task.Run
        (async () =>
            {
                try
                {
                    await retryAction(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "重试插件操作失败：{OperationId}", operationId);

                    if (removedEntry != null)
                    {
                        using (this.recentLock.EnterScope())
                        {
                            // If the retry got far enough to be tracked, its own entry already describes the failure.
                            // Only bring the original entry back if the retry never started a new operation.
                            if (!this.activeByLockKey.ContainsKey(removedEntry.Snapshot.LockKey) &&
                                !this.recentOperations.Any
                                (r => r.Snapshot.LockKey      == removedEntry.Snapshot.LockKey &&
                                      r.Snapshot.StartedAtUtc >= retryStartedAtUtc
                                ))
                            {
                                this.recentOperations.Insert(0, removedEntry);
                                this.TrimRecentOperationsLocked();
                            }
                        }

                        this.RaiseOperationsChanged();
                    }
                }
            }
        );

        return true;
    }

    /// <summary>
    /// Clears all finished (completed, canceled, and failed) operation snapshots.
    /// </summary>
    public void ClearFinished()
    {
        var hadAny = false;

        using (this.recentLock.EnterScope())
        {
            if (this.recentOperations.Count > 0)
            {
                this.recentOperations.Clear();
                hadAny = true;
            }
        }

        if (hadAny)
            this.RaiseOperationsChanged();
    }

    /// <summary>
    /// Gets snapshots of active and recent operations, ordered with active operations first.
    /// </summary>
    /// <returns>Read-only list of operation snapshots.</returns>
    public IReadOnlyList<PluginOperationSnapshot> GetSnapshots() => this.BuildSnapshots();

    /// <summary>
    /// Checks whether an operation is currently active for <paramref name="lockKey"/>.
    /// </summary>
    /// <param name="lockKey">Canonical lock key.</param>
    /// <returns><see langword="true"/> if busy; otherwise <see langword="false"/>.</returns>
    public bool IsPluginBusy(string lockKey) => this.activeByLockKey.ContainsKey(lockKey);

    /// <summary>
    /// Attempts to retrieve the active operation snapshot for <paramref name="lockKey"/>.
    /// </summary>
    /// <param name="lockKey">Canonical lock key.</param>
    /// <param name="snapshot">The active snapshot, if found.</param>
    /// <returns><see langword="true"/> if an active operation exists; otherwise <see langword="false"/>.</returns>
    public bool TryGetActiveSnapshot(string lockKey, out PluginOperationSnapshot? snapshot)
    {
        if (this.activeByLockKey.TryGetValue(lockKey, out var operation))
        {
            snapshot = operation.ToSnapshot();
            return true;
        }

        snapshot = null;
        return false;
    }

    private static bool IsCancellableStage(PluginOperationStage stage) =>
        stage is PluginOperationStage.Queued
            or PluginOperationStage.Downloading
            or PluginOperationStage.Extracting;

    private static bool IsTerminalStage(PluginOperationStage stage) =>
        stage is PluginOperationStage.Completed
            or PluginOperationStage.Failed
            or PluginOperationStage.Canceled;

    private IReadOnlyList<PluginOperationSnapshot> BuildSnapshots()
    {
        var active = this.activeByLockKey.Values
                         .Select(op => op.ToSnapshot())
                         .OrderBy(s => s.StartedAtUtc)
                         .ToList();

        List<PluginOperationSnapshot> finished;

        using (this.recentLock.EnterScope())
        {
            finished = this.recentOperations
                           .Select(r => r.Snapshot)
                           .OrderByDescending(s => s.FinishedAtUtc ?? s.StartedAtUtc)
                           .ToList();
        }

        if (finished.Count == 0)
            return active;

        var result = new List<PluginOperationSnapshot>(active.Count + finished.Count);
        result.AddRange(active);
        result.AddRange(finished);
        return result;
    }

    private void RaiseOperationsChanged()
    {
        this.OperationsChanged?.InvokeSafely();
    }

    private void CompleteOperation(TrackedOperation operation)
    {
        var snapshot = operation.FinalizeForDispose();

        this.activeByLockKey.TryRemove(new KeyValuePair<string, TrackedOperation>(operation.LockKey, operation));

        var retryAction = snapshot.Stage == PluginOperationStage.Failed ?
                              operation.GetRetryAction() :
                              null;

        using (this.recentLock.EnterScope())
        {
            this.recentOperations.Add(new RecentOperation(snapshot, retryAction));
            this.TrimRecentOperationsLocked();
        }

        operation.Cts.Dispose();
        this.RaiseOperationsChanged();
    }

    private void TrimRecentOperationsLocked()
    {
        while (this.recentOperations.Count > MaxRecentOperations)
        {
            // Prefer evicting completed/canceled items before failed items.
            var evictIndex = this.recentOperations.FindIndex(r => r.Snapshot.Stage != PluginOperationStage.Failed);
            if (evictIndex < 0)
                evictIndex = 0;

            this.recentOperations.RemoveAt(evictIndex);
        }
    }

    /// <summary>
    /// Handle representing an active tracked operation. Dispose to release its lock key.
    /// </summary>
    internal sealed class OperationHandle : IDisposable
    {
        private readonly PluginOperationTracker tracker;
        private readonly TrackedOperation       operation;
        private          int                    disposed;

        internal OperationHandle(PluginOperationTracker tracker, TrackedOperation operation)
        {
            this.tracker   = tracker;
            this.operation = operation;
        }

        /// <summary>
        /// Gets the unique operation identifier.
        /// </summary>
        public Guid OperationId => this.operation.OperationId;

        /// <summary>
        /// Gets the cancellation token linked to this operation.
        /// </summary>
        public CancellationToken Token => this.operation.Cts.Token;

        /// <summary>
        /// Updates the current lifecycle stage and cancellation eligibility.
        /// </summary>
        /// <param name="stage">New stage.</param>
        public void UpdateStage(PluginOperationStage stage)
        {
            if (Volatile.Read(ref this.disposed) != 0)
                return;

            if (this.operation.UpdateStage(stage))
                this.tracker.RaiseOperationsChanged();
        }

        /// <summary>
        /// Atomically transitions the operation into a non-cancellable commit stage if cancellation has not been requested.
        /// </summary>
        /// <param name="stage">Commit stage to enter.</param>
        /// <returns><see langword="true"/> if the commit transition succeeded; otherwise <see langword="false"/>.</returns>
        public bool TryBeginCommit(PluginOperationStage stage)
        {
            if (Volatile.Read(ref this.disposed) != 0)
                return false;

            if (!this.operation.TryBeginCommit(stage))
                return false;

            this.tracker.RaiseOperationsChanged();
            return true;
        }

        /// <summary>
        /// Reports download progress, throttled to reduce UI churn.
        /// </summary>
        /// <param name="progress">Latest download progress snapshot.</param>
        public void ReportDownload(DownloadProgress progress)
        {
            if (Volatile.Read(ref this.disposed) != 0)
                return;

            if (this.operation.UpdateDownload(progress))
                this.tracker.RaiseOperationsChanged();
        }

        /// <summary>
        /// Clears any retry delegate attached to this operation so a failed state cannot be retried.
        /// </summary>
        public void DisableRetry()
        {
            if (Volatile.Read(ref this.disposed) != 0)
                return;

            this.operation.DisableRetry();
            this.tracker.RaiseOperationsChanged();
        }

        /// <summary>
        /// Gets the current immutable snapshot of this operation.
        /// </summary>
        /// <returns>The current operation snapshot.</returns>
        public PluginOperationSnapshot GetSnapshot() => this.operation.ToSnapshot();

        /// <summary>
        /// Marks the operation as completed.
        /// </summary>
        public void MarkCompleted()
        {
            if (this.operation.MarkTerminal(PluginOperationStage.Completed, PluginErrorCategory.None, null))
                this.tracker.RaiseOperationsChanged();
        }

        /// <summary>
        /// Marks the operation as failed with an error category and message.
        /// </summary>
        /// <param name="category">Error category.</param>
        /// <param name="message">User-facing error message.</param>
        public void MarkFailed(PluginErrorCategory category, string message)
        {
            if (this.operation.MarkTerminal(PluginOperationStage.Failed, category, message))
                this.tracker.RaiseOperationsChanged();
        }

        /// <summary>
        /// Marks the operation as canceled.
        /// </summary>
        public void MarkCanceled()
        {
            if (this.operation.MarkTerminal(PluginOperationStage.Canceled, PluginErrorCategory.Canceled, "已取消"))
                this.tracker.RaiseOperationsChanged();
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref this.disposed, 1) != 0)
                return;

            this.tracker.CompleteOperation(this.operation);
        }
    }

    internal sealed class TrackedOperation
    (
        Guid                           operationId,
        Guid?                          batchId,
        string                         lockKey,
        string                         pluginKey,
        string                         displayName,
        PluginOperationKind            kind,
        Func<CancellationToken, Task>? retryAction
    )
    {
        private readonly Lock           opLock               = new();
        private readonly DateTimeOffset startedAtUtc         = DateTimeOffset.UtcNow;
        private readonly bool           supportsCancellation = kind is PluginOperationKind.Install or PluginOperationKind.Update;

        private PluginOperationStage           stage = PluginOperationStage.Queued;
        private DownloadProgress?              download;
        private bool                           canCancel = kind is PluginOperationKind.Install or PluginOperationKind.Update;
        private bool                           cancelRequested;
        private Func<CancellationToken, Task>? retryAction   = retryAction;
        private PluginErrorCategory            errorCategory = PluginErrorCategory.None;
        private string?                        errorMessage;
        private DateTimeOffset?                finishedAtUtc;
        private bool                           terminalMarked;
        private long                           lastDownloadNotifyTick;

        public Guid OperationId { get; } = operationId;

        public string LockKey { get; } = lockKey;

        public CancellationTokenSource Cts { get; } = new();

        public void DisableRetry()
        {
            using (this.opLock.EnterScope())
                this.retryAction = null;
        }

        public Func<CancellationToken, Task>? GetRetryAction()
        {
            using (this.opLock.EnterScope())
                return this.retryAction;
        }

        internal bool TryCancel()
        {
            using (this.opLock.EnterScope())
            {
                if (!this.canCancel || this.terminalMarked || this.cancelRequested)
                    return false;

                this.cancelRequested = true;
                this.canCancel       = false;
            }

            try
            {
                this.Cts.Cancel();
                return true;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        public bool CanCancelNow()
        {
            using (this.opLock.EnterScope())
                return this.canCancel && !this.terminalMarked && !this.cancelRequested;
        }

        public bool UpdateStage(PluginOperationStage newStage)
        {
            using (this.opLock.EnterScope())
            {
                if (this.terminalMarked)
                    return false;

                if (IsTerminalStage(newStage))
                {
                    this.stage          = newStage;
                    this.canCancel      = false;
                    this.finishedAtUtc  = DateTimeOffset.UtcNow;
                    this.terminalMarked = true;
                    return true;
                }

                this.stage     = newStage;
                this.canCancel = this.supportsCancellation && !this.cancelRequested && IsCancellableStage(newStage);
                return true;
            }
        }

        public bool TryBeginCommit(PluginOperationStage stage)
        {
            using (this.opLock.EnterScope())
            {
                if (this.cancelRequested || this.terminalMarked)
                    return false;

                this.canCancel = false;
                this.stage     = stage;
                return true;
            }
        }

        public bool UpdateDownload(DownloadProgress progress)
        {
            using (this.opLock.EnterScope())
            {
                if (this.terminalMarked)
                    return false;

                // Progress<T> posts to the thread pool, so reports may arrive out of order.
                if (this.download is { } previous && progress.BytesReceived < previous.BytesReceived)
                    return false;

                this.download = progress;

                var now     = Environment.TickCount64;
                var isFinal = progress.TotalBytes is > 0 && progress.BytesReceived >= progress.TotalBytes.Value;
                if (!isFinal && now - this.lastDownloadNotifyTick < DownloadNotifyThrottleMs)
                    return false;

                this.lastDownloadNotifyTick = now;
                return true;
            }
        }

        public bool MarkTerminal(PluginOperationStage terminalStage, PluginErrorCategory category, string? message)
        {
            using (this.opLock.EnterScope())
            {
                if (this.terminalMarked)
                    return false;

                this.stage          = terminalStage;
                this.canCancel      = false;
                this.errorCategory  = category;
                this.errorMessage   = message;
                this.finishedAtUtc  = DateTimeOffset.UtcNow;
                this.terminalMarked = true;
                return true;
            }
        }

        public PluginOperationSnapshot FinalizeForDispose()
        {
            using (this.opLock.EnterScope())
            {
                if (!this.terminalMarked)
                {
                    if (this.cancelRequested || this.Cts.IsCancellationRequested)
                    {
                        this.stage         = PluginOperationStage.Canceled;
                        this.errorCategory = PluginErrorCategory.Canceled;
                        this.errorMessage  = "已取消";
                    }
                    else
                    {
                        this.stage         = PluginOperationStage.Failed;
                        this.errorCategory = PluginErrorCategory.Unknown;
                        this.errorMessage  = "操作未正常完成";
                    }

                    this.canCancel      = false;
                    this.finishedAtUtc  = DateTimeOffset.UtcNow;
                    this.terminalMarked = true;
                }

                return this.BuildSnapshotLocked();
            }
        }

        public PluginOperationSnapshot ToSnapshot()
        {
            using (this.opLock.EnterScope())
                return this.BuildSnapshotLocked();
        }

        private PluginOperationSnapshot BuildSnapshotLocked() =>
            new
            (
                this.OperationId,
                batchId,
                this.LockKey,
                pluginKey,
                displayName,
                kind,
                this.stage,
                this.download,
                this.canCancel,
                this.stage == PluginOperationStage.Failed && this.retryAction != null,
                this.errorCategory,
                this.errorMessage,
                this.startedAtUtc,
                this.finishedAtUtc
            );
    }

    private sealed record RecentOperation
    (
        PluginOperationSnapshot        Snapshot,
        Func<CancellationToken, Task>? RetryAction
    );

    private sealed class SemaphoreReleaser
    (
        SemaphoreSlim semaphore
    ) : IDisposable
    {
        private SemaphoreSlim? semaphore = semaphore;

        public void Dispose() => Interlocked.Exchange(ref this.semaphore, null)?.Release();
    }
}
