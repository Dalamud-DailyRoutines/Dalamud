using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Plugin.Internal;
using Xunit;

namespace Dalamud.Test.Plugin;

public class PluginOperationTrackerTests
{
    [Fact]
    public void TryBegin_RegularPlugin_IsMutuallyExclusiveIgnoringCase()
    {
        var tracker = new PluginOperationTracker();
        var lowerKey = PluginOperationKeys.GetLockKeyForRegular("sampleplugin");
        var mixedKey = PluginOperationKeys.GetLockKeyForRegular("SamplePlugin");

        Assert.True(tracker.TryBegin(lowerKey, "remote:a|SamplePlugin", "Sample", PluginOperationKind.Install, null, null, out var first));
        Assert.NotNull(first);
        Assert.True(tracker.IsPluginBusy(mixedKey));

        Assert.False(tracker.TryBegin(mixedKey, "remote:a|SamplePlugin", "Sample", PluginOperationKind.Update, null, null, out var second));
        Assert.Null(second);

        first.MarkCompleted();
        first.Dispose();

        Assert.False(tracker.IsPluginBusy(lowerKey));
        Assert.True(tracker.TryBegin(mixedKey, "remote:a|SamplePlugin", "Sample", PluginOperationKind.Update, null, null, out var third));
        Assert.NotNull(third);
        third.MarkCompleted();
        third.Dispose();
    }

    [Fact]
    public void TryBegin_DevPlugins_AreKeyedByWorkingPluginIdAndAllowConcurrency()
    {
        var tracker = new PluginOperationTracker();
        var idA = Guid.NewGuid();
        var idB = Guid.NewGuid();
        var keyA = PluginOperationKeys.GetLockKeyForDev(idA);
        var keyB = PluginOperationKeys.GetLockKeyForDev(idB);

        Assert.True(tracker.TryBegin(keyA, PluginOperationKeys.GetInstalledPluginKey(idA), "DevPlugin", PluginOperationKind.Enable, null, null, out var handleA));
        Assert.True(tracker.TryBegin(keyB, PluginOperationKeys.GetInstalledPluginKey(idB), "DevPlugin", PluginOperationKind.Enable, null, null, out var handleB));

        Assert.NotNull(handleA);
        Assert.NotNull(handleB);
        Assert.True(tracker.HasActiveOperations);

        handleA.MarkCompleted();
        handleB.MarkCompleted();
        handleA.Dispose();
        handleB.Dispose();

        Assert.False(tracker.HasActiveOperations);
    }

    [Fact]
    public async Task AcquireDownloadSlotAsync_LimitsConcurrencyToThree()
    {
        var tracker = new PluginOperationTracker(maxConcurrentDownloads: 3);
        var ct = TestContext.Current.CancellationToken;

        using var slot1 = await tracker.AcquireDownloadSlotAsync(ct);
        using var slot2 = await tracker.AcquireDownloadSlotAsync(ct);
        using var slot3 = await tracker.AcquireDownloadSlotAsync(ct);

        var waitingTask = tracker.AcquireDownloadSlotAsync(ct);
        await Task.Delay(50, ct);
        Assert.False(waitingTask.IsCompleted);

        slot1.Dispose();
        using var slot4 = await waitingTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.NotNull(slot4);
    }

    [Fact]
    public void Cancel_AllowedOnlyInQueuedDownloadingAndExtractingStages()
    {
        var tracker = new PluginOperationTracker();

        foreach (var stage in new[] { PluginOperationStage.Queued, PluginOperationStage.Downloading, PluginOperationStage.Extracting })
        {
            var lockKey = PluginOperationKeys.GetLockKeyForRegular($"cancel-{stage}");
            Assert.True(tracker.TryBegin(lockKey, lockKey, "Test", PluginOperationKind.Install, null, null, out var handle));
            using (handle!)
            {
                handle!.UpdateStage(stage);
                Assert.True(tracker.TryGetActiveSnapshot(lockKey, out var snapshot));
                Assert.True(snapshot!.CanCancel);
                Assert.True(tracker.Cancel(handle.OperationId));
                Assert.True(handle.Token.IsCancellationRequested);
            }
        }

        foreach (var stage in new[] { PluginOperationStage.Unloading, PluginOperationStage.Installing, PluginOperationStage.Loading })
        {
            var lockKey = PluginOperationKeys.GetLockKeyForRegular($"nocancel-{stage}");
            Assert.True(tracker.TryBegin(lockKey, lockKey, "Test", PluginOperationKind.Update, null, null, out var handle));
            using (handle!)
            {
                handle!.UpdateStage(stage);
                Assert.True(tracker.TryGetActiveSnapshot(lockKey, out var snapshot));
                Assert.False(snapshot!.CanCancel);
                Assert.False(tracker.Cancel(handle.OperationId));
                Assert.False(handle.Token.IsCancellationRequested);
                handle.MarkCompleted();
            }
        }
    }

    [Fact]
    public void Dispose_ReleasesLockAndRecordsTerminalState()
    {
        var tracker = new PluginOperationTracker();
        var lockKey = PluginOperationKeys.GetLockKeyForRegular("AbortedPlugin");

        Guid opId;
        Assert.True(tracker.TryBegin(lockKey, lockKey, "Aborted", PluginOperationKind.Install, null, null, out var handle));
        opId = handle!.OperationId;
        handle.Dispose();

        Assert.False(tracker.IsPluginBusy(lockKey));
        Assert.False(tracker.HasActiveOperations);

        var snapshot = tracker.GetSnapshots().Single(s => s.OperationId == opId);
        Assert.Equal(PluginOperationStage.Failed, snapshot.Stage);
        Assert.False(snapshot.CanCancel);
        Assert.NotNull(snapshot.FinishedAtUtc);
    }

    [Fact]
    public async Task FailedOperation_IsRetainedAndTryRetryExecutesDelegate()
    {
        var tracker = new PluginOperationTracker();
        var lockKey = PluginOperationKeys.GetLockKeyForRegular("RetryPlugin");
        var retryInvoked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        Assert.True(tracker.TryBegin(
            lockKey,
            lockKey,
            "RetryPlugin",
            PluginOperationKind.Install,
            null,
            _ =>
            {
                retryInvoked.TrySetResult();
                return Task.CompletedTask;
            },
            out var handle));

        var opId = handle!.OperationId;
        handle.MarkFailed(PluginErrorCategory.HttpError, "HTTP 500");
        handle.Dispose();

        var failedSnapshot = tracker.GetSnapshots().Single(s => s.OperationId == opId);
        Assert.Equal(PluginOperationStage.Failed, failedSnapshot.Stage);
        Assert.True(failedSnapshot.CanRetry);
        Assert.Equal(PluginErrorCategory.HttpError, failedSnapshot.ErrorCategory);

        Assert.True(tracker.TryRetry(opId));
        await retryInvoked.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.DoesNotContain(tracker.GetSnapshots(), s => s.OperationId == opId);
    }

    [Fact]
    public async Task RetryThatFailsAgain_LeavesSingleEntry()
    {
        var tracker = new PluginOperationTracker();
        var lockKey = PluginOperationKeys.GetLockKeyForRegular("RetryFailsPlugin");

        var originalId = await FailAndRetryAsync(tracker, lockKey, () => FailOperation(tracker, lockKey, null));

        var remaining = Assert.Single(tracker.GetSnapshots());
        Assert.NotEqual(originalId, remaining.OperationId);
        Assert.Equal(PluginOperationStage.Failed, remaining.Stage);
    }

    [Fact]
    public async Task RetryThatNeverStarts_RestoresOriginalEntry()
    {
        var tracker = new PluginOperationTracker();
        var lockKey = PluginOperationKeys.GetLockKeyForRegular("RetryRejectedPlugin");

        var originalId = await FailAndRetryAsync(tracker, lockKey, static () => { });

        var remaining = Assert.Single(tracker.GetSnapshots());
        Assert.Equal(originalId, remaining.OperationId);
        Assert.True(remaining.CanRetry);
    }

    [Fact]
    public void ClearFinished_RemovesOnlyTerminalOperations()
    {
        var tracker = new PluginOperationTracker();
        var activeKey = PluginOperationKeys.GetLockKeyForRegular("ActivePlugin");
        var doneKey = PluginOperationKeys.GetLockKeyForRegular("DonePlugin");

        Assert.True(tracker.TryBegin(activeKey, activeKey, "Active", PluginOperationKind.Install, null, null, out var activeHandle));
        Assert.True(tracker.TryBegin(doneKey, doneKey, "Done", PluginOperationKind.Install, null, null, out var doneHandle));

        doneHandle!.MarkCompleted();
        doneHandle.Dispose();

        Assert.Equal(2, tracker.GetSnapshots().Count);

        tracker.ClearFinished();

        var remaining = tracker.GetSnapshots();
        Assert.Single(remaining);
        Assert.Equal(activeKey, remaining[0].LockKey);

        activeHandle!.MarkCompleted();
        activeHandle.Dispose();
    }

    [Fact]
    public void TryBeginCommit_WhenCancelWins_ReturnsFalseAndLeavesCanceled()
    {
        var tracker = new PluginOperationTracker();
        var lockKey = PluginOperationKeys.GetLockKeyForRegular("CancelWinsPlugin");

        Assert.True(tracker.TryBegin(lockKey, lockKey, "CancelWins", PluginOperationKind.Update, null, null, out var handle));
        using (handle!)
        {
            handle!.UpdateStage(PluginOperationStage.Downloading);
            Assert.True(tracker.Cancel(handle.OperationId));
            Assert.True(handle.Token.IsCancellationRequested);

            // Cancel arrived first: commit transition must be atomically rejected.
            Assert.False(handle.TryBeginCommit(PluginOperationStage.Unloading));
            Assert.True(tracker.TryGetActiveSnapshot(lockKey, out var snapshot));
            Assert.False(snapshot!.CanCancel);
            Assert.Equal(PluginOperationStage.Downloading, snapshot.Stage);

            handle.MarkCanceled();
        }
    }

    [Fact]
    public void TryBeginCommit_WhenCommitWins_TransitionsStageAndRejectsCancel()
    {
        var tracker = new PluginOperationTracker();
        var lockKey = PluginOperationKeys.GetLockKeyForRegular("CommitWinsPlugin");

        Assert.True(tracker.TryBegin(lockKey, lockKey, "CommitWins", PluginOperationKind.Update, null, null, out var handle));
        using (handle!)
        {
            handle!.UpdateStage(PluginOperationStage.Extracting);
            Assert.True(handle.TryBeginCommit(PluginOperationStage.Unloading));

            Assert.True(tracker.TryGetActiveSnapshot(lockKey, out var snapshot));
            Assert.Equal(PluginOperationStage.Unloading, snapshot!.Stage);
            Assert.False(snapshot.CanCancel);
            Assert.False(tracker.Cancel(handle.OperationId));
            Assert.False(handle.Token.IsCancellationRequested);

            handle.MarkCompleted();
        }
    }

    [Fact]
    public void Cancel_AfterTransitionToCriticalStage_IsAtomicallyRejected()
    {
        var tracker = new PluginOperationTracker();
        var lockKey = PluginOperationKeys.GetLockKeyForRegular("AtomicCancelPlugin");

        Assert.True(tracker.TryBegin(lockKey, lockKey, "Atomic", PluginOperationKind.Update, null, null, out var handle));
        using (handle!)
        {
            handle!.UpdateStage(PluginOperationStage.Downloading);
            Assert.True(tracker.Cancel(handle.OperationId));
            Assert.True(handle.Token.IsCancellationRequested);

            // Even if stage changes after cancel was accepted, CanCancel must remain false.
            handle.UpdateStage(PluginOperationStage.Extracting);
            Assert.True(tracker.TryGetActiveSnapshot(lockKey, out var snapshot));
            Assert.False(snapshot!.CanCancel);
            Assert.False(tracker.Cancel(handle.OperationId));

            handle.MarkCanceled();
        }
    }

    [Fact]
    public void NonDownloadOperations_AreNotCancellableByDefault()
    {
        var tracker = new PluginOperationTracker();
        var kinds = new[]
        {
            PluginOperationKind.Enable,
            PluginOperationKind.Disable,
            PluginOperationKind.Uninstall,
            PluginOperationKind.ResetConfig,
            PluginOperationKind.Reload,
        };

        foreach (var kind in kinds)
        {
            var lockKey = PluginOperationKeys.GetLockKeyForRegular($"noncancel-kind-{kind}");
            Assert.True(tracker.TryBegin(lockKey, lockKey, "Test", kind, null, null, out var handle));
            using (handle!)
            {
                Assert.True(tracker.TryGetActiveSnapshot(lockKey, out var snapshot));
                Assert.False(snapshot!.CanCancel);
                Assert.False(tracker.Cancel(handle!.OperationId));
                Assert.False(handle.Token.IsCancellationRequested);

                handle.UpdateStage(PluginOperationStage.Downloading);
                Assert.True(tracker.TryGetActiveSnapshot(lockKey, out var updated));
                Assert.False(updated!.CanCancel);
                Assert.False(tracker.Cancel(handle.OperationId));

                handle.MarkCompleted();
            }
        }
    }

    private static Guid FailOperation(PluginOperationTracker tracker, string lockKey, Func<CancellationToken, Task>? retryAction)
    {
        Assert.True(tracker.TryBegin(lockKey, lockKey, "Test", PluginOperationKind.Install, null, retryAction, out var handle));
        using (handle!)
            handle!.MarkFailed(PluginErrorCategory.HttpError, "HTTP 500");

        return handle.OperationId;
    }

    /// <summary>
    /// Fails an operation, then retries it with a delegate that runs <paramref name="onRetry"/> and throws.
    /// </summary>
    /// <returns>The ID of the original operation, once the failed retry has been processed.</returns>
    private static async Task<Guid> FailAndRetryAsync(PluginOperationTracker tracker, string lockKey, Action onRetry)
    {
        var retryFinished = false;
        var processed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // The tracker raises one last event after it has handled the exception thrown by the retry.
        tracker.OperationsChanged += () =>
        {
            if (Volatile.Read(ref retryFinished))
                processed.TrySetResult();
        };

        var originalId = FailOperation(tracker, lockKey, _ =>
        {
            onRetry();
            Volatile.Write(ref retryFinished, true);
            throw new InvalidOperationException("Retry failed");
        });

        Assert.True(tracker.TryRetry(originalId));
        await processed.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        return originalId;
    }
}
