using System;
using System.Collections.Generic;
using System.Threading;

using Dalamud.Utility;

using Serilog.Events;

namespace Dalamud.Console;

internal readonly record struct SharedLogEntry(long SequenceId, string Line, LogEvent LogEvent);

/// <summary>
/// Thread-safe, bounded single-source log ring shared by built-in consoles with independent cursors.
/// </summary>
internal sealed class SharedConsoleLogBuffer
{
    internal const int MinCapacity     = 100;
    internal const int MaxCapacity     = 1_000_000;
    internal const int DefaultCapacity = 10_000;

    internal static SharedConsoleLogBuffer Instance { get; } = new();

    private readonly Lock                       sync = new();
    private readonly RollingList<SharedLogEntry> entries;

    private long nextSequenceId = 1;
    private long clearEpoch;

    public SharedConsoleLogBuffer(int capacity = DefaultCapacity)
    {
        var clamped = Math.Clamp(capacity, MinCapacity, MaxCapacity);
        this.entries = new RollingList<SharedLogEntry>(clamped);
    }

    public int Capacity
    {
        get
        {
            lock (this.sync)
                return this.entries.Size;
        }
    }

    public int Count
    {
        get
        {
            lock (this.sync)
                return this.entries.Count;
        }
    }

    public void SetCapacity(int capacity)
    {
        var clamped = Math.Clamp(capacity, MinCapacity, MaxCapacity);
        lock (this.sync)
        {
            if (this.entries.Size != clamped)
                this.entries.Size = clamped;
        }
    }

    public void Append(string line, LogEvent logEvent)
    {
        lock (this.sync)
        {
            var seq = this.nextSequenceId++;
            this.entries.Add(new SharedLogEntry(seq, line, logEvent));
        }
    }

    public void Clear()
    {
        lock (this.sync)
        {
            this.entries.Clear();
            this.clearEpoch++;
        }
    }

    public bool ReadSince(
        ref long             lastSequenceId,
        ref long             lastClearEpoch,
        List<SharedLogEntry> destination,
        int                  maxCount = 2048)
    {
        destination.Clear();
        if (maxCount <= 0)
            return false;

        lock (this.sync)
        {
            var wasCleared = lastClearEpoch != this.clearEpoch;
            if (wasCleared)
            {
                lastClearEpoch = this.clearEpoch;
                lastSequenceId = 0;
            }

            var total = this.entries.Count;
            if (total == 0)
                return wasCleared;

            var oldestSeq = this.entries[0].SequenceId;
            var newestSeq = this.entries[total - 1].SequenceId;
            if (lastSequenceId >= newestSeq)
                return wasCleared;

            var startIdx = lastSequenceId >= oldestSeq
                ? (int)(lastSequenceId - oldestSeq + 1)
                : 0;

            var take = Math.Min(maxCount, total - startIdx);
            for (var i = 0; i < take; i++)
            {
                var item = this.entries[startIdx + i];
                destination.Add(item);
                lastSequenceId = item.SequenceId;
            }

            return wasCleared;
        }
    }
}
