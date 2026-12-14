using System;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Threading;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Manages named shared-memory binary stream buffers consumed across processes via
/// <c>https://dalamud.local/stream/</c>.
/// </summary>
internal sealed unsafe class WebViewStreamStore : IDisposable
{
    internal const int HeaderSize = 16;
    private const int MinBucketBytes = 64 * 1024;
    private const int MaxPayloadBytes = 16 * 1024 * 1024;

    private readonly Lock sync = new();
    private readonly Dictionary<string, StreamSlot> slots = new(StringComparer.Ordinal);
    private readonly int processId = Environment.ProcessId;
    private bool disposed;

    /// <summary>
    /// Builds the process-scoped Win32 MemoryMappedFile object name for a stream key.
    /// </summary>
    public static string BuildMmfName(int pid, string effectiveKey) =>
        $"Local\\DalamudWebStream_{pid}_{effectiveKey}";

    /// <summary>
    /// Writes a binary payload using a lock-free seqlock header and returns the active stream key.
    /// </summary>
    public bool Publish(
        string logicalKey,
        ReadOnlySpan<byte> payload,
        out long seq,
        out string effectiveKey,
        out string? retiredKey)
    {
        seq = 0;
        effectiveKey = string.Empty;
        retiredKey = null;
        if (this.disposed || string.IsNullOrWhiteSpace(logicalKey))
            return false;

        if (payload.Length > MaxPayloadBytes)
            throw new ArgumentOutOfRangeException(
                nameof(payload),
                $"Stream payload exceeds {MaxPayloadBytes} bytes.");

        var requiredCapacity = AlignCapacity(HeaderSize + payload.Length);
        lock (this.sync)
        {
            if (this.disposed)
                return false;

            if (!this.slots.TryGetValue(logicalKey, out var slot))
            {
                slot = new StreamSlot(logicalKey, this.processId, requiredCapacity);
                this.slots[logicalKey] = slot;
            }
            else if (slot.Capacity < requiredCapacity)
            {
                retiredKey = slot.Resize(this.processId, requiredCapacity);
            }

            seq = slot.Write(payload);
            effectiveKey = slot.EffectiveKey;
            return true;
        }
    }

    /// <summary>
    /// Releases all shared-memory slots whose logical keys start with the specified owner prefix.
    /// </summary>
    public IReadOnlyList<string> ReleasePrefix(string ownerPrefix)
    {
        var released = new List<string>();
        lock (this.sync)
        {
            var keys = new List<string>();
            foreach (var key in this.slots.Keys)
            {
                if (key.StartsWith(ownerPrefix, StringComparison.Ordinal))
                    keys.Add(key);
            }

            foreach (var key in keys)
            {
                if (this.slots.Remove(key, out var slot))
                {
                    released.Add(slot.EffectiveKey);
                    slot.Dispose();
                }
            }
        }

        return released;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        lock (this.sync)
        {
            if (this.disposed)
                return;

            this.disposed = true;
            foreach (var slot in this.slots.Values)
                slot.Dispose();

            this.slots.Clear();
        }
    }

    private static int AlignCapacity(int bytes)
    {
        var blocks = (bytes + MinBucketBytes - 1) / MinBucketBytes;
        return Math.Clamp(blocks * MinBucketBytes, MinBucketBytes, HeaderSize + MaxPayloadBytes);
    }

    private sealed class StreamSlot : IDisposable
    {
        private readonly string logicalKey;
        private MemoryMappedFile? mmf;
        private MemoryMappedViewAccessor? accessor;
        private byte* basePtr;
        private int generation;
        private long seq;

        public StreamSlot(string logicalKey, int pid, int capacity)
        {
            this.logicalKey = logicalKey;
            this.Allocate(pid, capacity);
        }

        public int Capacity { get; private set; }

        public string EffectiveKey { get; private set; } = string.Empty;

        public string Resize(int pid, int newCapacity)
        {
            var previousKey = this.EffectiveKey;
            this.ReleaseView();
            this.generation++;
            this.Allocate(pid, newCapacity);
            return previousKey;
        }

        public long Write(ReadOnlySpan<byte> payload)
        {
            if (this.basePtr == null)
                return this.seq;

            var nextSeq = ++this.seq;
            ref var guard = ref *(int*)this.basePtr;
            var odd = (Volatile.Read(ref guard) + 1) | 1;
            Volatile.Write(ref guard, odd);
            Thread.MemoryBarrier();

            *(int*)(this.basePtr + 4) = payload.Length;
            *(long*)(this.basePtr + 8) = nextSeq;
            if (!payload.IsEmpty)
                payload.CopyTo(new Span<byte>(this.basePtr + HeaderSize, this.Capacity - HeaderSize));

            Thread.MemoryBarrier();
            Volatile.Write(ref guard, odd + 1);
            return nextSeq;
        }

        public void Dispose() => this.ReleaseView();

        private void Allocate(int pid, int capacity)
        {
            this.EffectiveKey = $"{this.logicalKey}_g{this.generation}";
            this.Capacity = capacity;
            this.mmf = MemoryMappedFile.CreateOrOpen(
                BuildMmfName(pid, this.EffectiveKey),
                capacity,
                MemoryMappedFileAccess.ReadWrite);
            this.accessor = this.mmf.CreateViewAccessor(0, capacity, MemoryMappedFileAccess.ReadWrite);
            byte* ptr = null;
            this.accessor.SafeMemoryMappedViewHandle.AcquirePointer(ref ptr);
            this.basePtr = ptr;
        }

        private void ReleaseView()
        {
            if (this.accessor is not null)
            {
                if (this.basePtr != null)
                {
                    this.accessor.SafeMemoryMappedViewHandle.ReleasePointer();
                    this.basePtr = null;
                }

                this.accessor.Dispose();
                this.accessor = null;
            }

            this.mmf?.Dispose();
            this.mmf = null;
            this.Capacity = 0;
        }
    }
}
