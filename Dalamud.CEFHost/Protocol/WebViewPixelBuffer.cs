using System;
using System.IO.MemoryMappedFiles;
using System.Threading;

namespace Dalamud.Interface.WebView.Protocol;

/// <summary>
/// Single-producer, single-consumer BGRA mailbox. Each slot has an atomic stamp:
/// zero is empty, -1 is owned, positive values identify complete frames.
/// No process waits for the other, even if it exits while holding a slot.
/// </summary>
internal sealed unsafe class WebViewPixelBuffer : IDisposable
{
    private const int HeaderSize = 64;
    private readonly MemoryMappedFile file;
    private readonly MemoryMappedViewAccessor view;
    private readonly int capacity;
    private long sequence;

    public WebViewPixelBuffer(int capacity, Guid? existing = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(capacity, 4096 * 4096 * 4);
        this.capacity = capacity;
        this.Id = existing ?? Guid.NewGuid();
        var name = $@"Local\Dalamud.WebView.{this.Id:N}";
        var bytes = HeaderSize + (2 * capacity);
        this.file = existing.HasValue
                        ? MemoryMappedFile.OpenExisting(name, MemoryMappedFileRights.ReadWrite)
                        : MemoryMappedFile.CreateNew(name, bytes, MemoryMappedFileAccess.ReadWrite);
        try
        {
            this.view = this.file.CreateViewAccessor(0, bytes, MemoryMappedFileAccess.ReadWrite);
        }
        catch
        {
            this.file.Dispose();
            throw;
        }
    }

    public Guid Id { get; }

    public int Capacity => this.capacity;

    public long Write(nint source, int pitch, int width, int height, out int slot)
    {
        var rowBytes = checked(width * 4);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(checked(rowBytes * height), this.capacity);
        var stamp = ++this.sequence;
        slot = (int)(stamp & 1);
        byte* address = null;
        this.view.SafeMemoryMappedViewHandle.AcquirePointer(ref address);
        try
        {
            var states = (long*)address;
            if (Interlocked.Exchange(ref states[slot], -1) == -1)
            {
                slot ^= 1;
                if (Interlocked.Exchange(ref states[slot], -1) == -1)
                    return 0;
            }

            var dst = address + HeaderSize + (this.capacity * slot);
            if (pitch == rowBytes)
            {
                Buffer.MemoryCopy((void*)source, dst, this.capacity, rowBytes * height);
            }
            else
            {
                for (var y = 0; y < height; y++)
                    Buffer.MemoryCopy((byte*)source + (y * pitch), dst + (y * rowBytes), rowBytes, rowBytes);
            }

            Volatile.Write(ref states[slot], stamp);
            return stamp;
        }
        finally
        {
            this.view.SafeMemoryMappedViewHandle.ReleasePointer();
        }
    }

    // Caller must pair every successful read with EndRead, including failed uploads.
    public byte* TryBeginRead(int slot, long stamp)
    {
        if ((uint)slot > 1 || stamp <= 0)
            return null;

        byte* address = null;
        this.view.SafeMemoryMappedViewHandle.AcquirePointer(ref address);
        if (Interlocked.CompareExchange(ref ((long*)address)[slot], -1, stamp) == stamp)
            return address + HeaderSize + (this.capacity * slot);

        this.view.SafeMemoryMappedViewHandle.ReleasePointer();
        return null;
    }

    public void EndRead(int slot, byte* pixels, long retryStamp = 0)
    {
        var states = (long*)(pixels - HeaderSize - (this.capacity * slot));
        Volatile.Write(ref states[slot], retryStamp);
        this.view.SafeMemoryMappedViewHandle.ReleasePointer();
    }

    public void Dispose()
    {
        this.view.Dispose();
        this.file.Dispose();
    }
}
