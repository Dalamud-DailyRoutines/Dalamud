using System;
using System.Numerics;
using System.Runtime.InteropServices;

using Dalamud.Utility;

namespace Dalamud.Interface.ImGuiBackend.Renderers;

/// <summary>
/// A capped main-thread native slot pool for unmanaged draw callback structs.
/// </summary>
/// <typeparam name="T">Unmanaged callback payload struct type.</typeparam>
internal static unsafe class CallbackDataPool<T>
    where T : unmanaged
{
    private const int PoolSize = 64;

    private static readonly T* Pool =
        (T*)NativeMemory.AllocZeroed((nuint)(sizeof(T) * PoolSize));

    private static long freeMask = -1L;

    /// <summary>
    /// Rents a callback struct slot from the pool, falling back to heap allocation if full.
    /// </summary>
    /// <returns>Zero-initialized pointer to the callback struct.</returns>
    public static T* Rent()
    {
        ThreadSafety.AssertMainThread();

        if (freeMask == 0)
            return (T*)NativeMemory.AllocZeroed((nuint)sizeof(T));

        var slot = BitOperations.TrailingZeroCount((ulong)freeMask);
        freeMask &= ~(1L << slot);
        Pool[slot] = default;
        return Pool + slot;
    }

    /// <summary>
    /// Returns a rented pointer back to the pool or frees heap fallback allocations.
    /// </summary>
    /// <param name="ptr">Pointer obtained from <see cref="Rent"/>.</param>
    public static void Return(T* ptr)
    {
        ThreadSafety.AssertMainThread();

        var offset = (nuint)((byte*)ptr - (byte*)Pool);
        if (offset < (nuint)(sizeof(T) * PoolSize))
        {
            var slot = (int)(offset / (nuint)sizeof(T));
            freeMask |= 1L << slot;
        }
        else
        {
            NativeMemory.Free(ptr);
        }
    }
}
