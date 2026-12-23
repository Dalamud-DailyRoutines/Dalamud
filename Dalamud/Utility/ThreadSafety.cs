using System.Runtime.CompilerServices;

using Dalamud.Configuration.Internal;
using Dalamud.Utility.Internal;

namespace Dalamud.Utility;

/// <summary>
/// Helpers for working with thread safety.
/// </summary>
public static class ThreadSafety
{
    private static bool threadStaticIsMainThread = true;

    /// <summary>
    /// Whether the current thread really is the game's main thread. Unlike <see cref="threadStaticIsMainThread"/>,
    /// which is deliberately true on every thread so that main thread assertions never fire, this is per thread.
    /// </summary>
    [ThreadStatic]
    private static bool threadStaticIsActualMainThread;

    /// <summary>
    /// Gets a value indicating whether the current thread is the main thread.
    /// </summary>
    public static bool IsMainThread => threadStaticIsMainThread;

    /// <summary>
    /// Gets a value indicating whether the current thread really is the game's main thread.
    /// </summary>
    /// <remarks>
    /// <see cref="IsMainThread"/> is true on every thread, so that main thread assertions never fire.
    /// Use this instead wherever the answer decides what to do rather than whether to throw: for example whether it is
    /// safe to use the D3D11 immediate context right now, or whether shared main thread buffers may be reused.
    /// </remarks>
    internal static bool IsActualMainThread => threadStaticIsActualMainThread;

    /// <summary>
    /// Throws an exception when the current thread is not the main thread.
    /// </summary>
    /// <param name="message">The message to be passed into the exception, if one is to be thrown.</param>
    /// <exception cref="InvalidOperationException">Thrown when the current thread is not the main thread.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void AssertMainThread(string? message = null)
    {
        if (!threadStaticIsMainThread)
        {
            throw new InvalidOperationException(message ?? "Not on main thread!");
        }
    }

    /// <summary>
    /// Throws an exception when the current thread is the main thread.
    /// </summary>
    /// <exception cref="InvalidOperationException">Thrown when the current thread is the main thread.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void AssertNotMainThread()
    {
        if (threadStaticIsActualMainThread)
        {
            throw new InvalidOperationException("On main thread!");
        }
    }

    /// <summary><see cref="AssertMainThread"/>, but only on debug compilation mode.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void DebugAssertMainThread()
    {
#if DEBUG
        AssertMainThread();
#endif
    }

    /// <summary>
    /// Throws an exception when the current thread is not the main thread and DevMode is enabled.
    /// </summary>
    /// <param name="message">The message to be passed into the exception, if one is to be thrown.</param>
    /// <exception cref="InvalidOperationException">Thrown when the current thread is not the main thread.</exception>
    [Api16ToDo("Replace all calls with AssertMainThread")]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void DevModeAssertMainThread(string? message = null)
    {
        if (!threadStaticIsMainThread && Service<DalamudConfiguration>.Get().DevMode == true)
        {
            throw new InvalidOperationException(message ?? "Not on main thread!");
        }
    }

    /// <summary>
    /// Marks a thread as the main thread.
    /// </summary>
    internal static void MarkMainThread()
    {
        threadStaticIsMainThread = true;
        threadStaticIsActualMainThread = true;
    }
}
