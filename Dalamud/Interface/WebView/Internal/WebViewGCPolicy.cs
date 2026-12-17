using System;

namespace Dalamud.Interface.WebView.Internal;

internal enum WebViewLifecycleStateKind
{
    Visible,
    Hidden,
    Closing,
    Dormant,
}

internal static class WebViewGCPolicy
{
    public const long DefaultSurfaceGraceMs = 30_000;
    public const long DefaultHostGraceMs    = 30_000;

    public static WebViewLifecycleStateKind ClassifyWindowState(bool isOpen, bool isHidden, bool isDormant)
    {
        if (isDormant)
            return WebViewLifecycleStateKind.Dormant;
        if (!isOpen)
            return WebViewLifecycleStateKind.Closing;
        return isHidden ? WebViewLifecycleStateKind.Hidden : WebViewLifecycleStateKind.Visible;
    }

    public static bool ShouldReclaimSurface(
        bool isOpen,
        bool isDormant,
        long closedSinceMs,
        long nowMs,
        long graceMs = DefaultSurfaceGraceMs)
    {
        if (isOpen || isDormant || closedSinceMs <= 0)
            return false;

        return nowMs - closedSinceMs >= graceMs;
    }

    public static long RemainingSurfaceGraceMs(
        bool isOpen,
        bool isDormant,
        long closedSinceMs,
        long nowMs,
        long graceMs = DefaultSurfaceGraceMs)
    {
        if (isOpen || isDormant || closedSinceMs <= 0)
            return 0;

        var elapsed = Math.Max(0, nowMs - closedSinceMs);
        return Math.Max(0, graceMs - elapsed);
    }

    public static bool ShouldStopIdleHost(
        bool isHostRunning,
        int  activeSurfaceCount,
        long zeroSurfacesSinceMs,
        long nowMs,
        long graceMs = DefaultHostGraceMs)
    {
        if (!isHostRunning || activeSurfaceCount > 0 || zeroSurfacesSinceMs <= 0)
            return false;

        return nowMs - zeroSurfacesSinceMs >= graceMs;
    }

    public static long RemainingHostGraceMs(
        bool isHostRunning,
        int  activeSurfaceCount,
        long zeroSurfacesSinceMs,
        long nowMs,
        long graceMs = DefaultHostGraceMs)
    {
        if (!isHostRunning || activeSurfaceCount > 0 || zeroSurfacesSinceMs <= 0)
            return 0;

        var elapsed = Math.Max(0, nowMs - zeroSurfacesSinceMs);
        return Math.Max(0, graceMs - elapsed);
    }
}
