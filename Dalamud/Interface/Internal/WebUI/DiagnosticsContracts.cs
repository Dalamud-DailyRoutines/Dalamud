using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Shared contracts and layout helpers for the unified WebView Diagnostics window (<c>#diagnostics/*</c>).
/// </summary>
internal static class DiagnosticsContracts
{
    public const string TabDraw      = "draw";
    public const string TabFramework = "framework";
    public const string TabHooks     = "hooks";
    public const string TabProfiler  = "profiler";
    public const string TabHitch     = "hitch";
    public const string TabWebView   = "webview";

    public const double MinHitchMs = 1;
    public const double MaxHitchMs = 500;

    public static string NormalizeTab(string? tab)
    {
        return tab?.Trim().ToLowerInvariant() switch
        {
            TabFramework => TabFramework,
            TabHooks     => TabHooks,
            TabProfiler  => TabProfiler,
            TabHitch     => TabHitch,
            TabWebView   => TabWebView,
            _            => TabDraw,
        };
    }

    public static double ClampHitchMs(double value) => Math.Clamp(value, MinHitchMs, MaxHitchMs);

    public static IReadOnlyList<ProfilerLaneResult> AssignProfilerLanes(IReadOnlyList<ProfilerInputSpan> spans)
    {
        if (spans.Count == 0)
            return Array.Empty<ProfilerLaneResult>();

        var lanes       = new List<List<(double Start, double End)>>();
        var parentDepth = new Dictionary<long, int>();
        var results     = new List<ProfilerLaneResult>(spans.Count);

        foreach (var item in spans)
        {
            var depth = item.IdChain.Length < 2
                            ? 0
                            : parentDepth.GetValueOrDefault(item.IdChain[^2]);

            for (; depth < lanes.Count; depth++)
            {
                var overlaps = lanes[depth].Any(s => !(s.End <= item.StartTime || s.Start >= item.EndTime));
                if (!overlaps)
                    break;
            }

            if (depth == lanes.Count)
                lanes.Add([]);

            lanes[depth].Add((item.StartTime, item.EndTime));
            parentDepth[item.Id] = depth;
            results.Add(new ProfilerLaneResult(item.Id, depth));
        }

        return results;
    }

    internal readonly record struct ProfilerInputSpan(long Id, long[] IdChain, double StartTime, double EndTime);

    internal readonly record struct ProfilerLaneResult(long Id, int Depth);

    internal sealed record DiagnosticsNavState(
        [property: JsonPropertyName("tab")] string Tab);

    internal sealed record DrawStatRow(
        [property: JsonPropertyName("pluginName")]    string PluginName,
        [property: JsonPropertyName("internalName")]  string InternalName,
        [property: JsonPropertyName("lastMs")]        double LastMs,
        [property: JsonPropertyName("maxMs")]         double MaxMs,
        [property: JsonPropertyName("averageMs")]     double AverageMs,
        [property: JsonPropertyName("leakedStacks")]  int    LeakedStacks,
        [property: JsonPropertyName("leakedStyles")]  int    LeakedStyles,
        [property: JsonPropertyName("leakedColors")]  int    LeakedColors,
        [property: JsonPropertyName("leakedFonts")]   int    LeakedFonts,
        [property: JsonPropertyName("leakedDisableds")] int  LeakedDisableds);

    internal sealed record FrameworkStatRow(
        [property: JsonPropertyName("method")]    string Method,
        [property: JsonPropertyName("lastMs")]    double LastMs,
        [property: JsonPropertyName("maxMs")]     double MaxMs,
        [property: JsonPropertyName("averageMs")] double AverageMs);

    internal sealed record HookStatRow(
        [property: JsonPropertyName("guid")]          string  Guid,
        [property: JsonPropertyName("detour")]        string  Detour,
        [property: JsonPropertyName("assembly")]      string  Assembly,
        [property: JsonPropertyName("isDalamud")]     bool    IsDalamud,
        [property: JsonPropertyName("addressHex")]    string? AddressHex,
        [property: JsonPropertyName("moduleOffset")]  string? ModuleOffset,
        [property: JsonPropertyName("status")]        string  Status,
        [property: JsonPropertyName("backend")]       string  Backend);

    internal sealed record ProfilerEntryDto(
        [property: JsonPropertyName("id")]           long    Id,
        [property: JsonPropertyName("depth")]        int     Depth,
        [property: JsonPropertyName("chainDepth")]   int     ChainDepth,
        [property: JsonPropertyName("name")]         string  Name,
        [property: JsonPropertyName("memberName")]   string  MemberName,
        [property: JsonPropertyName("fileName")]     string  FileName,
        [property: JsonPropertyName("lineNumber")]   int     LineNumber,
        [property: JsonPropertyName("parentName")]   string? ParentName,
        [property: JsonPropertyName("startTime")]    double  StartTime,
        [property: JsonPropertyName("endTime")]      double  EndTime,
        [property: JsonPropertyName("durationMs")]   double  DurationMs,
        [property: JsonPropertyName("isMainThread")] bool    IsMainThread);

    internal sealed record ProfilerEventDto(
        [property: JsonPropertyName("name")]      string Name,
        [property: JsonPropertyName("startTime")] double StartTime);

    internal sealed record HitchSettingsDto(
        [property: JsonPropertyName("uiBuilderHitch")]       double UiBuilderHitch,
        [property: JsonPropertyName("frameworkUpdateHitch")] double FrameworkUpdateHitch,
        [property: JsonPropertyName("gameNetworkUpHitch")]   double GameNetworkUpHitch,
        [property: JsonPropertyName("gameNetworkDownHitch")] double GameNetworkDownHitch);

    internal sealed record WebViewWindowRow(
        [property: JsonPropertyName("surfaceId")]      string SurfaceId,
        [property: JsonPropertyName("title")]          string Title,
        [property: JsonPropertyName("state")]          string State,
        [property: JsonPropertyName("isOpen")]         bool   IsOpen,
        [property: JsonPropertyName("isHidden")]       bool   IsHidden,
        [property: JsonPropertyName("isVisible")]      bool   IsVisible,
        [property: JsonPropertyName("isDormant")]      bool   IsDormant,
        [property: JsonPropertyName("gcRemainingMs")]  long   GCRemainingMs,
        [property: JsonPropertyName("width")]          int    Width,
        [property: JsonPropertyName("height")]         int    Height,
        [property: JsonPropertyName("capturedFrames")] long   CapturedFrames,
        [property: JsonPropertyName("lastCopyMs")]     double LastCopyMs);

    internal sealed record WebViewGCDto(
        [property: JsonPropertyName("hostRunning")]         bool                              HostRunning,
        [property: JsonPropertyName("activeSurfaceCount")]  int                               ActiveSurfaceCount,
        [property: JsonPropertyName("hostIdleRemainingMs")] long                              HostIdleRemainingMs,
        [property: JsonPropertyName("surfaceGraceMs")]      long                              SurfaceGraceMs,
        [property: JsonPropertyName("hostGraceMs")]         long                              HostGraceMs,
        [property: JsonPropertyName("windows")]             IReadOnlyList<WebViewWindowRow>   Windows);

    internal sealed record DiagnosticsSnapshot(
        [property: JsonPropertyName("drawStatsEnabled")]      bool                               DrawStatsEnabled,
        [property: JsonPropertyName("drawTotalLastMs")]       double                             DrawTotalLastMs,
        [property: JsonPropertyName("drawTotalAvgMs")]        double                             DrawTotalAvgMs,
        [property: JsonPropertyName("drawCollectiveAvgMs")]   double                             DrawCollectiveAvgMs,
        [property: JsonPropertyName("drawRows")]              IReadOnlyList<DrawStatRow>         DrawRows,
        [property: JsonPropertyName("frameworkStatsEnabled")] bool                               FrameworkStatsEnabled,
        [property: JsonPropertyName("frameworkTotalLastMs")]  double                             FrameworkTotalLastMs,
        [property: JsonPropertyName("frameworkTotalAvgMs")]   double                             FrameworkTotalAvgMs,
        [property: JsonPropertyName("frameworkCollectiveAvgMs")]
        double FrameworkCollectiveAvgMs,
        [property: JsonPropertyName("frameworkRows")]         IReadOnlyList<FrameworkStatRow>    FrameworkRows,
        [property: JsonPropertyName("hookRows")]              IReadOnlyList<HookStatRow>         HookRows,
        [property: JsonPropertyName("profilerMinTime")]       double                             ProfilerMinTime,
        [property: JsonPropertyName("profilerMaxTime")]       double                             ProfilerMaxTime,
        [property: JsonPropertyName("profilerLaneCount")]     int                                ProfilerLaneCount,
        [property: JsonPropertyName("profilerEntries")]       IReadOnlyList<ProfilerEntryDto>    ProfilerEntries,
        [property: JsonPropertyName("profilerEvents")]        IReadOnlyList<ProfilerEventDto>    ProfilerEvents,
        [property: JsonPropertyName("hitch")]                 HitchSettingsDto                   Hitch,
        [property: JsonPropertyName("webView")]               WebViewGCDto                       WebView);
}
