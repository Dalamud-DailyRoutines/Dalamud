using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Text.Json;
using System.Threading;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Hooking.Internal;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.WebView;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Services;
using Dalamud.Utility;
using Dalamud.Utility.Timing;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Built-in WebView Diagnostics hub (<c>#diagnostics/*</c>) uniting stats, profiler, and hitch settings.
/// </summary>
internal sealed class DalamudWebDiagnosticsWindow : IDisposable
{
    private static readonly long      PushIntervalTicks = Stopwatch.Frequency / 2;
    private static readonly ModuleLog Log               = ModuleLog.Create<DalamudWebDiagnosticsWindow>();

    private readonly DalamudConfiguration configuration;
    private readonly DalamudWebUiHost     webUiHost;
    private readonly Localization         localization;
    private readonly Framework            framework;

    private IWebWindow? webWindow;
    private string      currentTab = DiagnosticsContracts.TabDraw;
    private long        lastPushTs;
    private int         forcePushFlag = 1;
    private bool        disposed;

    private IReadOnlyList<DiagnosticsContracts.DrawStatRow> cachedDrawRows =
        Array.Empty<DiagnosticsContracts.DrawStatRow>();
    private double                                               cachedDrawLast;
    private double                                               cachedDrawAvg;
    private double                                               cachedDrawCollective;
    private IReadOnlyList<DiagnosticsContracts.FrameworkStatRow> cachedFwRows =
        Array.Empty<DiagnosticsContracts.FrameworkStatRow>();
    private double                                               cachedFwLast;
    private double                                               cachedFwAvg;
    private double                                               cachedFwCollective;
    private IReadOnlyList<DiagnosticsContracts.HookStatRow> cachedHookRows =
        Array.Empty<DiagnosticsContracts.HookStatRow>();
    private IReadOnlyList<DiagnosticsContracts.ProfilerEntryDto> cachedProfilerEntries =
        Array.Empty<DiagnosticsContracts.ProfilerEntryDto>();
    private IReadOnlyList<DiagnosticsContracts.ProfilerEventDto> cachedProfilerEvents =
        Array.Empty<DiagnosticsContracts.ProfilerEventDto>();
    private double                                               cachedProfilerMinTime;
    private double                                               cachedProfilerMaxTime;
    private int                                                  cachedProfilerLanes;
    private int                                                  lastTimingsCount = -1;
    private DiagnosticsContracts.WebViewGcDto                  cachedWebView = new(
        false,
        0,
        0,
        WebViewGcPolicy.DefaultSurfaceGraceMs,
        WebViewGcPolicy.DefaultHostGraceMs,
        Array.Empty<DiagnosticsContracts.WebViewWindowRow>());

    public DalamudWebDiagnosticsWindow(
        DalamudConfiguration configuration,
        DalamudWebUiHost     webUiHost,
        Localization         localization,
        Framework            framework)
    {
        this.configuration = configuration;
        this.webUiHost     = webUiHost;
        this.localization  = localization;
        this.framework     = framework;

        this.localization.LocalizationChanged += this.OnLocalizationChanged;
        this.framework.Update                 += this.OnFrameworkUpdate;
    }

    public void OpenTab(string tab)
    {
        this.currentTab = DiagnosticsContracts.NormalizeTab(tab);
        this.EnsureWindowCreated(open: true);
        this.webWindow?.BringToFront();
        Interlocked.Exchange(ref this.forcePushFlag, 1);
        this.PushNav();
    }

    public void ToggleTab(string tab)
    {
        var normalized = DiagnosticsContracts.NormalizeTab(tab);
        if (this.webWindow is { IsOpen: true })
        {
            if (string.Equals(this.currentTab, normalized, StringComparison.Ordinal))
            {
                this.webWindow.IsOpen = false;
                return;
            }

            this.currentTab = normalized;
            this.webWindow.BringToFront();
            Interlocked.Exchange(ref this.forcePushFlag, 1);
            this.PushNav();
            return;
        }

        this.OpenTab(normalized);
    }

    internal bool IsOpen => this.webWindow?.IsOpen ?? false;

    internal void Close()
    {
        if (this.webWindow is { IsOpen: true } win)
            win.IsOpen = false;
    }

    internal void SyncCoreContext() => this.PushLanguageContext();

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.framework.Update                 -= this.OnFrameworkUpdate;
        this.localization.LocalizationChanged -= this.OnLocalizationChanged;
        this.webWindow?.Dispose();
        this.webWindow = null;
    }

    private void EnsureWindowCreated(bool open)
    {
        if (this.disposed)
            return;

        if (this.webWindow is null)
        {
            var win = this.webUiHost.CreateCoreWindow(new CoreWindowOptions(
                Title: "Dalamud Diagnostics###DalamudCoreDiagnostics",
                Route: $"diagnostics/{this.currentTab}",
                InitialSize: new Vector2(960f, 620f))
            {
                SizeConstraints = new WindowSizeConstraints
                {
                    MinimumSize = new Vector2(640f, 440f),
                    MaximumSize = new Vector2(1920f, 1200f),
                },
                RememberLayout     = true,
                RespectCloseHotkey = true,
            });

            if (win is null)
                return;

            win.VisibilityChanged += visible =>
            {
                win.IsAudioMuted = !visible;
                if (visible)
                {
                    Interlocked.Exchange(ref this.forcePushFlag, 1);
                    this.PushNav();
                }
            };
            win.Ready += () =>
            {
                this.PushLanguageContext();
                this.PushNav();
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            };

            this.RegisterBridgeHandlers(win);
            this.PushLanguageContext();
            this.webWindow = win;
        }

        if (open)
            this.webWindow.IsOpen = true;
    }

    private void RegisterBridgeHandlers(IWebWindow win)
    {
        var bridge = win.Bridge;

        bridge.RegisterCommand("diag.nav.set", payload =>
        {
            var nextTab = DiagnosticsContracts.NormalizeTab(WebUiBridgeJson.ReadString(payload, "tab"));
            this.framework.RunOnTick(() =>
            {
                if (this.disposed)
                    return;

                this.currentTab = nextTab;
                this.PushNav();
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("diag.draw.toggle", payload =>
        {
            var enabled = WebUiBridgeJson.ReadBool(payload, "enabled") ?? !UiBuilder.DoStats;
            this.framework.RunOnTick(() =>
            {
                UiBuilder.DoStats = enabled;
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("diag.draw.reset", _ =>
        {
            this.framework.RunOnTick(() =>
            {
                if (Service<PluginManager>.GetNullable() is { } pm)
                {
                    using (pm.GetSyncScope())
                    {
                        foreach (var plugin in pm.InstalledPlugins)
                            plugin.DalamudInterface?.LocalUiBuilder.PluginDrawStatistics.Reset();
                    }
                }

                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("diag.framework.toggle", payload =>
        {
            var enabled = WebUiBridgeJson.ReadBool(payload, "enabled") ?? !Framework.StatsEnabled;
            this.framework.RunOnTick(() =>
            {
                Framework.StatsEnabled = enabled;
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("diag.framework.reset", _ =>
        {
            this.framework.RunOnTick(() =>
            {
                Framework.StatsHistory.Clear();
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("diag.hooks.copy", payload =>
        {
            var value = WebUiBridgeJson.ReadString(payload, "text");
            if (!string.IsNullOrWhiteSpace(value))
            {
                this.framework.RunOnTick(() =>
                {
                    ImGui.SetClipboardText(value);
                    Service<NotificationManager>.GetNullable()?.AddNotification(
                        value,
                        "Copied to clipboard",
                        NotificationType.Success);
                });
            }

            return new { ok = true };
        });

        bridge.RegisterCommand("diag.hitch.set", payload =>
        {
            var ui      = WebUiBridgeJson.ReadDouble(payload, "uiBuilderHitch");
            var fw      = WebUiBridgeJson.ReadDouble(payload, "frameworkUpdateHitch");
            var netUp   = WebUiBridgeJson.ReadDouble(payload, "gameNetworkUpHitch");
            var netDown = WebUiBridgeJson.ReadDouble(payload, "gameNetworkDownHitch");

            this.framework.RunOnTick(() =>
            {
                if (ui.HasValue)
                    this.configuration.UiBuilderHitch = DiagnosticsContracts.ClampHitchMs(ui.Value);
                if (fw.HasValue)
                    this.configuration.FrameworkUpdateHitch = DiagnosticsContracts.ClampHitchMs(fw.Value);
                if (netUp.HasValue)
                    this.configuration.GameNetworkUpHitch = DiagnosticsContracts.ClampHitchMs(netUp.Value);
                if (netDown.HasValue)
                    this.configuration.GameNetworkDownHitch = DiagnosticsContracts.ClampHitchMs(netDown.Value);

                this.configuration.QueueSave();
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("diag.webview.gc", _ =>
        {
            this.framework.RunOnTick(() =>
            {
                Service<WebViewManager>.GetNullable()?.CollectIdleSurfaces(includeGracePeriod: true);
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("diag.webview.reclaim", payload =>
        {
            var surfaceId = WebUiBridgeJson.ReadString(payload, "surfaceId") ?? string.Empty;
            this.framework.RunOnTick(() =>
            {
                if (!string.IsNullOrWhiteSpace(surfaceId))
                    _ = Service<WebViewManager>.GetNullable()?.ReclaimWindowBySurfaceId(surfaceId);

                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });
    }

    private void OnFrameworkUpdate(IFramework _)
    {
        if (this.disposed || this.webWindow is not { IsVisible: true } win)
            return;

        var now   = Stopwatch.GetTimestamp();
        var force = Volatile.Read(ref this.forcePushFlag) != 0;
        if (!force && now - this.lastPushTs < PushIntervalTicks)
            return;

        Interlocked.Exchange(ref this.forcePushFlag, 0);
        this.lastPushTs = now;
        this.PushSnapshot(win, force);
    }

    private void PushNav()
    {
        if (this.webWindow is { } win)
            win.Bridge.SetState("diag.nav", new DiagnosticsContracts.DiagnosticsNavState(this.currentTab));
    }

    private void PushSnapshot(IWebWindow win, bool force)
    {
        var tab = this.currentTab;
        if (tab == DiagnosticsContracts.TabDraw)
            this.RefreshDrawStats();
        else if (tab == DiagnosticsContracts.TabFramework)
            this.RefreshFrameworkStats();
        else if (tab == DiagnosticsContracts.TabHooks)
            this.RefreshHookStats();
        else if (tab == DiagnosticsContracts.TabProfiler)
            this.RefreshProfilerStats(force);
        else if (tab == DiagnosticsContracts.TabWebView)
            this.RefreshWebViewStats();

        var snap = new DiagnosticsContracts.DiagnosticsSnapshot(
            DrawStatsEnabled: UiBuilder.DoStats,
            DrawTotalLastMs: this.cachedDrawLast,
            DrawTotalAvgMs: this.cachedDrawAvg,
            DrawCollectiveAvgMs: this.cachedDrawCollective,
            DrawRows: this.cachedDrawRows,
            FrameworkStatsEnabled: Framework.StatsEnabled,
            FrameworkTotalLastMs: this.cachedFwLast,
            FrameworkTotalAvgMs: this.cachedFwAvg,
            FrameworkCollectiveAvgMs: this.cachedFwCollective,
            FrameworkRows: this.cachedFwRows,
            HookRows: this.cachedHookRows,
            ProfilerMinTime: this.cachedProfilerMinTime,
            ProfilerMaxTime: this.cachedProfilerMaxTime,
            ProfilerLaneCount: this.cachedProfilerLanes,
            ProfilerEntries: this.cachedProfilerEntries,
            ProfilerEvents: this.cachedProfilerEvents,
            Hitch: new DiagnosticsContracts.HitchSettingsDto(
                this.configuration.UiBuilderHitch,
                this.configuration.FrameworkUpdateHitch,
                this.configuration.GameNetworkUpHitch,
                this.configuration.GameNetworkDownHitch),
            WebView: this.cachedWebView);

        var bytes = JsonSerializer.SerializeToUtf8Bytes(snap);
        win.Bridge.SetState("diag.state", bytes, WebStateTransport.Stream);
    }

    private void RefreshDrawStats()
    {
        var    pm            = Service<PluginManager>.GetNullable();
        var    drawRows      = new List<DiagnosticsContracts.DrawStatRow>();
        double drawTotalLast = 0;
        double drawTotalAvg  = 0;

        if (UiBuilder.DoStats && pm is not null)
        {
            using (pm.GetSyncScope())
            {
                foreach (var plugin in pm.InstalledPlugins)
                {
                    if (plugin.State != PluginState.Loaded)
                        continue;

                    if (plugin.DalamudInterface?.LocalUiBuilder.PluginDrawStatistics is not { } stats)
                        continue;

                    var lastMs = stats.LastDrawTime / 10000d;
                    var maxMs  = stats.MaxDrawTime / 10000d;
                    var avgMs  = stats.AverageDrawTime / 10000d;
                    drawTotalLast += lastMs;
                    drawTotalAvg  += avgMs;

                    drawRows.Add(new DiagnosticsContracts.DrawStatRow(
                        PluginName: plugin.Manifest.Name,
                        InternalName: plugin.InternalName,
                        LastMs: lastMs,
                        MaxMs: maxMs,
                        AverageMs: avgMs,
                        LeakedStacks: stats.LeakedStacks,
                        LeakedStyles: stats.LeakedStyles,
                        LeakedColors: stats.LeakedColors,
                        LeakedFonts: stats.LeakedFonts,
                        LeakedDisableds: stats.LeakedDisableds));
                }
            }
        }

        this.cachedDrawRows       = drawRows;
        this.cachedDrawLast       = drawTotalLast;
        this.cachedDrawAvg        = drawTotalAvg;
        this.cachedDrawCollective = drawRows.Count > 0 ? drawTotalAvg / drawRows.Count : 0;
    }

    private void RefreshFrameworkStats()
    {
        var    fwRows      = new List<DiagnosticsContracts.FrameworkStatRow>();
        double fwTotalLast = 0;
        double fwTotalAvg  = 0;

        if (Framework.StatsEnabled)
        {
            foreach (var (key, history) in Framework.StatsHistory.ToArray())
            {
                if (history.Count == 0)
                    continue;

                var lastMs = history.Last();
                var maxMs  = history.Max();
                var avgMs  = history.Average();
                fwTotalLast += lastMs;
                fwTotalAvg  += avgMs;

                fwRows.Add(new DiagnosticsContracts.FrameworkStatRow(
                    Method: key ?? string.Empty,
                    LastMs: lastMs,
                    MaxMs: maxMs,
                    AverageMs: avgMs));
            }
        }

        this.cachedFwRows       = fwRows;
        this.cachedFwLast       = fwTotalLast;
        this.cachedFwAvg        = fwTotalAvg;
        this.cachedFwCollective = fwRows.Count > 0 ? fwTotalAvg / fwRows.Count : 0;
    }

    private void RefreshHookStats()
    {
        var executingAsm = Assembly.GetExecutingAssembly();
        var hookRows     = new List<DiagnosticsContracts.HookStatRow>();

        foreach (var (guid, tracked) in HookManager.TrackedHooks)
        {
            try
            {
                var detour     = $"{tracked.Delegate.Target} :: {tracked.Delegate.Method.Name}";
                var isDalamud  = tracked.Assembly == executingAsm;
                var addrHex    = tracked.Hook.IsDisposed ? null : $"{tracked.Hook.Address.ToInt64():X}";
                var offsetText = !tracked.Hook.IsDisposed && tracked.InProcessMemory.HasValue
                                     ? $"ffxiv_dx11.exe+{tracked.InProcessMemory.Value:X}"
                                     : null;
                var statusText = tracked.Hook.IsDisposed
                                     ? "Disposed"
                                     : (tracked.Hook.IsEnabled ? "Enabled" : "Disabled");

                hookRows.Add(new DiagnosticsContracts.HookStatRow(
                    Guid: guid.ToString(),
                    Detour: detour,
                    Assembly: tracked.Assembly.GetName().Name ?? tracked.Assembly.FullName ?? string.Empty,
                    IsDalamud: isDalamud,
                    AddressHex: addrHex,
                    ModuleOffset: offsetText,
                    Status: statusText,
                    Backend: tracked.Hook.BackendName));
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Error reading tracked hook in Diagnostics");
            }
        }

        this.cachedHookRows = hookRows;
    }

    private void RefreshProfilerStats(bool force)
    {
        var timingsCount = Timings.AllTimings.Count;
        if (!force && timingsCount == this.lastTimingsCount)
            return;

        this.lastTimingsCount = timingsCount;
        var timingKeys = Timings.AllTimings.Keys.ToList();
        this.cachedProfilerMinTime = timingKeys.Count > 0 ? timingKeys.Min(x => x.StartTime) : 0;
        this.cachedProfilerMaxTime = timingKeys.Count > 0 ? timingKeys.Max(x => x.EndTime) : 0;

        var inputSpans = timingKeys
                         .Select(t => new DiagnosticsContracts.ProfilerInputSpan(
                             t.Id,
                             t.IdChain,
                             t.StartTime,
                             t.EndTime))
                         .ToList();
        var assigned  = DiagnosticsContracts.AssignProfilerLanes(inputSpans);
        var depthById = assigned.ToDictionary(x => x.Id, x => x.Depth);
        this.cachedProfilerLanes = assigned.Count > 0 ? assigned.Max(x => x.Depth) + 1 : 0;

        var profilerEntries = new List<DiagnosticsContracts.ProfilerEntryDto>(timingKeys.Count);
        foreach (var t in timingKeys)
        {
            profilerEntries.Add(new DiagnosticsContracts.ProfilerEntryDto(
                Id: t.Id,
                Depth: depthById.GetValueOrDefault(t.Id, 0),
                ChainDepth: t.IdChain.Length,
                Name: t.Name,
                MemberName: t.MemberName,
                FileName: t.FileName,
                LineNumber: t.LineNumber,
                ParentName: t.Parent?.Name,
                StartTime: t.StartTime,
                EndTime: t.EndTime,
                DurationMs: t.Duration,
                IsMainThread: t.IsMainThread));
        }

        this.cachedProfilerEntries = profilerEntries;
        this.cachedProfilerEvents = Timings.Events
                                           .Select(e => new DiagnosticsContracts.ProfilerEventDto(
                                               e.Name,
                                               e.StartTime))
                                           .ToList();
    }

    private void RefreshWebViewStats()
    {
        var manager = Service<WebViewManager>.GetNullable();
        if (manager is null)
            return;

        var raw  = manager.CaptureGcSnapshot();
        var rows = new List<DiagnosticsContracts.WebViewWindowRow>(raw.Windows.Count);
        foreach (var w in raw.Windows)
        {
            rows.Add(new DiagnosticsContracts.WebViewWindowRow(
                SurfaceId: w.SurfaceId,
                Title: w.Title,
                State: w.State,
                IsOpen: w.IsOpen,
                IsHidden: w.IsHidden,
                IsVisible: w.IsVisible,
                IsDormant: w.IsDormant,
                GcRemainingMs: w.GcRemainingMs,
                Width: w.Width,
                Height: w.Height,
                CapturedFrames: w.CapturedFrames,
                LastCopyMs: w.LastCopyMs));
        }

        this.cachedWebView = new DiagnosticsContracts.WebViewGcDto(
            HostRunning: raw.HostRunning,
            ActiveSurfaceCount: raw.ActiveSurfaceCount,
            HostIdleRemainingMs: raw.HostIdleRemainingMs,
            SurfaceGraceMs: raw.SurfaceGraceMs,
            HostGraceMs: raw.HostGraceMs,
            Windows: rows);
    }

    private void OnLocalizationChanged(string _) => this.PushLanguageContext();

    private void PushLanguageContext() =>
        DalamudWebUiHost.PushCoreContext(this.webWindow, this.localization, this.configuration);
}
