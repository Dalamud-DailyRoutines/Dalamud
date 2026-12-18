using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Numerics;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Console;
using Dalamud.Game;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows;
using Dalamud.Interface.WebView;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Services;
using Dalamud.Utility;

using Serilog.Events;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Built-in WebView log console (<c>/xllog</c>) backed by <see cref="ConsoleLogStore"/>.
/// </summary>
internal sealed class DalamudWebConsoleWindow : IDisposable
{
    private const int HistorySize = 50;

    private static readonly long      PushIntervalTicks = Stopwatch.Frequency / 20;
    private static readonly ModuleLog Log               = ModuleLog.Create<DalamudWebConsoleWindow>();

    private readonly DalamudConfiguration configuration;
    private readonly DalamudWebUIHost     webUIHost;
    private readonly Localization         localization;
    private readonly ConsoleManager       consoleManager;
    private readonly Framework            framework;
    private readonly ConsoleLogStore      store;
    private readonly List<SharedLogEntry> logReadScratch = [];
    private readonly string               logDirectory;
    private readonly string               logFilePath;

    private IWebWindow? webWindow;
    private long        logCursorSequenceId;
    private long        logClearEpoch;
    private long        lastPushedVersion = -1;
    private long        lastPushTs;
    private long        lastSourcesSyncTs;
    private int         forcePushFlag = 1;
    private bool        disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="DalamudWebConsoleWindow"/> class.
    /// </summary>
    public DalamudWebConsoleWindow
    (
        Dalamud              dalamud,
        DalamudConfiguration configuration,
        DalamudWebUIHost     webUIHost,
        Localization         localization,
        ConsoleManager       consoleManager,
        Framework            framework
    )
    {
        this.configuration  = configuration;
        this.webUIHost      = webUIHost;
        this.localization   = localization;
        this.consoleManager = consoleManager;
        this.framework      = framework;
        this.store          = new ConsoleLogStore(configuration.LogLinesLimit, EntryPoint.LogLevelSwitch.MinimumLevel);
        SharedConsoleLogBuffer.Instance.SetCapacity(configuration.LogLinesLimit);

        this.logDirectory = !string.IsNullOrWhiteSpace(dalamud.StartInfo.LogPath)
                                ? dalamud.StartInfo.LogPath
                                : (Path.GetDirectoryName(dalamud.StartInfo.ConfigurationPath) ?? Path.GetTempPath());
        var logFileName = string.IsNullOrEmpty(dalamud.StartInfo.LogName)
                              ? "dalamud.log"
                              : $"dalamud-{dalamud.StartInfo.LogName}.log";
        this.logFilePath = Path.Combine(this.logDirectory, logFileName);

        this.configuration.DalamudConfigurationSaved += this.OnConfigurationSaved;
        this.localization.LocalizationChanged        += this.OnLocalizationChanged;
        this.framework.Update                        += this.OnFrameworkUpdate;

        this.RegisterConsoleCommands();

        if (this.configuration.LogOpenAtStartup && !this.configuration.UseLegacyUI)
            this.EnsureWindowCreated(open: true);
    }

    /// <summary>Gets or sets a value indicating whether the console window is open.</summary>
    public bool IsOpen
    {
        get => this.webWindow?.IsOpen ?? false;
        set
        {
            if (value)
            {
                this.EnsureWindowCreated(open: true);
            }
            else if (this.webWindow is not null)
            {
                this.webWindow.IsOpen = false;
            }
        }
    }

    /// <summary>Opens the console window and optionally applies a text filter.</summary>
    /// <param name="textFilter">Optional filter string; null keeps the current filter.</param>
    public void Open(string? textFilter = null)
    {
        if (textFilter is not null)
            this.store.SetFilters(textFilter, null, null, null, null);

        this.EnsureWindowCreated(open: true);
        this.webWindow?.BringToFront();
        Interlocked.Exchange(ref this.forcePushFlag, 1);
    }

    /// <summary>Toggles visibility of the console window.</summary>
    public void Toggle()
    {
        if (this.webWindow is null)
        {
            this.EnsureWindowCreated(open: true);
            this.webWindow?.BringToFront();
            return;
        }

        this.webWindow.Toggle();
        if (this.webWindow.IsOpen)
            Interlocked.Exchange(ref this.forcePushFlag, 1);
    }

    internal void Clear()
    {
        SharedConsoleLogBuffer.Instance.Clear();
        this.store.Clear();
        Interlocked.Exchange(ref this.forcePushFlag, 1);
    }

    internal void SyncCoreContext() => this.PushLanguageContext();

    internal void CloseIfOpen()
    {
        if (this.webWindow is { IsOpen: true } win)
            win.IsOpen = false;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.configuration.DalamudConfigurationSaved -= this.OnConfigurationSaved;
        this.localization.LocalizationChanged        -= this.OnLocalizationChanged;
        this.framework.Update                        -= this.OnFrameworkUpdate;

        this.webWindow?.Dispose();
        this.webWindow = null;
    }

    private void RegisterConsoleCommands()
    {
        try
        {
            if (this.consoleManager.Entries.ContainsKey("clear"))
                return;

            this.consoleManager.AddCommand("clear", "Clear the console log", () =>
            {
                this.Clear();
                Service<DalamudInterface>.GetNullable()?.ClearLegacyConsole();
                return true;
            });
            this.consoleManager.AddAlias("clear", "cls");
        }
        catch (Exception ex)
        {
            Log.Debug(ex, "[DalamudWebConsoleWindow] Failed registering built-in clear alias");
        }
    }

    private void EnsureWindowCreated(bool open)
    {
        if (this.disposed)
            return;

        if (this.webWindow is null)
        {
            var win = this.webUIHost.CreateCoreWindow(new CoreWindowOptions(
                Title: "Dalamud Console###DalamudCoreConsole",
                Route: "console",
                InitialSize: new Vector2(860f, 520f))
            {
                SizeConstraints = new WindowSizeConstraints
                {
                    MinimumSize = new Vector2(460f, 320f),
                    MaximumSize = new Vector2(1920f, 1200f),
                },
                RememberLayout     = true,
                RespectCloseHotkey = false,
            });

            if (win is null)
                return;

            this.webWindow = win;
            win.VisibilityChanged += visible =>
            {
                win.IsAudioMuted = !visible;
                if (visible)
                    Interlocked.Exchange(ref this.forcePushFlag, 1);
            };
            win.Ready += () =>
            {
                this.PushLanguageContext();
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            };

            this.RegisterBridgeHandlers(win);
            this.PushLanguageContext();
        }

        if (open)
            this.webWindow.IsOpen = true;
    }

    private void RegisterBridgeHandlers(IWebWindow win)
    {
        var bridge = win.Bridge;
        this.RegisterFilterAndOptionCommands(bridge);
        this.RegisterLogActionCommands(bridge);
        this.RegisterConsoleCommands(bridge);
    }

    private void RegisterFilterAndOptionCommands(IWebViewBridge bridge)
    {
        bridge.RegisterCommand("console.getRange", payload =>
        {
            var start = WebUIBridgeJson.ReadInt(payload, "start", 0);
            var count = WebUIBridgeJson.ReadInt(payload, "count", 120);
            return this.store.GetRange(start, count);
        });

        bridge.RegisterCommand("console.setFilter", payload =>
        {
            var textFilter   = WebUIBridgeJson.ReadString(payload, "textFilter");
            var highlight    = WebUIBridgeJson.ReadString(payload, "textHighlight");
            var showUncaught = WebUIBridgeJson.ReadBool(payload, "showUncaughtExceptions");
            var minLevel     = ReadLogLevel(payload, "minLevel");
            var pluginSpecs  = ReadPluginFilters(payload);

            if (minLevel is { } nextLevel)
            {
                this.framework.RunOnTick(() =>
                {
                    EntryPoint.LogLevelSwitch.MinimumLevel = nextLevel;
                    this.configuration.LogLevel            = nextLevel;
                    this.configuration.QueueSave();
                });
            }

            this.store.SetFilters(textFilter, highlight, minLevel, showUncaught, pluginSpecs);
            Interlocked.Exchange(ref this.forcePushFlag, 1);
            return new { ok = true };
        });

        bridge.RegisterCommand("console.setOptions", payload =>
        {
            var autoScroll = WebUIBridgeJson.ReadBool(payload, "autoScroll");
            var autoOpen   = WebUIBridgeJson.ReadBool(payload, "autoOpen");
            var limitOpt   = WebUIBridgeJson.ReadIntNullable(payload, "logLinesLimit");

            if (limitOpt is { } rawLimit)
            {
                var clamped = Math.Clamp(rawLimit, ConsoleLogStore.MinLinesLimit, ConsoleLogStore.MaxLinesLimit);
                SharedConsoleLogBuffer.Instance.SetCapacity(clamped);
                this.store.ResizeLimit(clamped);
            }

            if (autoScroll.HasValue || autoOpen.HasValue || limitOpt.HasValue)
            {
                this.framework.RunOnTick(() =>
                {
                    if (autoScroll is { } nextScroll)
                        this.configuration.LogAutoScroll = nextScroll;
                    if (autoOpen is { } nextOpen)
                        this.configuration.LogOpenAtStartup = nextOpen;
                    if (limitOpt is { } nextLimit)
                    {
                        this.configuration.LogLinesLimit = Math.Clamp(
                            nextLimit,
                            ConsoleLogStore.MinLinesLimit,
                            ConsoleLogStore.MaxLinesLimit);
                    }

                    this.configuration.QueueSave();
                    Interlocked.Exchange(ref this.forcePushFlag, 1);
                });
            }

            Interlocked.Exchange(ref this.forcePushFlag, 1);
            return new { ok = true };
        });
    }

    private void RegisterLogActionCommands(IWebViewBridge bridge)
    {
        bridge.RegisterCommand("console.clear", _ =>
        {
            this.Clear();
            return new { ok = true };
        });

        bridge.RegisterCommand("console.copyLines", payload =>
        {
            string text;
            int copied;
            if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("ranges", out var ranges))
            {
                if (ranges.ValueKind != JsonValueKind.Array || ranges.GetArrayLength() > 20_000)
                    return new { copied = 0 };

                var rows = new List<(long, long)>(ranges.GetArrayLength());
                foreach (var range in ranges.EnumerateArray())
                {
                    if (range.ValueKind != JsonValueKind.Array || range.GetArrayLength() != 2 ||
                        range[0].ValueKind != JsonValueKind.Number || !range[0].TryGetInt64(out var start) ||
                        range[1].ValueKind != JsonValueKind.Number || !range[1].TryGetInt64(out var end) ||
                        start < 0 || end <= start)
                        return new { copied = 0 };

                    rows.Add((start, end));
                }

                text = this.store.FormatSelection(rows, out copied);
            }
            else
            {
                var start = WebUIBridgeJson.ReadInt(payload, "start", 0);
                var count = WebUIBridgeJson.ReadInt(payload, "count", 0);
                text = this.store.FormatRange(start, count, out copied);
            }

            if (copied > 0)
                this.framework.RunOnTick(() => ImGui.SetClipboardText(text));

            return new { copied };
        });

        bridge.RegisterCommand("console.copyLogFile", _ =>
        {
            var ok = File.Exists(this.logFilePath) && Util.CopyFilesToClipboard([this.logFilePath]);
            if (ok)
            {
                Service<NotificationManager>.GetNullable()?.AddNotification(
                    new()
                    {
                        Title   = "Dalamud Console",
                        Content = "Log file copied to clipboard.",
                        Type    = NotificationType.Success,
                    });
            }

            return new { ok };
        });

        bridge.RegisterCommand("console.openLogFile", _ =>
        {
            try
            {
                if (File.Exists(this.logFilePath))
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{this.logFilePath}\"")
                    {
                        UseShellExecute = true,
                    });
                    return new { ok = true };
                }

                if (Directory.Exists(this.logDirectory))
                {
                    Util.OpenLink(this.logDirectory);
                    return new { ok = true };
                }
            }
            catch (Exception ex)
            {
                Log.Error(ex, "[DalamudWebConsoleWindow] Failed opening log directory: {Dir}", this.logDirectory);
            }

            return new { ok = false };
        });
    }

    private void RegisterConsoleCommands(IWebViewBridge bridge)
    {
        bridge.RegisterCommand("console.execCommand", async payload =>
        {
            var command = WebUIBridgeJson.ReadString(payload, "command")?.Trim();
            if (string.IsNullOrEmpty(command) || this.disposed)
                return new { ok = false };

            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _ = this.framework.RunOnTick(() => this.ExecuteConsoleCommandOnMainThread(command, tcs));
            var result = await tcs.Task.ConfigureAwait(false);
            return new { ok = result };
        });

        bridge.RegisterCommand("console.completeCommand", payload =>
        {
            var prefix = (WebUIBridgeJson.ReadString(payload, "prefix") ?? string.Empty).Trim();
            var candidates = this.consoleManager.Entries.Keys
                                 .Where(k => string.IsNullOrEmpty(prefix) ||
                                             k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                                 .OrderBy(k => k, StringComparer.OrdinalIgnoreCase)
                                 .Take(24)
                                 .ToArray();
            return new { candidates };
        });
    }

    private void ExecuteConsoleCommandOnMainThread(string command, TaskCompletionSource<bool> tcs)
    {
        if (this.disposed)
        {
            tcs.TrySetResult(false);
            return;
        }

        var logEvent = new LogEvent(
            DateTimeOffset.Now,
            LogEventLevel.Information,
            null,
            new MessageTemplate(string.Empty, []),
            []);
        SharedConsoleLogBuffer.Instance.Append(command, logEvent);

        if (this.configuration.LogCommandHistory.LastOrDefault() != command)
        {
            this.configuration.LogCommandHistory.Add(command);
            while (this.configuration.LogCommandHistory.Count > HistorySize)
                this.configuration.LogCommandHistory.RemoveAt(0);
            this.configuration.QueueSave();
        }

        var ok = false;
        try
        {
            ok = this.consoleManager.ProcessCommand(command);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[DalamudWebConsoleWindow] Error executing console command: {Command}", command);
        }

        Interlocked.Exchange(ref this.forcePushFlag, 1);
        tcs.TrySetResult(ok);
    }

    private void OnFrameworkUpdate(IFramework _)
    {
        if (this.disposed)
            return;

        var win = this.webWindow;
        if (win is null || !win.IsVisible)
            return;

        this.store.DrainFrom(
            SharedConsoleLogBuffer.Instance,
            ref this.logCursorSequenceId,
            ref this.logClearEpoch,
            this.logReadScratch);

        var now       = Stopwatch.GetTimestamp();
        var forcePush = Volatile.Read(ref this.forcePushFlag) != 0;
        var version   = this.store.Version;
        if (!forcePush && (version == this.lastPushedVersion || now - this.lastPushTs < PushIntervalTicks))
            return;

        var pluginManager = Service<PluginManager>.GetNullable();
        var shouldSyncSources = this.lastSourcesSyncTs == 0
                                || now - this.lastSourcesSyncTs >= Stopwatch.Frequency
                                || forcePush;
        if (pluginManager is not null && shouldSyncSources)
        {
            this.lastSourcesSyncTs = now;
            using (pluginManager.GetSyncScope())
                this.store.MergeKnownSources(pluginManager.InstalledPlugins.Select(p => p.Manifest.InternalName));
        }

        Interlocked.Exchange(ref this.forcePushFlag, 0);
        this.lastPushTs        = now;
        this.lastPushedVersion = this.store.Version;

        var snapshot = this.store.BuildSnapshot(
            this.configuration.LogAutoScroll,
            this.configuration.LogOpenAtStartup,
            [.. this.configuration.LogCommandHistory]);
        win.Bridge.SetState("console.snapshot", snapshot);
    }

    private void OnConfigurationSaved(DalamudConfiguration cfg)
    {
        SharedConsoleLogBuffer.Instance.SetCapacity(cfg.LogLinesLimit);
        this.store.ResizeLimit(cfg.LogLinesLimit);
        this.PushLanguageContext();
        Interlocked.Exchange(ref this.forcePushFlag, 1);
    }

    private void OnLocalizationChanged(string _) => this.PushLanguageContext();

    private void PushLanguageContext() =>
        DalamudWebUIHost.PushCoreContext(this.webWindow, this.configuration);

    private static LogEventLevel? ReadLogLevel(JsonElement payload, string prop)
    {
        var raw = WebUIBridgeJson.ReadString(payload, prop);
        return raw is not null && Enum.TryParse<LogEventLevel>(raw, true, out var lvl) ? lvl : null;
    }

    private static List<ConsoleLogStore.PluginFilterSpec>? ReadPluginFilters(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty("pluginFilters", out var arr) ||
            arr.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var list = new List<ConsoleLogStore.PluginFilterSpec>();
        foreach (var item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
                continue;

            var source = WebUIBridgeJson.ReadString(item, "source");
            if (string.IsNullOrWhiteSpace(source))
                continue;

            var level  = ReadLogLevel(item, "level") ?? LogEventLevel.Debug;
            var filter = WebUIBridgeJson.ReadString(item, "filter");
            list.Add(new ConsoleLogStore.PluginFilterSpec(source, level, filter));
        }

        return list;
    }
}
