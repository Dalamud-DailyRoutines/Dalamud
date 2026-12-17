using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Game.Addon.Lifecycle;
using Dalamud.Game.Agent;
using Dalamud.Game.Gui;
using Dalamud.Game.Internal;
using Dalamud.Interface.Internal.Windows;
using Dalamud.Interface.Style;
using Dalamud.Interface.Utility;
using Dalamud.Interface.WebView;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal;
using Dalamud.Utility;

using FFXIVClientStructs;
using Serilog.Events;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Built-in WebView top developer menu bar (<c>#devbar</c>, <c>/xldev</c>).
/// </summary>
internal sealed unsafe class DalamudWebDevBarWindow : IDisposable
{
    private static readonly long      StatsIntervalTicks = Stopwatch.Frequency / 4;
    private static readonly ModuleLog Log                = ModuleLog.Create<DalamudWebDevBarWindow>();
    private static readonly string    BranchText         = Versioning.GetGitBranch() ?? "???";
    private static readonly string    ScmVersionText     = Versioning.GetScmVersion();
    private static readonly string[]  LogLevelNames      = Enum.GetNames<LogEventLevel>();
    private static readonly string[]  LanguageCodes      = [.. Localization.ApplicableLangCodes];

    private readonly Dalamud              dalamud;
    private readonly DalamudConfiguration configuration;
    private readonly DalamudWebUIHost     webUIHost;
    private readonly Localization         localization;
    private readonly InterfaceManager     interfaceManager;
    private readonly PluginImageCache     pluginImageCache;
    private readonly GameGui              gameGui;
    private readonly Framework                         framework;
    private readonly DevBarCallbacks                   callbacks;
    private readonly IReadOnlyDictionary<string, Action> toggleHandlers;
    private readonly IReadOnlyDictionary<string, Action> actionHandlers;

    private IWebWindow?  webWindow;
    private long         lastPushTs;
    private DevBarState? lastState;
    private DevBarLayout lastLayout;
    private int          forcePushFlag = 1;
    private bool         disposed;

    public DalamudWebDevBarWindow(
        Dalamud              dalamud,
        DalamudConfiguration configuration,
        DalamudWebUIHost     webUIHost,
        Localization         localization,
        InterfaceManager     interfaceManager,
        PluginImageCache     pluginImageCache,
        GameGui              gameGui,
        Framework            framework,
        DevBarCallbacks      callbacks)
    {
        this.dalamud           = dalamud;
        this.configuration     = configuration;
        this.webUIHost         = webUIHost;
        this.localization      = localization;
        this.interfaceManager  = interfaceManager;
        this.pluginImageCache  = pluginImageCache;
        this.gameGui           = gameGui;
        this.framework         = framework;
        this.callbacks         = callbacks;

        this.localization.LocalizationChanged += this.OnLocalizationChanged;
        this.toggleHandlers                    = this.BuildToggleHandlers();
        this.actionHandlers                    = this.BuildActionHandlers();
    }

    public bool IsAvailable => this.webUIHost.IsAvailable;

    public void Sync(bool open, ulong frameCount)
    {
        if (this.disposed)
            return;

        if (!open)
        {
            if (this.webWindow is { IsOpen: true })
                this.webWindow.IsOpen = false;
            return;
        }

        var vp = ImGui.GetMainViewport();
        var layout = DevBarLayout.FromViewport(vp.Pos, vp.Size, ImGuiHelpers.GlobalScale);
        if (!this.EnsureWindowCreated(layout.LogicalSize) || this.webWindow is not { } win)
            return;

        // Size and position are one-shot requests. Reapply them on reopen, including after GC.
        if (!win.IsOpen || this.lastLayout == default || (vp.Size.X > 100f && layout != this.lastLayout))
        {
            win.Position        = layout.Position;
            win.Size            = layout.LogicalSize;
            win.SizeConstraints = layout.Constraints;
            this.lastLayout     = layout;
        }

        if (!win.IsOpen)
        {
            win.IsOpen = true;
            Interlocked.Exchange(ref this.forcePushFlag, 1);
        }

        if (!win.IsVisible)
            return;

        // Keep the live counter independent of the relatively expensive menu snapshot.
        if (this.configuration.ShowDevBarInfo && win.IsReady)
        {
            Span<byte> bytes = stackalloc byte[sizeof(ulong)];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(bytes, frameCount);
            win.Bridge.PublishStream("devbar.frame", bytes);
        }

        var now = Stopwatch.GetTimestamp();
        var force = Volatile.Read(ref this.forcePushFlag) != 0;
        if (!force && now - this.lastPushTs < StatsIntervalTicks)
            return;

        this.lastPushTs = now;
        Interlocked.Exchange(ref this.forcePushFlag, 0);
        this.PushState(force);
    }

    internal void SyncCoreContext() => this.PushLanguageContext();

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.localization.LocalizationChanged -= this.OnLocalizationChanged;
        this.webWindow?.Dispose();
        this.webWindow = null;
    }

    private bool EnsureWindowCreated(Vector2 initialSize)
    {
        if (this.webWindow is not null)
            return true;

        var win = this.webUIHost.CreateCoreWindow(new CoreWindowOptions(
            Title: "Dalamud DevBar###DalamudCoreDevBar",
            Route: "devbar",
            InitialSize: initialSize)
        {
            RememberLayout       = false,
            RespectCloseHotkey   = false,
            AllowResize          = false,
            AllowBackgroundBlur  = false,
            IsClickthrough       = true,
            IsTopMost            = true,
            DisableFadeInFadeOut = true,
            HideOnUserUiHide     = false,
        });

        if (win is null)
            return false;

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
        this.webWindow = win;
        return true;
    }

    private void RegisterBridgeHandlers(IWebWindow win)
    {
        var bridge = win.Bridge;

        bridge.RegisterCommand("devbar.loadedCount", _ =>
        {
            var pm = Service<PluginManager>.GetNullable();
            return new { count = pm is not null && win.IsVisible ? CountLoadedPlugins(pm) : 0 };
        });

        if (this.webUIHost.UsesBundledAssets)
        {
            bridge.RegisterCommand("devbar.openNativeCrashMenu", _ =>
            {
                this.framework.RunOnTick(() =>
                {
                    if (!this.disposed && win.IsVisible && win.IsFocused)
                        this.callbacks.RequestNativeCrashMenu();
                });
                return new { ok = true };
            });
        }

        bridge.RegisterCommand("devbar.hide", _ =>
        {
            this.framework.RunOnTick(this.callbacks.OnHide);
            return new { ok = true };
        });

        bridge.RegisterCommand("devbar.toggleSetting", payload =>
        {
            var key = WebUIBridgeJson.ReadString(payload, "key") ?? string.Empty;
            this.framework.RunOnTick(() =>
            {
                this.HandleToggleSetting(key);
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("devbar.setLogLevel", payload =>
        {
            var levelText = WebUIBridgeJson.ReadString(payload, "level") ?? string.Empty;
            if (Enum.TryParse<LogEventLevel>(levelText, true, out var parsed))
            {
                this.framework.RunOnTick(() =>
                {
                    EntryPoint.LogLevelSwitch.MinimumLevel = parsed;
                    this.configuration.LogLevel            = parsed;
                    this.configuration.QueueSave();
                    Interlocked.Exchange(ref this.forcePushFlag, 1);
                });
            }

            return new { ok = true };
        });

        bridge.RegisterCommand("devbar.setLanguage", payload =>
        {
            var mode = WebUIBridgeJson.ReadString(payload, "mode") ?? string.Empty;
            this.framework.RunOnTick(() =>
            {
                switch (mode)
                {
                    case "fallback":
                        this.localization.SetupWithFallbacks();
                        break;
                    case "ui":
                        this.localization.SetupWithUiCulture();
                        break;
                    default:
                        this.localization.SetupWithLangCode(mode);
                        break;
                }

                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });

        bridge.RegisterCommand("devbar.action", payload =>
        {
            var action = WebUIBridgeJson.ReadString(payload, "action") ?? string.Empty;
            this.framework.RunOnTick(() =>
            {
                this.HandleDevBarAction(action);
                Interlocked.Exchange(ref this.forcePushFlag, 1);
            });
            return new { ok = true };
        });
    }

    private void HandleToggleSetting(string key)
    {
        if (this.toggleHandlers.TryGetValue(key, out var handler))
            handler();
    }

    private void HandleDevBarAction(string action)
    {
        if (this.actionHandlers.TryGetValue(action, out var handler))
            handler();
    }

    private Dictionary<string, Action> BuildToggleHandlers() => new(StringComparer.Ordinal)
    {
        ["devBarOpenAtStartup"] = () =>
        {
            this.configuration.DevBarOpenAtStartup ^= true;
            this.configuration.QueueSave();
        },
        ["logSynchronously"] = () =>
        {
            this.configuration.LogSynchronously ^= true;
            this.configuration.QueueSave();
            if (this.dalamud.StartInfo.LogPath is { } logPath)
            {
                EntryPoint.InitLogging(
                    logPath,
                    this.dalamud.StartInfo.BootShowConsole,
                    this.configuration.LogSynchronously,
                    this.dalamud.StartInfo.LogName);
            }
        },
        ["showDevBarInfo"] = () =>
        {
            this.configuration.ShowDevBarInfo ^= true;
            this.configuration.QueueSave();
        },
        ["loadBannedPlugins"] = () =>
        {
            if (Service<PluginManager>.GetNullable() is { } pmBanned)
                pmBanned.LoadBannedPlugins ^= true;
        },
        ["disableSafeMode"] = () =>
        {
            if (Service<PluginManager>.GetNullable() is { } pmSafe)
                pmSafe.SafeMode = false;
        },
        ["addonLifecycle"] = () => ToggleLifecycle(Service<AddonLifecycle>.GetNullable()),
        ["agentLifecycle"] = () => ToggleAgentLifecycle(Service<AgentLifecycle>.GetNullable()),
        ["monospace"] = () => this.callbacks.SetMonospace(!this.callbacks.GetMonospace()),
        ["imguiDemo"] = () => this.callbacks.SetDemoWindow(!this.callbacks.GetDemoWindow()),
        ["implotDemo"] = () => this.callbacks.SetPlotDemoWindow(!this.callbacks.GetPlotDemoWindow()),
        ["imguiMetrics"] = () => this.callbacks.SetMetricsWindow(!this.callbacks.GetMetricsWindow()),
    };

    private static void ToggleLifecycle(AddonLifecycle? lifecycle)
    {
        if (lifecycle is null) return;
        if (lifecycle.IsEnabled) lifecycle.UnloadAddonLifecycle();
        else lifecycle.InitializeAddonLifecycle();
    }

    private static void ToggleAgentLifecycle(AgentLifecycle? lifecycle)
    {
        if (lifecycle is null) return;
        if (lifecycle.IsEnabled) lifecycle.UnloadAgentLifecycle();
        else lifecycle.InitializeAgentLifecycle();
    }

    private Dictionary<string, Action> BuildActionHandlers() => new(StringComparer.Ordinal)
    {
        ["openLog"] = () => Service<DalamudInterface>.GetNullable()?.OpenLogWindow(),
        ["openData"] = () => Service<DalamudInterface>.GetNullable()?.OpenDataWindow(),
        ["openSettings"] = () => Service<DalamudInterface>.GetNullable()?.OpenSettings(),
        ["openPlugins"] = () => Service<DalamudInterface>.GetNullable()?.OpenPluginInstaller(),
        ["openStats"] = () => Service<DalamudInterface>.GetNullable()?.OpenPluginStats(),
        ["openProfiler"] = () => Service<DalamudInterface>.GetNullable()?.OpenProfiler(),
        ["openHitch"] = () => Service<DalamudInterface>.GetNullable()?.OpenHitchSettings(),
        ["openSelfTest"] = () => Service<DalamudInterface>.GetNullable()?.OpenSelfTest(),
        ["openStyleEditor"] = () => Service<DalamudInterface>.GetNullable()?.OpenStyleEditor(),
        ["openComponentDemo"] = () => Service<DalamudInterface>.GetNullable()?.OpenComponentDemoWindow(),
        ["openColorsDemo"] = () => Service<DalamudInterface>.GetNullable()?.OpenColorsDemoWindow(),
        ["clearIconCache"] = () => this.pluginImageCache.ClearIconCache(),
        ["scanDevPlugins"] = () => _ = Service<PluginManager>.GetNullable()?.ScanDevPluginsAsync(),
        ["printPlugins"] = PrintInstalledPlugins,
        ["exportLocalization"] = () => this.localization.ExportLocalizable(true),
        ["clearFocus"] = () => ImGui.SetWindowFocus((byte*)null),
        ["exportStyle"] = ExportImGuiStyleToLog,
        ["exceptionDefault"] = () => this.dalamud.UseDefaultExceptionHandler(),
        ["exceptionDebug"] = () => this.dalamud.UseDebugExceptionHandler(),
        ["exceptionNone"] = () => this.dalamud.UseNoExceptionHandler(),
        ["unloadDalamud"] = () => this.framework.UnloadDalamud(),
        ["restartGame"] = Dalamud.RestartGame,
        ["killGame"] = () => Process.GetCurrentProcess().Kill(),
    };

    private static void PrintInstalledPlugins()
    {
        var pm = Service<PluginManager>.GetNullable();
        if (pm is null)
            return;

        using (pm.GetSyncScope())
        {
            foreach (var plugin in pm.InstalledPlugins)
                Log.Information("{PluginName:l}", plugin.Name);
        }
    }

    internal static int CountLoadedPlugins(PluginManager pm)
    {
        using (pm.GetSyncScope())
            return pm.InstalledPlugins.Count(p => p.IsLoaded);
    }

    private void PushState(bool force)
    {
        var win = this.webWindow;
        if (this.disposed || win is null)
            return;

        var pm             = Service<PluginManager>.GetNullable();
        var addonLifecycle = Service<AddonLifecycle>.GetNullable();
        var agentLifecycle = Service<AgentLifecycle>.GetNullable();

        DevBarStats? stats = null;
        if (this.configuration.ShowDevBarInfo)
        {
            var videoMem = this.interfaceManager.GetD3dMemoryInfo();
            stats = new DevBarStats(
                ImGui.GetIO().Framerate,
                Util.FormatBytes(GC.GetTotalMemory(false)),
                videoMem.HasValue ? Util.FormatBytes(videoMem.Value.Used) : "???");
        }

        var csVersion = typeof(ThisAssembly).Assembly.GetName().Version?.ToString() ?? "unknown";
        var state = new DevBarState(
            Branch: BranchText,
            Version: ScmVersionText,
            GameVersion: this.dalamud.StartInfo.GameVersion?.ToString() ?? "未知版本",
            ClientStructsVersion: $"{csVersion}[{ThisAssembly.Git.Commit}]",
            RuntimeVersion: Environment.Version.ToString(),
            ApiLevel: PluginManager.DalamudApiLevel,
            CanOpenCrashMenu: this.webUIHost.UsesBundledAssets,
            SafeMode: pm?.SafeMode ?? false,
            LoadBannedPlugins: pm?.LoadBannedPlugins ?? false,
            DevBarOpenAtStartup: this.configuration.DevBarOpenAtStartup,
            ShowDevBarInfo: this.configuration.ShowDevBarInfo,
            LogSynchronously: this.configuration.LogSynchronously,
            LogLevel: EntryPoint.LogLevelSwitch.MinimumLevel.ToString(),
            LogLevels: LogLevelNames,
            AddonLifecycleEnabled: addonLifecycle?.IsEnabled ?? false,
            AgentLifecycleEnabled: agentLifecycle?.IsEnabled ?? false,
            MonospaceTestWindows: this.callbacks.GetMonospace(),
            ImGuiDemoWindow: this.callbacks.GetDemoWindow(),
            ImPlotDemoWindow: this.callbacks.GetPlotDemoWindow(),
            ImGuiMetricsWindow: this.callbacks.GetMetricsWindow(),
            GameUiHidden: this.gameGui.GameUiHidden,
            Stats: stats,
            CurrentLanguage: this.localization.CurrentLanguageCode,
            ApplicableLanguages: LanguageCodes);

        if (!force && state == this.lastState)
            return;

        win.Bridge.SetState("devbar.state", state);
        this.lastState = state;
    }

    private void OnLocalizationChanged(string _) => this.PushLanguageContext();

    private void PushLanguageContext() =>
        DalamudWebUIHost.PushCoreContext(this.webWindow, this.configuration);

    private static void ExportImGuiStyleToLog()
    {
        var sb        = new StringBuilder();
        var style     = StyleModelV1.Get();
        var enCulture = new CultureInfo("en-US");

        foreach (var propertyInfo in typeof(StyleModel).GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (propertyInfo.PropertyType == typeof(Vector2) && propertyInfo.GetValue(style) is Vector2 vec2)
            {
                var xText = vec2.X.ToString(enCulture);
                var yText = vec2.Y.ToString(enCulture);
                sb.AppendLine($"{propertyInfo.Name} = new Vector2({xText}f, {yText}f),");
            }
            else
            {
                sb.AppendLine($"{propertyInfo.Name} = {propertyInfo.GetValue(style)},");
            }
        }

        sb.AppendLine("Colors = new Dictionary<string, Vector4>()");
        sb.AppendLine("{");
        foreach (var color in style.Colors)
        {
            var xText = color.Value.X.ToString(enCulture);
            var yText = color.Value.Y.ToString(enCulture);
            var zText = color.Value.Z.ToString(enCulture);
            var wText = color.Value.W.ToString(enCulture);
            sb.AppendLine(
                $"    {{\"{color.Key}\", new Vector4({xText}f, {yText}f, {zText}f, {wText}f)}},");
        }

        sb.Append("},");
        Log.Information("{Style:l}", sb.ToString());
    }

    // WindowHost scales logical dimensions, but viewport positions are already in screen pixels.
    internal readonly record struct DevBarLayout(Vector2 Position, Vector2 LogicalSize, float Scale)
    {
        // This non-resizable overlay always follows the viewport, even at high UI scales.
        internal WindowSizeConstraints Constraints => new() { MinimumSize = LogicalSize, MaximumSize = LogicalSize };

        internal static DevBarLayout FromViewport(Vector2 position, Vector2 size, float scale)
        {
            var width = size.X > 100f ? size.X : 1280f;
            var height = Math.Clamp(size.Y > 200f ? size.Y - 8f : 720f, 320f, 4096f);
            var logical = new Vector2(ToLogical(width), ToLogical(height));
            return new(size.X > 100f ? position : Vector2.Zero, logical, scale);

            float ToLogical(float pixels)
            {
                // ImGui truncates fractional pixels. Avoid losing a column on the round trip.
                var value = pixels / scale;
                return value * scale < pixels ? MathF.BitIncrement(value) : value;
            }
        }
    }

    private sealed record DevBarStats(
        [property: JsonPropertyName("fps")] float Fps,
        [property: JsonPropertyName("managedMemoryText")] string ManagedMemoryText,
        [property: JsonPropertyName("videoMemoryText")] string VideoMemoryText);

    private sealed record DevBarState(
        [property: JsonPropertyName("branch")]                string   Branch,
        [property: JsonPropertyName("version")]               string   Version,
        [property: JsonPropertyName("gameVersion")]           string   GameVersion,
        [property: JsonPropertyName("clientStructsVersion")]  string   ClientStructsVersion,
        [property: JsonPropertyName("runtimeVersion")]        string   RuntimeVersion,
        [property: JsonPropertyName("apiLevel")]              int      ApiLevel,
        [property: JsonPropertyName("canOpenCrashMenu")]      bool     CanOpenCrashMenu,
        [property: JsonPropertyName("safeMode")]              bool     SafeMode,
        [property: JsonPropertyName("loadBannedPlugins")]     bool     LoadBannedPlugins,
        [property: JsonPropertyName("devBarOpenAtStartup")]   bool     DevBarOpenAtStartup,
        [property: JsonPropertyName("showDevBarInfo")]        bool     ShowDevBarInfo,
        [property: JsonPropertyName("logSynchronously")]      bool     LogSynchronously,
        [property: JsonPropertyName("logLevel")]              string   LogLevel,
        [property: JsonPropertyName("logLevels")]             string[] LogLevels,
        [property: JsonPropertyName("addonLifecycleEnabled")] bool     AddonLifecycleEnabled,
        [property: JsonPropertyName("agentLifecycleEnabled")] bool     AgentLifecycleEnabled,
        [property: JsonPropertyName("monospaceTestWindows")]  bool     MonospaceTestWindows,
        [property: JsonPropertyName("imguiDemoWindow")]       bool     ImGuiDemoWindow,
        [property: JsonPropertyName("implotDemoWindow")]      bool     ImPlotDemoWindow,
        [property: JsonPropertyName("imguiMetricsWindow")]    bool     ImGuiMetricsWindow,
        [property: JsonPropertyName("gameUiHidden")]          bool     GameUiHidden,
        [property: JsonPropertyName("stats")]                DevBarStats? Stats,
        [property: JsonPropertyName("currentLanguage")]       string   CurrentLanguage,
        [property: JsonPropertyName("applicableLanguages")]   string[] ApplicableLanguages);
}

/// <summary>
/// UI toggle and dismissal delegates wired from <see cref="DalamudInterface"/> into DevBar.
/// </summary>
internal sealed record DevBarCallbacks
(
    Action       RequestNativeCrashMenu,
    Func<bool>   GetMonospace,
    Action<bool> SetMonospace,
    Func<bool>   GetDemoWindow,
    Action<bool> SetDemoWindow,
    Func<bool>   GetPlotDemoWindow,
    Action<bool> SetPlotDemoWindow,
    Func<bool>   GetMetricsWindow,
    Action<bool> SetMetricsWindow,
    Action       OnHide
);
