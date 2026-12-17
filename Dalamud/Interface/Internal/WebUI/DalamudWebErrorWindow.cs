using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Utility;
using Dalamud.Interface.WebView;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Built-in WebView plugin render error center (<c>#error</c>) replacing modal per-plugin ImGui error boxes.
/// </summary>
internal sealed class DalamudWebErrorWindow : IDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<DalamudWebErrorWindow>();

    private readonly Lock                 sync   = new();
    private readonly List<ErrorEntry>     errors = [];
    private readonly DalamudConfiguration configuration;
    private readonly DalamudWebUiHost     webUiHost;
    private readonly Localization         localization;
    private readonly Framework            framework;

    private IWebWindow? webWindow;
    private bool        disposed;

    public DalamudWebErrorWindow(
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
    }

    public bool TryShowError(
        string     pluginKey,
        string     pluginName,
        Exception  exception,
        Action     onRetry,
        Func<Task> onReload,
        Func<Task>? onUnload)
    {
        if (this.disposed || this.configuration.UseLegacyUi || !this.webUiHost.IsAvailable)
            return false;

        var win = this.EnsureWindowCreated();
        if (win is null)
            return false;

        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (this.sync)
        {
            var idx = this.errors.FindIndex(e => string.Equals(e.PluginKey, pluginKey, StringComparison.Ordinal));
            if (idx >= 0)
            {
                var prev = this.errors[idx];
                this.errors[idx] = prev with
                {
                    PluginName = pluginName,
                    ExceptionType = exception.GetType().FullName ?? exception.GetType().Name,
                    ExceptionMessage = exception.Message,
                    StackTrace = exception.ToString(),
                    Count = prev.Count + 1,
                    UpdatedAt = now,
                    Callbacks = new ErrorCallbacks(onRetry, onReload, onUnload),
                };
            }
            else
            {
                this.errors.Add(new ErrorEntry(
                    PluginKey: pluginKey,
                    PluginName: pluginName,
                    Message: string.Empty,
                    ExceptionType: exception.GetType().FullName ?? exception.GetType().Name,
                    ExceptionMessage: exception.Message,
                    StackTrace: exception.ToString(),
                    Count: 1,
                    UpdatedAt: now,
                    Callbacks: new ErrorCallbacks(onRetry, onReload, onUnload)));
            }
        }

        if (!win.IsOpen)
        {
            win.Position = ComputeCenteredPosition();
            win.IsOpen   = true;
        }

        this.PushState();
        return true;
    }

    public void Dismiss(string pluginKey)
    {
        bool anyLeft;
        lock (this.sync)
        {
            this.errors.RemoveAll(e => string.Equals(e.PluginKey, pluginKey, StringComparison.Ordinal));
            anyLeft = this.errors.Count > 0;
        }

        if (this.webWindow is not null)
        {
            if (!anyLeft)
                this.CloseIfEmptyOnMainThread();
            else
                this.PushState();
        }
    }

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.localization.LocalizationChanged -= this.OnLocalizationChanged;

        lock (this.sync)
            this.errors.Clear();

        this.webWindow?.Dispose();
        this.webWindow = null;
    }

    private IWebWindow? EnsureWindowCreated()
    {
        if (this.webWindow is not null)
            return this.webWindow;

        var win = this.webUiHost.CreateCoreWindow(new CoreWindowOptions(
            Title: "Dalamud Error###DalamudCoreErrorWindow",
            Route: "error",
            InitialSize: new Vector2(580f, 420f))
        {
            SizeConstraints = new WindowSizeConstraints
            {
                MinimumSize = new Vector2(440f, 320f),
                MaximumSize = new Vector2(1280f, 920f),
            },
            RememberLayout     = false,
            RespectCloseHotkey = false,
            IsTopMost          = true,
        });

        if (win is null)
            return null;

        win.Position = ComputeCenteredPosition();
        win.VisibilityChanged += visible =>
        {
            win.IsAudioMuted = !visible;
            if (visible)
                this.PushState();
        };
        win.Ready += () =>
        {
            this.PushLanguageContext();
            this.PushState();
        };

        this.RegisterBridgeHandlers(win);
        this.PushLanguageContext();
        this.webWindow = win;
        return win;
    }

    private void RegisterBridgeHandlers(IWebWindow win)
    {
        var bridge = win.Bridge;

        bridge.RegisterCommand("error.retry", payload =>
        {
            var entry = this.RemoveEntry(WebUiBridgeJson.ReadString(payload, "pluginKey"));
            if (entry is not null)
                this.framework.RunOnTick(entry.Callbacks.OnRetry);
            this.SyncOpenAfterRemoval();
            return new { ok = true };
        });

        bridge.RegisterCommand("error.reload", payload =>
        {
            var entry = this.RemoveEntry(WebUiBridgeJson.ReadString(payload, "pluginKey"));
            if (entry is not null)
                this.DispatchPluginTask(entry.Callbacks.OnReload, "reload", entry.PluginName);
            this.SyncOpenAfterRemoval();
            return new { ok = true };
        });

        bridge.RegisterCommand("error.unload", payload =>
        {
            var entry = this.RemoveEntry(WebUiBridgeJson.ReadString(payload, "pluginKey"));
            if (entry?.Callbacks.OnUnload is { } unload)
                this.DispatchPluginTask(unload, "unload", entry.PluginName);
            this.SyncOpenAfterRemoval();
            return new { ok = true };
        });

        bridge.RegisterCommand("error.dismiss", payload =>
        {
            var key = WebUiBridgeJson.ReadString(payload, "pluginKey");
            if (!string.IsNullOrEmpty(key))
            {
                var entry = this.RemoveEntry(key);
                if (entry is not null)
                    this.framework.RunOnTick(entry.Callbacks.OnRetry);
                this.SyncOpenAfterRemoval();
            }
            else
            {
                ErrorEntry[] cleared;
                lock (this.sync)
                {
                    cleared = [.. this.errors];
                    this.errors.Clear();
                }

                this.CloseIfEmptyOnMainThread();

                if (cleared.Length > 0)
                {
                    this.framework.RunOnTick(() =>
                    {
                        foreach (var entry in cleared)
                            entry.Callbacks.OnRetry();
                    });
                }
            }

            return new { ok = true };
        });

        bridge.RegisterCommand("error.copy", payload =>
        {
            var key = WebUiBridgeJson.ReadString(payload, "pluginKey");
            ErrorEntry? target;
            lock (this.sync)
            {
                target = this.errors.Find(e => string.Equals(e.PluginKey, key, StringComparison.Ordinal))
                         ?? (this.errors.Count > 0 ? this.errors[0] : null);
            }

            if (target is not null)
            {
                var text = $"[{target.PluginName}] {target.ExceptionType}: " +
                           $"{target.ExceptionMessage}\n{target.StackTrace}";
                this.framework.RunOnTick(() =>
                {
                    ImGui.SetClipboardText(text);
                    Service<NotificationManager>.GetNullable()?.AddNotification(
                        $"已复制 {target.PluginName} 的错误详情。",
                        "错误详情",
                        NotificationType.Info);
                });
            }

            return new { ok = true };
        });

        bridge.RegisterCommand("error.openLog", _ =>
        {
            this.framework.RunOnTick(() => Service<DalamudInterface>.GetNullable()?.OpenLogWindow(null));
            return new { ok = true };
        });
    }

    private ErrorEntry? RemoveEntry(string? pluginKey)
    {
        if (string.IsNullOrEmpty(pluginKey))
            return null;

        lock (this.sync)
        {
            var idx = this.errors.FindIndex(e => string.Equals(e.PluginKey, pluginKey, StringComparison.Ordinal));
            if (idx < 0)
                return null;

            var item = this.errors[idx];
            this.errors.RemoveAt(idx);
            return item;
        }
    }

    private void DispatchPluginTask(Func<Task> taskFactory, string actionName, string pluginName)
    {
        this.framework.RunOnTick(() =>
        {
            if (this.disposed)
                return;

            taskFactory().ContinueWith(
                t =>
                {
                    if (t.Exception is { } ex)
                    {
                        Log.Error(
                            ex,
                            "[DalamudWebErrorWindow] Failed {Action} for plugin {Plugin}",
                            actionName,
                            pluginName);
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted,
                TaskScheduler.Default);
        });
    }

    private void CloseIfEmptyOnMainThread()
    {
        this.framework.RunOnTick(() =>
        {
            if (this.disposed || this.webWindow is null)
                return;

            bool empty;
            lock (this.sync)
                empty = this.errors.Count == 0;

            if (empty)
                this.webWindow.IsOpen = false;
        });
    }

    private void SyncOpenAfterRemoval()
    {
        bool anyLeft;
        lock (this.sync)
            anyLeft = this.errors.Count > 0;

        if (!anyLeft)
            this.CloseIfEmptyOnMainThread();
        else
            this.PushState();
    }

    private void PushState()
    {
        var win = this.webWindow;
        if (this.disposed || win is null)
            return;

        ErrorEntryDto[] dtos;
        lock (this.sync)
        {
            dtos = new ErrorEntryDto[this.errors.Count];
            for (var i = 0; i < this.errors.Count; i++)
            {
                var e = this.errors[i];
                dtos[i] = new ErrorEntryDto(
                    e.PluginKey,
                    e.PluginName,
                    e.Message,
                    e.ExceptionType,
                    e.ExceptionMessage,
                    e.StackTrace,
                    e.Count,
                    e.UpdatedAt,
                    e.Callbacks.OnUnload is not null);
            }
        }

        win.Bridge.SetState("error.state", new ErrorSnapshot(dtos));
    }

    internal void SyncCoreContext() => this.PushLanguageContext();

    private void OnLocalizationChanged(string _) => this.PushLanguageContext();

    private void PushLanguageContext()
    {
        if (this.disposed)
            return;

        DalamudWebUiHost.PushCoreContext(this.webWindow, this.localization, this.configuration);
    }

    private static Vector2 ComputeCenteredPosition()
    {
        if (!ImGuiHelpers.IsImGuiInitialized || ImGuiHelpers.MainViewport.IsNull)
            return new Vector2(400f, 220f);

        var vp = ImGuiHelpers.MainViewport;
        if (vp.Size.X > 620f && vp.Size.Y > 460f)
            return vp.Pos + ((vp.Size - new Vector2(580f, 420f)) * 0.5f);

        return new Vector2(400f, 220f);
    }

    private sealed record ErrorCallbacks(Action OnRetry, Func<Task> OnReload, Func<Task>? OnUnload);

    private sealed record ErrorEntry(
        string         PluginKey,
        string         PluginName,
        string         Message,
        string         ExceptionType,
        string         ExceptionMessage,
        string         StackTrace,
        int            Count,
        long           UpdatedAt,
        ErrorCallbacks Callbacks);

    private sealed record ErrorSnapshot(
        [property: JsonPropertyName("errors")] IReadOnlyList<ErrorEntryDto> Errors);

    private sealed record ErrorEntryDto(
        [property: JsonPropertyName("pluginKey")]        string PluginKey,
        [property: JsonPropertyName("pluginName")]       string PluginName,
        [property: JsonPropertyName("message")]          string Message,
        [property: JsonPropertyName("exceptionType")]    string ExceptionType,
        [property: JsonPropertyName("exceptionMessage")] string ExceptionMessage,
        [property: JsonPropertyName("stackTrace")]       string StackTrace,
        [property: JsonPropertyName("count")]            int    Count,
        [property: JsonPropertyName("updatedAt")]        long   UpdatedAt,
        [property: JsonPropertyName("canUnload")]        bool   CanUnload);
}
