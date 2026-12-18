using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Logging.Internal;

namespace Dalamud.Interface.WebView.Internal;

internal sealed class WebViewBridge : IWebViewBridge, IDisposable
{
    private static readonly ModuleLog Log = ModuleLog.Create<WebViewBridge>();

    private readonly WebViewCEFSurface                              surface;
    private readonly WebViewStreamStore?                            streamStore;
    private readonly Action<string>?                                releaseCEFStream;
    private readonly string                                         streamOwnerPrefix;
    private readonly Func<object>                                   buildWindowState;
    private readonly Action<JsonElement>                            onWindowCommand;
    private readonly Action<JsonElement>                            onRegionsChanged;
    private readonly ConcurrentDictionary<string, JsonElement>      stateChannels  = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, StreamDescriptor> streamChannels = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Func<JsonElement, Task<object?>>> commandHandlers =
        new(StringComparer.Ordinal);
    private readonly Lock                                          messageEventLock = new();
    private readonly Lock                                          eventLock        = new();
    private readonly Dictionary<string, List<Action<JsonElement>>> eventListeners   = new(StringComparer.Ordinal);

    private Action<string>? externalMessageReceived;
    private object?         latestThemePayload;
    private bool            disposed;

    public WebViewBridge
    (
        WebViewCEFSurface   surface,
        string              streamOwnerPrefix,
        Func<object>        buildWindowState,
        Action<JsonElement> onWindowCommand,
        Action<JsonElement> onRegionsChanged,
        WebViewStreamStore? streamStore      = null,
        Action<string>?     releaseCEFStream = null,
        object?             initialTheme     = null
    )
    {
        this.surface                 =  surface;
        this.streamOwnerPrefix       =  streamOwnerPrefix;
        this.buildWindowState        =  buildWindowState;
        this.onWindowCommand         =  onWindowCommand;
        this.onRegionsChanged        =  onRegionsChanged;
        this.streamStore             =  streamStore;
        this.releaseCEFStream        =  releaseCEFStream;
        this.latestThemePayload      =  initialTheme;
        this.surface.MessageReceived += this.HandleSurfaceMessage;
    }

    public event Action<string>? MessageReceived
    {
        add
        {
            lock (this.messageEventLock)
                this.externalMessageReceived += value;
        }
        remove
        {
            lock (this.messageEventLock)
                this.externalMessageReceived -= value;
        }
    }

    public void PostMessage(string json) => this.surface.PostMessage(json);

    public void Emit(string eventName, object? payload = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventName);
        if (this.disposed)
            return;

        this.surface.PostMessage
        (
            JsonSerializer.Serialize
            (
                new
                {
                    __dalamud = "event",
                    name      = eventName,
                    payload
                }
            )
        );
    }

    public IDisposable Listen(string eventName, Action<JsonElement> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(eventName);
        ArgumentNullException.ThrowIfNull(handler);

        lock (this.eventLock)
        {
            if (!this.eventListeners.TryGetValue(eventName, out var list))
            {
                list                           = [];
                this.eventListeners[eventName] = list;
            }

            list.Add(handler);
        }

        return new EventSubscription(this, eventName, handler);
    }

    public void SetState(string channel, object? value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        if (this.disposed)
            return;

        if (value is null)
        {
            _ = this.stateChannels.TryRemove(channel, out _);
            this.PostStateUpdate(channel, null);
            return;
        }

        var element = JsonSerializer.SerializeToElement(value);
        this.stateChannels[channel] = element;
        this.PostStateUpdate(channel, element);
    }

    public void SetState(string channel, ReadOnlySpan<byte> payload, WebStateTransport transport)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        if (this.disposed)
            return;

        if (transport == WebStateTransport.Stream)
        {
            this.PublishStream(channel, payload);
            return;
        }

        using var doc     = JsonDocument.Parse(payload.ToArray());
        var       element = doc.RootElement.Clone();
        this.stateChannels[channel] = element;
        this.PostStateUpdate(channel, element);
    }

    private void PostStateUpdate(string channel, JsonElement? value) =>
        this.surface.PostMessage
        (
            JsonSerializer.Serialize
            (
                new
                {
                    __dalamud = "state",
                    channel,
                    value
                }
            )
        );

    public void PublishStream(string channel, ReadOnlySpan<byte> payload)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        if (this.disposed || this.streamStore is null)
            return;

        var logicalKey = $"{this.streamOwnerPrefix}_{HashChannel(channel)}";
        if (!this.streamStore.Publish(logicalKey, payload, out var seq, out var effectiveKey, out var retiredKey))
            return;

        if (!string.IsNullOrEmpty(retiredKey))
            this.releaseCEFStream?.Invoke(retiredKey);

        var url = $"https://dalamud.local/stream/{effectiveKey}";
        // Concurrent publishers may finish out of order, including across a buffer resize.
        // Keep the newest descriptor for the next page's hydration snapshot.
        var descriptor = new StreamDescriptor(url, seq, payload.Length);
        var latest = this.streamChannels.AddOrUpdate(
            channel,
            static (_, next) => next,
            static (_, current, next) => next.Seq > current.Seq ? next : current,
            descriptor);
        if (!ReferenceEquals(latest, descriptor))
            return;

        this.surface.PostMessage
        (
            JsonSerializer.Serialize
            (
                new
                {
                    __dalamud = "streamTick",
                    channel,
                    seq,
                    length = payload.Length,
                    url
                }
            )
        );
    }

    public void RegisterCommand(string name, Func<JsonElement, Task<object?>> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(handler);
        this.commandHandlers[name] = handler;
    }

    public void RegisterCommand(string name, Func<JsonElement, object?> handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(handler);
        this.commandHandlers[name] = payload => Task.FromResult(handler(payload));
    }

    public void UnregisterCommand(string name)
    {
        if (!string.IsNullOrWhiteSpace(name))
            _ = this.commandHandlers.TryRemove(name, out _);
    }

    internal void ApplyThemeSnapshot(object? themePayload)
    {
        Volatile.Write(ref this.latestThemePayload, themePayload);
        if (this.disposed)
            return;

        this.surface.PostMessage
        (
            JsonSerializer.Serialize
            (
                new
                {
                    __dalamud = "theme",
                    theme     = themePayload
                }
            )
        );
    }

    internal void PushWindowState(object windowState)
    {
        if (this.disposed)
            return;

        this.surface.PostMessage
        (
            JsonSerializer.Serialize
            (
                new
                {
                    __dalamud = "windowState",
                    window    = windowState
                }
            )
        );
    }

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed                =  true;
        this.surface.MessageReceived -= this.HandleSurfaceMessage;

        lock (this.messageEventLock)
            this.externalMessageReceived = null;

        this.commandHandlers.Clear();
        this.stateChannels.Clear();
        this.streamChannels.Clear();

        lock (this.eventLock)
            this.eventListeners.Clear();

        if (this.streamStore is not null)
        {
            foreach (var effectiveKey in this.streamStore.ReleasePrefix(this.streamOwnerPrefix))
                this.releaseCEFStream?.Invoke(effectiveKey);
        }
    }

    private void HandleSurfaceMessage(string rawJson)
    {
        if (this.disposed)
            return;

        if (!string.IsNullOrEmpty(rawJson) && rawJson.Contains("\"__dalamud\"", StringComparison.Ordinal))
        {
            try
            {
                using var doc  = JsonDocument.Parse(rawJson);
                var       root = doc.RootElement;

                if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("__dalamud", out var kindProp) && kindProp.ValueKind == JsonValueKind.String)
                {
                    this.HandleRuntimeMessage(kindProp.GetString(), root);
                    return;
                }
            }
            catch (JsonException)
            {
                // ignored
            }
        }

        Action<string>? handlers;
        lock (this.messageEventLock)
            handlers = this.externalMessageReceived;

        if (handlers is null)
            return;

        foreach (var entry in handlers.GetInvocationList())
        {
            if (this.disposed)
                return;

            try
            {
                ((Action<string>)entry).Invoke(rawJson);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "[WebViewBridge] External MessageReceived handler threw");
            }
        }
    }

    private void HandleRuntimeMessage(string? kind, JsonElement root)
    {
        switch (kind)
        {
            case "ready":
            {
                var streamsSnapshot = new Dictionary<string, object>(StringComparer.Ordinal);

                foreach (var pair in this.streamChannels)
                {
                    streamsSnapshot[pair.Key] = new
                    {
                        url    = pair.Value.Url,
                        seq    = pair.Value.Seq,
                        length = pair.Value.Length
                    };
                }

                this.surface.PostMessage
                (
                    JsonSerializer.Serialize
                    (
                        new
                        {
                            __dalamud = "hydrate",
                            window    = this.buildWindowState(),
                            states    = new Dictionary<string, JsonElement>(this.stateChannels, StringComparer.Ordinal),
                            streams   = streamsSnapshot,
                            theme     = Volatile.Read(ref this.latestThemePayload)
                        }
                    )
                );
                break;
            }

            case "windowCmd":
                this.onWindowCommand(root);
                break;

            case "regions":
                this.onRegionsChanged(root);
                break;

            case "event":
                this.HandleEventMessage(root);
                break;

            case "invoke":
                if (root.TryGetProperty("reqId", out var reqProp) && root.TryGetProperty("cmd", out var cmdProp) && cmdProp.ValueKind == JsonValueKind.String)
                {
                    var reqId = reqProp.GetInt64();
                    var cmd   = cmdProp.GetString()!;
                    var payload = root.TryGetProperty("payload", out var payProp) ?
                                      payProp.Clone() :
                                      default;
                    _ = Task.Run(() => this.DispatchInvokeAsync(reqId, cmd, payload));
                }

                break;
        }
    }

    private async Task DispatchInvokeAsync(long reqId, string cmd, JsonElement payload)
    {
        if (this.disposed)
            return;

        if (!this.commandHandlers.TryGetValue(cmd, out var handler))
        {
            this.surface.PostMessage
            (
                JsonSerializer.Serialize
                (
                    new
                    {
                        __dalamud = "invokeResult",
                        reqId,
                        ok    = false,
                        error = new { code = "COMMAND_NOT_FOUND", message = $"Unknown command: {cmd}" }
                    }
                )
            );
            return;
        }

        try
        {
            var result = await handler(payload).ConfigureAwait(false);
            if (this.disposed)
                return;

            this.surface.PostMessage
            (
                JsonSerializer.Serialize
                (
                    new
                    {
                        __dalamud = "invokeResult",
                        reqId,
                        ok = true,
                        result
                    }
                )
            );
        }
        catch (WebCommandException ex)
        {
            Log.Debug(ex, "[WebViewBridge] RPC command {Command} rejected code={Code}", cmd, ex.Code);

            if (!this.disposed)
            {
                this.surface.PostMessage
                (
                    JsonSerializer.Serialize
                    (
                        new
                        {
                            __dalamud = "invokeResult",
                            reqId,
                            ok    = false,
                            error = new { code = ex.Code, message = ex.Message, details = ex.Details }
                        }
                    )
                );
            }
        }
        catch (OperationCanceledException)
        {
            if (!this.disposed)
            {
                this.surface.PostMessage
                (
                    JsonSerializer.Serialize
                    (
                        new
                        {
                            __dalamud = "invokeResult",
                            reqId,
                            ok    = false,
                            error = new { code = "CANCELLED", message = "Command was cancelled." }
                        }
                    )
                );
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[WebViewBridge] RPC command {Command} failed", cmd);

            if (!this.disposed)
            {
                this.surface.PostMessage
                (
                    JsonSerializer.Serialize
                    (
                        new
                        {
                            __dalamud = "invokeResult",
                            reqId,
                            ok    = false,
                            error = new { code = "INTERNAL_ERROR", message = ex.Message }
                        }
                    )
                );
            }
        }
    }

    private void HandleEventMessage(JsonElement root)
    {
        if (!root.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String)
        {
            return;
        }

        var eventName = nameProp.GetString();
        if (string.IsNullOrWhiteSpace(eventName))
            return;

        Action<JsonElement>[]? snapshot = null;

        lock (this.eventLock)
        {
            if (this.eventListeners.TryGetValue(eventName, out var list) && list.Count > 0)
                snapshot = [.. list];
        }

        if (snapshot is null)
            return;

        var payload = root.TryGetProperty("payload", out var payloadProp) ?
                          payloadProp.Clone() :
                          default;

        foreach (var listener in snapshot)
        {
            try
            {
                listener(payload);
            }
            catch (Exception ex)
            {
                Log.Warning(ex, "[WebViewBridge] Event listener failed for {EventName}", eventName);
            }
        }
    }

    private void RemoveEventListener(string eventName, Action<JsonElement> handler)
    {
        lock (this.eventLock)
        {
            if (this.eventListeners.TryGetValue(eventName, out var list))
            {
                list.Remove(handler);
                if (list.Count == 0)
                    this.eventListeners.Remove(eventName);
            }
        }
    }

    private static string HashChannel(string channel)
    {
        var hash = 2166136261u;

        foreach (var ch in channel)
        {
            hash ^= ch;
            hash *= 16777619u;
        }

        return hash.ToString("x8", CultureInfo.InvariantCulture);
    }

    private sealed record StreamDescriptor
    (
        string Url,
        long   Seq,
        int    Length
    );

    private sealed class EventSubscription
    (
        WebViewBridge       owner,
        string              eventName,
        Action<JsonElement> handler
    ) : IDisposable
    {
        private int disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref this.disposed, 1) == 0)
                owner.RemoveEventListener(eventName, handler);
        }
    }
}
