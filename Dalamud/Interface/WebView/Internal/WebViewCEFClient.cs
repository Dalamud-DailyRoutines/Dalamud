using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Dalamud.Interface.WebView.Protocol;
using Dalamud.Logging.Internal;

namespace Dalamud.Interface.WebView.Internal;

internal sealed class WebViewCEFClient : IDisposable
{
    private const string HOST_EXE_NAME           = "Dalamud.CEFHost.exe";
    private const int    MAX_RESTARTS_PER_WINDOW = 5;
    private const long   RESTART_WINDOW_MS       = 30_000;

    private static readonly ModuleLog Log = ModuleLog.Create<WebViewCEFClient>();

    private readonly string                                          cacheDirectory;
    private readonly string?                                         hostExePath;
    private readonly string?                                         cefRuntimeDir;
    private readonly Lock                                            lifecycleLock   = new();
    private readonly ConcurrentDictionary<string, WebViewCEFSurface> surfaces        = new(StringComparer.Ordinal);
    private HostSession? session;
    private Task lastWorker = Task.CompletedTask;
    private int targetFrameRate = 60;
    private long restartWindowStartMs;
    private int restartsInWindow;
    private bool disposed;

    // One queue and one cancellation source per process. Never hand stale IPC to its successor.
    private sealed class HostSession
    {
        public readonly CancellationTokenSource Stop = new();
        public bool Recovering;
        public readonly Channel<string> Commands = Channel.CreateBounded<string>(512);
    }

    public WebViewCEFClient(string configRoot, string loaderFolder)
    {
        var baseCache     = Path.Combine(configRoot, "cefCache");
        var instancesRoot = Path.Combine(baseCache,  "instances");
        this.cacheDirectory = Path.Combine(instancesRoot, $"pid_{Environment.ProcessId}");
        CleanupStaleInstanceCaches(instancesRoot, Environment.ProcessId);

        (this.hostExePath, this.cefRuntimeDir) = ResolveRuntimePaths(configRoot, loaderFolder);

        if (this.IsRuntimeAvailable)
        {
            Log.Information
            (
                "[WebViewCEFClient] Found CEF wrapper={HostPath} runtimeDir={CEFDir}",
                this.hostExePath,
                this.cefRuntimeDir
            );
        }
    }

    public bool IsRuntimeAvailable =>
        !this.disposed && this.hostExePath is not null && this.cefRuntimeDir is not null;

    public int TargetFrameRate => Volatile.Read(ref this.targetFrameRate);

    public bool IsHostRunning
    {
        get
        {
            lock (this.lifecycleLock)
                return this.session is not null;
        }
    }

    public bool HasActiveSurfaces => !this.surfaces.IsEmpty;

    public int ActiveSurfaceCount => this.surfaces.Count;

    public void SetTargetFrameRate(int fps)
    {
        var clamped = Math.Clamp(fps, 15, 240);
        if (Interlocked.Exchange(ref this.targetFrameRate, clamped) == clamped)
            return;

        if (this.IsHostRunning)
            this.SendCommand(new WebViewIPC.SetFrameRateCommand(clamped));
    }

    // Recovery takes its snapshot under the same lock. A surface registered before
    // that snapshot is materialized by replay, one registered later by its caller.
    public bool RegisterSurface(string id, WebViewCEFSurface surface)
    {
        lock (this.lifecycleLock)
        {
            if (this.disposed)
                return false;

            this.surfaces[id] = surface;
            return this.session is not { Recovering: true };
        }
    }

    public void UnregisterSurface(string id)
    {
        lock (this.lifecycleLock)
            _ = this.surfaces.TryRemove(id, out _);
    }

    public void PreWarmAsync()
    {
        if (!this.IsRuntimeAvailable)
            return;

        lock (this.lifecycleLock)
            this.EnsureSessionLocked();
    }

    public void SendCommand(WebViewIPC.HostCommand command)
    {
        if (!this.IsRuntimeAvailable)
            return;

        var json = JsonSerializer.Serialize(command, WebViewIPCJsonContext.Default.HostCommand);
        lock (this.lifecycleLock)
        {
            if (this.disposed || this.surfaces.IsEmpty)
                return;

            this.EnsureSessionLocked();
            this.EnqueueLocked(json);
        }
    }

    public bool TrySendCommandIfRunning(WebViewIPC.HostCommand command)
    {
        var json = JsonSerializer.Serialize(command, WebViewIPCJsonContext.Default.HostCommand);
        lock (this.lifecycleLock)
            return this.EnqueueLocked(json);
    }

    private bool EnqueueLocked(string json)
    {
        if (this.session is not { } current || current.Stop.IsCancellationRequested)
            return false;

        if (current.Recovering)
            return false;

        if (current.Commands.Writer.TryWrite(json))
            return true;

        // Dropping a create, dispose or button-up would leave two inconsistent state machines.
        // Recover through the same rate-limited path as a broken pipe.
        _ = current.Stop.CancelAsync();
        return false;
    }

    public bool StopHostIfIdle()
    {
        lock (this.lifecycleLock)
        {
            if (!this.surfaces.IsEmpty || this.session is null)
                return false;

            this.DetachLocked();
            return true;
        }
    }

    private void DetachLocked()
    {
        var previous = this.session;
        this.session = null;
        if (previous != null)
            _ = previous.Stop.CancelAsync();
    }

    public void Dispose()
    {
        lock (this.lifecycleLock)
        {
            if (this.disposed)
                return;

            this.disposed = true;
            this.surfaces.Clear();
            this.DetachLocked();
            _ = this.lastWorker.ContinueWith(_ => TryDeleteDirectory(this.cacheDirectory), TaskScheduler.Default);
        }
    }

    private static bool HasRuntime(string directory) =>
        File.Exists(Path.Combine(directory, "libcef.dll")) &&
        File.Exists(Path.Combine(directory, "icudtl.dat")) &&
        File.Exists(Path.Combine(directory, "resources.pak"));

    internal static (string? HostExePath, string? CEFRuntimeDir) ResolveRuntimePaths
    (
        string  configRoot,
        string  loaderFolder,
        string? explicitCEFDir = null
    )
    {
        string? hostExe = null;

        if (!string.IsNullOrWhiteSpace(loaderFolder))
        {
            string[] wrapperCandidates =
            [
                Path.Combine(loaderFolder, "cefhost", HOST_EXE_NAME),
                Path.Combine(loaderFolder, HOST_EXE_NAME)
            ];

            foreach (var candidate in wrapperCandidates)
            {
                if (File.Exists(candidate))
                {
                    hostExe = candidate;
                    break;
                }
            }
        }

        if (hostExe is null)
            return (null, null);

        var     hostDir = Path.GetDirectoryName(hostExe);
        string? cefDir  = null;

        var configuredCEFDir = explicitCEFDir ?? Environment.GetEnvironmentVariable("DALAMUD_CEF_DIR");

        if (!string.IsNullOrWhiteSpace(configuredCEFDir))
        {
            var fullConfiguredDir = Path.GetFullPath(configuredCEFDir.Trim());
            if (HasRuntime(fullConfiguredDir))
                cefDir = fullConfiguredDir;
        }

        if (cefDir is null && !string.IsNullOrWhiteSpace(configRoot) && !string.IsNullOrEmpty(hostDir))
        {
            var versionFile = Path.Combine(hostDir, "cef-runtime.version");

            if (File.Exists(versionFile))
            {
                var expectedVersion = File.ReadAllText(versionFile).Trim();

                if (!string.IsNullOrWhiteSpace(expectedVersion))
                {
                    var versionedDir = Path.Combine(configRoot, "webRuntimes", "cef", expectedVersion);
                    if (HasRuntime(versionedDir))
                        cefDir = versionedDir;
                }
            }
        }

        if (cefDir is null && !string.IsNullOrEmpty(hostDir) && HasRuntime(hostDir))
        {
            cefDir = hostDir;
        }

        return (hostExe, cefDir);
    }

    private void EnsureSessionLocked(bool replay = false)
    {
        if (this.disposed || this.session != null || !this.IsRuntimeAvailable)
            return;

        var next = this.session = new HostSession { Recovering = replay };
        var previous = this.lastWorker;
        // Serialize cache ownership, including rapid close/reopen while Process.Start is in progress.
        this.lastWorker = Task.Run(async () =>
        {
            await previous.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            await this.RunSessionAsync(next, replay).ConfigureAwait(false);
        });
    }

    private async Task RunSessionAsync(HostSession current, bool replay)
    {
        var ct = current.Stop.Token;
        Process? process = null;
        try
        {
            if (replay)
                this.MarkSurfacesDisconnected();

            int delay;
            lock (this.lifecycleLock)
            {
                var elapsed = Environment.TickCount64 - this.restartWindowStartMs;
                if (elapsed >= RESTART_WINDOW_MS)
                    this.restartsInWindow = 0;

                delay = this.restartsInWindow > MAX_RESTARTS_PER_WINDOW
                            ? (int)(RESTART_WINDOW_MS - elapsed)
                            : this.restartsInWindow > 0 ? 250 : 0;
            }

            if (delay > 0)
                await Task.Delay(delay, ct).ConfigureAwait(false);

            ct.ThrowIfCancellationRequested();
            lock (this.lifecycleLock)
            {
                if (replay && this.surfaces.IsEmpty)
                {
                    if (this.session == current)
                        this.session = null;
                    return;
                }
            }

            Directory.CreateDirectory(this.cacheDirectory);
            var pipeName = $"DalamudCEF_{Environment.ProcessId}_{Guid.NewGuid():N}";
            using var pipe = new NamedPipeServerStream(
                pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            process = Process.Start(this.CreateStartInfo(pipeName))
                      ?? throw new InvalidOperationException("CEFHost did not start.");
            Log.Information("[WebViewCEFClient] Launched CEFHost pid={Pid}", process.Id);

            using var disconnected = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var exited = process.WaitForExitAsync(disconnected.Token);
            var exchange = this.ExchangeAsync(pipe, current, replay, disconnected.Token);
            try
            {
                var completed = await Task.WhenAny(exited, exchange).ConfigureAwait(false);
                await completed.ConfigureAwait(false);
            }
            finally
            {
                await disconnected.CancelAsync().ConfigureAwait(false);
                pipe.Dispose();
                await Task.WhenAll(exited, exchange).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Idle stop, disposal or a full queue.
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[WebViewCEFClient] CEFHost connection failed");
        }
        finally
        {
            if (process != null)
                StopProcess(process);

            lock (this.lifecycleLock)
            {
                current.Commands.Writer.TryComplete();
                current.Stop.Dispose();
                if (this.session == current)
                {
                    this.session = null;
                    var now = Environment.TickCount64;
                    if (this.restartsInWindow == 0 || now - this.restartWindowStartMs >= RESTART_WINDOW_MS)
                    {
                        this.restartWindowStartMs = now;
                        this.restartsInWindow = 0;
                    }

                    this.restartsInWindow++;
                    if (!this.surfaces.IsEmpty)
                        this.EnsureSessionLocked(replay: true);
                }
            }
        }
    }

    private ProcessStartInfo CreateStartInfo(string pipeName)
    {
        var exePath = this.hostExePath!;
        var cefDir = this.cefRuntimeDir!;
        var startInfo = new ProcessStartInfo
        {
            FileName         = exePath,
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? string.Empty,
            UseShellExecute  = false,
            CreateNoWindow   = true
        };
        startInfo.ArgumentList.Add("--pipe");
        startInfo.ArgumentList.Add(pipeName);
        startInfo.ArgumentList.Add("--parent-pid");
        startInfo.ArgumentList.Add(Environment.ProcessId.ToString());
        startInfo.ArgumentList.Add("--cache");
        startInfo.ArgumentList.Add(this.cacheDirectory);
        startInfo.ArgumentList.Add("--cef-dir");
        startInfo.ArgumentList.Add(cefDir);

        var debugPort = ResolveOptInDebugPort();

        if (debugPort > 0)
        {
            startInfo.ArgumentList.Add("--remote-debugging-port");
            startInfo.ArgumentList.Add(debugPort.ToString());
        }

        return startInfo;
    }

    private static void StopProcess(Process process)
    {
        try
        {
            // Pipe EOF lets the host release browsers, textures and CEF on its owner thread.
            if (!process.WaitForExit(3000))
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit();
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or AggregateException)
        {
            Log.Warning(ex, "[WebViewCEFClient] Failed to stop CEFHost");
        }
        finally
        {
            process.Dispose();
        }
    }

    private async Task ExchangeAsync(NamedPipeServerStream pipe, HostSession current, bool replay, CancellationToken ct)
    {
        using var reader = new StreamReader(pipe, Encoding.UTF8, false, leaveOpen: true);
        using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            handshake.CancelAfter(TimeSpan.FromSeconds(15));
            await pipe.WaitForConnectionAsync(handshake.Token).ConfigureAwait(false);
            var hello = await reader.ReadLineAsync(handshake.Token).ConfigureAwait(false);
            if (hello == null || JsonSerializer.Deserialize(hello, WebViewIPCJsonContext.Default.HostEvent)
                is not WebViewIPC.HelloEvent { ProtocolVersion: WebViewIPC.PROTOCOL_VERSION })
                throw new InvalidDataException("Missing or incompatible CEFHost hello.");
        }

        var initial = new List<WebViewIPC.HostCommand>();
        if (replay)
        {
            WebViewCEFSurface[] snapshot;
            lock (this.lifecycleLock)
            {
                if (this.session != current)
                    return;

                current.Recovering = false;
                snapshot = [.. this.surfaces.Values];
            }

            foreach (var surface in snapshot)
            {
                ct.ThrowIfCancellationRequested();
                surface.ReplayToRecoveredHost(initial.Add);
            }
        }

        using var pumps = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var send = PumpOutboundAsync(pipe, initial, current.Commands, pumps.Token);
        var receive = this.PumpInboundAsync(reader, current, pumps.Token);
        try
        {
            var completed = await Task.WhenAny(send, receive).ConfigureAwait(false);
            await completed.ConfigureAwait(false);
        }
        finally
        {
            await pumps.CancelAsync().ConfigureAwait(false);
            pipe.Dispose();
            await Task.WhenAll(send, receive).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private static async Task PumpOutboundAsync(
        NamedPipeServerStream pipe, List<WebViewIPC.HostCommand> initial,
        Channel<string> channel, CancellationToken ct)
    {
        await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true);
        writer.AutoFlush = true;
        foreach (var command in initial)
        {
            var json = JsonSerializer.Serialize(command, WebViewIPCJsonContext.Default.HostCommand);
            await writer.WriteLineAsync(json.AsMemory(), ct).ConfigureAwait(false);
        }

        initial.Clear();
        await foreach (var line in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            await writer.WriteLineAsync(line.AsMemory(), ct).ConfigureAwait(false);
    }

    private async Task PumpInboundAsync(StreamReader reader, HostSession current, CancellationToken ct)
    {
        while (await reader.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
        {
            ct.ThrowIfCancellationRequested();
            this.HandleHostEvent(line, current);
        }
    }

    private void HandleHostEvent(string jsonLine, HostSession current)
    {
        try
        {
            var hostEvent = JsonSerializer.Deserialize(jsonLine, WebViewIPCJsonContext.Default.HostEvent);
            if (hostEvent is null)
                return;

            switch (hostEvent)
            {
                case WebViewIPC.ResourceRequestEvent req:
                    _ = this.DispatchResourceRequestAsync(req, current);
                    return;

                case WebViewIPC.SurfaceReadyEvent ready:
                    if (this.surfaces.TryGetValue(ready.Id, out var readySurface))
                        readySurface.NotifyReady();
                    return;

                case WebViewIPC.FramePresentedEvent frame:
                    if (this.surfaces.TryGetValue(frame.Id, out var frameSurface))
                    {
                        frameSurface.NotifyFramePresented
                        (
                            (nint)frame.Handle0,
                            (nint)frame.Handle1,
                            frame.AllocWidth,
                            frame.AllocHeight,
                            frame.Slot,
                            frame.Width,
                            frame.Height,
                            frame.CopyMs,
                            frame.Accelerated
                        );
                    }

                    return;

                case WebViewIPC.WebMessageEvent msg:
                    if (this.surfaces.TryGetValue(msg.Id, out var msgSurface))
                        msgSurface.NotifyWebMessage(msg.Json);
                    return;

                case WebViewIPC.IMECaretRectEvent rect:
                    if (this.surfaces.TryGetValue(rect.Id, out var rectSurface))
                        rectSurface.NotifyIMECaretRect(rect.X, rect.Y);
                    return;

                case WebViewIPC.IMEFocusEvent focus:
                    if (this.surfaces.TryGetValue(focus.Id, out var focusSurface))
                        focusSurface.NotifyIMEFocus(focus.Editable, focus.X, focus.Y);
                    return;
            }
        }
        catch (JsonException)
        {
            // ignored
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[WebViewCEFClient] Unexpected error while handling host event");
        }
    }

    private async Task DispatchResourceRequestAsync(WebViewIPC.ResourceRequestEvent req, HostSession current)
    {
        WebResourceResponse? response = null;

        try
        {
            if (this.surfaces.TryGetValue(req.SurfaceId, out var surface))
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                response = await surface.HandleResourceRequestAsync
                           (
                               req.Path,
                               req.Query,
                               req.Method,
                               cts.Token
                           ).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[WebViewCEFClient] Custom resource handler failed path={Path}", req.Path);
        }

        void Reply(WebViewIPC.ResourceResponseCommand command)
        {
            var json = JsonSerializer.Serialize(command, WebViewIPCJsonContext.Default.HostCommand);
            lock (this.lifecycleLock)
            {
                if (this.session == current)
                    this.EnqueueLocked(json);
            }
        }

        if (response is null)
        {
            Reply
            (
                new WebViewIPC.ResourceResponseCommand
                (
                    req.RequestId,
                    Found: false,
                    StatusCode: 404,
                    ContentType: "application/octet-stream",
                    BodyBase64: null,
                    CacheControl: null
                )
            );
            return;
        }

        Reply
        (
            new WebViewIPC.ResourceResponseCommand
            (
                req.RequestId,
                Found: true,
                StatusCode: response.StatusCode,
                ContentType: response.ContentType,
                BodyBase64: response.Content.IsEmpty ?
                                null :
                                Convert.ToBase64String(response.Content.Span),
                CacheControl: response.CacheControl
            )
        );
    }

    private void MarkSurfacesDisconnected()
    {
        foreach (var surface in this.surfaces.Values)
            surface.NotifyHostDisconnected();
    }

    private static int ResolveOptInDebugPort()
    {
        var portEnv = Environment.GetEnvironmentVariable("DALAMUD_WEBVIEW_DEBUG_PORT");

        if (int.TryParse(portEnv, out var explicitPort) && explicitPort is >= 1024 and <= 65535)
        {
            return explicitPort;
        }

        var flagEnv = Environment.GetEnvironmentVariable("DALAMUD_WEBVIEW_DEBUG");
        return string.Equals(flagEnv, "1", StringComparison.Ordinal) || string.Equals(flagEnv, "true", StringComparison.OrdinalIgnoreCase) ?
                   9222 :
                   0;
    }

    private static void CleanupStaleInstanceCaches(string instancesRoot, int currentPid)
    {
        if (!Directory.Exists(instancesRoot))
            return;

        foreach (var dir in Directory.EnumerateDirectories(instancesRoot, "pid_*"))
        {
            var name = Path.GetFileName(dir);

            if (!int.TryParse(name.AsSpan("pid_".Length), out var dirPid) || dirPid == currentPid)
            {
                continue;
            }

            if (IsProcessAlive(dirPid))
                continue;

            TryDeleteDirectory(dir);
        }
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return !proc.HasExited;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            return false;
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // ignored
        }
    }
}
