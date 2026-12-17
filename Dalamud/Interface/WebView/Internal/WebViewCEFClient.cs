using System.Collections.Concurrent;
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
    private Channel<string>            outboundChannel = Channel.CreateUnbounded<string>();
    private NamedPipeServerStream?   pipeServer;
    private Process?                 hostProcess;
    private CancellationTokenSource? hostCts;
    private int                      targetFrameRate = 60;
    private int                      hostLaunchCount;
    private long                     launchGeneration;
    private long                     restartWindowStartMs;
    private int                      restartsInWindow;
    private bool                     needsSurfaceReplay;
    private bool                     restartScheduled;
    private bool                     restartSuspended;
    private bool                     starting;
    private bool                     started;
    private bool                     disposed;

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
                return (this.started || this.starting) && this.hostProcess is not { HasExited: true };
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

    public void RegisterSurface(string id, WebViewCEFSurface surface)
    {
        lock (this.lifecycleLock)
            this.surfaces[id] = surface;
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

        this.EnsureHostStartedAsync();
    }

    public void SendCommand(WebViewIPC.HostCommand command)
    {
        if (!this.IsRuntimeAvailable)
            return;

        var   json = JsonSerializer.Serialize(command, WebViewIPCJsonContext.Default.HostCommand);
        long? nextGen;

        lock (this.lifecycleLock)
        {
            if (this.disposed)
                return;

            _       = this.outboundChannel.Writer.TryWrite(json);
            nextGen = this.TryBeginHostLaunchLocked();
        }

        if (nextGen is { } gen)
            _ = Task.Run(() => this.StartHostProcessBackground(gen), CancellationToken.None);
    }

    public bool TrySendCommandIfRunning(WebViewIPC.HostCommand command)
    {
        if (!this.IsRuntimeAvailable)
            return false;

        var json = JsonSerializer.Serialize(command, WebViewIPCJsonContext.Default.HostCommand);
        lock (this.lifecycleLock)
        {
            if (this.disposed || (!this.started && !this.starting))
                return false;

            return this.outboundChannel.Writer.TryWrite(json);
        }
    }

    public bool StopHostIfIdle()
    {
        lock (this.lifecycleLock)
        {
            if (this.disposed ||
                !this.surfaces.IsEmpty ||
                (!this.started && !this.starting && !this.restartScheduled))
            {
                return false;
            }

            ++this.launchGeneration;
            this.starting           = false;
            this.restartScheduled   = false;
            this.needsSurfaceReplay = false;
            this.CleanupHostConnectionLocked(killRunningProcess: true);
        }

        Log.Information("[WebViewCEFClient] Stopped idle CEFHost (0 active surfaces)");
        return true;
    }

    public void Dispose()
    {
        lock (this.lifecycleLock)
        {
            if (this.disposed)
                return;

            this.disposed = true;
            ++this.launchGeneration;
            this.starting           = false;
            this.restartScheduled   = false;
            this.needsSurfaceReplay = false;
            this.surfaces.Clear();
            this.CleanupHostConnectionLocked(killRunningProcess: true);
        }

        TryDeleteDirectory(this.cacheDirectory);
    }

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
            if (File.Exists(Path.Combine(fullConfiguredDir, "libcef.dll")))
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
                    if (File.Exists(Path.Combine(versionedDir, "libcef.dll")))
                        cefDir = versionedDir;
                }
            }
        }

        if (cefDir is null && !string.IsNullOrEmpty(hostDir) && File.Exists(Path.Combine(hostDir, "libcef.dll")))
        {
            cefDir = hostDir;
        }

        return (hostExe, cefDir);
    }

    private void EnsureHostStartedAsync()
    {
        long? nextGen;
        lock (this.lifecycleLock)
            nextGen = this.TryBeginHostLaunchLocked();

        if (nextGen is { } gen)
            _ = Task.Run(() => this.StartHostProcessBackground(gen), CancellationToken.None);
    }

    private long? TryBeginHostLaunchLocked()
    {
        if (this.restartSuspended && Environment.TickCount64 - this.restartWindowStartMs > RESTART_WINDOW_MS)
        {
            this.restartSuspended = false;
            this.restartsInWindow = 0;
        }

        if (this.disposed              ||
            this.hostExePath is null   ||
            this.cefRuntimeDir is null ||
            this.starting              ||
            this.restartScheduled      ||
            this.restartSuspended      ||
            (this.started && this.hostProcess is { HasExited: false }))
        {
            return null;
        }

        this.starting = true;
        this.ReleaseExitedHostHandlesLocked();
        return ++this.launchGeneration;
    }

    private void ReleaseExitedHostHandlesLocked()
    {
        this.started = false;
        this.hostCts?.Cancel();
        this.hostProcess?.Dispose();
        this.pipeServer?.Dispose();
        this.pipeServer  = null;
        this.hostProcess = null;
        this.hostCts?.Dispose();
        this.hostCts = null;
    }

    private void StartHostProcessBackground(long expectedGeneration)
    {
        NamedPipeServerStream? pipe = null;
        Process?               proc = null;

        try
        {
            var exePath = this.hostExePath;
            var cefDir  = this.cefRuntimeDir;
            if (this.disposed || exePath is null || cefDir is null)
                return;

            Directory.CreateDirectory(this.cacheDirectory);
            var pipeName = $"DalamudCEF_{Environment.ProcessId}_{Guid.NewGuid():N}";
            pipe = new NamedPipeServerStream
            (
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous
            );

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

            proc = Process.Start(startInfo);
            if (proc is null)
                return;

            var                 pid = proc.Id;
            int                 launchSeq;
            int                 currentFrameRate;
            WebViewCEFSurface[]? surfacesToReplay = null;
            Channel<string>     channel;

            lock (this.lifecycleLock)
            {
                if (this.disposed || !this.starting || this.launchGeneration != expectedGeneration)
                    return;

                var cts        = new CancellationTokenSource();
                var ct         = cts.Token;
                var activePipe = pipe;

                launchSeq               = ++this.hostLaunchCount;
                currentFrameRate        = this.targetFrameRate;
                var shouldReplay        = this.needsSurfaceReplay;
                this.needsSurfaceReplay = false;
                channel                 = this.outboundChannel;

                this.hostCts     = cts;
                this.pipeServer  = activePipe;
                this.hostProcess = proc;
                this.started     = true;
                this.starting    = false;
                pipe             = null;
                proc             = null;

                if (shouldReplay)
                {
                    while (channel.Reader.TryRead(out _))
                    {
                    }

                    surfacesToReplay = [.. this.surfaces.Values];
                }

                _ = Task.Run(() => this.PumpOutboundAsync(activePipe, channel, ct), CancellationToken.None);
                _ = Task.Run(() => this.PumpInboundAsync(activePipe, ct),            CancellationToken.None);
            }

            Log.Information
            (
                "[WebViewCEFClient] Launched CEFHost pid={Pid} pipe={Pipe} launch=#{LaunchSeq}",
                pid,
                pipeName,
                launchSeq
            );

            if (surfacesToReplay is not null)
            {
                this.SendCommand(new WebViewIPC.SetFrameRateCommand(currentFrameRate));
                foreach (var surface in surfacesToReplay)
                    surface.ReplayToRecoveredHost();
            }
        }
        catch (Exception ex) when (ex is IOException
                                       or UnauthorizedAccessException
                                       or Win32Exception
                                       or InvalidOperationException)
        {
            Log.Error(ex, "[WebViewCEFClient] Failed starting Dalamud.CEFHost");
        }
        finally
        {
            if (proc is not null)
                TryKillAndDispose(proc);

            pipe?.Dispose();

            lock (this.lifecycleLock)
            {
                if (!this.started && this.launchGeneration == expectedGeneration)
                    this.starting = false;
            }
        }
    }

    private static void TryKillAndDispose(Process proc)
    {
        try
        {
            if (!proc.HasExited)
                proc.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            // ignored
        }
        finally
        {
            proc.Dispose();
        }
    }

    private async Task PumpOutboundAsync(NamedPipeServerStream pipe, Channel<string> channel, CancellationToken ct)
    {
        try
        {
            await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true);
            writer.AutoFlush = true;

            await foreach (var line in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
                await writer.WriteLineAsync(line.AsMemory(), ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // ignored
        }
        catch (IOException ex)
        {
            Log.Warning(ex, "[WebViewCEFClient] Outbound pipe disconnected");
        }
    }

    private async Task PumpInboundAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        try
        {
            while (!pipe.IsConnected && !ct.IsCancellationRequested)
                await Task.Delay(20, ct).ConfigureAwait(false);

            using var reader = new StreamReader
            (
                pipe,
                Encoding.UTF8,
                detectEncodingFromByteOrderMarks: false,
                leaveOpen: true
            );

            while (!ct.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                    break;

                if (!string.IsNullOrWhiteSpace(line))
                    this.HandleHostEvent(line);
            }
        }
        catch (OperationCanceledException)
        {
            // ignored
        }
        catch (IOException ex)
        {
            Log.Warning(ex, "[WebViewCEFClient] Inbound pipe closed");
        }
        finally
        {
            this.HandleHostDisconnected(pipe);
        }
    }

    private void HandleHostDisconnected(NamedPipeServerStream pipe)
    {
        var scheduleRestart = false;
        var attempt         = 0;

        lock (this.lifecycleLock)
        {
            if (!ReferenceEquals(this.pipeServer, pipe))
                return;

            this.CleanupHostConnectionLocked(killRunningProcess: false);

            if (!this.disposed && !this.surfaces.IsEmpty && !this.starting && !this.restartScheduled)
            {
                var now = Environment.TickCount64;

                if (this.restartWindowStartMs == 0 || now - this.restartWindowStartMs > RESTART_WINDOW_MS)
                {
                    this.restartWindowStartMs = now;
                    this.restartsInWindow     = 0;
                    this.restartSuspended     = false;
                }

                this.restartsInWindow++;

                if (this.restartsInWindow <= MAX_RESTARTS_PER_WINDOW)
                {
                    this.restartScheduled   = true;
                    this.needsSurfaceReplay = true;
                    scheduleRestart         = true;
                    attempt                 = this.restartsInWindow;
                }
                else
                {
                    this.restartSuspended = true;
                    Log.Error
                    (
                        "[WebViewCEFClient] CEFHost restart limit reached ({Count} in {WindowMs}ms); suspending",
                        this.restartsInWindow,
                        RESTART_WINDOW_MS
                    );
                }
            }
        }

        this.MarkSurfacesDisconnected();

        if (scheduleRestart)
        {
            Log.Warning("[WebViewCEFClient] CEFHost disconnected; scheduling restart #{Attempt}", attempt);
            _ = Task.Run
            (
                async () =>
                {
                    await Task.Delay(250).ConfigureAwait(false);
                    long? nextGen;
                    lock (this.lifecycleLock)
                    {
                        this.restartScheduled = false;
                        if (this.disposed || this.surfaces.IsEmpty)
                        {
                            this.needsSurfaceReplay = false;
                            return;
                        }

                        nextGen = this.TryBeginHostLaunchLocked();
                    }

                    if (nextGen is { } gen)
                        this.StartHostProcessBackground(gen);
                },
                CancellationToken.None
            );
        }
    }

    private void HandleHostEvent(string jsonLine)
    {
        try
        {
            var hostEvent = JsonSerializer.Deserialize(jsonLine, WebViewIPCJsonContext.Default.HostEvent);
            if (hostEvent is null)
                return;

            switch (hostEvent)
            {
                case WebViewIPC.HelloEvent hello:
                    if (hello.ProtocolVersion != WebViewIPC.PROTOCOL_VERSION)
                    {
                        Log.Error
                        (
                            "[WebViewCEFClient] Incompatible CEFHost protocol version={Actual} expected={Expected}",
                            hello.ProtocolVersion,
                            WebViewIPC.PROTOCOL_VERSION
                        );
                        lock (this.lifecycleLock)
                            this.hostCts?.Cancel();
                    }

                    return;

                case WebViewIPC.ResourceRequestEvent req:
                    _ = this.DispatchResourceRequestAsync(req);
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

    private async Task DispatchResourceRequestAsync(WebViewIPC.ResourceRequestEvent req)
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

        if (response is null)
        {
            this.SendCommand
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

        this.SendCommand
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

    private void CleanupHostConnectionLocked(bool killRunningProcess)
    {
        this.started = false;
        this.hostCts?.Cancel();
        _ = this.outboundChannel.Writer.TryComplete();
        if (!this.disposed)
            this.outboundChannel = Channel.CreateUnbounded<string>();

        if (killRunningProcess && this.hostProcess is { } proc)
            TryKillAndDispose(proc);
        else
            this.hostProcess?.Dispose();

        this.pipeServer?.Dispose();
        this.pipeServer  = null;
        this.hostProcess = null;
        this.hostCts?.Dispose();
        this.hostCts = null;
    }
}
