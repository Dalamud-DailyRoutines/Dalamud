using System;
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

using Dalamud.Logging.Internal;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Manages the out-of-process Dalamud.CefHost runtime and NamedPipe IPC for Tier B2 surfaces.
/// </summary>
internal sealed class WebViewCefClient : IDisposable
{
    private const string HostExeName = "Dalamud.CefHost.exe";
    private const int ExpectedProtocolVersion = 1;

    private const int MaxRestartsPerWindow = 5;
    private const long RestartWindowMs = 30_000;

    private static readonly ModuleLog Log = ModuleLog.Create<WebViewCefClient>();

    private readonly string cacheDirectory;
    private readonly string iconCacheDirectory;
    private readonly string? hostExePath;
    private readonly string? cefRuntimeDir;
    private readonly Lock lifecycleLock = new();
    private readonly ConcurrentDictionary<string, WebViewCefSurface> surfaces = new(StringComparer.Ordinal);
    private readonly Channel<string> outboundChannel = Channel.CreateUnbounded<string>();

    private NamedPipeServerStream? pipeServer;
    private Process? hostProcess;
    private CancellationTokenSource? hostCts;
    private Task? writerTask;
    private Task? readerTask;
    private int targetFrameRate = 60;
    private Func<uint, bool, bool, string?>? iconResolver;
    private int hostLaunchCount;
    private long restartWindowStartMs;
    private int restartsInWindow;
    private bool restartScheduled;
    private bool restartSuspended;
    private bool starting;
    private bool started;
    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewCefClient"/> class.
    /// </summary>
    /// <param name="configRoot">Dalamud config root directory containing optional addon runtimes.</param>
    /// <param name="loaderFolder">Fallback directory alongside Dalamud assembly.</param>
    public WebViewCefClient(string configRoot, string loaderFolder)
    {
        var baseCache = Path.Combine(configRoot, "cefCache");
        var instancesRoot = Path.Combine(baseCache, "instances");
        this.iconCacheDirectory = Path.Combine(baseCache, "icons");
        this.cacheDirectory = Path.Combine(instancesRoot, $"pid_{Environment.ProcessId}");
        CleanupStaleInstanceCaches(instancesRoot, Environment.ProcessId);

        (this.hostExePath, this.cefRuntimeDir) = ResolveRuntimePaths(configRoot, loaderFolder);
        if (this.IsRuntimeAvailable)
        {
            Log.Information(
                "[WebViewCefClient] Found CEF wrapper={HostPath} runtimeDir={CefDir}",
                this.hostExePath,
                this.cefRuntimeDir);
        }
    }

    /// <summary>Gets a value indicating whether the optional out-of-process CEF runtime is installed.</summary>
    public bool IsRuntimeAvailable =>
        !this.disposed && this.hostExePath is not null && this.cefRuntimeDir is not null;

    /// <summary>Gets or sets the delegate resolving game icon PNG paths for CefHost.</summary>
    public Func<uint, bool, bool, string?>? IconResolver
    {
        get => this.iconResolver;
        set => this.iconResolver = value;
    }

    /// <summary>Gets the target off-screen render frame rate synchronized with game FPS limits.</summary>
    public int TargetFrameRate => Volatile.Read(ref this.targetFrameRate);

    /// <summary>
    /// Updates the CEF off-screen render frame rate limit and notifies the running host process.
    /// </summary>
    /// <param name="fps">Desired frames per second clamped to [15, 240].</param>
    public void SetTargetFrameRate(int fps)
    {
        var clamped = Math.Clamp(fps, 15, 240);
        if (Interlocked.Exchange(ref this.targetFrameRate, clamped) == clamped)
            return;

        if (this.IsHostRunning)
            this.SendCommand(new { op = "setFrameRate", fps = clamped });
    }

    /// <summary>Gets a value indicating whether the CEF host process is currently running.</summary>
    public bool IsHostRunning
    {
        get
        {
            lock (this.lifecycleLock)
                return this.started && this.hostProcess is { HasExited: false };
        }
    }

    /// <summary>Registers a surface instance to receive frame and JS events from the CEF host.</summary>
    public void RegisterSurface(string id, WebViewCefSurface surface) =>
        this.surfaces[id] = surface;

    /// <summary>Unregisters a disposed surface instance.</summary>
    public void UnregisterSurface(string id) =>
        _ = this.surfaces.TryRemove(id, out _);

    /// <summary>Starts the out-of-process CEF host asynchronously in the background if not already running.</summary>
    public void PreWarmAsync()
    {
        if (!this.IsRuntimeAvailable)
            return;

        this.EnsureHostStartedAsync();
    }

    /// <summary>Queues a JSON command to the CEF host, starting the process asynchronously on first demand.</summary>
    public void SendCommand(object payload)
    {
        if (!this.IsRuntimeAvailable)
            return;

        _ = this.outboundChannel.Writer.TryWrite(JsonSerializer.Serialize(payload));
        this.EnsureHostStartedAsync();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.surfaces.Clear();
        _ = this.outboundChannel.Writer.TryComplete();

        lock (this.lifecycleLock)
        {
            this.starting = false;
            this.CleanupHostConnectionLocked(killRunningProcess: true);
        }

        TryDeleteDirectory(this.cacheDirectory);
    }

    internal static (string? HostExePath, string? CefRuntimeDir) ResolveRuntimePaths(
        string configRoot,
        string loaderFolder)
    {
        string? hostExe = null;
        if (!string.IsNullOrWhiteSpace(loaderFolder))
        {
            string[] wrapperCandidates =
            [
                Path.Combine(loaderFolder, HostExeName),
                Path.Combine(loaderFolder, "cefhost", HostExeName),
                Path.Combine(loaderFolder, "cef", HostExeName),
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

        if (hostExe is null && !string.IsNullOrWhiteSpace(configRoot))
        {
            var legacyCandidate = Path.Combine(configRoot, "addon", "WebRuntimes", "cef", HostExeName);
            if (File.Exists(legacyCandidate))
                hostExe = legacyCandidate;
        }

        if (hostExe is null)
            return (null, null);

        string? expectedVersion = null;
        if (!string.IsNullOrWhiteSpace(loaderFolder))
        {
            var versionFile = Path.Combine(loaderFolder, "cef-runtime.version");
            if (File.Exists(versionFile))
                expectedVersion = File.ReadAllText(versionFile).Trim();
        }

        string? cefDir = null;
        if (!string.IsNullOrWhiteSpace(configRoot))
        {
            var cefRoot = Path.Combine(configRoot, "addon", "WebRuntimes", "cef");
            if (!string.IsNullOrWhiteSpace(expectedVersion))
            {
                var versionedDir = Path.Combine(cefRoot, expectedVersion);
                if (File.Exists(Path.Combine(versionedDir, "libcef.dll")))
                    cefDir = versionedDir;
            }

            if (cefDir is null && File.Exists(Path.Combine(cefRoot, "libcef.dll")))
                cefDir = cefRoot;
        }

        if (cefDir is null)
        {
            var hostDir = Path.GetDirectoryName(hostExe);
            if (!string.IsNullOrEmpty(hostDir) && File.Exists(Path.Combine(hostDir, "libcef.dll")))
                cefDir = hostDir;
        }

        return (hostExe, cefDir);
    }

    private void EnsureHostStartedAsync()
    {
        lock (this.lifecycleLock)
        {
            if (this.restartSuspended
                && Environment.TickCount64 - this.restartWindowStartMs > RestartWindowMs)
            {
                this.restartSuspended = false;
                this.restartsInWindow = 0;
            }

            if (this.disposed
                || this.hostExePath is null
                || this.cefRuntimeDir is null
                || this.starting
                || this.restartScheduled
                || this.restartSuspended
                || (this.started && this.hostProcess is { HasExited: false }))
            {
                return;
            }

            this.starting = true;
            this.CleanupHostConnectionLocked(killRunningProcess: false);
        }

        _ = Task.Run(this.StartHostProcessBackground, CancellationToken.None);
    }

    private void StartHostProcessBackground()
    {
        NamedPipeServerStream? pipe = null;
        Process? proc = null;

        try
        {
            var exePath = this.hostExePath;
            var cefDir = this.cefRuntimeDir;
            if (this.disposed || exePath is null || cefDir is null)
                return;

            Directory.CreateDirectory(this.cacheDirectory);
            Directory.CreateDirectory(this.iconCacheDirectory);
            var pipeName = $"DalamudCef_{Environment.ProcessId}_{Guid.NewGuid():N}";
            pipe = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = Path.GetDirectoryName(exePath) ?? string.Empty,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            startInfo.ArgumentList.Add("--pipe");
            startInfo.ArgumentList.Add(pipeName);
            startInfo.ArgumentList.Add("--parent-pid");
            startInfo.ArgumentList.Add(Environment.ProcessId.ToString());
            startInfo.ArgumentList.Add("--cache");
            startInfo.ArgumentList.Add(this.cacheDirectory);
            startInfo.ArgumentList.Add("--icon-cache");
            startInfo.ArgumentList.Add(this.iconCacheDirectory);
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

            var pid = proc.Id;
            int launchSeq;
            int currentFrameRate;
            lock (this.lifecycleLock)
            {
                if (this.disposed)
                    return;

                var cts = new CancellationTokenSource();
                var ct = cts.Token;
                var activePipe = pipe;

                launchSeq = ++this.hostLaunchCount;
                currentFrameRate = this.targetFrameRate;

                this.hostCts = cts;
                this.pipeServer = activePipe;
                this.hostProcess = proc;
                this.started = true;
                this.starting = false;
                pipe = null;
                proc = null;

                if (launchSeq > 1)
                {
                    while (this.outboundChannel.Reader.TryRead(out _))
                    {
                    }
                }

                this.writerTask = Task.Run(() => this.PumpOutboundAsync(activePipe, ct), CancellationToken.None);
                this.readerTask = Task.Run(() => this.PumpInboundAsync(activePipe, ct), CancellationToken.None);
            }

            Log.Information(
                "[WebViewCefClient] Launched CefHost pid={Pid} pipe={Pipe} launch=#{LaunchSeq}",
                pid,
                pipeName,
                launchSeq);

            if (launchSeq > 1)
            {
                this.SendCommand(new { op = "setFrameRate", fps = currentFrameRate });
                foreach (var surface in this.surfaces.Values)
                    surface.ReplayToRecoveredHost();
            }
        }
        catch (Exception ex) when (ex is IOException
                                       or UnauthorizedAccessException
                                       or Win32Exception
                                       or InvalidOperationException)
        {
            Log.Error(ex, "[WebViewCefClient] Failed starting Dalamud.CefHost");
        }
        finally
        {
            if (proc is not null)
                TryKillAndDispose(proc);

            pipe?.Dispose();

            lock (this.lifecycleLock)
            {
                if (!this.started)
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
            // Process may have exited concurrently during teardown.
        }
        finally
        {
            proc.Dispose();
        }
    }

    private async Task PumpOutboundAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        try
        {
            await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true)
            {
                AutoFlush = true,
            };

            await foreach (var line in this.outboundChannel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
                await writer.WriteLineAsync(line.AsMemory(), ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected during teardown.
        }
        catch (IOException ex)
        {
            Log.Warning(ex, "[WebViewCefClient] Outbound pipe disconnected");
        }
    }

    private async Task PumpInboundAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        try
        {
            while (!pipe.IsConnected && !ct.IsCancellationRequested)
                await Task.Delay(20, ct).ConfigureAwait(false);

            using var reader = new StreamReader(
                pipe,
                Encoding.UTF8,
                detectEncodingFromByteOrderMarks: false,
                leaveOpen: true);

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
            // Expected during teardown.
        }
        catch (IOException ex)
        {
            Log.Warning(ex, "[WebViewCefClient] Inbound pipe closed");
        }
        finally
        {
            this.HandleHostDisconnected(pipe);
        }
    }

    private void HandleHostDisconnected(NamedPipeServerStream pipe)
    {
        var scheduleRestart = false;
        var attempt = 0;

        lock (this.lifecycleLock)
        {
            if (!ReferenceEquals(this.pipeServer, pipe))
                return;

            this.CleanupHostConnectionLocked(killRunningProcess: false);

            if (!this.disposed && !this.surfaces.IsEmpty && !this.starting && !this.restartScheduled)
            {
                var now = Environment.TickCount64;
                if (this.restartWindowStartMs == 0 || now - this.restartWindowStartMs > RestartWindowMs)
                {
                    this.restartWindowStartMs = now;
                    this.restartsInWindow = 0;
                    this.restartSuspended = false;
                }

                this.restartsInWindow++;
                if (this.restartsInWindow <= MaxRestartsPerWindow)
                {
                    this.restartScheduled = true;
                    scheduleRestart = true;
                    attempt = this.restartsInWindow;
                }
                else
                {
                    this.restartSuspended = true;
                    Log.Error(
                        "[WebViewCefClient] CefHost restart limit reached ({Count} in {WindowMs}ms); suspending",
                        this.restartsInWindow,
                        RestartWindowMs);
                }
            }
        }

        this.MarkSurfacesDisconnected();

        if (scheduleRestart)
        {
            Log.Warning("[WebViewCefClient] CefHost disconnected; scheduling restart #{Attempt}", attempt);
            _ = Task.Run(async () =>
            {
                await Task.Delay(250).ConfigureAwait(false);
                lock (this.lifecycleLock)
                    this.restartScheduled = false;
                this.EnsureHostStartedAsync();
            }, CancellationToken.None);
        }
    }

    private void HandleHostEvent(string jsonLine)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonLine);
            var root = doc.RootElement;
            if (!root.TryGetProperty("op", out var opProp)
                || !root.TryGetProperty("id", out var idProp))
            {
                return;
            }

            var op = opProp.GetString();
            var id = idProp.GetString();
            if (string.IsNullOrEmpty(id))
                return;

            if (op == "hello")
            {
                var version = root.TryGetProperty("protocolVersion", out var vp) ? vp.GetInt32() : 0;
                if (version != ExpectedProtocolVersion)
                {
                    Log.Error(
                        "[WebViewCefClient] Incompatible CefHost protocol version={Actual} expected={Expected}",
                        version,
                        ExpectedProtocolVersion);
                    lock (this.lifecycleLock)
                        this.hostCts?.Cancel();
                }

                return;
            }

            if (op == "iconReq")
            {
                var reqId = root.GetProperty("reqId").GetInt64();
                var iconId = root.GetProperty("iconId").GetUInt32();
                var hq = root.TryGetProperty("hq", out var hqp) && hqp.GetBoolean();
                var hr = root.TryGetProperty("hr", out var hrp) && hrp.GetBoolean();
                _ = Task.Run(() =>
                {
                    var path = this.iconResolver?.Invoke(iconId, hq, hr);
                    this.SendCommand(new
                    {
                        op = "iconRes",
                        id = "host",
                        reqId,
                        ok = !string.IsNullOrEmpty(path),
                        path = path ?? string.Empty,
                    });
                });
                return;
            }

            if (!this.surfaces.TryGetValue(id, out var surface))
                return;

            switch (op)
            {
                case "ready":
                    surface.NotifyReady();
                    break;
                case "frame":
                    surface.NotifyFramePresented(
                        (nint)root.GetProperty("h0").GetInt64(),
                        (nint)root.GetProperty("h1").GetInt64(),
                        root.GetProperty("aw").GetInt32(),
                        root.GetProperty("ah").GetInt32(),
                        root.GetProperty("slot").GetInt32(),
                        root.GetProperty("w").GetInt32(),
                        root.GetProperty("h").GetInt32(),
                        root.GetProperty("copyMs").GetDouble(),
                        root.TryGetProperty("accelerated", out var acc) && acc.GetBoolean());
                    break;
                case "webMessage":
                    surface.NotifyWebMessage(root.GetProperty("json").GetString() ?? string.Empty);
                    break;
                case "imeRect":
                    surface.NotifyImeCaretRect(
                        root.GetProperty("x").GetInt32(),
                        root.GetProperty("y").GetInt32());
                    break;
                case "imeFocus":
                    surface.NotifyImeFocus(
                        root.GetProperty("editable").GetBoolean(),
                        root.GetProperty("x").GetInt32(),
                        root.GetProperty("y").GetInt32());
                    break;
            }
        }
        catch (JsonException)
        {
            // Ignore malformed host lines.
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[WebViewCefClient] Unexpected error while handling host event");
        }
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
            return explicitPort;

        var flagEnv = Environment.GetEnvironmentVariable("DALAMUD_WEBVIEW_DEBUG");
        return string.Equals(flagEnv, "1", StringComparison.Ordinal)
            || string.Equals(flagEnv, "true", StringComparison.OrdinalIgnoreCase)
            ? 9222
            : 0;
    }

    private static void CleanupStaleInstanceCaches(string instancesRoot, int currentPid)
    {
        if (!Directory.Exists(instancesRoot))
            return;

        foreach (var dir in Directory.EnumerateDirectories(instancesRoot, "pid_*"))
        {
            var name = Path.GetFileName(dir);
            if (!int.TryParse(name.AsSpan("pid_".Length), out var dirPid) || dirPid == currentPid)
                continue;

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
            // Ignore locked files left by exiting browser subprocesses.
        }
    }

    private void CleanupHostConnectionLocked(bool killRunningProcess)
    {
        this.started = false;
        this.hostCts?.Cancel();

        if (killRunningProcess && this.hostProcess is { } proc)
            TryKillAndDispose(proc);
        else
            this.hostProcess?.Dispose();

        this.pipeServer?.Dispose();
        this.pipeServer = null;
        this.hostProcess = null;
        this.hostCts?.Dispose();
        this.hostCts = null;
    }
}
