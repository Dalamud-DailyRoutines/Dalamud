using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

using CefSharp;
using CefSharp.OffScreen;

namespace Dalamud.CefHost;

/// <summary>
/// Entrypoint for out-of-process Tier B2 CEF host; configures native search paths before loading CefSharp.
/// </summary>
internal static class Program
{
    private static readonly Lock LogLock = new();
    private static string logFilePath = Path.Combine(AppContext.BaseDirectory, "cefhost.log");

    internal static int RemoteDebuggingPort { get; set; }

    internal static void Log(string message)
    {
        try
        {
            var line = $"[{DateTime.UtcNow:O}] {message}{Environment.NewLine}";
            lock (LogLock)
            {
                File.AppendAllText(logFilePath, line);
            }
        }
        catch (Exception)
        {
            // Ignore logging failures when disk path is locked.
        }
    }

    private static int Main(string[] args)
    {
        string? pipeName = null;
        string? cachePath = null;
        string? iconCachePath = null;
        string? cefDir = null;
        var parentPid = 0;
        var requestedDebugPort = 0;

        for (var i = 0; i + 1 < args.Length; i++)
        {
            switch (args[i])
            {
                case "--pipe":
                    pipeName = args[++i];
                    break;
                case "--parent-pid":
                    _ = int.TryParse(args[++i], out parentPid);
                    break;
                case "--cache":
                    cachePath = args[++i];
                    break;
                case "--icon-cache":
                    iconCachePath = args[++i];
                    break;
                case "--cef-dir":
                    cefDir = args[++i];
                    break;
                case "--remote-debugging-port":
                    _ = int.TryParse(args[++i], out requestedDebugPort);
                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(cachePath))
        {
            Directory.CreateDirectory(cachePath);
            logFilePath = Path.Combine(cachePath, "cefhost.log");
        }

        AppDomain.CurrentDomain.UnhandledException += (_, ev) =>
            Log($"UNHANDLED: {ev.ExceptionObject}");
        TaskScheduler.UnobservedTaskException += (_, ev) =>
            Log($"UNOBSERVED_TASK: {ev.Exception}");

        Log(
            $"start pid={Environment.ProcessId} pipe={pipeName} parentPid={parentPid} " +
            $"cache={cachePath} cefDir={cefDir}");
        if (string.IsNullOrWhiteSpace(pipeName))
            return 2;

        var resolvedCefDir = string.IsNullOrWhiteSpace(cefDir)
            ? AppContext.BaseDirectory
            : Path.GetFullPath(cefDir);
        if (!File.Exists(Path.Combine(resolvedCefDir, "libcef.dll")))
        {
            Log($"libcef.dll missing in cefDir={resolvedCefDir}");
            return 3;
        }

        var sameDir = string.Equals(
            resolvedCefDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            StringComparison.OrdinalIgnoreCase);
        if (!sameDir)
        {
            var currentPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            Environment.SetEnvironmentVariable("PATH", $"{resolvedCefDir}{Path.PathSeparator}{currentPath}");
            if (!SetDllDirectory(resolvedCefDir))
                Log($"SetDllDirectory failed err={Marshal.GetLastWin32Error()} dir={resolvedCefDir}");
        }

        return CefHostRunner.Run(
            pipeName,
            resolvedCefDir,
            sameDir,
            cachePath,
            iconCachePath,
            parentPid,
            requestedDebugPort);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectory(string lpPathName);
}

/// <summary>
/// Delayed CefSharp runner kept separate from <see cref="Program"/> until DLL paths are configured.
/// </summary>
internal static class CefHostRunner
{
    internal const int ProtocolVersion = 1;

    private static readonly ConcurrentDictionary<string, CefSurfaceInstance> Surfaces =
        new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<long, TaskCompletionSource<string?>> PendingIconRequests = new();
    private static readonly Channel<string> OutboundChannel = Channel.CreateUnbounded<string>(
        new UnboundedChannelOptions { SingleReader = true });
    private static long nextIconReqId;
    private static DalamudLocalSchemeHandlerFactory? localSchemeHandler;

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static int Run(
        string pipeName,
        string cefDir,
        bool sameDir,
        string? cachePath,
        string? iconCachePath,
        int parentPid,
        int requestedDebugPort)
    {
        if (!File.Exists(Path.Combine(cefDir, "icudtl.dat"))
            || !File.Exists(Path.Combine(cefDir, "resources.pak")))
        {
            Log($"Missing required CEF resource files in {cefDir}");
            return 3;
        }

        using var cts = new CancellationTokenSource();
        if (parentPid > 0)
            StartParentWatchdog(parentPid, cts);

        var subprocessPath = Path.Combine(AppContext.BaseDirectory, "CefSharp.BrowserSubprocess.exe");
        Program.RemoteDebuggingPort = requestedDebugPort > 0 ? FindFreeLoopbackPort(requestedDebugPort) : 0;
        var settings = new CefSettings
        {
            WindowlessRenderingEnabled = true,
            MultiThreadedMessageLoop = true,
            LogSeverity = LogSeverity.Warning,
            BrowserSubprocessPath = subprocessPath,
        };
        if (!sameDir)
        {
            settings.ResourcesDirPath = cefDir;
            settings.LocalesDirPath = Path.Combine(cefDir, "locales");
        }

        if (Program.RemoteDebuggingPort > 0)
            settings.RemoteDebuggingPort = Program.RemoteDebuggingPort;
        if (!string.IsNullOrWhiteSpace(cachePath))
            settings.RootCachePath = cachePath;

        Log(
            $"cef.init subprocess={subprocessPath} exists={File.Exists(subprocessPath)} " +
            $"cefDir={cefDir} port={Program.RemoteDebuggingPort}");
        if (!Cef.Initialize(settings, performDependencyCheck: sameDir, browserProcessHandler: null))
        {
            Log("cef.init failed");
            return 3;
        }

        Log("cef.init ok");
        var resolvedIconCache = !string.IsNullOrWhiteSpace(iconCachePath)
            ? iconCachePath
            : Path.Combine(cachePath ?? AppContext.BaseDirectory, "icons");
        localSchemeHandler = new DalamudLocalSchemeHandlerFactory(
            resolvedIconCache,
            parentPid,
            RequestIconFromHostAsync);
        Cef.GetGlobalRequestContext()?.RegisterSchemeHandlerFactory(
            "https",
            "dalamud.local",
            localSchemeHandler);

        try
        {
            using var sharedBuffer = new CefDx11SharedBuffer();
            RunPipeLoopAsync(pipeName, sharedBuffer, cts).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            Log($"fatal: {ex}");
            return 4;
        }
        finally
        {
            foreach (var pending in PendingIconRequests.Values)
                pending.TrySetResult(null);
            PendingIconRequests.Clear();

            foreach (var surface in Surfaces.Values)
                surface.Dispose();

            Surfaces.Clear();
            localSchemeHandler?.Dispose();
            localSchemeHandler = null;
            Cef.Shutdown();
            Log("cef.shutdown complete");
        }

        return 0;
    }

    private static void Log(string message) => Program.Log(message);

    private static async Task RunPipeLoopAsync(
        string pipeName,
        CefDx11SharedBuffer sharedBuffer,
        CancellationTokenSource cts)
    {
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(15000, cts.Token).ConfigureAwait(false);
        Log($"pipe.connected name={pipeName}");
        EmitEvent(new { op = "hello", id = "host", protocolVersion = ProtocolVersion });

        using var reader = new StreamReader(
            pipe,
            Encoding.UTF8,
            detectEncodingFromByteOrderMarks: false,
            leaveOpen: true);
        var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

        var writerTask = Task.Run(async () =>
        {
            try
            {
                await foreach (var line in OutboundChannel.Reader.ReadAllAsync(cts.Token).ConfigureAwait(false))
                    await writer.WriteLineAsync(line.AsMemory(), cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Normal shutdown.
            }
            catch (IOException)
            {
                // Pipe closed by peer during shutdown.
            }
            catch (Exception ex)
            {
                Log($"pipe.writer error: {ex.Message}");
            }
        });

        try
        {
            while (!cts.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
                if (line is null)
                {
                    Log("pipe.reader EOF");
                    break;
                }

                if (!string.IsNullOrWhiteSpace(line))
                    DispatchCommand(line, sharedBuffer);
            }
        }
        catch (OperationCanceledException)
        {
            Log("pipe.reader canceled");
        }
        catch (IOException)
        {
            Log("pipe.reader IO closed");
        }
        catch (Exception ex)
        {
            Log($"pipe.reader error: {ex}");
        }
        finally
        {
            cts.Cancel();
            OutboundChannel.Writer.TryComplete();
            try
            {
                await writerTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Ignore writer unwind on shutdown.
            }

            try
            {
                writer.Dispose();
            }
            catch (IOException)
            {
                // Ignore broken pipe flush on shutdown.
            }
        }
    }

    private static void DispatchCommand(string jsonLine, CefDx11SharedBuffer sharedBuffer)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonLine);
            var root = doc.RootElement;
            if (!root.TryGetProperty("op", out var opProp))
                return;

            var op = opProp.GetString();
            var id = root.TryGetProperty("id", out var idProp) ? idProp.GetString() ?? string.Empty : string.Empty;
            if (op is not ("mouseMove" or "mouseButton" or "mouseWheel" or "keyEvent"
                           or "resize" or "setFrameRate" or "iconRes" or "postMessage"
                           or "imeComposition" or "imeCommit" or "imeCancel"))
                Log($"cmd op={op} id={id}");

            switch (op)
            {
                case "create":
                {
                    var w = root.TryGetProperty("w", out var wp) ? wp.GetInt32() : 640;
                    var h = root.TryGetProperty("h", out var hp) ? hp.GetInt32() : 480;
                    var bg = root.TryGetProperty("bg", out var bgp) ? bgp.GetUInt32() : 0u;
                    var fps = root.TryGetProperty("fps", out var fp) ? fp.GetInt32() : 60;
                    var initScript = root.TryGetProperty("initScript", out var isp) ? isp.GetString() : null;
                    var instance = new CefSurfaceInstance(id, w, h, bg, fps, initScript, sharedBuffer, EmitEvent);
                    if (Surfaces.TryRemove(id, out var old))
                        old.Dispose();
                    Surfaces[id] = instance;
                    break;
                }
                case "virtualHost":
                    CefSurfaceInstance.RegisterVirtualHost(
                        id,
                        root.GetProperty("host").GetString() ?? string.Empty,
                        root.GetProperty("folder").GetString() ?? string.Empty);
                    break;
                case "navigate":
                    if (Surfaces.TryGetValue(id, out var navInst))
                        navInst.Navigate(root.GetProperty("url").GetString() ?? string.Empty);
                    break;
                case "navigateHtml":
                    if (Surfaces.TryGetValue(id, out var htmlInst))
                        htmlInst.NavigateToString(root.GetProperty("html").GetString() ?? string.Empty);
                    break;
                case "resize":
                    if (Surfaces.TryGetValue(id, out var rszInst))
                        rszInst.Resize(root.GetProperty("w").GetInt32(), root.GetProperty("h").GetInt32());
                    break;
                case "setActive":
                    if (Surfaces.TryGetValue(id, out var actInst))
                        actInst.SetActive(root.GetProperty("active").GetBoolean());
                    break;
                case "setFrameRate":
                {
                    var fps = root.TryGetProperty("fps", out var fp) ? fp.GetInt32() : 60;
                    foreach (var surface in Surfaces.Values)
                        surface.SetFrameRate(fps);
                    break;
                }
                case "openDevTools":
                    if (Surfaces.TryGetValue(id, out var dtInst))
                        dtInst.OpenDevTools();
                    break;
                case "closeDevTools":
                    if (Surfaces.TryGetValue(id, out var dtCloseInst))
                        dtCloseInst.CloseDevTools();
                    break;
                case "releaseStream":
                {
                    var key = root.TryGetProperty("key", out var kp) ? kp.GetString() : null;
                    if (!string.IsNullOrEmpty(key))
                        localSchemeHandler?.ReleaseStream(key);
                    break;
                }
                case "iconRes":
                {
                    var reqId = root.GetProperty("reqId").GetInt64();
                    var ok = root.TryGetProperty("ok", out var okp) && okp.GetBoolean();
                    var path = root.TryGetProperty("path", out var pp) ? pp.GetString() : null;
                    if (PendingIconRequests.TryRemove(reqId, out var tcs))
                        tcs.TrySetResult(ok ? path : null);
                    break;
                }
                case "postMessage":
                    if (Surfaces.TryGetValue(id, out var msgInst))
                        msgInst.PostMessageToJs(root.GetProperty("json").GetString() ?? string.Empty);
                    break;
                case "mouseMove":
                    if (Surfaces.TryGetValue(id, out var mmInst))
                    {
                        mmInst.SendMouseMove(
                            root.GetProperty("x").GetInt32(),
                            root.GetProperty("y").GetInt32(),
                            root.GetProperty("buttons").GetInt32(),
                            root.GetProperty("modifiers").GetInt32());
                    }
                    break;
                case "mouseButton":
                    if (Surfaces.TryGetValue(id, out var mbInst))
                    {
                        mbInst.SendMouseButton(
                            root.GetProperty("button").GetInt32(),
                            root.GetProperty("isDown").GetBoolean(),
                            root.GetProperty("x").GetInt32(),
                            root.GetProperty("y").GetInt32(),
                            root.GetProperty("buttons").GetInt32(),
                            root.GetProperty("modifiers").GetInt32(),
                            root.GetProperty("clickCount").GetInt32());
                    }
                    break;
                case "mouseWheel":
                    if (Surfaces.TryGetValue(id, out var mwInst))
                    {
                        mwInst.SendMouseWheel(
                            root.GetProperty("x").GetInt32(),
                            root.GetProperty("y").GetInt32(),
                            root.GetProperty("dx").GetInt32(),
                            root.GetProperty("dy").GetInt32(),
                            root.GetProperty("modifiers").GetInt32());
                    }
                    break;
                case "keyEvent":
                    if (Surfaces.TryGetValue(id, out var keyInst))
                    {
                        var kind = root.GetProperty("kind").GetString() ?? string.Empty;
                        var vk = root.GetProperty("vk").GetInt32();
                        keyInst.SendKey(
                            kind,
                            vk,
                            root.GetProperty("nk").GetInt32(),
                            root.GetProperty("modifiers").GetInt32(),
                            root.GetProperty("sys").GetBoolean());
                    }
                    break;
                case "imeComposition":
                    if (Surfaces.TryGetValue(id, out var compInst))
                    {
                        var text = root.GetProperty("text").GetString() ?? string.Empty;
                        compInst.ImeSetComposition(text);
                    }
                    break;
                case "imeCommit":
                    if (Surfaces.TryGetValue(id, out var commitInst))
                    {
                        var text = root.GetProperty("text").GetString() ?? string.Empty;
                        commitInst.ImeCommitText(text);
                    }
                    break;
                case "imeCancel":
                    if (Surfaces.TryGetValue(id, out var cancelInst))
                        cancelInst.ImeCancelComposition();
                    break;
                case "dispose":
                    if (Surfaces.TryRemove(id, out var dispInst))
                        dispInst.Dispose();
                    break;
            }
        }
        catch (JsonException ex)
        {
            Log($"cmd json error: {ex.Message}");
        }
        catch (Exception ex)
        {
            Log($"cmd error: {ex}");
        }
    }

    private static void EmitEvent(object payload)
    {
        try
        {
            OutboundChannel.Writer.TryWrite(JsonSerializer.Serialize(payload));
        }
        catch (Exception ex)
        {
            Log($"emit error: {ex.Message}");
        }
    }

    private static async Task<string?> RequestIconFromHostAsync(uint iconId, bool isHq, bool hiRes)
    {
        var reqId = Interlocked.Increment(ref nextIconReqId);
        var tcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        PendingIconRequests[reqId] = tcs;
        EmitEvent(new { op = "iconReq", id = "host", reqId, iconId, hq = isHq, hr = hiRes });

        try
        {
            return await tcs.Task.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            PendingIconRequests.TryRemove(reqId, out _);
            return null;
        }
    }

    private static void StartParentWatchdog(int parentPid, CancellationTokenSource cts)
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using var parent = Process.GetProcessById(parentPid);
                await parent.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (ArgumentException)
            {
                // Parent process already exited.
            }
            catch (OperationCanceledException)
            {
                return;
            }

            cts.Cancel();
        });
    }

    private static int FindFreeLoopbackPort(int preferredPort)
    {
        try
        {
            using var preferred = new TcpListener(IPAddress.Loopback, preferredPort);
            preferred.Start();
            preferred.Stop();
            return preferredPort;
        }
        catch (SocketException)
        {
            try
            {
                using var fallback = new TcpListener(IPAddress.Loopback, 0);
                fallback.Start();
                var port = ((IPEndPoint)fallback.LocalEndpoint).Port;
                fallback.Stop();
                return port;
            }
            catch (SocketException)
            {
                return 0;
            }
        }
    }
}
