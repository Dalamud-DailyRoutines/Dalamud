using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using CefSharp;
using CefSharp.OffScreen;
using Dalamud.Interface.WebView.Protocol;

namespace Dalamud.CEFHost;

internal static class CEFHostRunner
{
    private static readonly ConcurrentDictionary<string, CEFSurfaceInstance> Surfaces =
        new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<int, string>                                                     BrowserIdToSurfaceId    = new();
    private static readonly ConcurrentDictionary<long, TaskCompletionSource<WebViewIPC.ResourceResponseCommand?>> PendingResourceRequests = new();
    private static readonly Channel<string> OutboundChannel = Channel.CreateBounded<string>
    (
        new BoundedChannelOptions(512) { SingleReader = true }
    );

    private static readonly CancellationTokenSource OutboundFailed = new();

    private static long                              nextResourceReqId;
    private static DalamudLocalSchemeHandlerFactory? localSchemeHandler;

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static int Run
    (
        string  pipeName,
        string  cefDir,
        bool    sameDir,
        string? cachePath,
        int     parentPid,
        int     requestedDebugPort
    )
    {
        if (!File.Exists(Path.Combine(cefDir, "icudtl.dat")) || !File.Exists(Path.Combine(cefDir, "resources.pak")))
        {
            Log($"Missing required CEF resource files in {cefDir}");
            return 3;
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(OutboundFailed.Token);

        var subprocessPath = Path.Combine(AppContext.BaseDirectory, "CefSharp.BrowserSubprocess.exe");
        Program.RemoteDebuggingPort = requestedDebugPort > 0 ?
                                          FindFreeLoopbackPort(requestedDebugPort) :
                                          0;
        using var settings = new CefSettings
        {
            WindowlessRenderingEnabled = true,
            MultiThreadedMessageLoop   = true,
            LogSeverity                = LogSeverity.Warning,
            BrowserSubprocessPath      = subprocessPath
        };

        // CefSharp.OffScreen adds --mute-audio by default, which silences WebAudio and media elements in every window.
        settings.EnableAudio();

        // A software OnPaint avoids both Chromium GPU scheduling and the extra
        // cross-device copy fence when the foreground game saturates the GPU.
        var useSharedTextures = Environment.GetEnvironmentVariable("DALAMUD_CEF_GPU") == "1";
        if (!useSharedTextures)
            settings.CefCommandLineArgs["disable-gpu"] = "1";

        if (!sameDir)
        {
            settings.ResourcesDirPath = cefDir;
            settings.LocalesDirPath   = Path.Combine(cefDir, "locales");
        }

        if (Program.RemoteDebuggingPort > 0)
            settings.RemoteDebuggingPort = Program.RemoteDebuggingPort;

        if (!string.IsNullOrWhiteSpace(cachePath))
            settings.RootCachePath = cachePath;

        Log
        (
            $"cef.init subprocess={subprocessPath} exists={File.Exists(subprocessPath)} " +
            $"cefDir={cefDir} port={Program.RemoteDebuggingPort}"
        );

        if (!Cef.Initialize(settings, performDependencyCheck: sameDir, browserProcessHandler: null))
        {
            Log("cef.init failed");
            return 3;
        }

        // CEF owns its own message loop. Keep the initializing thread here until IPC drains.
        CEFDX11SharedBuffer? sharedBuffer = null;
        var watchdog = Task.CompletedTask;
        try
        {
            if (parentPid > 0)
                watchdog = WatchParentAsync(parentPid, cts);

            Log("cef.init ok");
            localSchemeHandler = new DalamudLocalSchemeHandlerFactory
            (
                parentPid,
                TryResolveSurfaceId,
                RequestResourceFromHostAsync
            );
            Cef.GetGlobalRequestContext()?.RegisterSchemeHandlerFactory
            (
                "https",
                "dalamud.local",
                localSchemeHandler
            );

            if (useSharedTextures)
                sharedBuffer = new CEFDX11SharedBuffer();
            RunPipeLoopAsync(pipeName, sharedBuffer, cts).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            // Parent exited during connection.
        }
        catch (Exception ex)
        {
            Log($"fatal: {ex}");
            return 4;
        }
        finally
        {
            try
            {
                cts.Cancel();
                watchdog.GetAwaiter().GetResult();
                foreach (var pending in PendingResourceRequests.Values)
                    pending.TrySetResult(null);

                PendingResourceRequests.Clear();
                foreach (var surface in Surfaces.Values)
                {
                    try
                    {
                        surface.Dispose();
                    }
                    catch (Exception ex)
                    {
                        Log($"surface cleanup failed: {ex}");
                    }
                }

                Surfaces.Clear();
                BrowserIdToSurfaceId.Clear();
                localSchemeHandler?.Dispose();
                localSchemeHandler = null;
            }
            finally
            {
                try
                {
                    sharedBuffer?.Dispose();
                }
                finally
                {
                    Cef.Shutdown();
                    Log("cef.shutdown complete");
                }
            }
        }

        return 0;
    }

    internal static void RegisterBrowserSurface(int browserId, string surfaceId) =>
        BrowserIdToSurfaceId[browserId] = surfaceId;

    internal static void UnregisterBrowserSurface(int browserId) =>
        BrowserIdToSurfaceId.TryRemove(browserId, out _);

    private static bool TryResolveSurfaceId(int browserId, out string surfaceId) =>
        BrowserIdToSurfaceId.TryGetValue(browserId, out surfaceId!);

    private static void Log(string message) => Program.Log(message);

    private static async Task RunPipeLoopAsync
    (
        string                  pipeName,
        CEFDX11SharedBuffer?    sharedBuffer,
        CancellationTokenSource cts
    )
    {
        await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(15000, cts.Token).ConfigureAwait(false);
        Log($"pipe.connected name={pipeName}");
        EmitEvent(new WebViewIPC.HelloEvent(WebViewIPC.PROTOCOL_VERSION));

        using var reader = new StreamReader
        (
            pipe,
            Encoding.UTF8,
            detectEncodingFromByteOrderMarks: false,
            leaveOpen: true
        );
        var writerCts = cts.Token;
        var writerTask = Task.Run
        (
            async () =>
            {
                await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true);
                writer.AutoFlush = true;

                try
                {
                    await foreach (var line in OutboundChannel.Reader.ReadAllAsync(writerCts).ConfigureAwait(false))
                        await writer.WriteLineAsync(line.AsMemory(), writerCts).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // ignored
                }
                catch (IOException)
                {
                    // ignored
                }
                catch (Exception ex)
                {
                    Log($"pipe.writer error: {ex.Message}");
                }
                finally
                {
                    // A lost writer also invalidates the command stream.
                    await cts.CancelAsync().ConfigureAwait(false);
                }
            },
            writerCts
        );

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
                await writerTask.WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // ignored
            }
        }
    }

    private static void DispatchCommand(string jsonLine, CEFDX11SharedBuffer? sharedBuffer)
    {
        try
        {
            var command = JsonSerializer.Deserialize(jsonLine, WebViewIPCJsonContext.Default.HostCommand);
            if (command is null)
                return;

            switch (command)
            {
                case WebViewIPC.CreateSurfaceCommand create:
                {
                    Log($"cmd create id={create.Id}");
                    var instance = new CEFSurfaceInstance
                    (
                        create.Id,
                        create.Width,
                        create.Height,
                        create.BackgroundColorRgba,
                        create.FrameRate,
                        create.InitScript,
                        sharedBuffer,
                        EmitEvent
                    );
                    if (Surfaces.TryRemove(create.Id, out var old))
                        old.Dispose();

                    Surfaces[create.Id] = instance;
                    break;
                }
                case WebViewIPC.RegisterVirtualHostCommand vhost:
                    Log($"cmd virtualHost id={vhost.Id}");
                    CEFSurfaceInstance.RegisterVirtualHost(vhost.Id, vhost.Host, vhost.Folder);
                    break;
                case WebViewIPC.NavigateCommand nav:
                    Log($"cmd navigate id={nav.Id}");
                    if (Surfaces.TryGetValue(nav.Id, out var navInst))
                        navInst.Navigate(nav.Url);
                    break;
                case WebViewIPC.NavigateHtmlCommand html:
                    Log($"cmd navigateHtml id={html.Id}");
                    if (Surfaces.TryGetValue(html.Id, out var htmlInst))
                        htmlInst.NavigateToString(html.Html);
                    break;
                case WebViewIPC.ResizeCommand resize:
                    if (Surfaces.TryGetValue(resize.Id, out var rszInst))
                        rszInst.Resize(resize.Width, resize.Height);
                    break;
                case WebViewIPC.SetActiveCommand active:
                    if (Surfaces.TryGetValue(active.Id, out var actInst))
                        actInst.SetActive(active.Active);
                    break;
                case WebViewIPC.SetAudioMutedCommand audio:
                    if (Surfaces.TryGetValue(audio.Id, out var audioInst))
                        audioInst.SetAudioMuted(audio.Muted);
                    break;
                case WebViewIPC.SetFrameRateCommand fps:
                    foreach (var surface in Surfaces.Values)
                        surface.SetFrameRate(fps.FrameRate);
                    break;
                case WebViewIPC.OpenDevToolsCommand openDt:
                    Log($"cmd openDevTools id={openDt.Id}");
                    if (Surfaces.TryGetValue(openDt.Id, out var dtInst))
                        dtInst.OpenDevTools();
                    break;
                case WebViewIPC.CloseDevToolsCommand closeDt:
                    Log($"cmd closeDevTools id={closeDt.Id}");
                    if (Surfaces.TryGetValue(closeDt.Id, out var dtCloseInst))
                        dtCloseInst.CloseDevTools();
                    break;
                case WebViewIPC.ReleaseStreamCommand release:
                    if (!string.IsNullOrEmpty(release.Key))
                        localSchemeHandler?.ReleaseStream(release.Key);
                    break;
                case WebViewIPC.ResourceResponseCommand res:
                    if (PendingResourceRequests.TryRemove(res.RequestId, out var tcs))
                        tcs.TrySetResult(res);
                    break;
                case WebViewIPC.PostMessageCommand post:
                    if (Surfaces.TryGetValue(post.Id, out var msgInst))
                        msgInst.PostMessageToJs(post.Json);
                    break;
                case WebViewIPC.MouseMoveCommand mm:
                    if (Surfaces.TryGetValue(mm.Id, out var mmInst))
                        mmInst.SendMouseMove(mm.X, mm.Y, mm.Buttons, mm.Modifiers);
                    break;
                case WebViewIPC.MouseButtonCommand mb:
                    if (Surfaces.TryGetValue(mb.Id, out var mbInst))
                        mbInst.SendMouseButton(mb.Button, mb.IsDown, mb.X, mb.Y, mb.Buttons, mb.Modifiers, mb.ClickCount);
                    break;
                case WebViewIPC.MouseWheelCommand mw:
                    if (Surfaces.TryGetValue(mw.Id, out var mwInst))
                        mwInst.SendMouseWheel(mw.X, mw.Y, mw.DeltaX, mw.DeltaY, mw.Modifiers);
                    break;
                case WebViewIPC.KeyEventCommand key:
                    if (Surfaces.TryGetValue(key.Id, out var keyInst))
                        keyInst.SendKey(key.Kind, key.VirtualKey, key.NativeKey, key.Modifiers, key.IsSystemKey);
                    break;
                case WebViewIPC.IMECompositionCommand comp:
                    if (Surfaces.TryGetValue(comp.Id, out var compInst))
                        compInst.IMESetComposition(comp.Text);
                    break;
                case WebViewIPC.IMECommitCommand commit:
                    if (Surfaces.TryGetValue(commit.Id, out var commitInst))
                        commitInst.IMECommitText(commit.Text);
                    break;
                case WebViewIPC.IMECancelCommand cancel:
                    if (Surfaces.TryGetValue(cancel.Id, out var cancelInst))
                        cancelInst.IMECancelComposition();
                    break;
                case WebViewIPC.DisposeSurfaceCommand dispose:
                    Log($"cmd dispose id={dispose.Id}");
                    if (Surfaces.TryRemove(dispose.Id, out var dispInst))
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

    private static void EmitEvent(WebViewIPC.HostEvent hostEvent)
    {
        try
        {
            // Never block a CEF callback or silently lose a ready/resource event.
            // Closing the session lets the client recreate pages with its usual backoff.
            var json = JsonSerializer.Serialize(hostEvent, WebViewIPCJsonContext.Default.HostEvent);
            if (!OutboundChannel.Writer.TryWrite(json))
                _ = OutboundFailed.CancelAsync();
        }
        catch (Exception ex)
        {
            Log($"emit error: {ex.Message}");
        }
    }

    private static async Task<WebViewIPC.ResourceResponseCommand?> RequestResourceFromHostAsync
    (
        string surfaceId,
        string path,
        string query,
        string method
    )
    {
        var reqId = Interlocked.Increment(ref nextResourceReqId);
        var tcs = new TaskCompletionSource<WebViewIPC.ResourceResponseCommand?>
        (
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        PendingResourceRequests[reqId] = tcs;
        EmitEvent(new WebViewIPC.ResourceRequestEvent(reqId, surfaceId, path, query, method));

        try
        {
            return await tcs.Task.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            PendingResourceRequests.TryRemove(reqId, out _);
            return null;
        }
    }

    private static async Task WatchParentAsync(int parentPid, CancellationTokenSource cts)
    {
        try
        {
            using var parent = Process.GetProcessById(parentPid);
            await parent.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            Log($"parent unavailable: {ex.Message}");
        }

        cts.Cancel();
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
