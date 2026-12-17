using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using CefSharp;
using CefSharp.OffScreen;
using CefSharp.SchemeHandler;
using CefSharp.Structs;
using Dalamud.Interface.WebView.Protocol;

namespace Dalamud.CEFHost;

/// <summary>
/// Manages one off-screen CEF browser instance with hardware shared-texture OSR and JS bridge.
/// </summary>
internal sealed partial class CEFSurfaceInstance : IDisposable
{
    private const string WebView2CompatScript = """
                                                (() => {
                                                  if (!window.chrome || !window.chrome.webview) {
                                                    const listeners = new Set();
                                                    window.chrome = window.chrome || {};
                                                    window.chrome.webview = {
                                                      postMessage(msg) {
                                                        if (typeof CefSharp !== 'undefined' && CefSharp.PostMessage) {
                                                          CefSharp.PostMessage(typeof msg === 'string' ? msg : JSON.stringify(msg));
                                                        }
                                                      },
                                                      addEventListener(type, fn) {
                                                        if (type === 'message' && typeof fn === 'function') listeners.add(fn);
                                                      },
                                                      removeEventListener(type, fn) {
                                                        if (type === 'message') listeners.delete(fn);
                                                      },
                                                      _dispatch(raw) {
                                                        let data = raw;
                                                        try { data = JSON.parse(raw); } catch (_) {}
                                                        const ev = { data };
                                                        listeners.forEach(fn => {
                                                          try { fn(ev); } catch (_) {}
                                                        });
                                                      }
                                                    };
                                                  }
                                                  if (window.__dalamudImeHooked) return;
                                                  window.__dalamudImeHooked = true;
                                                  const nonText = new Set([
                                                    'button', 'submit', 'reset', 'checkbox', 'radio',
                                                    'range', 'color', 'file', 'image', 'hidden'
                                                  ]);
                                                  const isEditable = el => {
                                                    if (!el || el.disabled || el.readOnly) return false;
                                                    if (el.isContentEditable) return true;
                                                    const tag = el.tagName;
                                                    if (tag === 'TEXTAREA') return true;
                                                    if (tag !== 'INPUT') return false;
                                                    return !nonText.has((el.type || 'text').toLowerCase());
                                                  };
                                                  let lastE = null;
                                                  let lastX = -1;
                                                  let lastY = -1;
                                                  const sync = () => {
                                                    const el = document.activeElement;
                                                    const ed = isEditable(el);
                                                    let x = 0;
                                                    let y = 0;
                                                    if (ed) {
                                                      const r = el.getBoundingClientRect();
                                                      x = Math.round(r.left);
                                                      y = Math.round(r.bottom);
                                                    }
                                                    if (ed === lastE && (!ed || (x === lastX && y === lastY))) return;
                                                    lastE = ed;
                                                    lastX = x;
                                                    lastY = y;
                                                    const payload = { __dalamud_ime: true, editable: ed, x, y };
                                                    window.chrome.webview.postMessage(payload);
                                                  };
                                                  document.addEventListener('focusin', sync, true);
                                                  document.addEventListener('input', sync, true);
                                                  document.addEventListener('selectionchange', sync, true);
                                                  document.addEventListener('scroll', sync, true);
                                                  document.addEventListener('focusout', () => setTimeout(sync, 0), true);
                                                  window.addEventListener('blur', () => setTimeout(sync, 0));
                                                  if (document.readyState === 'loading') {
                                                    document.addEventListener('DOMContentLoaded', sync, { once: true });
                                                  } else {
                                                    sync();
                                                  }
                                                })();
                                                """;

    private static readonly HttpClient DevToolsHttpClient = new()
    {
        Timeout = TimeSpan.FromMilliseconds(800)
    };
    private static readonly Lock VirtualHostLock = new();
    private static readonly Dictionary<string, VirtualHostEntry> VirtualHosts =
        new(StringComparer.OrdinalIgnoreCase);

    // Delay before asking CEF to repaint again after consecutive frames were dropped by copy timeouts.
    private const int RepaintBackoffFirstMs = 50;
    private const int RepaintBackoffMaxMs   = 100;

    private readonly string                       surfaceId;
    private readonly string?                      initScript;
    private readonly CEFDX11SharedBuffer          sharedBuffer;
    private readonly Action<WebViewIPC.HostEvent> emitEvent;
    private readonly ChromiumWebBrowser           browser;
    private readonly HostRenderHandler            renderHandler;
    private          int                          browserId = -1;

    private string? pendingUrl;
    private string? pendingHtml;
    private int     targetFrameRate;
    private int     pendingWidth;
    private int     pendingHeight;
    private int     resizeQueued;
    private int     desiredActive = 1;
    private int     desiredAudioMuted;
    private bool    browserReady;
    private bool    loggedAccel;
    private bool    loggedSoft;
    private bool    disposed;
    private int     consecutiveCopyTimeouts;
    private int     repaintScheduled;

    /// <summary>
    /// Initializes a new off-screen shared-texture browser for a Dalamud WebView surface.
    /// </summary>
    public CEFSurfaceInstance
    (
        string                       surfaceId,
        int                          width,
        int                          height,
        uint                         backgroundColorRgba,
        int                          initialFrameRate,
        string?                      initScript,
        CEFDX11SharedBuffer          sharedBuffer,
        Action<WebViewIPC.HostEvent> emitEvent
    )
    {
        this.surfaceId       = surfaceId;
        this.initScript      = initScript;
        this.sharedBuffer    = sharedBuffer;
        this.emitEvent       = emitEvent;
        this.targetFrameRate = Math.Clamp(initialFrameRate, 15, 240);
        this.pendingWidth    = Math.Clamp(width,            64, 4096);
        this.pendingHeight   = Math.Clamp(height,           64, 4096);

        Program.Log
        (
            $"surface[{surfaceId}] ctor size={this.pendingWidth}x{this.pendingHeight} fps={this.targetFrameRate}"
        );
        this.browser = new ChromiumWebBrowser("about:blank", automaticallyCreateBrowser: false)
        {
            Size = new System.Drawing.Size(this.pendingWidth, this.pendingHeight)
        };

        this.renderHandler                     =  new HostRenderHandler(this);
        this.browser.RenderHandler             =  this.renderHandler;
        this.browser.BrowserInitialized        += this.OnBrowserInitialized;
        this.browser.FrameLoadStart            += this.OnFrameLoadStart;
        this.browser.JavascriptMessageReceived += this.OnJavascriptMessageReceived;

        var r    = (backgroundColorRgba >> 24) & 0xFF;
        var g    = (backgroundColorRgba >> 16) & 0xFF;
        var b    = (backgroundColorRgba >> 8)  & 0xFF;
        var a    = backgroundColorRgba         & 0xFF;
        var argb = (a << 24) | (r << 16) | (g << 8) | b;

        var windowInfo = new WindowInfo();
        windowInfo.SetAsWindowless(IntPtr.Zero);
        windowInfo.SharedTextureEnabled = true;

        var browserSettings = new BrowserSettings
        {
            WindowlessFrameRate = this.targetFrameRate,
            BackgroundColor     = argb
        };

        this.browser.CreateBrowser(windowInfo, browserSettings);
        Program.Log($"surface[{surfaceId}] CreateBrowser called");
    }

    /// <summary>Maps an HTTPS virtual host to a local static asset directory with refcounted ownership.</summary>
    public static void RegisterVirtualHost(string surfaceId, string hostName, string folderPath)
    {
        if (string.IsNullOrWhiteSpace(surfaceId) || string.IsNullOrWhiteSpace(hostName) || string.IsNullOrWhiteSpace(folderPath))
        {
            return;
        }

        var normalizedFolder = Path.GetFullPath(folderPath)
                                   .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        lock (VirtualHostLock)
        {
            if (VirtualHosts.TryGetValue(hostName, out var entry) && entry.Owners.Count > 0)
            {
                if (!string.Equals(entry.NormalizedFolder, normalizedFolder, StringComparison.OrdinalIgnoreCase))
                {
                    Program.Log
                    (
                        $"virtualHost conflict host={hostName} folder={entry.NormalizedFolder} " +
                        $"rejected={normalizedFolder} surface={surfaceId}"
                    );
                    return;
                }

                entry.Owners.Add(surfaceId);
                return;
            }

            entry = new VirtualHostEntry(normalizedFolder);
            entry.Owners.Add(surfaceId);
            VirtualHosts[hostName] = entry;

            var ctx = Cef.GetGlobalRequestContext();
            ctx?.RegisterSchemeHandlerFactory
            (
                "https",
                hostName,
                new FolderSchemeHandlerFactory
                (
                    rootFolder: normalizedFolder,
                    hostName: hostName,
                    defaultPage: "index.html"
                )
            );
        }
    }

    public void Navigate(string url)
    {
        if (this.disposed || string.IsNullOrWhiteSpace(url))
            return;

        this.pendingHtml = null;
        this.pendingUrl  = url;
        if (this.browserReady)
            this.browser.LoadUrl(url);
    }

    public void NavigateToString(string html)
    {
        if (this.disposed)
            return;

        this.pendingUrl  = null;
        this.pendingHtml = this.InjectCompatShim(html ?? string.Empty);
        if (this.browserReady)
            this.browser.LoadHtml(this.pendingHtml);
    }

    private string InjectCompatShim(string html)
    {
        var shimTag = string.IsNullOrEmpty(this.initScript) ?
                          $"<script>{WebView2CompatScript}</script>" :
                          $"<script>{WebView2CompatScript}</script><script>{this.initScript}</script>";
        var headIdx = html.IndexOf("<head", StringComparison.OrdinalIgnoreCase);

        if (headIdx >= 0)
        {
            var closeIdx = html.IndexOf('>', headIdx);
            if (closeIdx >= 0)
                return html.Insert(closeIdx + 1, shimTag);
        }

        return shimTag + html;
    }

    public void Resize(int width, int height)
    {
        if (this.disposed)
            return;

        var clampedW = Math.Clamp(width,  64, 4096);
        var clampedH = Math.Clamp(height, 64, 4096);
        Volatile.Write(ref this.pendingWidth,  clampedW);
        Volatile.Write(ref this.pendingHeight, clampedH);

        if (Interlocked.Exchange(ref this.resizeQueued, 1) != 0)
            return;

        var factory = Cef.UIThreadTaskFactory;
        if (factory is not null)
            _ = factory.StartNew(this.ApplyPendingResize);
        else
            this.ApplyPendingResize();
    }

    public void SetFrameRate(int fps)
    {
        if (this.disposed)
            return;

        var clamped = Math.Clamp(fps, 15, 240);
        Volatile.Write(ref this.targetFrameRate, clamped);
        var host = this.browser.GetBrowserHost();
        host?.WindowlessFrameRate = clamped;
    }

    private void ApplyPendingResize()
    {
        while (!this.disposed)
        {
            Volatile.Write(ref this.resizeQueued, 0);
            var w   = Volatile.Read(ref this.pendingWidth);
            var h   = Volatile.Read(ref this.pendingHeight);
            var cur = this.browser.Size;

            if (cur.Width != w || cur.Height != h)
            {
                this.browser.Size = new System.Drawing.Size(w, h);
                this.browser.GetBrowserHost()?.WasResized();
            }

            if (Volatile.Read(ref this.pendingWidth) == w && Volatile.Read(ref this.pendingHeight) == h)
                break;
        }
    }

    public void SetActive(bool active)
    {
        if (this.disposed)
            return;

        Volatile.Write
        (
            ref this.desiredActive,
            active ?
                1 :
                0
        );
        var host = this.browser.GetBrowserHost();
        if (host is null)
            return;

        host.WasHidden(!active);
        if (active)
            host.Invalidate(PaintElementType.View);
    }

    public void SetAudioMuted(bool muted)
    {
        if (this.disposed)
            return;

        Volatile.Write
        (
            ref this.desiredAudioMuted,
            muted ?
                1 :
                0
        );
        this.browser.GetBrowserHost()?.SetAudioMuted(muted);
    }

    public void PostMessageToJs(string json)
    {
        if (this.disposed || !this.browserReady || string.IsNullOrEmpty(json))
            return;

        var escaped = JsonSerializer.Serialize(json);
        var script =
            $"if(window.chrome&&window.chrome.webview&&window.chrome.webview._dispatch)" +
            $"{{window.chrome.webview._dispatch({escaped});}}";
        this.browser.ExecuteScriptAsync(script);
    }

    public void SendMouseMove(int x, int y, int buttonsMask, int modifiers)
    {
        if (this.disposed)
            return;

        var host = this.browser.GetBrowserHost();
        if (host is null)
            return;

        var flags = ToCefEventFlags(buttonsMask, modifiers);
        host.SendMouseMoveEvent(new MouseEvent(x, y, flags), mouseLeave: x < 0 && y < 0);
    }

    public void SendMouseButton(int button, bool isDown, int x, int y, int buttonsMask, int modifiers, int clickCount)
    {
        if (this.disposed)
            return;

        var host = this.browser.GetBrowserHost();
        if (host is null)
            return;

        var btnType = button switch
        {
            1 => MouseButtonType.Middle,
            2 => MouseButtonType.Right,
            _ => MouseButtonType.Left
        };
        var flags = ToCefEventFlags(buttonsMask, modifiers);
        host.SendMouseClickEvent(new MouseEvent(x, y, flags), btnType, !isDown, Math.Max(1, clickCount));
        if (isDown)
            host.SetFocus(true);
    }

    public void SendMouseWheel(int x, int y, int deltaX, int deltaY, int modifiers)
    {
        if (this.disposed)
            return;

        var host = this.browser.GetBrowserHost();
        if (host is null)
            return;

        var flags = ToCefEventFlags(0, modifiers);
        host.SendMouseWheelEvent(new MouseEvent(x, y, flags), deltaX, deltaY);
    }

    public void SendKey(string kind, int virtualKeyCode, int nativeKeyCode, int modifiers, bool isSystemKey)
    {
        if (this.disposed)
            return;

        var host = this.browser.GetBrowserHost();
        if (host is null)
            return;

        var type = kind switch
        {
            "char"  => KeyEventType.Char,
            "keyUp" => KeyEventType.KeyUp,
            _       => KeyEventType.RawKeyDown
        };

        // nativeKeyCode is the lParam of the key message. CEF wants the scan code here, and the auto-repeat state
        // as an event flag; without them KeyboardEvent.code, location and repeat never reach the page.
        var flags = ToCefEventFlags(0, modifiers);
        if (type == KeyEventType.RawKeyDown && WebViewKeyTranslation.IsAutoRepeat(nativeKeyCode))
            flags |= CefEventFlags.IsRepeat;

        host.SendKeyEvent
        (
            new KeyEvent
            {
                Type           = type,
                WindowsKeyCode = virtualKeyCode,
                NativeKeyCode  = WebViewKeyTranslation.ToNativeKeyCode(nativeKeyCode),
                Modifiers      = flags,
                IsSystemKey    = isSystemKey
            }
        );
    }

    public void IMESetComposition(string text)
    {
        if (this.disposed)
            return;

        var host = this.browser.GetBrowserHost();
        if (host is null)
            return;

        if (string.IsNullOrEmpty(text))
        {
            host.ImeCancelComposition();
            return;
        }

        var len = text.Length;
        var underlines = new[]
        {
            new CompositionUnderline(new CefSharp.Structs.Range(0, len), 0xFF000000u, 0x00000000u, false)
        };
        host.ImeSetComposition
        (
            text,
            underlines,
            new CefSharp.Structs.Range(-1,  -1),
            new CefSharp.Structs.Range(len, len)
        );
    }

    public void IMECommitText(string text)
    {
        if (this.disposed || string.IsNullOrEmpty(text))
            return;

        this.browser.GetBrowserHost()?.ImeCommitText(text, new CefSharp.Structs.Range(-1, -1), 0);
    }

    public void IMECancelComposition()
    {
        if (!this.disposed)
            this.browser.GetBrowserHost()?.ImeCancelComposition();
    }

    public void OpenDevTools()
    {
        if (this.disposed)
            return;

        var factory = Cef.UIThreadTaskFactory;
        if (factory is not null)
            _ = factory.StartNew(this.OpenDevToolsOnUiThread);
        else
            this.OpenDevToolsOnUiThread();
    }

    public void CloseDevTools()
    {
        if (this.disposed)
            return;

        var factory = Cef.UIThreadTaskFactory;

        if (factory is not null)
        {
            _ = factory.StartNew
            (() =>
                {
                    if (!this.disposed)
                    {
                        this.browser.CloseDevTools();
                        Program.Log($"surface[{this.surfaceId}] closeDevTools");
                    }
                }
            );
        }
        else
        {
            this.browser.CloseDevTools();
            Program.Log($"surface[{this.surfaceId}] closeDevTools");
        }
    }

    private void OpenDevToolsOnUiThread()
    {
        if (this.disposed)
            return;

        var host        = this.browser.GetBrowserHost();
        var hadDevTools = host?.HasDevTools ?? false;
        var wi          = new WindowInfo();
        wi.SetAsPopup(IntPtr.Zero, $"Dalamud DevTools - {this.surfaceId}");
        wi.RuntimeStyle = CefRuntimeStyle.Alloy;
        wi.X            = 120;
        wi.Y            = 120;
        wi.Width        = 1120;
        wi.Height       = 760;
        this.browser.ShowDevTools(wi);
        Program.Log
        (
            $"surface[{this.surfaceId}] openDevTools had={hadDevTools} port={Program.RemoteDebuggingPort}"
        );
        _ = Task.Run(this.FallbackLaunchRemoteDevToolsAsync);
    }

    private async Task FallbackLaunchRemoteDevToolsAsync()
    {
        await Task.Delay(450).ConfigureAwait(false);
        if (this.disposed || Program.RemoteDebuggingPort <= 0 || HasVisibleOwnedWindow())
            return;

        var baseUrl   = $"http://127.0.0.1:{Program.RemoteDebuggingPort}";
        var targetUrl = baseUrl;

        try
        {
            var       json = await DevToolsHttpClient.GetStringAsync($"{baseUrl}/json").ConfigureAwait(false);
            using var doc  = JsonDocument.Parse(json);

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var entry in doc.RootElement.EnumerateArray())
                {
                    if (entry.TryGetProperty
                            ("devtoolsFrontendUrl", out var urlProp) &&
                        urlProp.ValueKind == JsonValueKind.String    &&
                        urlProp.GetString() is { Length: > 0 } rel)
                    {
                        targetUrl = rel.StartsWith("http", StringComparison.OrdinalIgnoreCase) ?
                                        rel :
                                        baseUrl + rel;
                        break;
                    }
                }
            }
        }
        catch (HttpRequestException)
        {
            // Fall back to base inspector index when target discovery fails.
        }
        catch (TaskCanceledException)
        {
            // Fall back to base inspector index on timeout.
        }
        catch (JsonException)
        {
            // Fall back to base inspector index when JSON is incomplete.
        }

        try
        {
            Program.Log($"surface[{this.surfaceId}] openDevTools browser fallback url={targetUrl}");
            Process.Start(new ProcessStartInfo(targetUrl) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Program.Log($"surface[{this.surfaceId}] openDevTools browser fallback failed: {ex.Message}");
        }
    }

    private static unsafe bool HasVisibleOwnedWindow()
    {
        var state = new EnumWindowState((uint)Environment.ProcessId);
        _ = EnumWindows(&EnumWindowCallback, (nint)(&state));
        return state.Found;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static unsafe int EnumWindowCallback(IntPtr hwnd, IntPtr lParam)
    {
        var state = (EnumWindowState*)lParam;
        _ = GetWindowThreadProcessId(hwnd, out var winPid);

        if (winPid == state->TargetPid && IsWindowVisible(hwnd))
        {
            state->Found = true;
            return 0;
        }

        return 1;
    }

    private struct EnumWindowState
    (
        uint targetPid
    )
    {
        public readonly uint TargetPid = targetPid;
        public          bool Found;
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool EnumWindows(delegate* unmanaged[Stdcall]<IntPtr, IntPtr, int> lpEnumFunc, IntPtr lParam);

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(IntPtr hWnd);

    public void Dispose()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        if (this.browserId >= 0)
            CEFHostRunner.UnregisterBrowserSurface(this.browserId);
        this.browser.BrowserInitialized        -= this.OnBrowserInitialized;
        this.browser.FrameLoadStart            -= this.OnFrameLoadStart;
        this.browser.JavascriptMessageReceived -= this.OnJavascriptMessageReceived;
        this.browser.Dispose();
        this.sharedBuffer.ReleaseSurface(this.surfaceId);

        lock (VirtualHostLock)
        {
            List<string>? toRemove = null;

            foreach (var pair in VirtualHosts)
            {
                if (pair.Value.Owners.Remove(this.surfaceId) && pair.Value.Owners.Count == 0)
                {
                    toRemove ??= [];
                    toRemove.Add(pair.Key);
                }
            }

            if (toRemove is not null)
            {
                var ctx = Cef.GetGlobalRequestContext();

                foreach (var hostName in toRemove)
                {
                    VirtualHosts.Remove(hostName);
                    ctx?.RegisterSchemeHandlerFactory("https", hostName, null!);
                }
            }
        }
    }

    private sealed class VirtualHostEntry
    (
        string normalizedFolder
    )
    {
        public string NormalizedFolder { get; } = normalizedFolder;

        public HashSet<string> Owners { get; } = new(StringComparer.Ordinal);
    }

    private void OnBrowserInitialized(object? sender, EventArgs e)
    {
        if (this.disposed)
            return;

        this.browserReady = true;
        var coreBrowser = this.browser.GetBrowser();

        if (coreBrowser is not null)
        {
            this.browserId = coreBrowser.Identifier;
            CEFHostRunner.RegisterBrowserSurface(this.browserId, this.surfaceId);
        }

        var host = this.browser.GetBrowserHost();

        if (host is not null)
        {
            host.WindowlessFrameRate = Volatile.Read(ref this.targetFrameRate);
            if (Volatile.Read(ref this.desiredActive) == 0)
                host.WasHidden(true);
            if (Volatile.Read(ref this.desiredAudioMuted) != 0)
                host.SetAudioMuted(true);
        }

        this.ApplyPendingResize();
        Program.Log
        (
            $"surface[{this.surfaceId}] initialized url={this.pendingUrl ?? "(none)"} " +
            $"htmlLen={this.pendingHtml?.Length                          ?? 0}"
        );
        if (!string.IsNullOrWhiteSpace(this.pendingUrl))
            this.browser.LoadUrl(this.pendingUrl);
        else if (this.pendingHtml is not null)
            this.browser.LoadHtml(this.pendingHtml);

        this.emitEvent(new WebViewIPC.SurfaceReadyEvent(this.surfaceId));
    }

    private void OnFrameLoadStart(object? sender, FrameLoadStartEventArgs e)
    {
        if (this.disposed || e.Frame is null)
            return;

        e.Frame.ExecuteJavaScriptAsync(WebView2CompatScript);
        if (!string.IsNullOrEmpty(this.initScript))
            e.Frame.ExecuteJavaScriptAsync(this.initScript);
    }

    private void OnJavascriptMessageReceived(object? sender, JavascriptMessageReceivedEventArgs e)
    {
        if (this.disposed)
            return;

        var raw = e.Message as string ?? JsonSerializer.Serialize(e.Message);
        if (this.TryHandleInternalImeMessage(raw))
            return;

        this.emitEvent(new WebViewIPC.WebMessageEvent(this.surfaceId, raw));
    }

    private bool TryHandleInternalImeMessage(string raw)
    {
        if (string.IsNullOrEmpty(raw) || !raw.Contains("__dalamud_ime", StringComparison.Ordinal))
            return false;

        try
        {
            using var doc  = JsonDocument.Parse(raw);
            var       root = doc.RootElement;

            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("__dalamud_ime", out var marker) || marker.ValueKind != JsonValueKind.True)
            {
                return false;
            }

            var editable = root.TryGetProperty("editable", out var edProp) && edProp.GetBoolean();
            var x = root.TryGetProperty("x", out var xProp) ?
                        xProp.GetInt32() :
                        0;
            var y = root.TryGetProperty("y", out var yProp) ?
                        yProp.GetInt32() :
                        0;
            this.emitEvent(new WebViewIPC.IMEFocusEvent(this.surfaceId, editable, x, y));
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private void HandleAcceleratedPaint(IntPtr sharedHandle)
    {
        if (this.disposed || sharedHandle == IntPtr.Zero)
            return;

        try
        {
            var sz = this.browser.Size;
            var ok = this.sharedBuffer.CopyAcceleratedFrame
            (
                this.surfaceId,
                sharedHandle,
                sz.Width,
                sz.Height,
                out var slot,
                out var h0,
                out var h1,
                out var allocW,
                out var allocH,
                out var validW,
                out var validH,
                out _,
                out var copyMs,
                out var copyTimedOut
            );

            if (!this.loggedAccel)
            {
                this.loggedAccel = true;
                Program.Log
                (
                    $"surface[{this.surfaceId}] first OnAcceleratedPaint handle=0x{sharedHandle.ToInt64():X} " +
                    $"valid={validW}x{validH} alloc={allocW}x{allocH} ok={ok} "                                +
                    $"h0=0x{h0.ToInt64():X} h1=0x{h1.ToInt64():X}"
                );
            }

            if (!ok)
            {
                if (copyTimedOut)
                    this.RequestRepaintAfterDroppedFrame();
                return;
            }

            this.consecutiveCopyTimeouts = 0;

            this.emitEvent
            (
                new WebViewIPC.FramePresentedEvent
                (
                    this.surfaceId,
                    h0,
                    h1,
                    allocW,
                    allocH,
                    slot,
                    validW,
                    validH,
                    Math.Round(copyMs, 3),
                    true
                )
            );
        }
        catch (Exception ex)
        {
            Program.Log($"surface[{this.surfaceId}] HandleAcceleratedPaint error: {ex}");
        }
    }

    /// <summary>
    /// A frame whose copy did not finish in time is dropped. CEF only repaints when content changes, so without this a
    /// static page would stay blank or stale until its next change. The first drop repaints right away; while drops keep
    /// coming (GPU saturated) the repaint is delayed and at most one is pending, so static surfaces do not keep the
    /// paint thread busy waiting on copies.
    /// </summary>
    private void RequestRepaintAfterDroppedFrame()
    {
        // Paint callbacks arrive on the CEF UI thread, so the counter needs no synchronisation.
        var drops = ++this.consecutiveCopyTimeouts;
        if (Interlocked.Exchange(ref this.repaintScheduled, 1) != 0)
            return;

        var delayMs = drops switch
        {
            1 => 0,
            2 => RepaintBackoffFirstMs,
            _ => RepaintBackoffMaxMs
        };

        if (delayMs == 0)
        {
            Volatile.Write(ref this.repaintScheduled, 0);
            this.browser.GetBrowserHost()?.Invalidate(PaintElementType.View);
            return;
        }

        _ = Task.Delay(delayMs).ContinueWith
        (_ =>
            {
                Volatile.Write(ref this.repaintScheduled, 0);
                if (this.disposed)
                    return;

                var factory = Cef.UIThreadTaskFactory;
                if (factory is not null)
                {
                    _ = factory.StartNew
                    (() =>
                        {
                            if (!this.disposed)
                                this.browser.GetBrowserHost()?.Invalidate(PaintElementType.View);
                        }
                    );
                }
                else
                {
                    this.browser.GetBrowserHost()?.Invalidate(PaintElementType.View);
                }
            },
            TaskScheduler.Default
        );
    }

    private void HandleSoftwarePaint(IntPtr buffer, int width, int height)
    {
        if (this.disposed || buffer == IntPtr.Zero || width <= 0 || height <= 0)
            return;

        try
        {
            var ok = this.sharedBuffer.UploadSoftwareFrame
            (
                this.surfaceId,
                buffer,
                width,
                height,
                out var slot,
                out var h0,
                out var h1,
                out var allocW,
                out var allocH,
                out _,
                out var copyMs,
                out var copyTimedOut
            );

            if (!this.loggedSoft)
            {
                this.loggedSoft = true;
                Program.Log
                (
                    $"surface[{this.surfaceId}] first OnPaint size={width}x{height} alloc={allocW}x{allocH} " +
                    $"ok={ok} h0=0x{h0.ToInt64():X} h1=0x{h1.ToInt64():X}"
                );
            }

            if (!ok)
            {
                if (copyTimedOut)
                    this.RequestRepaintAfterDroppedFrame();
                return;
            }

            this.consecutiveCopyTimeouts = 0;

            this.emitEvent
            (
                new WebViewIPC.FramePresentedEvent
                (
                    this.surfaceId,
                    h0,
                    h1,
                    allocW,
                    allocH,
                    slot,
                    width,
                    height,
                    Math.Round(copyMs, 3),
                    false
                )
            );
        }
        catch (Exception ex)
        {
            Program.Log($"surface[{this.surfaceId}] HandleSoftwarePaint error: {ex}");
        }
    }

    private void HandleImeRangeChanged(Rect[] characterBounds)
    {
        if (this.disposed || characterBounds.Length == 0)
            return;

        var last = characterBounds[^1];
        this.emitEvent(new WebViewIPC.IMECaretRectEvent(this.surfaceId, last.X, last.Y + last.Height));
    }

    private static CefEventFlags ToCefEventFlags(int buttonsMask, int modifiers)
    {
        var flags = CefEventFlags.None;
        if ((buttonsMask & 1) != 0)
            flags |= CefEventFlags.LeftMouseButton;
        if ((buttonsMask & 2) != 0)
            flags |= CefEventFlags.RightMouseButton;
        if ((buttonsMask & 4) != 0)
            flags |= CefEventFlags.MiddleMouseButton;
        if ((modifiers & 1) != 0)
            flags |= CefEventFlags.AltDown;
        if ((modifiers & 2) != 0)
            flags |= CefEventFlags.ControlDown;
        if ((modifiers & 8) != 0)
            flags |= CefEventFlags.ShiftDown;
        return flags;
    }

    private sealed class HostRenderHandler : DefaultRenderHandler
    {
        private readonly CEFSurfaceInstance owner;

        public HostRenderHandler(CEFSurfaceInstance owner)
            : base(owner.browser) =>
            this.owner = owner;

        public override void OnAcceleratedPaint
        (
            PaintElementType     type,
            Rect                 dirtyRect,
            AcceleratedPaintInfo acceleratedPaintInfo
        )
        {
            if (type == PaintElementType.View)
                this.owner.HandleAcceleratedPaint(acceleratedPaintInfo.SharedTextureHandle);
        }

        public override void OnPaint
        (
            PaintElementType type,
            Rect             dirtyRect,
            IntPtr           buffer,
            int              width,
            int              height
        )
        {
            if (type == PaintElementType.View)
                this.owner.HandleSoftwarePaint(buffer, width, height);
        }

        public override void OnImeCompositionRangeChanged
        (
            CefSharp.Structs.Range selectedRange,
            Rect[]                 characterBounds
        ) =>
            this.owner.HandleImeRangeChanged(characterBounds);
    }
}
