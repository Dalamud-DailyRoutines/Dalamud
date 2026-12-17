using System;
using System.Collections.Concurrent;
using System.IO;
using System.Numerics;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Configuration.Internal;
using Dalamud.Interface.WebView;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Logging.Internal;
using Dalamud.Storage.Assets;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Manages Dalamud's built-in WebView UI host and routes under <c>https://dalamud.core/</c>.
/// </summary>
internal sealed class DalamudWebUiHost : IDisposable
{
    private const string VirtualHostName = "dalamud.core";

    private static readonly ModuleLog Log = ModuleLog.Create<DalamudWebUiHost>();

    private readonly WebViewManager                              webViewManager;
    private readonly DalamudAssetManager                         assetManager;
    private readonly ConcurrentDictionary<DalamudAsset, byte[]>  assetCache = new();
    private readonly string                                      webUiFolderPath;
    private readonly string?                                     devBaseUrl;

    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="DalamudWebUiHost"/> class.
    /// </summary>
    /// <param name="webViewManager">Process-wide WebView manager.</param>
    /// <param name="assetManager">Asset manager for official Dalamud logos and resources.</param>
    public DalamudWebUiHost(WebViewManager webViewManager, DalamudAssetManager assetManager)
    {
        this.webViewManager = webViewManager;
        this.assetManager   = assetManager;

        var loaderDir = Path.GetDirectoryName(typeof(DalamudWebUiHost).Assembly.Location) ?? AppContext.BaseDirectory;
        this.webUiFolderPath = Path.Combine(loaderDir, "webui");
        this.devBaseUrl      = NormalizeDevUrl(Environment.GetEnvironmentVariable("DALAMUD_WEBUI_DEV_URL"));
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        this.disposed = true;
        this.assetCache.Clear();
    }

    /// <summary>
    /// Gets a value indicating whether the CEF runtime and built-in <c>webui</c> assets are available.
    /// </summary>
    public bool IsAvailable =>
        !this.disposed &&
        this.webViewManager.GetCapabilities().IsCEFRuntimeInstalled &&
        (this.devBaseUrl is not null || File.Exists(Path.Combine(this.webUiFolderPath, "index.html")));

    /// <summary>
    /// Creates a frameless DX11-accelerated built-in WebView window navigating to the specified hash route.
    /// </summary>
    /// <param name="spec">Window geometry, chrome, and routing options.</param>
    /// <returns>The created window, or <see langword="null"/> if WebView runtime or assets are missing.</returns>
    public IWebWindow? CreateCoreWindow(CoreWindowOptions spec)
    {
        if (!this.IsAvailable)
        {
            Log.Warning(
                "[DalamudWebUiHost] Cannot open built-in route #{Route}; CEFInstalled={Cef}, WebUiDir={Dir}",
                spec.Route,
                this.webViewManager.GetCapabilities().IsCEFRuntimeInstalled,
                this.webUiFolderPath);
            return null;
        }

        var options = new WebWindowOptions
        (
            Title: spec.Title,
            InitialSize: spec.InitialSize,
            SizeConstraints: spec.SizeConstraints,
            VirtualHostName: this.devBaseUrl is null ? VirtualHostName : null,
            VirtualHostFolderPath: this.devBaseUrl is null ? this.webUiFolderPath : null
        )
        {
            ShowTitleBar          = false,
            ShowBorder            = false,
            AllowResize           = spec.AllowResize,
            TransparentBackground = true,
            AllowBackgroundBlur   = spec.AllowBackgroundBlur,
            DisableFadeInFadeOut  = spec.DisableFadeInFadeOut,
            HideOnUserUiHide      = spec.HideOnUserUiHide,
            RememberLayout        = spec.RememberLayout
        };

        var win = this.webViewManager.CreateWindow(options);
        win.RespectCloseHotkey = spec.RespectCloseHotkey;
        win.IsClickthrough     = spec.IsClickthrough;
        win.IsTopMost          = spec.IsTopMost;
        win.RegisterResourceHandler("assets", this.HandleAssetRequestAsync);

        var url = this.BuildRouteUrl(spec.Route);
        win.Navigate(url);
        return win;
    }

    internal static void PushCoreContext
    (
        IWebWindow?          win,
        Localization         localization,
        DalamudConfiguration configuration
    )
    {
        win?.Bridge.SetState(
            "core.context",
            new
            {
                language      = localization.CurrentLanguageCode,
                reduceMotions = configuration.ReduceMotions ?? false,
            });
    }

    private async ValueTask<WebResourceResponse?> HandleAssetRequestAsync(WebResourceRequest req, CancellationToken ct)
    {
        var rel = req.Path.TrimStart('/').ToLowerInvariant();
        DalamudAsset? asset = rel switch
        {
            "logo.png"       => DalamudAsset.Logo,
            "logo-small.png" => DalamudAsset.LogoSmall,
            _                => null,
        };
        if (this.disposed || asset is null)
            return null;

        if (!this.assetCache.TryGetValue(asset.Value, out var bytes))
        {
            try
            {
                await using var stream = await this.assetManager
                                             .CreateStreamAsync(asset.Value)
                                             .WaitAsync(ct)
                                             .ConfigureAwait(false);
                using var ms = new MemoryStream();
                await stream.CopyToAsync(ms, ct).ConfigureAwait(false);
                bytes = ms.ToArray();
                this.assetCache.TryAdd(asset.Value, bytes);
            }
            catch (Exception ex) when (ex is not OperationCanceledException and not ObjectDisposedException)
            {
                Log.Warning(ex, "[DalamudWebUiHost] Failed loading Dalamud asset {Asset}", asset.Value);
                return null;
            }
        }

        return new WebResourceResponse(bytes, "image/png", 200, "public, max-age=86400");
    }

    private string BuildRouteUrl(string route)
    {
        var cleanRoute = route.TrimStart('#', '/');
        if (this.devBaseUrl is not null)
            return $"{this.devBaseUrl}#{cleanRoute}";

        return $"https://{VirtualHostName}/index.html#{cleanRoute}";
    }

    private static string? NormalizeDevUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var trimmed = raw.Trim();
        var hashIdx = trimmed.IndexOf('#');
        if (hashIdx >= 0)
            trimmed = trimmed[..hashIdx];

        return WebUiBridgeJson.IsSafeHttpUrl(trimmed) ? trimmed : null;
    }
}

/// <summary>
/// Options describing how <see cref="DalamudWebUiHost.CreateCoreWindow"/> initializes a built-in WebView window.
/// </summary>
internal sealed record CoreWindowOptions(string Title, string Route, Vector2 InitialSize)
{
    public WindowSizeConstraints? SizeConstraints      { get; init; }
    public bool                   RememberLayout       { get; init; } = true;
    public bool                   RespectCloseHotkey   { get; init; } = true;
    public bool                   AllowResize          { get; init; } = true;
    public bool                   AllowBackgroundBlur  { get; init; } = true;
    public bool                   IsClickthrough       { get; init; }
    public bool                   IsTopMost            { get; init; }
    public bool                   DisableFadeInFadeOut { get; init; }
    public bool?                  HideOnUserUiHide     { get; init; }
}
