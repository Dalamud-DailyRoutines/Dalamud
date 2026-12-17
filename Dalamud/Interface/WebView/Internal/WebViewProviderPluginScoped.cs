using System.Collections.Concurrent;
using Dalamud.IoC;
using Dalamud.IoC.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Services;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Plugin-scoped facade over <see cref="WebViewManager"/> ensuring deterministic cleanup on unload.
/// </summary>
[PluginInterface]
[ServiceManager.ScopedService]
#pragma warning disable SA1015
[ResolveVia<IWebViewProvider>]
#pragma warning restore SA1015
internal sealed class WebViewProviderPluginScoped : IWebViewProvider, IInternalDisposableService
{
    private readonly ConcurrentDictionary<IDisposable, byte> trackedResources = new();
    private readonly LocalPlugin                             plugin;

    [ServiceManager.ServiceDependency]
    private readonly WebViewManager webViewManager = Service<WebViewManager>.Get();

    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewProviderPluginScoped"/> class.
    /// </summary>
    /// <param name="plugin">The owning plugin instance for UiBuilder visibility rules.</param>
    [ServiceManager.ServiceConstructor]
    public WebViewProviderPluginScoped(LocalPlugin plugin) => this.plugin = plugin;

    /// <inheritdoc/>
    public WebViewBackendCapabilities GetCapabilities() =>
        this.webViewManager.GetCapabilities();

    /// <inheritdoc/>
    public IWebWindow CreateWindow(WebWindowOptions options)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        var window = this.webViewManager.CreateWindow
        (
            options,
            this.OnResourceDisposed,
            this.GetUiBuilder,
            this.plugin.InternalName
        );
        this.trackedResources.TryAdd(window, 0);
        return window;
    }

    /// <inheritdoc/>
    public void CollectIdleSurfaces(bool includeGracePeriod = false)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        this.webViewManager.CollectIdleSurfaces(includeGracePeriod);
    }

    /// <inheritdoc/>
    public void DisposeService()
    {
        if (this.disposed)
            return;

        this.disposed = true;

        foreach (var resource in this.trackedResources.Keys)
        {
            if (this.trackedResources.TryRemove(resource, out _))
                this.webViewManager.ReleaseResource(resource);
        }
    }

    private void OnResourceDisposed(IDisposable resource) =>
        _ = this.trackedResources.TryRemove(resource, out _);

    private IUiBuilder? GetUiBuilder() => this.plugin.DalamudInterface?.UiBuilder;
}
