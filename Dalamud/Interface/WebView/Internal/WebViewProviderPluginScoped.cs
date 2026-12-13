using System;
using System.Collections.Concurrent;

using Dalamud.Interface;
using Dalamud.Interface.ImGuiBackend.Renderers;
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
    private readonly ConcurrentDictionary<string, int> registeredShaders = new(StringComparer.OrdinalIgnoreCase);
    private readonly LocalPlugin plugin;

    [ServiceManager.ServiceDependency]
    private readonly WebViewManager webViewManager = Service<WebViewManager>.Get();

    private bool disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebViewProviderPluginScoped"/> class.
    /// </summary>
    /// <param name="plugin">The owning plugin instance for UiBuilder visibility rules.</param>
    [ServiceManager.ServiceConstructor]
    public WebViewProviderPluginScoped(LocalPlugin plugin)
    {
        this.plugin = plugin;
    }

    /// <inheritdoc/>
    public WebViewBackendCapabilities GetCapabilities(WebViewRenderMode preferredMode = WebViewRenderMode.Auto) =>
        this.webViewManager.GetCapabilities(preferredMode);

    /// <inheritdoc/>
    public IWebWindow CreateWindow(WebWindowOptions options)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        var window = this.webViewManager.CreateWindow(options, this.OnResourceDisposed, this.GetUiBuilder);
        this.trackedResources.TryAdd(window, 0);
        return window;
    }

    /// <inheritdoc/>
    public IWebSurface CreateSurface(
        int width,
        int height,
        WebViewRenderMode preferredMode = WebViewRenderMode.Auto)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        var surface = this.webViewManager.CreateSurface(width, height, preferredMode, this.OnResourceDisposed);
        this.trackedResources.TryAdd(surface, 0);
        return surface;
    }

    /// <inheritdoc/>
    public void RegisterBackdropShader(string name, ReadOnlySpan<byte> pixelShaderBytecode)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        var id = BackdropShaderRegistry.Register(name, pixelShaderBytecode);
        var key = name.Trim().ToLowerInvariant();
        if (this.registeredShaders.TryGetValue(key, out var previousId))
            BackdropShaderRegistry.Unregister(key, previousId);

        this.registeredShaders[key] = id;
    }

    /// <inheritdoc/>
    public bool UnregisterBackdropShader(string name)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        if (string.IsNullOrWhiteSpace(name))
            return false;

        var key = name.Trim().ToLowerInvariant();
        if (!this.registeredShaders.TryRemove(key, out var id))
            return false;

        return BackdropShaderRegistry.Unregister(key, id);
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

        foreach (var pair in this.registeredShaders)
        {
            if (this.registeredShaders.TryRemove(pair.Key, out var id))
                BackdropShaderRegistry.Unregister(pair.Key, id);
        }
    }

    private void OnResourceDisposed(IDisposable resource) =>
        _ = this.trackedResources.TryRemove(resource, out _);

    private IUiBuilder? GetUiBuilder() => this.plugin.DalamudInterface?.UiBuilder;
}
