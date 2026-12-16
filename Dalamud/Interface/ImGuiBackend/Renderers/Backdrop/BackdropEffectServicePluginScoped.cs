using System.Collections.Concurrent;
using Dalamud.IoC;
using Dalamud.IoC.Internal;
using Dalamud.Plugin.Services;

namespace Dalamud.Interface.ImGuiBackend.Renderers.Backdrop;

[PluginInterface]
[ServiceManager.ScopedService]
#pragma warning disable SA1015
[ResolveVia<IBackdropEffectService>]
#pragma warning restore SA1015
internal sealed class BackdropEffectServicePluginScoped : IBackdropEffectService, IInternalDisposableService
{
    private readonly ConcurrentDictionary<string, int> registeredShaders = new(StringComparer.OrdinalIgnoreCase);

    private bool disposed;

    /// <inheritdoc/>
    public void RegisterShader(string name, ReadOnlySpan<byte> pixelShaderBytecode)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        var id  = BackdropShaderRegistry.Register(name, pixelShaderBytecode);
        var key = name.Trim().ToLowerInvariant();
        if (this.registeredShaders.TryGetValue(key, out var previousId))
            BackdropShaderRegistry.Unregister(key, previousId);

        this.registeredShaders[key] = id;
    }

    /// <inheritdoc/>
    public bool UnregisterShader(string name)
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        if (string.IsNullOrWhiteSpace(name))
            return false;

        var key = name.Trim().ToLowerInvariant();
        return this.registeredShaders.TryRemove(key, out var id) && BackdropShaderRegistry.Unregister(key, id);
    }

    /// <inheritdoc/>
    public void DisposeService()
    {
        if (this.disposed)
            return;

        this.disposed = true;

        foreach (var pair in this.registeredShaders)
        {
            if (this.registeredShaders.TryRemove(pair.Key, out var id))
                BackdropShaderRegistry.Unregister(pair.Key, id);
        }
    }
}
