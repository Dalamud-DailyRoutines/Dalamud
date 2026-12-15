namespace Dalamud.Plugin.Services;

/// <summary>
/// Provides plugin-scoped registration for custom DX11 backdrop pixel shaders (<c>ps_5_0</c>).
/// </summary>
public interface IBackdropEffectService : IDalamudService
{
    /// <summary>
    /// Registers a compiled DX11 pixel shader (<c>ps_5_0</c>) for use as a named backdrop material.
    /// Automatically unregistered when the plugin service scope is disposed.
    /// </summary>
    /// <param name="name">Custom material name.</param>
    /// <param name="pixelShaderBytecode">Compiled DXBC shader bytecode (<c>ps_5_0</c>).</param>
    void RegisterShader(string name, ReadOnlySpan<byte> pixelShaderBytecode);

    /// <summary>
    /// Unregisters a custom DX11 backdrop shader previously registered by this plugin.
    /// </summary>
    /// <param name="name">Custom material name to remove.</param>
    /// <returns><c>true</c> if a matching shader registered by this plugin was removed.</returns>
    bool UnregisterShader(string name);
}
