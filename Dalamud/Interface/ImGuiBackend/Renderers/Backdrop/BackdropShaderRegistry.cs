using System;
using System.Collections.Concurrent;
using System.Threading;

namespace Dalamud.Interface.ImGuiBackend.Renderers;

/// <summary>
/// Process-wide registry mapping custom plugin backdrop shader names to DX11 bytecode.
/// Stores only primitive arrays and integers so plugin AssemblyLoadContexts can unload cleanly.
/// </summary>
internal static class BackdropShaderRegistry
{
    private sealed record RegisteredShader(int Id, string Name, byte[] Bytecode);

    private static readonly object Sync = new();
    private static readonly ConcurrentDictionary<string, RegisteredShader> ByName =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<int, RegisteredShader> ById = new();

    private static int nextId;
    private static long version;

    /// <summary>
    /// Monotonic version bumped whenever shaders are registered or removed.
    /// </summary>
    public static long Version => Volatile.Read(ref version);

    /// <summary>
    /// Registers or replaces a custom DX11 pixel shader bytecode entry for a named material.
    /// </summary>
    /// <param name="name">Material identifier matched against <c>data-dalamud-material</c>.</param>
    /// <param name="pixelShaderBytecode">Compiled DXBC shader bytecode (<c>ps_5_0</c>).</param>
    /// <returns>A monotonic integer shader handle owned by the caller.</returns>
    public static int Register(string name, ReadOnlySpan<byte> pixelShaderBytecode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (pixelShaderBytecode.IsEmpty)
            throw new ArgumentException("Shader bytecode cannot be empty.", nameof(pixelShaderBytecode));

        var key = NormalizeName(name);
        if (IsReservedBuiltinName(key))
        {
            throw new ArgumentException(
                $"Material name '{key}' is reserved for built-in Dalamud backdrop shaders.",
                nameof(name));
        }

        var copy = pixelShaderBytecode.ToArray();
        var id = Interlocked.Increment(ref nextId);
        var entry = new RegisteredShader(id, key, copy);

        lock (Sync)
        {
            if (ByName.TryGetValue(key, out var previous))
                ById.TryRemove(previous.Id, out _);

            ByName[key] = entry;
            ById[id] = entry;
            Interlocked.Increment(ref version);
        }

        return id;
    }

    /// <summary>
    /// Unregisters a shader handle previously returned by <see cref="Register"/>.
    /// </summary>
    /// <param name="name">Material name.</param>
    /// <param name="expectedId">Expected shader id to prevent removing another plugin's replacement.</param>
    /// <returns><c>true</c> if the matching registration was removed.</returns>
    public static bool Unregister(string name, int expectedId)
    {
        if (string.IsNullOrWhiteSpace(name) || expectedId <= 0)
            return false;

        var key = NormalizeName(name);
        lock (Sync)
        {
            if (!ByName.TryGetValue(key, out var existing) || existing.Id != expectedId)
                return false;

            ByName.TryRemove(key, out _);
            ById.TryRemove(expectedId, out _);
            Interlocked.Increment(ref version);
            return true;
        }
    }

    /// <summary>
    /// Resolves a custom material name to its active integer handle.
    /// </summary>
    public static bool TryGetId(string? name, out int id)
    {
        if (!string.IsNullOrWhiteSpace(name) && ByName.TryGetValue(NormalizeName(name), out var entry))
        {
            id = entry.Id;
            return true;
        }

        id = 0;
        return false;
    }

    /// <summary>
    /// Looks up compiled bytecode for a registered custom shader handle.
    /// </summary>
    public static bool TryGetBytecode(int id, out byte[]? bytecode)
    {
        if (id > 0 && ById.TryGetValue(id, out var entry))
        {
            bytecode = entry.Bytecode;
            return true;
        }

        bytecode = null;
        return false;
    }

    /// <summary>
    /// Returns whether a custom shader handle is still active in the registry.
    /// </summary>
    public static bool ContainsId(int id) => id > 0 && ById.ContainsKey(id);

    private static string NormalizeName(string name) => name.Trim().ToLowerInvariant();

    private static bool IsReservedBuiltinName(string normalizedName) =>
        normalizedName is "none" or "acrylic" or "glass" or "gaussian";
}
