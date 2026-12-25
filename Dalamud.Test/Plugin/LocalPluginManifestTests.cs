using System;
using System.Runtime.CompilerServices;

using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;

using Newtonsoft.Json;

using Xunit;

namespace Dalamud.Test.Plugin;

public class LocalPluginManifestTests
{
    [Theory]
    [InlineData("""{ "InternalName": "Test", "Name": "Test" }""", "0.0.0.0")]
    [InlineData("""{ "InternalName": "Test", "Name": "Test", "AssemblyVersion": null }""", "0.0.0.0")]
    [InlineData("""{ "InternalName": "Test", "Name": "Test", "AssemblyVersion": "1.2.3.4" }""", "1.2.3.4")]
    public void EffectiveVersion_IsNeverNull(string json, string expected)
    {
        var plugin = CreatePlugin(Deserialize(json));

        Assert.Equal(Version.Parse(expected), plugin.EffectiveVersion);
    }

    [Theory]
    [InlineData("""{ "InternalName": "Test" }""", "")]
    [InlineData("""{ "InternalName": "Test", "InstalledFromUrl": null }""", "")]
    [InlineData("""{ "InternalName": "Test", "InstalledFromUrl": "https://example.com/repo.json" }""", "https://example.com/repo.json")]
    public void InstalledFromUrl_IsNeverNull(string json, string expected) =>
        Assert.Equal(expected, Deserialize(json).InstalledFromUrl);

    private static LocalPluginManifest Deserialize(string json) =>
        JsonConvert.DeserializeObject<LocalPluginManifest>(json)!;

    // The real constructor needs a DLL on disk and a service container.
    private static LocalPlugin CreatePlugin(LocalPluginManifest manifest)
    {
        var plugin = (LocalPlugin)RuntimeHelpers.GetUninitializedObject(typeof(LocalPlugin));
        GetManifest(plugin) = manifest;
        return plugin;
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "manifest")]
    private static extern ref LocalPluginManifest GetManifest(LocalPlugin plugin);
}
