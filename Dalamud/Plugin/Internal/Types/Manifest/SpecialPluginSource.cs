namespace Dalamud.Plugin.Internal.Types.Manifest;

/// <summary>
/// A fake enum representing "special" sources for plugins.
/// </summary>
public static class SpecialPluginSource
{
    /// <summary>
    /// Legacy indication that this plugin came from the official Dalamud repository.
    /// </summary>
    [Obsolete("主库与第三方库已统一，不再使用此标记。")]
    public const string MainRepo = "OFFICIAL";

    /// <summary>
    /// Indication that this plugin is loaded as a dev plugin. See also <see cref="DalamudPluginInterface.IsDev"/>.
    /// </summary>
    public const string DevPlugin = "DEVPLUGIN";
}
