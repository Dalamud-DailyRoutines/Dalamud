using System.Text.Json.Serialization;

namespace Dalamud.Plugin.Internal.Types;

/// <summary>
/// Banned plugin version that is blocked from installation.
/// </summary>
internal struct BannedPlugin
{
    /// <summary>
    /// Gets plugin name.
    /// </summary>
    [JsonInclude]
    public string Name { get; private set; }

    /// <summary>
    /// Gets plugin assembly version.
    /// </summary>
    [JsonInclude]
    public Version? AssemblyVersion { get; private set; }

    /// <summary>
    /// Gets reason for the ban.
    /// </summary>
    [JsonInclude]
    public string Reason { get; private set; }
}
