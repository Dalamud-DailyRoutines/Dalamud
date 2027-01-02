using System.Collections.Generic;
using System.Text.Json.Serialization;
using Dalamud.Common.Game;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility.Internal;

namespace Dalamud.Plugin.Internal.Types;

/// <summary>
/// Information about a plugin, packaged in a json file with the DLL.
/// </summary>
internal record PluginManifest : IPluginManifest
{
    /// <inheritdoc/>
    public string? Author { get; init; }

    /// <inheritdoc/>
    public string Name { get; set; } = null!;

    /// <inheritdoc/>
    public string? Punchline { get; init; }

    /// <inheritdoc/>
    public string? Description { get; init; }

    /// <inheritdoc/>
    public string? Changelog { get; init; }

    /// <inheritdoc/>
    public List<string>? Tags { get; init; }

    /// <summary>
    /// Gets or sets a value indicating whether the plugin is hidden in the plugin installer.
    /// This value comes from the plugin master and is in addition to the list of hidden names kept by Dalamud.
    /// </summary>
    public bool IsHide { get; set; }

    /// <inheritdoc/>
    public string InternalName { get; set; } = null!;

    /// <inheritdoc/>
    public Version AssemblyVersion { get; set; } = null!;

    /// <inheritdoc/>
    public string? RepoUrl { get; init; }

    /// <summary>
    /// Gets the version of the game this plugin works with.
    /// </summary>
    public GameVersion? ApplicableVersion { get; init; } = GameVersion.Any;

    /// <inheritdoc/>
    public Version? MinimumDalamudVersion { get; init; }

    /// <inheritdoc/>
    public int DalamudApiLevel { get; init; } = PluginManager.DalamudApiLevel;

    /// <inheritdoc/>
    public long DownloadCount { get; init; }

    /// <inheritdoc/>
    public long LastUpdate { get; set; }

    /// <summary>
    /// Gets the download link used to install the plugin.
    /// </summary>
    public string DownloadLinkInstall { get; init; } = null!;

    /// <summary>
    /// Gets the download link used to update the plugin.
    /// </summary>
    public string DownloadLinkUpdate { get; init; } = null!;

    /// <summary>
    /// Gets the download link used to get testing versions of the plugin.
    /// </summary>
    public string DownloadLinkTesting { get; init; } = null!;

    /// <summary>
    /// Gets the required Dalamud load step for this plugin to load. Takes precedence over LoadPriority.
    /// Valid values are:
    /// 0. During Framework.Tick, when drawing facilities are available.
    /// 1. During Framework.Tick.
    /// 2. No requirement.
    /// </summary>
    public int LoadRequiredState { get; init; }

    /// <summary>
    /// Gets a value indicating whether Dalamud must load this plugin not at the same time with other plugins and the game.
    /// </summary>
    public bool LoadSync { get; init; }

    /// <summary>
    /// Gets the load priority for this plugin. Higher values means higher priority. 0 is default priority.
    /// </summary>
    public int LoadPriority { get; init; }

    /// <inheritdoc/>
    public bool CanUnloadAsync { get; set; }

    /// <inheritdoc/>
    public bool SupportsProfiles { get; init; } = true;

    /// <inheritdoc/>
    public List<string>? ImageUrls { get; init; }

    /// <inheritdoc/>
    public string? IconUrl { get; init; }

    /// <inheritdoc/>
    public string? FeedbackMessage { get; init; }

    /// <inheritdoc/>
    [JsonPropertyName("_Dip17Channel")]
    public string? Dip17Channel { get; set; }

    /// <summary>
    /// Gets or sets the assembly version of the plugin's testing variant.
    /// </summary>
    [Api16ToDo("Move to RemotePluginManifest")]
    public Version? TestingAssemblyVersion { get; set; }

    /// <summary>
    /// Gets or sets the API level of the plugin's testing variant.
    /// For the current API level, please see <see cref="PluginManager.DalamudApiLevel"/> for the currently used API level.
    /// </summary>
    [Api16ToDo("Move to RemotePluginManifest")]
    public int? TestingDalamudApiLevel { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the plugin is only available for testing.
    /// </summary>
    [Api16ToDo("Move to RemotePluginManifest")]
    public bool IsTestingExclusive { get; set; }

    /// <summary>
    /// Gets a value indicating whether this plugin is eligible for testing.
    /// </summary>
    [JsonIgnore]
    [Api16ToDo("Move to RemotePluginManifest")]
    public bool IsAvailableForTesting
        => this.TestingAssemblyVersion != null                &&
           this.TestingAssemblyVersion > this.AssemblyVersion &&
           this.TestingDalamudApiLevel == PluginManager.DalamudApiLevel;

    /// <summary>
    /// Creates a shallow copy of this <see cref="PluginManifest"/>.
    /// </summary>
    /// <returns>A new <see cref="PluginManifest"/> instance with the same values.</returns>
    public PluginManifest Copy() => this with
    {
    };
}
