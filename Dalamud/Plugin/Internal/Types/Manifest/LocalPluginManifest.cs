using System.IO;
using System.Text.Json;
using Dalamud.Utility;
using Dalamud.Utility.JSON;
using Serilog;

namespace Dalamud.Plugin.Internal.Types.Manifest;

/// <summary>
/// Information about a plugin, packaged in a json file with the DLL. This variant includes additional information such as
/// if the plugin is disabled and if it was installed from a testing URL. This is designed for use with manifests on disk.
/// </summary>
internal record LocalPluginManifest : PluginManifest, ILocalPluginManifest
{
    /// <summary>
    /// Gets or sets a value indicating whether the plugin is disabled and should not be loaded.
    /// This value supersedes the ".disabled" file functionality and should not be included in the plugin master.
    /// </summary>
    [Obsolete("This is merely used for migrations now. Use the profile manager to check if a plugin shall be enabled.")]
    public bool Disabled { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the plugin should only be loaded when testing is enabled.
    /// This value supersedes the ".testing" file functionality and should not be included in the plugin master.
    /// </summary>
    public bool Testing { get; set; }

    /// <inheritdoc/>
    public bool ScheduledForDeletion { get; set; }

    /// <inheritdoc/>
    public string InstalledFromUrl
    {
        get;

        // An explicit null in the manifest file would otherwise bypass the default.
        set => field = value ?? string.Empty;
    } = string.Empty;

    /// <inheritdoc/>
    public Guid WorkingPluginId { get; set; } = Guid.Empty;

    /// <summary>
    /// Save a plugin manifest to file.
    /// </summary>
    /// <param name="manifestFile">Path to save at.</param>
    /// <param name="reason">The reason the manifest was saved.</param>
    public void Save(FileInfo manifestFile, string reason)
    {
        Log.Verbose("Saving manifest for {PluginName} because {Reason}", this.InternalName, reason);

        try
        {
            FilesystemUtil.WriteAllTextSafe(manifestFile.FullName, JsonSerializer.Serialize(this, InternalJSONOptions.StandardIndented));
        }
        catch
        {
            Log.Error("Could not write out manifest for {PluginName} because {Reason}", this.InternalName, reason);
            throw;
        }
    }

    /// <summary>
    /// Loads a plugin manifest from file.
    /// </summary>
    /// <param name="manifestFile">Path to the manifest.</param>
    /// <returns>A <see cref="PluginManifest"/> object.</returns>
    public static LocalPluginManifest? Load(FileInfo manifestFile) => JsonSerializer.Deserialize<LocalPluginManifest>
        (File.ReadAllText(manifestFile.FullName), InternalJSONOptions.StandardIndented);

    /// <summary>
    /// A standardized way to get the plugin DLL name that should accompany a manifest file.
    /// </summary>
    /// <param name="dir">Manifest directory.</param>
    /// <param name="manifest">The manifest.</param>
    /// <returns>The <see cref="LocalPlugin"/> file.</returns>
    public static FileInfo GetPluginFile(DirectoryInfo dir, PluginManifest manifest) => new(Path.Combine(dir.FullName, $"{manifest.InternalName}.dll"));

    /// <summary>
    /// A standardized way to get the manifest file that should accompany a plugin DLL.
    /// </summary>
    /// <param name="dllFile">The plugin DLL.</param>
    /// <returns>The <see cref="PluginManifest"/> file.</returns>
    public static FileInfo GetManifestFile(FileInfo dllFile) => new(Path.Combine(dllFile.DirectoryName!, Path.GetFileNameWithoutExtension(dllFile.Name) + ".json"));

    /// <summary>
    /// A standardized way to get the obsolete .disabled file that should accompany a plugin DLL. May not exist.
    /// </summary>
    /// <param name="dllFile">The plugin DLL.</param>
    /// <returns>The <see cref="PluginManifest"/> .disabled file.</returns>
    public static FileInfo GetDisabledFile(FileInfo dllFile) => new(Path.Combine(dllFile.DirectoryName!, ".disabled"));

    /// <summary>
    /// A standardized way to get the obsolete .testing file that should accompany a plugin DLL. May not exist.
    /// </summary>
    /// <param name="dllFile">The plugin DLL.</param>
    /// <returns>The <see cref="PluginManifest"/> .testing file.</returns>
    public static FileInfo GetTestingFile(FileInfo dllFile) => new(Path.Combine(dllFile.DirectoryName!, ".testing"));
}
