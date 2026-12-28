using System.ComponentModel;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Configuration;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Plugin.Internal.Types;

/// <summary>
/// This class represents a dev plugin and all facets of its lifecycle.
/// The DLL on disk, dependencies, loaded assembly, etc.
/// </summary>
internal sealed class LocalDevPlugin : LocalPlugin
{
    private static readonly ModuleLog Log = ModuleLog.Create<LocalDevPlugin>();

    // Ref to Dalamud.Configuration.DevPluginSettings
    private readonly DevPluginLocationSettings locationSettings;
    private readonly DevPluginSettings devSettings;

    private FileSystemWatcher? fileWatcher;
    private CancellationTokenSource fileWatcherTokenSource = new();
    private int reloadCounter;

    /// <summary>
    /// Initializes a new instance of the <see cref="LocalDevPlugin"/> class.
    /// </summary>
    /// <param name="dllFile">Path to the DLL file.</param>
    /// <param name="manifest">The plugin manifest.</param>
    /// <param name="locationSettings">Location settings read when scanning.</param>
    public LocalDevPlugin(FileInfo dllFile, LocalPluginManifest manifest, DevPluginLocationSettings locationSettings)
        : base(dllFile, manifest!)
    {
        this.locationSettings = locationSettings;

        var configuration = Service<DalamudConfiguration>.Get();

        if (!configuration.DevPluginSettings.TryGetValue(dllFile.FullName, out this.devSettings))
        {
            configuration.DevPluginSettings[dllFile.FullName] = this.devSettings = new DevPluginSettings();
            configuration.QueueSave();
        }

        // Legacy dev plugins might not have this!
        if (this.devSettings.WorkingPluginId == Guid.Empty)
        {
            this.devSettings.WorkingPluginId = Guid.NewGuid();
            Log.Verbose("{InternalName} was assigned new devPlugin GUID {Guid}", this.InternalName, this.devSettings.WorkingPluginId);
            configuration.QueueSave();
        }

        this.manifest.WorkingPluginId = this.devSettings.WorkingPluginId;

        if (this.devSettings.AutomaticReloading)
            this.TryEnableReloading();
    }

    /// <summary>
    /// Gets the configured load location path for this dev plugin.
    /// </summary>
    public string ConfiguredLocationPath => this.locationSettings.Path;

    /// <summary>
    /// Gets or sets a value indicating whether this dev plugin should start on boot.
    /// </summary>
    public bool StartOnBoot
    {
        get => this.devSettings.StartOnBoot && this.manifest.DalamudApiLevel == PluginManager.DalamudApiLevel;
        set => this.devSettings.StartOnBoot = value;
    }

    /// <summary>
    /// Gets or sets a value indicating whether this dev plugin should reload on change.
    /// </summary>
    public bool AutomaticReload
    {
        get => this.fileWatcher != null;
        set
        {
            if (value && !this.TryEnableReloading())
                return;

            if (!value)
                this.DisableReloading();

            this.devSettings.AutomaticReloading = value;
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether users should be notified when this plugin
    /// is causing errors.
    /// </summary>
    public bool NotifyForErrors
    {
        get => this.devSettings.NotifyForErrors;
        set => this.devSettings.NotifyForErrors = value;
    }

    /// <summary>
    /// Gets an ID uniquely identifying this specific instance of a devPlugin.
    /// </summary>
    public Guid DevImposedWorkingPluginId => this.devSettings.WorkingPluginId;

    /// <inheritdoc/>
    public override Guid EffectiveWorkingPluginId => this.DevImposedWorkingPluginId;

    /// <summary>
    /// Gets an optional nickname for this dev plugin, shown in the plugin list header to help
    /// distinguish plugins that share the same internal name.
    /// </summary>
    public string? Nickname => this.locationSettings.Nickname;

    /// <inheritdoc/>
    public override ValueTask DisposeAsync()
    {
        this.DisableReloading();
        return base.DisposeAsync();
    }

    private bool TryEnableReloading()
    {
        if (this.fileWatcher != null)
            return true;

        try
        {
            this.fileWatcher = new FileSystemWatcher(this.DllFile.DirectoryName!, this.DllFile.Name);
            if (this.fileWatcherTokenSource.IsCancellationRequested)
                this.fileWatcherTokenSource = new CancellationTokenSource();

            this.fileWatcher.Changed += this.OnFileChanged;
            this.fileWatcher.NotifyFilter = NotifyFilters.LastWrite;
            this.fileWatcher.EnableRaisingEvents = true;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or Win32Exception)
        {
            this.DisableReloading();
            Log.Error(ex, "Failed to watch dev plugin {PluginPath}", this.DllFile.FullName);
            Service<NotificationManager>.GetNullable()?.AddNotification(
                $"无法监听“{this.Name}”的文件变更，请检查插件目录和访问权限。",
                "自动重载未开启",
                NotificationType.Error);
            return false;
        }
    }

    /// <summary>
    /// Disable automatic reloading for this plugin.
    /// </summary>
    public void DisableReloading()
    {
        if (this.fileWatcher != null)
        {
            this.fileWatcherTokenSource.Cancel();
            this.fileWatcher.Changed -= this.OnFileChanged;
            this.fileWatcher.Dispose();
            this.fileWatcher = null;
        }
    }

    /// <summary>
    /// Reload the manifest if it exists, to update possible changes.
    /// </summary>
    /// <exception cref="Exception">Thrown if the manifest could not be loaded.</exception>
    public void ReloadManifest()
    {
        var manifestPath = LocalPluginManifest.GetManifestFile(this.DllFile);
        if (manifestPath.Exists)
        {
            this.manifest = LocalPluginManifest.Load(manifestPath) ?? throw new Exception("Could not reload manifest.");
            this.manifest.WorkingPluginId = this.devSettings.WorkingPluginId;
        }
    }

    /// <inheritdoc/>
    protected override void OnPreReload()
    {
        this.ReloadManifest();
    }

    /// <inheritdoc/>
    protected override void OnLoaded()
    {
        try
        {
            foreach (var problem in PluginValidator.CheckForProblems(this))
            {
                const string template = "开发检查 [{InternalName}] {Description}";
                if (problem.Severity == PluginValidator.ValidationSeverity.Information)
                    Log.Information(template, this.InternalName, problem.GetLocalizedDescription());
                else
                    Log.Warning(template, this.InternalName, problem.GetLocalizedDescription());
            }
        }
        catch (Exception ex)
        {
            // 检查只用于提示，失败不应影响插件加载
            Log.Error(ex, "开发检查 [{InternalName}] 执行失败", this.InternalName);
        }
    }

    private void OnFileChanged(object sender, FileSystemEventArgs args)
    {
        var current = Interlocked.Increment(ref this.reloadCounter);

        Task.Delay(500).ContinueWith(
            async _ =>
            {
                if (this.fileWatcherTokenSource.IsCancellationRequested)
                {
                    Log.Debug($"Skipping reload of {this.Name}, file watcher was cancelled.");
                    return;
                }

                if (current != this.reloadCounter)
                {
                    Log.Debug($"Skipping reload of {this.Name}, file has changed again.");
                    return;
                }

                if (this.State != PluginState.Loaded && this.State != PluginState.LoadError && this.State != PluginState.UnloadError)
                {
                    Log.Debug($"Skipping reload of {this.Name}, state ({this.State}) is not {PluginState.Loaded}, {PluginState.LoadError} or {PluginState.UnloadError}.");
                    return;
                }

                var notificationManager = Service<NotificationManager>.Get();

                try
                {
                    if (this.State == PluginState.UnloadError)
                    {
                        Log.Warning($"{this.Manifest.Author}: TAKE CARE!!! You need to fix your unload error, and restart the game - your plugin might be in an inconsistent state.");
                        Log.Warning("Reloading anyway, as this is a dev plugin, but you might encounter unexpected results.");
                    }

                    await this.ReloadAsync();
                    notificationManager.AddNotification($"成功重载了开发版插件“{Name}”。", "插件重载", NotificationType.Success);
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "开发版插件重载失败。");
                    notificationManager.AddNotification($"开发版插件“{Name}”重载失败。", "插件重载", NotificationType.Error);
                }
            },
            this.fileWatcherTokenSource.Token);
    }
}
