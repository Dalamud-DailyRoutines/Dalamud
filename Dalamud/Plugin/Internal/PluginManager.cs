using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using CheapLoc;
using Dalamud.Configuration;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Game.Gui;
using Dalamud.Game.Text;
using Dalamud.Game.Text.SeStringHandling;
using Dalamud.Game.Text.SeStringHandling.Payloads;
using Dalamud.Interface;
using Dalamud.Interface.Internal;
using Dalamud.IoC;
using Dalamud.Logging.Internal;
using Dalamud.Networking.Http;
using Dalamud.Plugin.Internal.Exceptions;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Plugin.Ipc.Internal;
using Dalamud.Support;
using Dalamud.Utility;
using Dalamud.Utility.Timing;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// Result returned after scanning configured development plugin locations.
/// </summary>
/// <param name="AddedCount">Number of newly discovered dev plugins added to the installed list.</param>
/// <param name="HasConfiguredPaths">Whether at least one enabled, non-empty dev plugin path is configured.</param>
internal readonly record struct DevPluginScanResult
(
    int  AddedCount,
    bool HasConfiguredPaths
);

/// <summary>
/// Class responsible for loading and unloading plugins.
/// NOTE: ALL plugin exposed services are marked as dependencies for <see cref="PluginManager"/>
/// from <see cref="ResolvePossiblePluginDependencyServices"/>.
/// </summary>
[ServiceManager.BlockingEarlyLoadedService("Accommodation of plugins that blocks the game startup.")]
internal class PluginManager : IInternalDisposableService
{
    /// <summary>
    /// Default time to wait between plugin unload and plugin assembly unload.
    /// </summary>
    public const int PluginWaitBeforeFreeDefault = 1000; // upped from 500ms, seems more stable

    private const string BrokenMarkerFileName     = ".broken";
    private const string StagingDirectoryName     = ".staging";
    private const int    MaxConcurrentRepoReloads = 10;

    private static readonly TimeSpan RepoFreshDuration       = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan RepoFailedRetryInterval = TimeSpan.FromMinutes(1);

    private static readonly ModuleLog Log = ModuleLog.Create<PluginManager>();

    private readonly Lock                                         pluginListLock      = new();
    private readonly Lock                                         testingOptInLock    = new();
    private readonly Lock                                         repoSyncLock        = new();
    private readonly ConcurrentDictionary<PluginRepository, Task> activeRepoTasks     = new();
    private readonly SemaphoreSlim                                repoReloadSemaphore = new(MaxConcurrentRepoReloads, MaxConcurrentRepoReloads);
    private readonly SemaphoreSlim                                devPluginOpLock     = new(1, 1);
    private readonly DirectoryInfo                                pluginDirectory;
    private readonly BannedPlugin[]                               bannedPlugins = [];

    private readonly List<LocalPlugin>           installedPluginsList = [];
    private readonly List<RemotePluginManifest>  availablePluginsList = [];
    private readonly List<AvailablePluginUpdate> updatablePluginsList = [];

    private readonly Task<DalamudLinkPayload> openInstallerWindowPluginChangelogsLink;

    [ServiceManager.ServiceDependency]
    private readonly DalamudConfiguration configuration = Service<DalamudConfiguration>.Get();

    [ServiceManager.ServiceDependency]
    private readonly Dalamud dalamud = Service<Dalamud>.Get();

    [ServiceManager.ServiceDependency]
    private readonly ProfileManager profileManager = Service<ProfileManager>.Get();

    [ServiceManager.ServiceDependency]
    private readonly HappyHttpClient happyHttpClient = Service<HappyHttpClient>.Get();

    static PluginManager()
    {
        DalamudApiLevel = typeof(PluginManager).Assembly.GetName().Version!.Major;
    }

    [ServiceManager.ServiceConstructor]
    private PluginManager
    (
        ServiceManager.RegisterStartupBlockerDelegate registerStartupBlocker,
        ServiceManager.RegisterUnloadAfterDelegate    registerUnloadAfter
    )
    {
        this.pluginDirectory = new DirectoryInfo(this.dalamud.StartInfo.PluginDirectory!);

        if (!this.pluginDirectory.Exists)
            this.pluginDirectory.Create();

        this.SafeMode = EnvironmentConfiguration.DalamudNoPlugins || this.configuration.PluginSafeMode || this.dalamud.StartInfo.NoLoadPlugins;

        try
        {
            var appdata      = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var safeModeFile = Path.Combine(appdata, "XIVLauncherCN", ".dalamud_safemode");

            if (File.Exists(safeModeFile))
            {
                this.SafeMode = true;
                File.Delete(safeModeFile);
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Couldn't check safe mode file");
        }

        if (this.SafeMode)
        {
            this.configuration.PluginSafeMode = false;
            this.configuration.QueueSave();
        }

        this.PluginConfigs = new PluginConfigurations
            (Path.Combine(Path.GetDirectoryName(this.dalamud.StartInfo.ConfigurationPath) ?? string.Empty, "pluginConfigs"));

        this.Downloader = new PluginDownloader(this.happyHttpClient.SharedHttpClient);

        this.bannedPlugins = [];

        this.openInstallerWindowPluginChangelogsLink =
            Service<ChatGui>.GetAsync().ContinueWith
            (chatGuiTask => chatGuiTask.Result.AddChatLinkHandler
             ((_, _) =>
                 {
                     Service<DalamudInterface>.GetNullable()?.OpenPluginInstallerTo
                     (
                         PluginInstallerOpenKind.Changelogs
                     );
                 }
             )
            );

        this.configuration.PluginTestingOptIns ??= [];

        registerStartupBlocker
        (
            Task.Run(this.LoadAndStartLoadSyncPlugins),
            "Waiting for plugins that asked to be loaded before the game."
        );

        registerUnloadAfter
        (
            ResolvePossiblePluginDependencyServices(),
            "See the attached comment for the called function."
        );
    }

    /// <summary>
    /// An event that fires when the installed plugins have changed.
    /// </summary>
    public event Action? OnInstalledPluginsChanged;

    /// <summary>
    /// An event that fires when any installed plugin's runtime state changes.
    /// </summary>
    public event Action? OnPluginRuntimeStateChanged;

    /// <summary>
    /// An event that fires when the available plugins have changed.
    /// </summary>
    public event Action? OnAvailablePluginsChanged;

    /// <summary>
    /// Gets the current Dalamud API level, used to handle breaking changes. Only plugins with this level will be loaded.
    /// As of Dalamud 9.x, this always matches the major version number of Dalamud.
    /// </summary>
    public static int DalamudApiLevel { get; private set; }

    /// <summary>
    /// Gets the number of loaded plugins.
    /// </summary>
    public int LoadedPluginCount
    {
        get
        {
            var res = 0;

            using (this.pluginListLock.EnterScope())
            {
                foreach (var p in this.installedPluginsList)
                {
                    if (p.State == PluginState.Loaded)
                        res++;
                }
            }

            return res;
        }
    }

    /// <summary>
    /// Gets a copy of the list of all loaded plugins.
    /// </summary>
    public IEnumerable<LocalPlugin> InstalledPlugins
    {
        get
        {
            using (this.pluginListLock.EnterScope())
                return this.installedPluginsList.ToList();
        }
    }

    /// <summary>
    /// Gets a copy of the list of all available plugins.
    /// </summary>
    public IEnumerable<RemotePluginManifest> AvailablePlugins
    {
        get
        {
            using (this.pluginListLock.EnterScope())
                return this.availablePluginsList.ToList();
        }
    }

    /// <summary>
    /// Gets a copy of the list of all plugins with an available update.
    /// </summary>
    public IEnumerable<AvailablePluginUpdate> UpdatablePlugins
    {
        get
        {
            using (this.pluginListLock.EnterScope())
                return this.updatablePluginsList.ToList();
        }
    }

    /// <summary>
    /// Gets a list of all plugin repositories.
    /// </summary>
    public List<PluginRepository> Repos { get; private set; } = [];

    /// <summary>
    /// Gets a value indicating whether plugins are not still loading from boot.
    /// </summary>
    public bool PluginsReady { get; private set; }

    /// <summary>
    /// Gets a value indicating whether all enabled repos are not in progress.
    /// </summary>
    public bool ReposReady => this.activeRepoTasks.IsEmpty && !this.Repos.Any(r => r.IsEnabled && r.State == PluginRepositoryState.InProgress);

    /// <summary>
    /// Gets the operation tracker used for concurrency control, progress, cancellation, and retry.
    /// </summary>
    public PluginOperationTracker OperationTracker { get; } = new(6);

    /// <summary>
    /// Gets the shared plugin downloader.
    /// </summary>
    public PluginDownloader Downloader { get; }

    /// <summary>
    /// Gets a value indicating whether a repository refresh has produced a plugin list.
    /// </summary>
    public bool HasLoadedRepos { get; private set; }

    /// <summary>
    /// Gets or sets a value indicating whether the plugin manager started in safe mode.
    /// </summary>
    public bool SafeMode { get; set; }

    /// <summary>
    /// Gets the <see cref="PluginConfigurations"/> object used when initializing plugins.
    /// </summary>
    public PluginConfigurations PluginConfigs { get; }

    /// <summary>
    /// Gets or sets a value indicating whether banned plugins will be loaded.
    /// </summary>
    public bool LoadBannedPlugins { get; set; } = true;

    /// <summary>
    /// Gets a tracker for plugins that are loading at startup, used to display information to the user.
    /// </summary>
    public StartupLoadTracker? StartupLoadTracking { get; private set; }

    /// <summary>
    /// Gets a value indicating whether the given repo manifest should be visible to the user.
    /// </summary>
    /// <param name="manifest">Repo manifest.</param>
    /// <returns>If the manifest is visible.</returns>
    public static bool IsManifestVisible(RemotePluginManifest manifest)
    {
        // Hidden by manifest
        return !manifest.IsHide;
    }

    /// <summary>
    /// Get a disposable that will lock plugin lists while it is not disposed.
    /// You must NEVER use this in async code.
    /// </summary>
    /// <returns>The aforementioned disposable.</returns>
    public Lock.Scope GetSyncScope() => this.pluginListLock.EnterScope();

    /// <summary>
    /// Print to chat any plugin updates and whether they were successful.
    /// </summary>
    /// <param name="updateMetadata">The list of updated plugin metadata.</param>
    /// <param name="header">The header text to send to chat prior to any update info.</param>
    public void PrintUpdatedPlugins(List<PluginUpdateStatus>? updateMetadata, string header)
    {
        var reportable = updateMetadata?
                         .Where(m => m.Status is not (PluginUpdateStatus.StatusKind.Canceled or PluginUpdateStatus.StatusKind.AlreadyUpToDate))
                         .ToList();

        if (reportable is not { Count: > 0 })
            return;

        Service<ChatGui>.GetAsync().ContinueWith
        (chatGuiTask =>
            {
                if (!chatGuiTask.IsCompletedSuccessfully)
                    return;

                var chatGui = chatGuiTask.Result;

                chatGui.Print
                (
                    new XivChatEntry
                    {
                        Message = new SeString
                        (
                            new List<Payload>()
                            {
                                new TextPayload(header),
                                new TextPayload("  ["),
                                new UIForegroundPayload(500),
                                this.openInstallerWindowPluginChangelogsLink.Result,
                                new TextPayload("更新日志"),
                                RawPayload.LinkTerminator,
                                new UIForegroundPayload(0),
                                new TextPayload("]"),
                            }
                        ),
                        Type = this.configuration.GeneralChatType,
                    }
                );

                foreach (var metadata in reportable)
                {
                    if (metadata.Status == PluginUpdateStatus.StatusKind.Success)
                    {
                        chatGui.Print(Locs.DalamudPluginUpdateSuccessful(metadata.AffectedPlugin.Name, metadata.AffectedPlugin.Version));
                    }
                    else
                    {
                        chatGui.Print
                        (
                            new XivChatEntry
                            {
                                Message = Locs.DalamudPluginUpdateFailed
                                (
                                    metadata.AffectedPlugin.Name,
                                    metadata.AffectedPlugin.Version,
                                    PluginUpdateStatus.LocalizeUpdateStatusKind(metadata.Status)
                                ),
                                Type = XivChatType.Urgent,
                            }
                        );
                    }
                }
            }
        );
    }

    /// <summary>
    /// For a given manifest, determine if the user opted into testing this plugin.
    /// </summary>
    /// <param name="manifest">Manifest to check.</param>
    /// <returns>A value indicating whether testing should be used.</returns>
    public bool HasTestingOptIn(IPluginManifest manifest)
    {
        lock (this.testingOptInLock)
        {
            return this.configuration.PluginTestingOptIns!.Any(x => x.InternalName == manifest.InternalName);
        }
    }

    /// <summary>
    /// Enables or disables testing opt-in for the given plugin internal name under <see cref="testingOptInLock"/>.
    /// </summary>
    /// <param name="internalName">The plugin internal name.</param>
    /// <param name="optIn">Whether to opt in to testing updates.</param>
    public void SetTestingOptIn(string internalName, bool optIn)
    {
        lock (this.testingOptInLock)
        {
            this.configuration.PluginTestingOptIns ??= [];
            var existing = this.configuration.PluginTestingOptIns.FirstOrDefault(x => x.InternalName == internalName);

            if (optIn)
            {
                if (existing == null)
                    this.configuration.PluginTestingOptIns.Add(new PluginTestingOptIn(internalName));
            }
            else if (existing != null)
            {
                this.configuration.PluginTestingOptIns.Remove(existing);
            }
        }

        this.configuration.QueueSave();
    }

    /// <summary>
    /// For a given manifest, determine if the testing version can be used over the normal version.
    /// The higher of the two versions is calculated after checking other settings.
    /// </summary>
    /// <param name="manifest">Manifest to check.</param>
    /// <returns>A value indicating whether testing can be used.</returns>
    public bool CanUseTesting(RemotePluginManifest manifest)
    {
        if (!this.configuration.DoPluginTest)
            return false;

        if (!manifest.TestingDalamudApiLevel.HasValue)
            return false;

        return manifest.IsTestingExclusive || manifest.IsAvailableForTesting;
    }

    /// <summary>
    /// For a given manifest, determine if the testing version should be used over the normal version.
    /// The higher of the two versions is calculated after checking other settings.
    /// </summary>
    /// <param name="manifest">Manifest to check.</param>
    /// <returns>A value indicating whether testing should be used.</returns>
    public bool UseTesting(RemotePluginManifest manifest)
    {
        return this.CanUseTesting(manifest) && this.HasTestingOptIn(manifest);
    }

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        // An update finishing while we are unloading would load its plugin again.
        this.OperationTracker.CancelAll();
        this.UnloadAllPlugins().Wait();
    }

    /// <summary>
    /// Unloads all loaded plugins.
    /// </summary>
    /// <returns>Task that will resolve once all plugins are unloaded.</returns>
    public async Task UnloadAllPlugins()
    {
        LocalPlugin[] disposablePlugins;

        using (this.pluginListLock.EnterScope())
        {
            disposablePlugins = this.installedPluginsList
                                    .Where(plugin => plugin.State is PluginState.Loaded or PluginState.LoadError)
                                    .ToArray();
        }

        if (disposablePlugins.Length == 0)
            return;

        Log.Information("==== 正在卸载所有插件 ====");

        // Any unload/dispose operation called from this function log errors on their own.
        // Ignore all errors.

        var unloadGroups = disposablePlugins.ToLookup(plugin => plugin.CanUnloadAsync);

        // Unload plugins that requires to be unloaded synchronously,
        // just in case some plugin codes are still running via callbacks initiated externally.
        foreach (var plugin in unloadGroups[false])
            await plugin.UnloadAsync(PluginLoaderDisposalMode.None).SuppressException();

        // Unload plugins that can be unloaded from any thread.
        await Task.WhenAll(unloadGroups[true].Select(plugin => plugin.UnloadAsync(PluginLoaderDisposalMode.None)))
                  .SuppressException();

        // Just in case plugins still have tasks running that they didn't cancel when they should have,
        // give them some time to complete it.
        // This helps avoid plugins being reloaded from conflicting with itself of previous instance.
        await Task.Delay(this.configuration.PluginWaitBeforeFree ?? PluginWaitBeforeFreeDefault);

        // Now that we've waited enough, dispose the whole plugin.
        // Since plugins should have been unloaded above, this should complete quickly.
        await Task.WhenAll(disposablePlugins.Select(plugin => plugin.DisposeAsync().AsTask()))
                  .SuppressException();
    }

    /// <summary>
    /// Set the list of repositories to use and downloads their contents.
    /// Should be called when the Settings window has been updated or at instantiation.
    /// </summary>
    /// <param name="notify">Whether the available plugins changed event should be sent after.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public Task SetPluginReposFromConfigAsync(bool notify) => this.SyncReposFromConfigAsync(notify);

    /// <summary>
    /// Incrementally synchronizes <see cref="Repos"/> with <see cref="DalamudConfiguration.RepoList"/>,
    /// reusing existing repository instances and fetching only newly added or newly enabled repositories.
    /// </summary>
    /// <param name="notify">Whether the available plugins changed event should be raised when the list changes.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task SyncReposFromConfigAsync(bool notify = true)
    {
        bool                   isEmpty;
        bool                   listChangedOrReordered;
        List<PluginRepository> newReposToFetch;

        using (this.repoSyncLock.EnterScope())
        {
            var enabledUrls = this.configuration.RepoList
                                  .Where(repo => repo.IsEnabled && !repo.Url.IsNullOrWhitespace())
                                  .Select(repo => repo.Url.Trim())
                                  .Distinct(StringComparer.OrdinalIgnoreCase)
                                  .ToList();

            var currentRepos  = this.Repos;
            var existingByUrl = new Dictionary<string, PluginRepository>(StringComparer.OrdinalIgnoreCase);

            foreach (var repo in currentRepos)
            {
                existingByUrl.TryAdd(repo.PluginMasterUrl, repo);
            }

            var nextRepos = new List<PluginRepository>(enabledUrls.Count);
            newReposToFetch = [];

            foreach (var url in enabledUrls)
            {
                // URL paths may be case-sensitive, so a repository whose casing was corrected has to be fetched again.
                if (existingByUrl.TryGetValue(url, out var existing) &&
                    string.Equals(existing.PluginMasterUrl, url, StringComparison.Ordinal))
                {
                    nextRepos.Add(existing);
                }
                else
                {
                    var created = new PluginRepository(this.happyHttpClient, url, true);
                    nextRepos.Add(created);
                    newReposToFetch.Add(created);
                }
            }

            listChangedOrReordered = currentRepos.Count != nextRepos.Count;

            if (!listChangedOrReordered)
            {
                for (var i = 0; i < currentRepos.Count; i++)
                {
                    if (!ReferenceEquals(currentRepos[i], nextRepos[i]))
                    {
                        listChangedOrReordered = true;
                        break;
                    }
                }
            }

            this.Repos = nextRepos;
            isEmpty    = nextRepos.Count == 0;
        }

        if (isEmpty)
        {
            this.HasLoadedRepos = true;
            this.RefilterAvailablePlugins(notify);
            return;
        }

        if (!listChangedOrReordered)
            return;

        this.RefilterAvailablePlugins(notify);

        if (newReposToFetch.Count > 0)
        {
            var tasks = newReposToFetch.Select(this.GetOrStartRepoReloadAsync).ToArray();
            await Task.WhenAll(tasks);
        }
    }

    /// <summary>
    /// Reload all plugin repositories in parallel. Each repository triggers a catalog refresh as soon as it completes.
    /// </summary>
    /// <param name="force">
    /// Whether to refresh all repositories. If <see langword="false"/>, repositories that were refreshed successfully within
    /// the last ten minutes are skipped, and failed ones are retried at most once per minute.
    /// </param>
    /// <returns>Task that will resolve once all repos are reloaded.</returns>
    public async Task ReloadAllReposAsync(bool force = true)
    {
        var repos = this.Repos.ToArray();

        if (!force && this.HasLoadedRepos)
        {
            var now = DateTimeOffset.UtcNow;
            repos = repos.Where
                         (repo => repo.State                           == PluginRepositoryState.Success ?
                                      now - repo.LastSuccessfulRefresh >= RepoFreshDuration :
                                      repo.LastRefreshAttempt is not { } attempt || now - attempt >= RepoFailedRetryInterval
                         )
                         .ToArray();

            if (repos.Length == 0)
                return;
        }

        Log.Information("Reloading plugin repositories: all ({Count})", repos.Length);

        if (repos.Length == 0)
        {
            this.HasLoadedRepos = true;
            this.RefilterAvailablePlugins(true);
            return;
        }

        var tasks = repos.Select(this.GetOrStartRepoReloadAsync).ToArray();
        await Task.WhenAll(tasks);
    }

    /// <summary>
    /// Reloads the specified enabled plugin repositories with deduplication and concurrency limiting.
    /// </summary>
    /// <param name="repositories">The repositories to refresh.</param>
    /// <returns>A task that completes once all targeted repository refreshes finish.</returns>
    public async Task ReloadReposAsync(IEnumerable<PluginRepository> repositories)
    {
        var targets = repositories.Where(r => r.IsEnabled).Distinct().ToArray();
        if (targets.Length == 0)
            return;

        var tasks = targets.Select(this.GetOrStartRepoReloadAsync).ToArray();
        await Task.WhenAll(tasks);
    }

    /// <summary>
    /// Refreshes a single plugin repository and updates the available plugins when it finishes.
    /// </summary>
    /// <param name="repository">The repository to refresh.</param>
    /// <returns>A task that completes when the refresh finishes.</returns>
    public Task ReloadRepoAsync(PluginRepository repository)
    {
        Log.Information("Reloading plugin repositories: {Repository}", repository.PluginMasterUrl);
        return this.GetOrStartRepoReloadAsync(repository);
    }

    /// <summary>
    /// Wait for all currently active plugin repository refreshes to finish.
    /// </summary>
    /// <returns>Task that completes once all active repository refreshes finish, or a completed task if none are running.</returns>
    public Task WaitForReposAsync()
    {
        var pending = this.activeRepoTasks.Values.Where(t => !t.IsCompleted).ToArray();
        return pending.Length == 0 ?
                   Task.CompletedTask :
                   Task.WhenAll(pending);
    }

    /// <summary>
    /// Refilters the available plugin catalog from cached repositories without issuing any network requests.
    /// </summary>
    public void NotifyLocalCatalogChanged() => this.RefilterAvailablePlugins(true);

    /// <summary>
    /// Load all plugins, sorted by priority. Any plugins with no explicit definition file or a negative priority
    /// are loaded asynchronously.
    /// </summary>
    /// <remarks>
    /// This should only be called during Dalamud startup.
    /// </remarks>
    /// <returns>The task.</returns>
    public async Task LoadAllPlugins()
    {
        var pluginDefs    = new List<PluginDef>();
        var devPluginDefs = new List<PluginDef>();

        if (!this.pluginDirectory.Exists)
            this.pluginDirectory.Create();

        // Add installed plugins. These are expected to be in a specific format so we can look for exactly that.
        foreach (var pluginDir in this.pluginDirectory.GetDirectories())
        {
            if (string.Equals(pluginDir.Name, StagingDirectoryName, StringComparison.OrdinalIgnoreCase))
                continue;

            var versionsDefs = new List<PluginDef>();

            foreach (var versionDir in pluginDir.GetDirectories())
            {
                // Partially installed version that could not be cleaned up
                if (File.Exists(Path.Combine(versionDir.FullName, BrokenMarkerFileName)))
                    continue;

                try
                {
                    var dllFile = new FileInfo(Path.Combine(versionDir.FullName, $"{pluginDir.Name}.dll"));

                    if (!dllFile.Exists)
                    {
                        Log.Error("No DLL found for plugin at {Path}", versionDir.FullName);
                        continue;
                    }

                    var manifestFile = LocalPluginManifest.GetManifestFile(dllFile);

                    if (!manifestFile.Exists)
                    {
                        Log.Error("No manifest for plugin at {Path}", dllFile.FullName);
                        continue;
                    }

                    var manifest = LocalPluginManifest.Load(manifestFile);

                    if (manifest == null)
                    {
                        Log.Error("Manifest for plugin at {Path} was null", dllFile.FullName);
                        continue;
                    }

                    // NOTE(goat): We don't know this anymore after the manifest migration, but it shouldn't matter anymore, everyone should be migrated
                    // if (manifest.IsTestingExclusive && this.configuration.PluginTestingOptIns!.All(x => x.InternalName != manifest.InternalName))
                    //    this.configuration.PluginTestingOptIns.Add(new PluginTestingOptIn(manifest.InternalName));

                    versionsDefs.Add(new PluginDef(dllFile, manifest, null));
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Could not load manifest for installed at {Directory}", versionDir.FullName);
                }
            }

            this.configuration.QueueSave();

            if (versionsDefs.Count == 0)
            {
                Log.Verbose("No versions found for plugin: {Name}", pluginDir.Name);
                continue;
            }

            try
            {
                pluginDefs.Add(versionsDefs.MaxBy(x => x.Manifest!.AssemblyVersion));
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Couldn't choose best version for plugin: {Name}", pluginDir.Name);
            }
        }

        // Sort for load order - unloaded definitions have default priority of 0
        pluginDefs.Sort(PluginDef.Sorter);

        var isDevModeEnabled = this.configuration.DevMode == true;

        if (isDevModeEnabled)
        {
            foreach (var loadLocation in this.configuration.DevPluginLoadLocations)
            {
                if (!loadLocation.IsEnabled)
                    continue;

                var fileInfo = new FileInfo(loadLocation.Path);

                if (!fileInfo.Exists)
                {
                    Log.Verbose("Dev plugin path {Path} does not exist", loadLocation.Path);
                    continue;
                }

                try
                {
                    // Manifests are now required for devPlugins
                    var manifestFile = LocalPluginManifest.GetManifestFile(fileInfo);

                    if (!manifestFile.Exists)
                    {
                        Log.Error("DLL at {DllPath} has no manifest, this is no longer valid", fileInfo.FullName);
                        continue;
                    }

                    var manifest = LocalPluginManifest.Load(manifestFile);

                    if (manifest == null)
                    {
                        Log.Error("Could not deserialize manifest for DLL at {DllPath}", fileInfo.FullName);
                        continue;
                    }

                    if (manifest != null && manifest.InternalName.IsNullOrEmpty())
                    {
                        Log.Error("InternalName for dll at {Path} was null", manifestFile.FullName);
                        continue;
                    }

                    devPluginDefs.Add(new PluginDef(fileInfo, manifest, loadLocation));
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Could not load manifest for dev at {Directory}", fileInfo.FullName);
                }
            }

            devPluginDefs.Sort(PluginDef.Sorter);

            // Dev plugins should load first.
            pluginDefs.InsertRange(0, devPluginDefs);
        }

        async Task LoadPluginOnBoot(string logPrefix, PluginDef pluginDef, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();

            using (Timings.Start($"{pluginDef.DllFile.Name}: {logPrefix}Boot"))
            {
                try
                {
                    await this.LoadPluginAsync
                    (
                        pluginDef.DllFile,
                        pluginDef.Manifest,
                        PluginLoadReason.Boot,
                        pluginDef.DevPluginLocation,
                        isBoot: true
                    );
                }
                catch (InvalidPluginException)
                {
                    // Not a plugin
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "{0}: During boot plugin load, an unexpected error occurred", logPrefix);
                }
            }
        }

        async Task LoadPluginsSync(string logPrefix, IEnumerable<PluginDef> pluginDefsList, CancellationToken token)
        {
            Log.Information($"============= LoadPluginsSync({logPrefix}) START =============");

            foreach (var pluginDef in pluginDefsList)
                await LoadPluginOnBoot(logPrefix, pluginDef, token).ConfigureAwait(false);

            Log.Information($"============= LoadPluginsSync({logPrefix}) END =============");
        }

        async Task LoadPluginsAsync(string logPrefix, IEnumerable<PluginDef> pluginDefsList, CancellationToken token)
        {
            Log.Information($"============= LoadPluginsAsync({logPrefix}) START =============");

            await Task.WhenAll
            (
                pluginDefsList
                    .Select
                    (pluginDef =>
                         Task.Run
                         (
                             Timings.AttachTimingHandle(() => LoadPluginOnBoot(logPrefix, pluginDef, token)),
                             token
                         )
                    )
                    .ToArray()
            ).ConfigureAwait(false);

            Log.Information($"============= LoadPluginsAsync({logPrefix}) END =============");
        }

        // Initialize the startup load tracker for all LoadSync plugins
        {
            this.StartupLoadTracking = new();

            foreach (var pluginDef in pluginDefs.Where(x => x.Manifest.LoadSync))
            {
                this.StartupLoadTracking.Add(pluginDef.Manifest!.InternalName, pluginDef.Manifest.Name);
            }
        }

        var syncPlugins  = pluginDefs.Where(def => def.Manifest?.LoadSync == true).ToList();
        var asyncPlugins = pluginDefs.Where(def => def.Manifest?.LoadSync != true).ToList();
        var loadTasks    = new List<Task>();

        var tokenSource = new CancellationTokenSource(TimeSpan.FromMinutes(5));

        // Load plugins that can be loaded anytime
        await LoadPluginsSync
        (
            "AnytimeSync",
            syncPlugins.Where(def => def.Manifest?.LoadRequiredState == 2),
            tokenSource.Token
        );
        loadTasks.Add
        (
            LoadPluginsAsync
            (
                "AnytimeAsync",
                asyncPlugins.Where(def => def.Manifest?.LoadRequiredState == 2),
                tokenSource.Token
            )
        );

        // Pass the rest of plugin loading to another thread(task)
        _ = Task.Run
        (
            async () =>
            {
                Log.Verbose("Starting async boot load");

                // Load plugins that want to be loaded during Framework.Tick
                var framework = await Service<Framework>.GetAsync().ConfigureAwait(false);
                await framework.RunOnTick
                (
                    () => LoadPluginsSync
                    (
                        "FrameworkTickSync",
                        syncPlugins.Where(def => def.Manifest?.LoadRequiredState == 1),
                        tokenSource.Token
                    ),
                    cancellationToken: tokenSource.Token
                ).ConfigureAwait(false);
                Log.Verbose("Loaded FrameworkTickSync plugins (LoadRequiredState == 1)");

                loadTasks.Add
                (
                    LoadPluginsAsync
                    (
                        "FrameworkTickAsync",
                        asyncPlugins.Where(def => def.Manifest?.LoadRequiredState == 1),
                        tokenSource.Token
                    )
                );
                Log.Verbose("Kicked off FrameworkTickAsync plugins (LoadRequiredState == 1)");

                // Load plugins that want to be loaded during Framework.Tick, when drawing facilities are available
                _ = await Service<InterfaceManager.InterfaceManagerWithScene>.GetAsync().ConfigureAwait(false);
                Log.Verbose(" InterfaceManager is ready, starting to load DrawAvailableSync plugins");
                await framework.RunOnTick
                (
                    () => LoadPluginsSync
                    (
                        "DrawAvailableSync",
                        syncPlugins.Where(def => def.Manifest?.LoadRequiredState is 0 or null),
                        tokenSource.Token
                    ),
                    cancellationToken: tokenSource.Token
                );
                Log.Verbose("Loaded DrawAvailableSync plugins (LoadRequiredState == 0 or null)");

                loadTasks.Add
                (
                    LoadPluginsAsync
                    (
                        "DrawAvailableAsync",
                        asyncPlugins.Where(def => def.Manifest?.LoadRequiredState is 0 or null),
                        tokenSource.Token
                    )
                );
                Log.Verbose("Kicked off DrawAvailableAsync plugins (LoadRequiredState == 0 or null)");

                // Save signatures when all plugins are done loading, successful or not.
                try
                {
                    Log.Verbose("Now waiting for {NumTasks} async load tasks", loadTasks.Count);
                    await Task.WhenAll(loadTasks).ConfigureAwait(false);
                    Log.Information("Loaded plugins on boot");
                }
                catch (Exception e)
                {
                    Log.Error(e, "Failed to load at least one plugin");
                }

                var sigScanner = await Service<TargetSigScanner>.GetAsync().ConfigureAwait(false);
                this.PluginsReady = true;
                this.NotifyInstalledPluginsChanged();
                sigScanner.Save();

                try
                {
                    this.ParanoiaValidatePluginsAndProfiles();
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Plugin and profile validation failed!");
                }

                this.StartupLoadTracking = null;
            },
            tokenSource.Token
        ).ContinueWith
        (t =>
            {
                if (t.IsFaulted)
                {
                    Log.Error(t.Exception, "Failed to load FrameworkTickAsync/DrawAvailableAsync plugins");
                    return;
                }

                if (t.IsCanceled)
                {
                    Log.Error("Loading FrameworkTickAsync/DrawAvailableAsync plugins was canceled");
                    return;
                }

                Log.Verbose("Finished async boot load");
            }
        );
    }

    /// <summary>
    /// Scan the devPlugins folder for new DLL files that are not already loaded into the manager. They are not loaded,
    /// only shown as disabled in the installed plugins window. This is a modified version of LoadAllPlugins that works
    /// a little differently.
    /// </summary>
    /// <returns>A <see cref="Task{TResult}"/> returning the scan summary.</returns>
    public async Task<DevPluginScanResult> ScanDevPluginsAsync()
    {
        await this.devPluginOpLock.WaitAsync().ConfigureAwait(false);

        try
        {
            var listChanged        = false;
            var addedCount         = 0;
            var locations          = this.configuration.DevPluginLoadLocations.ToArray();
            var hasConfiguredPaths = locations.Any(x => x.IsEnabled && !x.Path.IsNullOrWhitespace());

            foreach (var loadLocation in locations)
            {
                if (!loadLocation.IsEnabled || loadLocation.Path.IsNullOrWhitespace())
                    continue;

                var fileInfo = new FileInfo(loadLocation.Path);

                if (!fileInfo.Exists)
                {
                    Log.Verbose("Dev plugin path {Path} does not exist", loadLocation.Path);
                    continue;
                }

                Log.Verbose("Scanned dev plugin at {Path}", loadLocation.Path);

                // This file is already known to us
                using (this.pluginListLock.EnterScope())
                {
                    if (this.installedPluginsList.Any(lp => lp.DllFile.FullName == fileInfo.FullName))
                        continue;
                }

                // Manifests are now required for devPlugins
                var manifestFile = LocalPluginManifest.GetManifestFile(fileInfo);

                if (!manifestFile.Exists)
                {
                    Log.Error("DLL at {DllPath} has no manifest, this is no longer valid", fileInfo.FullName);
                    continue;
                }

                var manifest = LocalPluginManifest.Load(manifestFile);

                if (manifest == null)
                {
                    Log.Error("Could not deserialize manifest for DLL at {DllPath}", fileInfo.FullName);
                    continue;
                }

                try
                {
                    // Add them to the list and let the user decide, nothing is auto-loaded.
                    await this.LoadPluginAsync(fileInfo, manifest, PluginLoadReason.Installer, devPluginLocation: loadLocation, doNotLoad: true);
                    listChanged = true;
                    addedCount++;
                }
                catch (InvalidPluginException)
                {
                    // Not a plugin
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "During devPlugin scan, an unexpected error occurred");
                }
            }

            if (listChanged)
                this.NotifyInstalledPluginsChanged();

            return new DevPluginScanResult(addedCount, hasConfiguredPaths);
        }
        finally
        {
            this.devPluginOpLock.Release();
        }
    }

    /// <summary>
    /// Applies the desired running state (load or unload) for an installed plugin under operation tracking.
    /// </summary>
    /// <param name="plugin">The installed plugin to enable or disable.</param>
    /// <param name="enable"><see langword="true"/> to load the plugin; <see langword="false"/> to unload it.</param>
    /// <param name="reason">The reason for loading the plugin when enabling.</param>
    /// <param name="handle">Optional pre-acquired operation handle.</param>
    /// <param name="batchId">Optional batch identifier used when creating a new handle.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>
    /// <see langword="true"/> if the operation ran to completion; <see langword="false"/> if the plugin was busy
    /// and could not acquire an operation slot.
    /// </returns>
    public async Task<bool> ApplyPluginRunningStateAsync
    (
        LocalPlugin                             plugin,
        bool                                    enable,
        PluginLoadReason                        reason,
        PluginOperationTracker.OperationHandle? handle            = null,
        Guid?                                   batchId           = null,
        CancellationToken                       cancellationToken = default
    )
    {
        var ownsHandle = handle == null;

        if (ownsHandle)
        {
            var lockKey = plugin.IsDev ?
                              PluginOperationKeys.GetLockKeyForDev(plugin.EffectiveWorkingPluginId) :
                              PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);
            var pluginKey = PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId);
            var kind = enable ?
                           PluginOperationKind.Enable :
                           PluginOperationKind.Disable;

            if (!this.OperationTracker.TryBegin(lockKey, pluginKey, plugin.Name, kind, batchId, null, out handle) || handle == null)
                return false;
        }

        using var ownedHandle = ownsHandle ?
                                    handle :
                                    null;
        using var linkedCts   = CancellationTokenSource.CreateLinkedTokenSource(handle!.Token, cancellationToken);
        var       linkedToken = linkedCts.Token;

        try
        {
            if (enable)
            {
                if (plugin is LocalDevPlugin devPlugin)
                {
                    try
                    {
                        devPlugin.ReloadManifest();
                    }
                    catch (Exception ex)
                    {
                        Log.Error(ex, "Reloading manifest for dev plugin {Name} failed", devPlugin.Name);
                    }
                }

                if (!handle.TryBeginCommit(PluginOperationStage.Loading))
                    throw new OperationCanceledException(linkedToken);

                await plugin.LoadAsync(reason, cancellationToken: linkedToken).ConfigureAwait(false);
            }
            else
            {
                if (!handle.TryBeginCommit(PluginOperationStage.Unloading))
                    throw new OperationCanceledException(linkedToken);

                await plugin.UnloadAsync().ConfigureAwait(false);
            }

            if (ownsHandle)
                handle.MarkCompleted();

            return true;
        }
        catch (OperationCanceledException)
        {
            if (ownsHandle)
                handle.MarkCanceled();

            throw;
        }
        catch (Exception ex)
        {
            if (ownsHandle)
            {
                var (cat, msg) = PluginOperationTracker.ClassifyException(ex);
                handle.MarkFailed(cat, msg);
            }

            throw;
        }
    }

    /// <summary>
    /// Resolves the latest available manifest by repository URL and internal name, then installs it.
    /// </summary>
    /// <param name="repoUrl">Repository master URL (matched case-insensitively).</param>
    /// <param name="internalName">Plugin internal name (matched case-sensitively).</param>
    /// <param name="useTesting">If the testing version should be used.</param>
    /// <param name="reason">The reason this plugin was loaded.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>The installed plugin, or <see langword="null"/> if unavailable.</returns>
    public async Task<LocalPlugin?> InstallPluginByKeyAsync
    (
        string            repoUrl,
        string            internalName,
        bool              useTesting,
        PluginLoadReason  reason,
        CancellationToken cancellationToken = default
    )
    {
        RemotePluginManifest? manifest;

        using (this.pluginListLock.EnterScope())
        {
            manifest = this.availablePluginsList.FirstOrDefault
            (m =>
                 string.Equals(m.SourceRepo.PluginMasterUrl, repoUrl,      StringComparison.OrdinalIgnoreCase) &&
                 string.Equals(m.InternalName,               internalName, StringComparison.Ordinal)
            );
        }

        if (manifest == null)
        {
            Log.Warning("刷新后已找不到插件 {InternalName}（仓库：{RepoUrl}），无法重试安装", internalName, repoUrl);
            throw new InvalidOperationException("刷新后已找不到此插件，请重新选择。");
        }

        return await this.InstallPluginAsync(manifest, useTesting, reason, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Resolves the latest available update for <paramref name="workingPluginId"/> and applies it.
    /// </summary>
    /// <param name="workingPluginId">The working plugin ID to look up in <see cref="UpdatablePlugins"/>.</param>
    /// <param name="notify">Whether to notify that installed plugins have changed afterwards.</param>
    /// <param name="dryRun">Whether to actually perform the update, or just indicate success.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>The update status, or <see langword="null"/> if no matching update is currently available.</returns>
    public async Task<PluginUpdateStatus?> UpdatePluginByIdAsync
    (
        Guid              workingPluginId,
        bool              notify,
        bool              dryRun,
        CancellationToken cancellationToken = default
    )
    {
        AvailablePluginUpdate? update;

        using (this.pluginListLock.EnterScope())
        {
            update = this.updatablePluginsList.FirstOrDefault
            (u =>
                 u.InstalledPlugin.EffectiveWorkingPluginId == workingPluginId
            );
        }

        if (update == null)
        {
            Log.Warning("刷新后已找不到插件 {WorkingPluginId} 的可用更新，跳过重试", workingPluginId);
            return null;
        }

        return await this.UpdateSinglePluginAsync(update, notify, dryRun, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Install a plugin from a repository and load it.
    /// </summary>
    /// <param name="repoManifest">The plugin definition.</param>
    /// <param name="useTesting">If the testing version should be used.</param>
    /// <param name="reason">The reason this plugin was loaded.</param>
    /// <param name="handle">Optional pre-acquired operation handle.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task<LocalPlugin> InstallPluginAsync
    (
        RemotePluginManifest                    repoManifest,
        bool                                    useTesting,
        PluginLoadReason                        reason,
        PluginOperationTracker.OperationHandle? handle            = null,
        CancellationToken                       cancellationToken = default
    )
    {
        var ownsHandle = handle == null;

        if (ownsHandle)
        {
            var repoUrl      = repoManifest.SourceRepo.PluginMasterUrl;
            var internalName = repoManifest.InternalName;
            var lockKey      = PluginOperationKeys.GetLockKeyForRegular(internalName);
            var pluginKey    = PluginOperationKeys.GetRemotePluginKey(repoUrl, internalName);

            if (!this.OperationTracker.TryBegin
                (
                    lockKey,
                    pluginKey,
                    repoManifest.Name,
                    PluginOperationKind.Install,
                    null,
                    ct => this.InstallPluginByKeyAsync(repoUrl, internalName, useTesting, reason, ct),
                    out handle
                ))
            {
                throw new InvalidPluginOperationException($"插件 {repoManifest.Name} 正在执行其他操作，请稍候");
            }
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(handle!.Token, cancellationToken);
        var       ct        = linkedCts.Token;

        string? partFilePath = null;
        string? stagedDir    = null;
        var     currentStage = PluginOperationStage.Queued;

        try
        {
            handle.UpdateStage(PluginOperationStage.Queued);

            if (this.HasInstalledRegularPlugin(repoManifest.InternalName))
                throw new PluginPreconditionFailedException($"插件“{repoManifest.Name}”已安装");

            using (await this.OperationTracker.AcquireDownloadSlotAsync(ct))
            {
                currentStage = PluginOperationStage.Downloading;
                handle.UpdateStage(currentStage);

                partFilePath = Path.Combine(this.StagingRootDirectory, $"{repoManifest.InternalName}_{Guid.NewGuid():N}.zip.part");
                var downloadUrl = useTesting ?
                                      repoManifest.DownloadLinkTesting :
                                      repoManifest.DownloadLinkInstall;
                await this.Downloader.DownloadToFileAsync
                (
                    downloadUrl,
                    partFilePath,
                    new Progress<DownloadProgress>(handle.ReportDownload),
                    ct
                );
            }

            currentStage = PluginOperationStage.Extracting;
            handle.UpdateStage(currentStage);

            FileInfo            tempManifestFile;
            LocalPluginManifest tempManifest;
            Version             targetVersion;
            (stagedDir, tempManifestFile, tempManifest, targetVersion) =
                await this.StageAndVerifyPluginAsync(repoManifest, useTesting, partFilePath, ct);

            ct.ThrowIfCancellationRequested();

            currentStage = PluginOperationStage.Installing;
            if (!handle.TryBeginCommit(currentStage))
                throw new OperationCanceledException(ct);

            if (this.HasInstalledRegularPlugin(repoManifest.InternalName))
                throw new PluginPreconditionFailedException($"插件“{repoManifest.Name}”已安装");

            if (reason == PluginLoadReason.Installer)
                this.CleanupOrphanedPluginStateEntries();

            if (useTesting)
                this.EnsureTestingOptIn(repoManifest.InternalName);

            var (finalDllFile, finalManifest) = this.CommitStagedPlugin
            (
                repoManifest,
                useTesting,
                stagedDir,
                tempManifestFile,
                tempManifest,
                targetVersion
            );
            stagedDir = null;
            handle.DisableRetry();

            currentStage = PluginOperationStage.Loading;
            handle.UpdateStage(currentStage);

            var installed = await this.LoadPluginAsync(finalDllFile, finalManifest, reason);
            if (installed.State == PluginState.LoadError)
                handle.MarkFailed(PluginErrorCategory.LoadFailed, "插件已安装，但加载失败，请查看日志");
            else
                handle.MarkCompleted();

            return installed;
        }
        catch (Exception ex)
        {
            var (category, message) = ClassifyOperationException(currentStage, ex);
            if (category == PluginErrorCategory.Canceled)
                handle.MarkCanceled();
            else
                handle.MarkFailed(category, message);

            throw;
        }
        finally
        {
            TryDeleteFile(partFilePath);
            TryDeleteDirectory(stagedDir);

            if (ownsHandle)
                handle.Dispose();
        }
    }

    /// <summary>
    /// Unload (if active), dispose, and remove a dev plugin from runtime and configuration without deleting its DLL on disk.
    /// </summary>
    /// <param name="devPlugin">The dev plugin to remove.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    public async Task RemoveDevPluginAsync(LocalDevPlugin devPlugin)
    {
        await this.devPluginOpLock.WaitAsync().ConfigureAwait(false);

        try
        {
            if (devPlugin.State is PluginState.Loading or PluginState.Unloading)
                throw new InvalidPluginOperationException($"无法移除正在加载或卸载的本地插件：{devPlugin.Name}");

            if (devPlugin.IsLoaded || devPlugin.State is PluginState.LoadError or PluginState.DependencyResolutionFailed)
                await devPlugin.UnloadAsync().ConfigureAwait(false);

            using (this.pluginListLock.EnterScope())
                this.installedPluginsList.Remove(devPlugin);

            await devPlugin.DisposeAsync().ConfigureAwait(false);

            var targetPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                NormalizeDevPluginPath(devPlugin.DllFile.FullName),
            };
            if (!string.IsNullOrWhiteSpace(devPlugin.ConfiguredLocationPath))
                targetPaths.Add(NormalizeDevPluginPath(devPlugin.ConfiguredLocationPath));

            var removedCount = this.configuration.DevPluginLoadLocations.RemoveAll
                (loc => !string.IsNullOrWhiteSpace(loc.Path) && targetPaths.Contains(NormalizeDevPluginPath(loc.Path)));
            if (removedCount > 0)
                this.configuration.QueueSave();

            this.NotifyInstalledPluginsChanged();
            this.NotifyAvailablePluginsChanged();
        }
        finally
        {
            this.devPluginOpLock.Release();
        }
    }

    private static string NormalizeDevPluginPath(string path)
    {
        try
        {
            return Path.GetFullPath(path.Trim());
        }
        catch
        {
            return path.Trim();
        }
    }

    /// <summary>
    /// Remove a plugin.
    /// </summary>
    /// <param name="plugin">Plugin to remove.</param>
    public void RemovePlugin(LocalPlugin plugin)
    {
        if (plugin.State != PluginState.Unloaded && plugin.HasEverStartedLoad)
            throw new InvalidPluginOperationException($"Unable to remove {plugin.Name}, not unloaded and had loaded before");

        using (this.pluginListLock.EnterScope())
            this.installedPluginsList.Remove(plugin);

        this.NotifyInstalledPluginsChanged();
        this.NotifyAvailablePluginsChanged();
    }

    /// <summary>
    /// Cleanup disabled and broken plugins. Does not target devPlugins.
    /// </summary>
    public void CleanupPlugins()
    {
        foreach (var pluginDir in this.pluginDirectory.GetDirectories())
        {
            try
            {
                if (string.Equals(pluginDir.Name, StagingDirectoryName, StringComparison.OrdinalIgnoreCase))
                {
                    CleanupStaleStagingEntries(pluginDir);
                    continue;
                }

                if (File.Exists(Path.Combine(pluginDir.FullName, BrokenMarkerFileName)))
                {
                    Log.Warning("Cleaning up broken plugin {Name}", pluginDir.Name);
                    pluginDir.Delete(true);
                    continue;
                }

                // Remove partially installed versions first, so that they don't cause an older working version to be cleaned up.
                foreach (var versionDir in pluginDir.GetDirectories())
                {
                    if (!File.Exists(Path.Combine(versionDir.FullName, BrokenMarkerFileName)))
                        continue;

                    Log.Warning("Cleaning up broken plugin version {Path}", versionDir.FullName);
                    TryDeleteBrokenVersion(versionDir.FullName);
                }

                var versionDirs = pluginDir.GetDirectories()
                                           .Where(dir => !File.Exists(Path.Combine(dir.FullName, BrokenMarkerFileName)))
                                           .ToArray();

                versionDirs = versionDirs
                              .OrderByDescending
                              (dir =>
                                  {
                                      var isVersion = Version.TryParse(dir.Name, out var version);

                                      if (!isVersion)
                                      {
                                          Log.Debug($"Not a version, cleaning up {dir.FullName}");
                                          dir.Delete(true);
                                      }

                                      return version;
                                  }
                              )
                              .ToArray();

                if (versionDirs.Length == 0)
                {
                    Log.Information($"No versions: cleaning up {pluginDir.FullName}");
                    pluginDir.Delete(true);
                }
                else
                {
                    for (var i = 0; i < versionDirs.Length; i++)
                    {
                        var versionDir = versionDirs[i];

                        try
                        {
                            if (i != 0)
                            {
                                Log.Information($"Old version: cleaning up {versionDir.FullName}");
                                versionDir.Delete(true);
                                continue;
                            }

                            var dllFile = new FileInfo(Path.Combine(versionDir.FullName, $"{pluginDir.Name}.dll"));

                            if (!dllFile.Exists)
                            {
                                Log.Information($"Missing dll: cleaning up {versionDir.FullName}");
                                versionDir.Delete(true);
                                continue;
                            }

                            var manifestFile = LocalPluginManifest.GetManifestFile(dllFile);

                            if (!manifestFile.Exists)
                            {
                                Log.Information($"Missing manifest: cleaning up {versionDir.FullName}");
                                versionDir.Delete(true);
                                continue;
                            }

                            if (manifestFile.Length == 0)
                            {
                                Log.Information($"Manifest empty: cleaning up {versionDir.FullName}");
                                versionDir.Delete(true);
                                continue;
                            }

                            var manifest = LocalPluginManifest.Load(manifestFile);

                            if (manifest.ScheduledForDeletion)
                            {
                                Log.Information($"Scheduled deletion: cleaning up {versionDir.FullName}");
                                versionDir.Delete(true);
                            }
                        }
                        catch (Exception ex)
                        {
                            Log.Error(ex, $"Could not clean up {versionDir.FullName}");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Log.Error(ex, $"Could not clean up {pluginDir.FullName}");
            }
        }
    }

    /// <summary>
    /// Update all non-dev plugins.
    /// </summary>
    /// <param name="toUpdate">List of plugins to update.</param>
    /// <param name="dryRun">Perform a dry run, don't install anything.</param>
    /// <param name="autoUpdate">If this action was performed as part of an auto-update.</param>
    /// <param name="progress">An <see cref="IProgress{T}"/> implementation to receive progress updates about the installation status.</param>
    /// <returns>Success or failure and a list of updated plugin metadata.</returns>
    public async Task<IEnumerable<PluginUpdateStatus>> UpdatePluginsAsync
    (
        ICollection<AvailablePluginUpdate> toUpdate,
        bool                               dryRun,
        bool                               autoUpdate = false,
        IProgress<PluginUpdateProgress>?   progress   = null
    )
    {
        Log.Information("Starting plugin update");

        var batchId          = Guid.NewGuid();
        var pendingEntries   = new List<(AvailablePluginUpdate Update, PluginOperationTracker.OperationHandle? Handle)>();
        var processedPlugins = 0;

        foreach (var plugin in toUpdate)
        {
            // Can't update that!
            if (plugin.InstalledPlugin.IsDev)
                continue;

            if (plugin.InstalledPlugin.Manifest.ScheduledForDeletion)
                continue;

            var lockKey = PluginOperationKeys.GetLockKeyForRegular(plugin.InstalledPlugin.InternalName);

            if (this.OperationTracker.IsPluginBusy(lockKey))
            {
                Log.Information("Skipping update for busy plugin {Name}", plugin.InstalledPlugin.Name);
                continue;
            }

            if (dryRun)
            {
                pendingEntries.Add((plugin, null));
                continue;
            }

            var workingPluginId = plugin.InstalledPlugin.EffectiveWorkingPluginId;
            var pluginKey       = PluginOperationKeys.GetInstalledPluginKey(workingPluginId);

            if (!this.OperationTracker.TryBegin
                (
                    lockKey,
                    pluginKey,
                    plugin.InstalledPlugin.Name,
                    PluginOperationKind.Update,
                    batchId,
                    ct => this.UpdatePluginByIdAsync(workingPluginId, true, false, ct),
                    out var handle
                ))
            {
                Log.Information("Skipping update for busy plugin {Name}", plugin.InstalledPlugin.Name);
                continue;
            }

            pendingEntries.Add((plugin, handle));
        }

        var totalPlugins = pendingEntries.Count;
        var updateTasks  = pendingEntries.Select(entry => UpdateSinglePluginWithProgressAsync(entry.Update, entry.Handle)).ToList();

        var updatedList = await Task.WhenAll(updateTasks);

        var succeededUpdates = dryRun ?
                                   [] :
                                   updatedList
                                       .Where(x => x.Status == PluginUpdateStatus.StatusKind.Success)
                                       .Select(x => x.AffectedPlugin)
                                       .ToList();

        if (!dryRun && updatedList.Length > 0)
            this.NotifyInstalledPluginsChanged();

        if (succeededUpdates.Count > 0)
        {
            this.NotifyPluginsForStateChange
            (
                autoUpdate ?
                    PluginListInvalidationKind.AutoUpdate :
                    PluginListInvalidationKind.Update,
                succeededUpdates
            );
        }

        Log.Information("Plugin update OK. {UpdateCount} plugins updated", succeededUpdates.Count);

        return updatedList;

        async Task<PluginUpdateStatus> UpdateSinglePluginWithProgressAsync
        (
            AvailablePluginUpdate                   plugin,
            PluginOperationTracker.OperationHandle? handle
        )
        {
            try
            {
                var result = await this.UpdateSinglePluginAsync(plugin, false, dryRun, handle);

                // Update the progress
                if (progress != null && totalPlugins > 0)
                {
                    var newProcessedAmount = Interlocked.Increment(ref processedPlugins);
                    progress.Report
                    (
                        new PluginUpdateProgress
                        (
                            newProcessedAmount,
                            totalPlugins,
                            plugin.InstalledPlugin.Manifest
                        )
                    );
                }

                return result;
            }
            finally
            {
                handle?.Dispose();
            }
        }
    }

    /// <summary>
    /// Update a single plugin, provided a valid <see cref="AvailablePluginUpdate"/>.
    /// Downloads and verifies the new package before unloading the running plugin.
    /// </summary>
    /// <param name="metadata">The available plugin update.</param>
    /// <param name="notify">Whether to notify that installed plugins have changed afterwards.</param>
    /// <param name="dryRun">Whether to actually perform the update, or just indicate success.</param>
    /// <param name="handle">Optional pre-acquired operation handle.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <param name="enableAfterUpdate">When <see langword="true"/>, loads the updated plugin and persists enabled state only if loading succeeds.</param>
    /// <returns>The status of the update.</returns>
    public async Task<PluginUpdateStatus> UpdateSinglePluginAsync
    (
        AvailablePluginUpdate                   metadata,
        bool                                    notify,
        bool                                    dryRun,
        PluginOperationTracker.OperationHandle? handle            = null,
        CancellationToken                       cancellationToken = default,
        bool                                    enableAfterUpdate = false
    )
    {
        var plugin = metadata.InstalledPlugin;

        var workingPluginId = plugin.EffectiveWorkingPluginId;
        if (workingPluginId == Guid.Empty)
            throw new Exception("Existing plugin had no WorkingPluginId");

        var version = metadata.UseTesting ?
                          metadata.UpdateManifest.TestingAssemblyVersion :
                          metadata.UpdateManifest.AssemblyVersion;
        var updateStatus = new PluginUpdateStatus
        {
            AffectedPlugin = new ActivePluginsChangedEventArgs.AffectedPlugin(plugin, version),
            Status         = PluginUpdateStatus.StatusKind.Success,
            HasChangelog   = !metadata.UpdateManifest.Changelog.IsNullOrWhitespace(),
        };

        var isUpToDate  = false;
        var isInstalled = false;

        // Check if this plugin is already up to date (=> AvailablePluginUpdate was stale)
        using (this.pluginListLock.EnterScope())
        {
            var matchedPlugin = this.installedPluginsList.FirstOrDefault(x => x.EffectiveWorkingPluginId == workingPluginId);

            if (matchedPlugin != null)
            {
                isInstalled = true;
                isUpToDate  = matchedPlugin.EffectiveVersion >= metadata.EffectiveVersion;

                // The plugin may have been updated since the update was detected, so make sure to replace the current instance.
                plugin = matchedPlugin;
            }
        }

        // Operation handles raise events, so they must not be touched while holding the plugin list lock.
        if (!isInstalled)
        {
            Log.Warning("Plugin {Name} is no longer installed, skipping update", plugin.Manifest.Name);
            updateStatus.Status = PluginUpdateStatus.StatusKind.FailedLoad;
            handle?.DisableRetry();
            handle?.MarkFailed(PluginErrorCategory.PreconditionFailed, "插件已被删除，无法更新");
            return updateStatus;
        }

        if (isUpToDate)
        {
            Log.Information("Plugin {Name} is already up to date", plugin.Manifest.Name);
            updateStatus.Status = PluginUpdateStatus.StatusKind.AlreadyUpToDate;
            handle?.MarkCompleted();
            return updateStatus;
        }

        if (dryRun)
        {
            handle?.MarkCompleted();
            if (notify && updateStatus.Status == PluginUpdateStatus.StatusKind.Success)
                this.NotifyInstalledPluginsChanged();

            return updateStatus;
        }

        var ownsHandle = handle == null;

        if (ownsHandle)
        {
            var lockKey   = PluginOperationKeys.GetLockKeyForRegular(plugin.InternalName);
            var pluginKey = PluginOperationKeys.GetInstalledPluginKey(workingPluginId);

            if (!this.OperationTracker.TryBegin
                (
                    lockKey,
                    pluginKey,
                    plugin.Name,
                    PluginOperationKind.Update,
                    null,
                    ct => this.UpdatePluginByIdAsync(workingPluginId, notify, dryRun, ct),
                    out handle
                ))
            {
                Log.Warning("Plugin {Name} is already busy with another operation, skipping update", plugin.Name);
                updateStatus.Status = PluginUpdateStatus.StatusKind.Pending;
                return updateStatus;
            }
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(handle!.Token, cancellationToken);
        var       ct        = linkedCts.Token;

        string? partFilePath = null;
        string? stagedDir    = null;
        var     currentStage = PluginOperationStage.Queued;

        try
        {
            // 1. Download and verify completely before unloading the running plugin.
            FileInfo            tempManifestFile;
            LocalPluginManifest tempManifest;
            Version             targetVersion;

            try
            {
                handle.UpdateStage(PluginOperationStage.Queued);

                using (await this.OperationTracker.AcquireDownloadSlotAsync(ct))
                {
                    currentStage = PluginOperationStage.Downloading;
                    handle.UpdateStage(currentStage);

                    partFilePath = Path.Combine(this.StagingRootDirectory, $"{plugin.InternalName}_{Guid.NewGuid():N}.zip.part");
                    var downloadUrl = metadata.UseTesting ?
                                          metadata.UpdateManifest.DownloadLinkTesting :
                                          metadata.UpdateManifest.DownloadLinkInstall;
                    await this.Downloader.DownloadToFileAsync
                    (
                        downloadUrl,
                        partFilePath,
                        new Progress<DownloadProgress>(handle.ReportDownload),
                        ct
                    );
                }

                currentStage = PluginOperationStage.Extracting;
                handle.UpdateStage(currentStage);

                (stagedDir, tempManifestFile, tempManifest, targetVersion) =
                    await this.StageAndVerifyPluginAsync(metadata.UpdateManifest, metadata.UseTesting, partFilePath, ct);

                ct.ThrowIfCancellationRequested();
            }
            catch (OperationCanceledException)
            {
                handle.MarkCanceled();
                updateStatus.Status = PluginUpdateStatus.StatusKind.Canceled;
                return updateStatus;
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Error during download/verification (update) for {Name}", plugin.Name);
                var (category, message) = ClassifyOperationException(currentStage, ex);
                handle.MarkFailed(category, message);
                updateStatus.Status = PluginUpdateStatus.StatusKind.FailedDownload;
                return updateStatus;
            }

            // 2. Non-cancellable critical section: unload old -> commit staged -> load new.
            if (plugin.IsDev)
            {
                handle.MarkFailed(PluginErrorCategory.PreconditionFailed, "无法更新开发版插件");
                updateStatus.Status = PluginUpdateStatus.StatusKind.FailedLoad;
                return updateStatus;
            }

            var wasLoaded   = plugin.IsLoaded;
            var isCommitted = false;
            var needsUnload = plugin.State is PluginState.Loaded or PluginState.LoadError or PluginState.DependencyResolutionFailed;
            var commitStage = needsUnload ?
                                  PluginOperationStage.Unloading :
                                  PluginOperationStage.Installing;
            currentStage = commitStage;

            if (!handle.TryBeginCommit(commitStage))
            {
                handle.MarkCanceled();
                updateStatus.Status = PluginUpdateStatus.StatusKind.Canceled;
                return updateStatus;
            }

            if (needsUnload)
            {
                try
                {
                    await plugin.UnloadAsync();
                }
                catch (OperationCanceledException)
                {
                    handle.MarkCanceled();
                    updateStatus.Status = PluginUpdateStatus.StatusKind.Canceled;
                    return updateStatus;
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "Error during unload (update) for {Name}", plugin.Name);
                    var (category, message) = ClassifyOperationException(currentStage, ex);
                    handle.MarkFailed(category, message);
                    updateStatus.Status = PluginUpdateStatus.StatusKind.FailedUnload;
                    return updateStatus;
                }
            }

            try
            {
                if (metadata.UseTesting)
                    this.EnsureTestingOptIn(metadata.UpdateManifest.InternalName);

                if (needsUnload)
                {
                    currentStage = PluginOperationStage.Installing;
                    handle.UpdateStage(currentStage);
                }

                var (finalDllFile, finalManifest) = this.CommitStagedPlugin
                (
                    metadata.UpdateManifest,
                    metadata.UseTesting,
                    stagedDir,
                    tempManifestFile,
                    tempManifest,
                    targetVersion,
                    plugin
                );
                stagedDir   = null;
                isCommitted = true;
                handle.DisableRetry();

                currentStage = PluginOperationStage.Loading;
                handle.UpdateStage(currentStage);

                var loadedPlugin = await this.LoadPluginAsync
                                   (
                                       finalDllFile,
                                       finalManifest,
                                       PluginLoadReason.Update,
                                       pluginToReplace: plugin,
                                       forceLoad: enableAfterUpdate
                                   );

                if (enableAfterUpdate)
                {
                    if (loadedPlugin.IsLoaded)
                    {
                        await this.profileManager.SetPluginEnabledStateAsync
                        (
                            loadedPlugin.EffectiveWorkingPluginId,
                            loadedPlugin.Manifest.InternalName,
                            true,
                            apply: false
                        ).ConfigureAwait(false);
                        updateStatus.EnabledAfterUpdate = true;
                    }
                    else
                    {
                        updateStatus.EnableAfterUpdateFailed = true;
                    }
                }

                handle.MarkCompleted();
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Error during install/load (update) for {Name}", plugin.Name);
                var (category, message) = ClassifyOperationException(currentStage, ex);

                // The old version is still installed and untouched, so don't leave the user without the plugin.
                if (wasLoaded && !isCommitted && await TryRestorePluginAsync(plugin))
                    message = $"{message}（已恢复运行旧版本）";

                handle.MarkFailed(category, message);
                updateStatus.Status = PluginUpdateStatus.StatusKind.FailedLoad;
                return updateStatus;
            }
        }
        finally
        {
            TryDeleteFile(partFilePath);
            TryDeleteDirectory(stagedDir);

            if (ownsHandle)
                handle.Dispose();
        }

        if (notify && updateStatus.Status == PluginUpdateStatus.StatusKind.Success)
            this.NotifyInstalledPluginsChanged();

        return updateStatus;
    }

    /// <summary>
    /// Delete the plugin configuration, unload/reload it if loaded.
    /// </summary>
    /// <param name="plugin">The plugin.</param>
    /// <exception cref="Exception">Throws if the plugin is still loading/unloading.</exception>
    /// <returns>The task.</returns>
    public async Task DeleteConfigurationAsync(LocalPlugin plugin)
    {
        if (plugin.State is PluginState.Loading or PluginState.Unloading)
            throw new Exception("Cannot delete configuration for a loading/unloading plugin");

        var isReloading = plugin.IsLoaded;
        if (isReloading)
            await plugin.UnloadAsync();

        ExceptionDispatchInfo? deleteError = null;

        for (var waitUntil = Environment.TickCount64 + 1000; Environment.TickCount64 < waitUntil;)
        {
            try
            {
                this.PluginConfigs.Delete(plugin.Manifest.InternalName);
                deleteError = null;
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                deleteError = ExceptionDispatchInfo.Capture(ex);
                await Task.Delay(100);
            }
        }

        if (isReloading)
        {
            // Let's indicate "installer" here since this is supposed to be a fresh install
            await plugin.LoadAsync(PluginLoadReason.Installer);
        }

        // The plugin is running again at this point, but the configuration was not (fully) deleted.
        deleteError?.Throw();
    }

    /// <summary>
    /// Gets a value indicating whether the given manifest is eligible for ANYTHING. These are hard
    /// checks that should not allow installation or loading.
    /// </summary>
    /// <param name="manifest">Plugin manifest.</param>
    /// <returns>If the manifest is eligible.</returns>
    public bool IsManifestEligible(RemotePluginManifest manifest)
    {
        // Testing exclusive
        if (manifest.IsTestingExclusive && !this.configuration.DoPluginTest)
            return false;

        // Applicable version
        if (manifest.ApplicableVersion < this.dalamud.StartInfo.GameVersion)
            return false;

        // API level - we keep the API before this in the installer to show as "outdated"
        {
            var effectiveDalamudApiLevel =
                this.CanUseTesting(manifest)             &&
                manifest.TestingDalamudApiLevel.HasValue &&
                manifest.TestingDalamudApiLevel.Value > manifest.DalamudApiLevel ?
                    manifest.TestingDalamudApiLevel.Value :
                    manifest.DalamudApiLevel;

            if (effectiveDalamudApiLevel < DalamudApiLevel - 1)
                return false;
        }

        // Banned
        if (this.IsManifestBanned(manifest))
            return false;

        return true;
    }

    /// <summary>
    /// Determine if a plugin has been banned by inspecting the manifest.
    /// </summary>
    /// <param name="manifest">Manifest to inspect.</param>
    /// <returns>A value indicating whether the plugin/manifest has been banned.</returns>
    public bool IsManifestBanned(IPluginManifest manifest)
    {
        return false;
    }

    /// <summary>
    /// Get the reason of a banned plugin by inspecting the manifest.
    /// </summary>
    /// <param name="manifest">Manifest to inspect.</param>
    /// <returns>The reason of the ban, if any.</returns>
    public string GetBanReason(PluginManifest manifest)
    {
        Debug.Assert(this.bannedPlugins != null, "this.bannedPlugins != null");

        return this.bannedPlugins.LastOrDefault(ban => ban.Name == manifest.InternalName).Reason;
    }

    /// <summary>
    /// Get the plugin that called this method by walking the provided stack trace,
    /// or null, if it cannot be determined.
    /// At the time, this is naive and shouldn't be used for security-critical checks.
    /// </summary>
    /// <param name="trace">The trace to walk.</param>
    /// <returns>The calling plugin, or null.</returns>
    public LocalPlugin? FindCallingPlugin(StackTrace trace)
    {
        foreach (var frame in trace.GetFrames())
        {
            var declaringType = frame.GetMethod()?.DeclaringType;
            if (declaringType == null)
                continue;

            using (this.pluginListLock.EnterScope())
            {
                foreach (var plugin in this.installedPluginsList)
                {
                    if (plugin.Assembly                    != null &&
                        plugin.Assembly.GetName().FullName == declaringType.Assembly.GetName().FullName)
                        return plugin;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Notifies all plugins that the active plugins list changed.
    /// </summary>
    /// <param name="kind">The invalidation kind.</param>
    /// <param name="affectedPlugins">The affected plugins.</param>
    public void NotifyPluginsForStateChange(PluginListInvalidationKind kind, IEnumerable<IActivePluginsChangedEventArgs.IAffectedPlugin> affectedPlugins)
    {
        DalamudPluginInterface[] targets;

        using (this.pluginListLock.EnterScope())
        {
            targets = this.installedPluginsList
                          .Where(p => p.IsLoaded && p.DalamudInterface != null)
                          .Select(p => p.DalamudInterface!)
                          .ToArray();
        }

        if (targets.Length == 0)
            return;

        var args = new ActivePluginsChangedEventArgs(kind, affectedPlugins);
        foreach (var target in targets)
            target.NotifyActivePluginsChanged(args);
    }

    /// <summary>
    /// Resolves the services that a plugin may have a dependency on.<br />
    /// This is required, as the lifetime of a plugin cannot be longer than PluginManager,
    /// and we want to ensure that dependency services to be kept alive at least until all the plugins, and thus
    /// PluginManager to be gone.
    /// </summary>
    /// <returns>The dependency services.</returns>
    private static IEnumerable<Type> ResolvePossiblePluginDependencyServices()
    {
        // DalamudPluginInterface hands out a reference to this, so we have to keep it around.
        // TODO api9: make it a service
        yield return typeof(DataShare);

        // DalamudTextureWrap registers textures to dispose with IM.
        yield return typeof(InterfaceManager);

        // Note: LocalPlugin uses ServiceContainer to create scopes, but it is done outside PM ctor.
        // This is not required: yield return typeof(ServiceContainer);

        foreach (var serviceType in ServiceManager.GetConcreteServiceTypes())
        {
            if (serviceType == typeof(PluginManager))
                continue;

            // Scoped plugin services lifetime is tied to their scopes. They go away when LocalPlugin goes away.
            // Nonetheless, their direct dependencies must be considered.
            if (serviceType.GetServiceKind() == ServiceManager.ServiceKind.ScopedService)
            {
                var typeAsServiceT = ServiceHelpers.GetAsService(serviceType);
                var dependencies   = ServiceHelpers.GetDependencies(typeAsServiceT, false);
                ServiceManager.Log.Verbose("Found dependencies of scoped plugin service {Type} ({Cnt})", serviceType.FullName!, dependencies!.Count);

                foreach (var scopedDep in dependencies)
                {
                    if (scopedDep == typeof(PluginManager))
                        throw new Exception("Scoped plugin services cannot depend on PluginManager.");

                    ServiceManager.Log.Verbose("PluginManager MUST depend on {Type} via {BaseType}", scopedDep.FullName!, serviceType.FullName!);
                    yield return scopedDep;
                }

                continue;
            }

            var pluginInterfaceAttribute = serviceType.GetCustomAttribute<PluginInterfaceAttribute>(true);
            if (pluginInterfaceAttribute == null)
                continue;

            ServiceManager.Log.Verbose("PluginManager MUST depend on {Type}", serviceType.FullName!);
            yield return serviceType;
        }
    }

    /// <summary>
    /// Check if there are any inconsistencies with our plugins, their IDs, and our profiles.
    /// </summary>
    private void ParanoiaValidatePluginsAndProfiles()
    {
        var seenIds = new List<Guid>();

        foreach (var installedPlugin in this.InstalledPlugins)
        {
            if (installedPlugin.EffectiveWorkingPluginId == Guid.Empty)
                throw new Exception
                    ($"{(installedPlugin is LocalDevPlugin ? "DevPlugin" : "Plugin")} '{installedPlugin.Manifest.InternalName}' has an empty WorkingPluginId.");

            if (seenIds.Contains(installedPlugin.EffectiveWorkingPluginId))
            {
                throw new Exception
                (
                    $"{(installedPlugin is LocalDevPlugin ? "DevPlugin" : "Plugin")} '{installedPlugin.Manifest.InternalName}' has a duplicate WorkingPluginId '{installedPlugin.EffectiveWorkingPluginId}'"
                );
            }

            seenIds.Add(installedPlugin.EffectiveWorkingPluginId);
        }

        this.profileManager.ParanoiaValidateProfiles();
    }

    private string StagingRootDirectory => Path.Combine(this.pluginDirectory.FullName, StagingDirectoryName);

    private static (PluginErrorCategory Category, string Message) ClassifyOperationException(PluginOperationStage stage, Exception ex)
    {
        if (ex is OperationCanceledException)
            return (PluginErrorCategory.Canceled, "已取消");

        if (ex is PluginPreconditionFailedException)
            return (PluginErrorCategory.PreconditionFailed, ex.Message);

        if (stage == PluginOperationStage.Unloading)
        {
            return (
                       PluginErrorCategory.UnloadFailed,
                       string.IsNullOrWhiteSpace(ex.Message) ?
                           "卸载旧版本插件失败" :
                           $"卸载失败：{ex.Message}");
        }

        if (stage == PluginOperationStage.Loading)
        {
            if (ex is IOException)
                return PluginOperationTracker.ClassifyException(ex, stage);

            return (
                       PluginErrorCategory.LoadFailed,
                       string.IsNullOrWhiteSpace(ex.Message) ?
                           "加载插件失败" :
                           $"加载失败：{ex.Message}");
        }

        return PluginOperationTracker.ClassifyException(ex, stage);
    }

    private static void CleanupStaleStagingEntries(DirectoryInfo stagingDir)
    {
        var cutoff = DateTime.UtcNow - TimeSpan.FromHours(24);

        try
        {
            foreach (var partFile in stagingDir.EnumerateFiles("*.zip.part"))
            {
                if (partFile.LastWriteTimeUtc < cutoff)
                {
                    Log.Debug("Cleaning up stale staging file {Path}", partFile.FullName);
                    TryDeleteFile(partFile.FullName);
                }
            }

            foreach (var subDir in stagingDir.EnumerateDirectories())
            {
                if (subDir.LastWriteTimeUtc < cutoff)
                {
                    Log.Debug("Cleaning up stale staging directory {Path}", subDir.FullName);
                    TryDeleteDirectory(subDir.FullName);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Debug(ex, "Failed while cleaning stale staging directory {Path}", stagingDir.FullName);
        }
    }

    private bool HasInstalledRegularPlugin(string internalName) =>
        this.InstalledPlugins.Any(p => !p.IsDev && string.Equals(p.Manifest.InternalName, internalName, StringComparison.OrdinalIgnoreCase));

    private static void TryDeleteFile(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return;

        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static void TryDeleteDirectory(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return;

        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, true);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static void TryDeleteBrokenVersion(string path)
    {
        try
        {
            foreach (var entry in new DirectoryInfo(path).EnumerateFileSystemInfos())
            {
                if (entry.Name == BrokenMarkerFileName)
                    continue;

                if (entry is DirectoryInfo directory)
                    directory.Delete(true);
                else
                    entry.Delete();
            }

            // Delete the marker last, so that an interrupted cleanup doesn't make the remains look like a valid version.
            Directory.Delete(path, true);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not clean up broken plugin version {Path}", path);
        }
    }

    private static async Task<bool> TryRestorePluginAsync(LocalPlugin plugin)
    {
        try
        {
            await plugin.LoadAsync(PluginLoadReason.Reload);
            return true;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not load previous version of {Name} after a failed update", plugin.Name);
            return false;
        }
    }

    private void EnsureTestingOptIn(string internalName)
    {
        lock (this.testingOptInLock)
        {
            if (this.configuration.PluginTestingOptIns!.All(x => x.InternalName != internalName))
            {
                this.configuration.PluginTestingOptIns.Add(new PluginTestingOptIn(internalName));
                this.configuration.QueueSave();
            }
        }
    }

    private void CleanupOrphanedPluginStateEntries()
    {
        // Plugins that are still waiting to be loaded on boot are not in the installed list yet.
        // Dropping their entries would lose their disabled state.
        if (!this.PluginsReady)
            return;

        try
        {
            // Only remove entries from the plugin state store that are NOT currently tied to an active LocalPlugin
            var installedIds = this.InstalledPlugins.Select(y => y.EffectiveWorkingPluginId).ToHashSet();
            var guidsToRemove = this.profileManager.GetStoredPluginStateIds()
                                    .Where(id => !installedIds.Contains(id))
                                    .ToArray();

            if (guidsToRemove.Length != 0)
            {
                Log.Verbose("Removing {Cnt} orphaned entries from plugin state store", guidsToRemove.Length);

                foreach (var guid in guidsToRemove)
                {
                    this.profileManager.RemovePluginEnabledState(guid);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Error during plugin state store cleanup");
        }
    }

    private async Task<(string StagedDir, FileInfo TempManifestFile, LocalPluginManifest TempManifest, Version TargetVersion)> StageAndVerifyPluginAsync
    (
        RemotePluginManifest repoManifest,
        bool                 useTesting,
        string               zipFilePath,
        CancellationToken    ct
    )
    {
        var targetVersion = (useTesting ?
                                 repoManifest.TestingAssemblyVersion :
                                 repoManifest.AssemblyVersion) ??
                            throw new InvalidDataException("仓库清单缺少版本号");

        var stagedDir = Path.Combine(this.StagingRootDirectory, $"{repoManifest.InternalName}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(stagedDir);

        var normalizedRoot = Path.GetFullPath(stagedDir);
        if (!normalizedRoot.EndsWith(Path.DirectorySeparatorChar))
            normalizedRoot += Path.DirectorySeparatorChar;

        Log.Debug("Extracting plugin to staging directory {StagedDir}", stagedDir);

        try
        {
            await using var zipStream = new FileStream(zipFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, useAsync: true);
            using var       archive   = new ZipArchive(zipStream, ZipArchiveMode.Read);

            foreach (var zipFile in archive.Entries)
            {
                ct.ThrowIfCancellationRequested();

                var outputFile = new FileInfo(Path.GetFullPath(Path.Combine(normalizedRoot, zipFile.FullName)));

                if (!outputFile.FullName.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
                {
                    throw new IOException
                    (
                        "Trying to extract file outside of destination directory. See this link for more info: https://snyk.io/research/zip-slip-vulnerability"
                    );
                }

                if (outputFile.Directory == null)
                    throw new IOException("Output directory invalid.");

                if (zipFile.Name.IsNullOrEmpty())
                {
                    Directory.CreateDirectory(outputFile.Directory.FullName);
                    continue;
                }

                Directory.CreateDirectory(outputFile.Directory.FullName);
                zipFile.ExtractToFile(outputFile.FullName, true);
            }

            ct.ThrowIfCancellationRequested();

            var stagedDirInfo = new DirectoryInfo(stagedDir);
            var tempDllFile   = LocalPluginManifest.GetPluginFile(stagedDirInfo, repoManifest);
            if (!tempDllFile.Exists || tempDllFile.Length == 0)
                throw new InvalidDataException("插件包缺少有效的主 DLL");

            var tempManifestFile = LocalPluginManifest.GetManifestFile(tempDllFile);

            var tempManifest = LocalPluginManifest.Load(tempManifestFile) ?? throw new InvalidDataException("Plugin had no valid manifest");

            if (tempManifest.InternalName != repoManifest.InternalName)
            {
                throw new InvalidDataException
                (
                    $"Distributed internal name does not match repo internal name, distributed: {tempManifest.InternalName} repo: {repoManifest.InternalName}"
                );
            }

            if (tempManifest.AssemblyVersion != targetVersion)
            {
                throw new InvalidDataException
                (
                    $"Distributed plugin version does not match repo version, distributed: {tempManifest.AssemblyVersion} repo: {targetVersion}"
                );
            }

            if (tempManifest.WorkingPluginId != Guid.Empty)
                throw new InvalidDataException("Plugin shall not specify a WorkingPluginId");

            return (stagedDir, tempManifestFile, tempManifest, targetVersion);
        }
        catch
        {
            TryDeleteDirectory(stagedDir);
            throw;
        }
    }

    private (FileInfo FinalDllFile, LocalPluginManifest FinalManifest) CommitStagedPlugin
    (
        RemotePluginManifest repoManifest,
        bool                 useTesting,
        string               stagedDir,
        FileInfo             tempManifestFile,
        LocalPluginManifest  tempManifest,
        Version              targetVersion,
        LocalPlugin?         pluginToReplace = null
    )
    {
        if (pluginToReplace != null)
        {
            tempManifest.WorkingPluginId = pluginToReplace.EffectiveWorkingPluginId;
            Log.Verbose("WorkingPluginId: Replace {Name} as {WorkingPluginId}", pluginToReplace.InternalName, tempManifest.WorkingPluginId);
        }
        else
        {
            tempManifest.WorkingPluginId = Guid.NewGuid();
            Log.Verbose("WorkingPluginId: New {Name} as {WorkingPluginId}", tempManifest.InternalName, tempManifest.WorkingPluginId);
        }

        if (useTesting)
            tempManifest.Testing = true;

        // Document the url the plugin was installed from
        tempManifest.InstalledFromUrl = repoManifest.SourceRepo.PluginMasterUrl;

        // HACK: We need to do this at the moment so that D17 plugins can load their assets.
        tempManifest.Dip17Channel = repoManifest.Dip17Channel;

        tempManifest.Save(tempManifestFile, "installation");

        var pluginVersionsDir = Path.Combine(this.pluginDirectory.FullName, repoManifest.InternalName);
        Directory.CreateDirectory(pluginVersionsDir);

        var outputDir = Path.Combine(pluginVersionsDir, targetVersion.ToString());

        try
        {
            if (Directory.Exists(outputDir))
                Directory.Delete(outputDir, true);

            Log.Debug("Moving staged plugin from {StagedDir} to {OutputDir}", stagedDir, outputDir);
            Directory.Move(stagedDir, outputDir);

            var finalDllFile      = LocalPluginManifest.GetPluginFile(new DirectoryInfo(outputDir), repoManifest);
            var finalManifestFile = LocalPluginManifest.GetManifestFile(finalDllFile);
            var finalManifest     = LocalPluginManifest.Load(finalManifestFile) ?? throw new InvalidDataException("Plugin had no valid manifest after commit");

            Log.Information("Staged plugin {InternalName} (testing={UseTesting})", tempManifest.Name, useTesting);
            return (finalDllFile, finalManifest);
        }
        catch
        {
            try
            {
                if (Directory.Exists(outputDir))
                    Directory.Delete(outputDir, true);
            }
            catch
            {
                try
                {
                    // Only mark this version. The directory may contain an older version that still works.
                    File.WriteAllText(Path.Combine(outputDir, BrokenMarkerFileName), string.Empty);
                }
                catch
                {
                    // Best-effort broken marker write.
                }
            }

            TryDeleteDirectory(stagedDir);
            throw;
        }
    }

    /// <summary>
    /// Load a plugin.
    /// </summary>
    /// <param name="dllFile">The <see cref="FileInfo"/> associated with the main assembly of this plugin.</param>
    /// <param name="manifest">The already loaded definition, if available.</param>
    /// <param name="reason">The reason this plugin was loaded.</param>
    /// <param name="devPluginLocation">The location of the dev plugin, if we are loading a dev plugin.</param>
    /// <param name="isBoot">If this plugin is being loaded at boot.</param>
    /// <param name="doNotLoad">Don't load the plugin, just don't do it.</param>
    /// <param name="pluginToReplace">
    /// The plugin that is being replaced through this load (used during an update).
    /// The plugin will be disposed and removed from the list idempotently once the new plugin is ready and valid to be
    /// added to the loaded plugins list. This is done to avoid having plugins "disappear" after an update, if the update
    /// fails for whatever reason.
    /// </param>
    /// <param name="forceLoad">When <see langword="true"/>, loads the plugin even if not currently wanted by persisted state.</param>
    /// <returns>The loaded plugin.</returns>
    private async Task<LocalPlugin> LoadPluginAsync
    (
        FileInfo                   dllFile,
        LocalPluginManifest        manifest,
        PluginLoadReason           reason,
        DevPluginLocationSettings? devPluginLocation = null,
        bool                       isBoot            = false,
        bool                       doNotLoad         = false,
        LocalPlugin?               pluginToReplace   = null,
        bool                       forceLoad         = false
    )
    {
        // TODO: Split this function - it should only take care of adding the plugin to the list, not loading itself, that should be done through the plugin instance

        var loadPlugin = !doNotLoad;

        LocalPlugin? plugin;

        if (manifest != null && (manifest.InternalName == null || manifest.Name == null))
        {
            Log.Error("{FileName}: Your manifest has no internal name or name set! Can't load this.", dllFile.FullName);
            throw new Exception("No internal name");
        }

        // Track the plugin as soon as it is instantiated to prevent it from being loaded twice,
        // if the installer or DevPlugin scanner is attempting to add plugins while we are still loading boot plugins
        using (this.pluginListLock.EnterScope())
        {
            // Check if this plugin is already loaded
            if (this.installedPluginsList.Any(lp => lp.DllFile.FullName == dllFile.FullName))
                throw new InvalidOperationException("Plugin at the provided path is already loaded");

            if (devPluginLocation != null)
            {
                Log.Information("Loading dev plugin {Name}", manifest.InternalName);
                plugin = new LocalDevPlugin(dllFile, manifest, devPluginLocation);

                // This is a dev plugin - turn ImGui asserts on by default if we haven't chosen yet
                // TODO(goat): Re-enable this when we have better tracing for what was rendering when
                // this.configuration.ImGuiAssertsEnabledAtStartup ??= true;
            }
            else
            {
                Log.Information("Loading plugin {Name}", manifest.InternalName);
                plugin = new LocalPlugin(dllFile, manifest);
            }

            if (pluginToReplace != null)
            {
                if (pluginToReplace.IsLoaded)
                    throw new InvalidOperationException("Plugin must be unloaded before it can be replaced");

                if (!this.installedPluginsList.Remove(pluginToReplace))
                    throw new InvalidOperationException("Failed to remove plugin that is being replaced");

                Log.Verbose("Removed plugin {Name} v{Version} from loaded plugins list", pluginToReplace.InternalName, pluginToReplace.EffectiveVersion);
            }

            this.installedPluginsList.Add(plugin);

            Log.Verbose("Added plugin {Name} v{Version} to loaded plugins list", manifest.InternalName, manifest.AssemblyVersion);
        }

        this.NotifyInstalledPluginsChanged();

        // Dispose old plugin instance
        await (pluginToReplace?.DisposeAsync() ?? ValueTask.CompletedTask);

        Log.Verbose("Starting to load plugin {Name} at {FileLocation}", manifest.InternalName, dllFile.FullName);

        // Perform a migration from InternalName to GUIDs. The plugin should definitely have a GUID here.
        // This will also happen if you are installing a plugin with the installer, and that's intended!
        // It means that, if you have a profile which has unsatisfied plugins, installing a matching plugin will
        // enter it into the profiles it can match.
        if (plugin.EffectiveWorkingPluginId == Guid.Empty)
            throw new Exception("Plugin should have a WorkingPluginId at this point");
        this.profileManager.MigrateProfilesToGuidsForPlugin(plugin.Manifest.InternalName, plugin.EffectiveWorkingPluginId);

        var wantedByAnyProfile = false;

        // Now, if this is a devPlugin, figure out if we want to load it
        if (devPluginLocation != null)
        {
            var devPlugin = (LocalDevPlugin)plugin;
            loadPlugin &= !isBoot;

            var storedEnabledState =
                this.profileManager.TryGetPluginEnabledState(plugin.EffectiveWorkingPluginId);

            if (storedEnabledState == null)
            {
                // We don't know about this plugin yet. The code below will initialize it with defaultState.
                Log.Verbose("DevPlugin {Name} not yet recorded in plugin state store", plugin.Manifest.InternalName);
            }
            else if (storedEnabledState == false && devPlugin.StartOnBoot)
            {
                Log.Verbose("DevPlugin {Name} disabled and StartOnBoot => disable", plugin.Manifest.InternalName);
                await this.profileManager.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false, apply: false);
                loadPlugin = false;
            }
            else if (storedEnabledState == true && devPlugin.StartOnBoot)
            {
                Log.Verbose("DevPlugin {Name} enabled and StartOnBoot => enable", plugin.Manifest.InternalName);
                await this.profileManager.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, true, apply: false);
                loadPlugin = !doNotLoad;
            }
            else if (storedEnabledState == true && !devPlugin.StartOnBoot)
            {
                Log.Verbose("DevPlugin {Name} enabled and !StartOnBoot => disable", plugin.Manifest.InternalName);
                await this.profileManager.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false, apply: false);
                loadPlugin = false;
            }
            else if (storedEnabledState == false && !devPlugin.StartOnBoot)
            {
                Log.Verbose("DevPlugin {Name} disabled and !StartOnBoot => disable", plugin.Manifest.InternalName);
                await this.profileManager.SetPluginEnabledStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, false, apply: false);
                loadPlugin = false;
            }

            // Never automatically load outdated dev plugins.
            if (devPlugin.IsOutdated)
            {
                loadPlugin = false;
                Log.Warning("DevPlugin {Name} is outdated, not loading automatically - update DalamudPackager or SDK!", plugin.Manifest.InternalName);
            }

            plugin = devPlugin;
        }

#pragma warning disable CS0618
        var defaultState = manifest?.Disabled != true && loadPlugin;
#pragma warning restore CS0618

        // Plugins that aren't in any profile will be added to the default profile with this call.
        // We are skipping a double-lookup for dev plugins that are wanted by non-default profiles, as noted above.
        wantedByAnyProfile = wantedByAnyProfile ||
                             await this.profileManager.GetWantStateAsync(plugin.EffectiveWorkingPluginId, plugin.Manifest.InternalName, defaultState);
        Log.Information
        (
            "{Name} defaultState: {State} wantedByAnyProfile: {WantedByAny} loadPlugin: {LoadPlugin}",
            plugin.Manifest.InternalName,
            defaultState,
            wantedByAnyProfile,
            loadPlugin
        );

        if (loadPlugin)
        {
            try
            {
                var shouldLoad = wantedByAnyProfile || forceLoad;

                if (shouldLoad && !plugin.IsOrphaned)
                {
                    await plugin.LoadAsync(reason);
                }
                else
                {
                    Log.Verbose
                    (
                        "{Name} not loaded, wantToLoad:{WantedByAnyProfile} forceLoad:{ForceLoad} orphaned:{IsOrphaned}",
                        manifest.InternalName,
                        wantedByAnyProfile,
                        forceLoad,
                        plugin.IsOrphaned
                    );
                }
            }
            catch (InvalidPluginException)
            {
                throw;
            }
            catch (BannedPluginException)
            {
                // Out of date plugins get added so they can be updated.
                Log.Information("{InternalName}: Plugin was banned, adding anyways", plugin.Manifest.InternalName);
            }
            catch (Exception ex)
            {
                if (plugin.IsDev)
                {
                    // Dev plugins always get added to the list so they can be fiddled with in the UI
                    Log.Information(ex, "{InternalName}: Dev plugin failed to load", plugin.Manifest.InternalName);
                }
                else if (plugin.IsOutdated)
                {
                    // Out of date plugins get added, so they can be updated.
                    Log.Information(ex, "{InternalName}: Plugin was outdated", plugin.Manifest.InternalName);
                }
                else if (plugin.IsOrphaned)
                {
                    // Orphaned plugins get added, so that users aren't confused.
                    Log.Information(ex, "{InternalName}: Plugin was orphaned", plugin.Manifest.InternalName);
                }
                else if (isBoot)
                {
                    // During boot load, plugins always get added to the list so they can be fiddled with in the UI
                    Log.Information(ex, "{InternalName}: Regular plugin failed to load", plugin.Manifest.InternalName);
                }
                else if (!plugin.CheckPolicy())
                {
                    // During boot load, plugins always get added to the list so they can be fiddled with in the UI
                    Log.Information(ex, "{InternalName}: Plugin not loaded due to policy", plugin.Manifest.InternalName);
                }
                else
                {
                    throw;
                }
            }
        }

        // Mark as finished loading
        if (manifest.LoadSync)
            this.StartupLoadTracking?.Finish(manifest.InternalName);

        return plugin;
    }

    private void DetectAvailablePluginUpdates()
    {
        Log.Debug("Starting plugin update check...");

        var assemblyVersion = Versioning.GetAssemblyVersionParsed();

        using var scope = this.pluginListLock.EnterScope();

        this.updatablePluginsList.Clear();

        var availableLookup = new Dictionary<(string RepoUrl, string InternalName), List<RemotePluginManifest>>(RepoPluginKeyComparer.Instance);

        foreach (var remoteManifest in this.availablePluginsList)
        {
            var repoUrl = remoteManifest.SourceRepo.PluginMasterUrl;
            var key     = (repoUrl, remoteManifest.InternalName);

            if (!availableLookup.TryGetValue(key, out var list))
            {
                list                 = [];
                availableLookup[key] = list;
            }

            list.Add(remoteManifest);
        }

        foreach (var plugin in this.installedPluginsList)
        {
            if (plugin.Manifest.InstalledFromUrl == null)
                continue;

            if (!availableLookup.TryGetValue((plugin.Manifest.InstalledFromUrl, plugin.Manifest.InternalName), out var candidates))
                continue;

            var installedVersion = plugin.Manifest.AssemblyVersion;

            RemotePluginManifest? bestManifest   = null;
            var                   bestUseTesting = false;
            Version?              bestVersion    = null;

            foreach (var remoteManifest in candidates)
            {
                if (remoteManifest.MinimumDalamudVersion != null && assemblyVersion < remoteManifest.MinimumDalamudVersion)
                    continue;

                var useTesting = this.UseTesting(remoteManifest);
                if (remoteManifest.IsTestingExclusive && !useTesting)
                    continue;

                var candidateApiLevel = useTesting && remoteManifest.TestingDalamudApiLevel != null ?
                                            remoteManifest.TestingDalamudApiLevel.Value :
                                            remoteManifest.DalamudApiLevel;
                if (candidateApiLevel != DalamudApiLevel)
                    continue;

                var candidateVersion = useTesting ?
                                           remoteManifest.TestingAssemblyVersion :
                                           remoteManifest.AssemblyVersion;
                if (candidateVersion == null || candidateVersion <= installedVersion)
                    continue;

                if (bestVersion == null || candidateVersion > bestVersion)
                {
                    bestVersion    = candidateVersion;
                    bestManifest   = remoteManifest;
                    bestUseTesting = useTesting;
                }
            }

            if (bestManifest != null)
                this.updatablePluginsList.Add(new AvailablePluginUpdate(plugin, bestManifest, bestUseTesting));
        }

        Log.Debug("Update check found {updateCount} available updates.", this.updatablePluginsList.Count);
    }

    private Task GetOrStartRepoReloadAsync(PluginRepository repo)
    {
        while (true)
        {
            if (this.activeRepoTasks.TryGetValue(repo, out var existing) && !existing.IsCompleted)
                return existing;

            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            if (this.activeRepoTasks.TryAdd(repo, tcs.Task))
            {
                _ = this.ReloadSingleRepoAndRefilterAsync(repo, tcs);
                return tcs.Task;
            }
        }
    }

    private async Task ReloadSingleRepoAndRefilterAsync(PluginRepository repo, TaskCompletionSource tcs)
    {
        var completed = false;

        try
        {
            await this.repoReloadSemaphore.WaitAsync().ConfigureAwait(false);

            try
            {
                await repo.ReloadAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Could not reload plugin repository: {Repository}", repo.PluginMasterUrl);
            }
            finally
            {
                this.repoReloadSemaphore.Release();
            }

            this.HasLoadedRepos = true;
            this.RefilterAvailablePlugins(notify: false);
            this.DetectAvailablePluginUpdates();

            this.activeRepoTasks.TryRemove(new KeyValuePair<PluginRepository, Task>(repo, tcs.Task));
            tcs.TrySetResult();
            completed = true;

            this.OnAvailablePluginsChanged?.InvokeSafely();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Unexpected error while reloading plugin repository: {Repository}", repo.PluginMasterUrl);
        }
        finally
        {
            if (!completed)
            {
                this.activeRepoTasks.TryRemove(new KeyValuePair<PluginRepository, Task>(repo, tcs.Task));
                tcs.TrySetResult();
            }
        }
    }

    /// <summary>
    /// Apply visibility and eligibility filters to the available plugins, then event that the list has updated.
    /// </summary>
    /// <param name="notify">Whether to notify that available plugins have changed afterwards.</param>
    private void RefilterAvailablePlugins(bool notify = true)
    {
        using (this.pluginListLock.EnterScope())
        {
            this.availablePluginsList.Clear();
            this.availablePluginsList.AddRange
            (
                this.Repos
                    .SelectMany(repo => repo.PluginMaster)
                    .Where(this.IsManifestEligible)
                    .Where(IsManifestVisible)
            );
        }

        if (notify)
        {
            this.NotifyAvailablePluginsChanged();
        }
    }

    private void NotifyAvailablePluginsChanged()
    {
        this.DetectAvailablePluginUpdates();

        this.OnAvailablePluginsChanged?.InvokeSafely();
    }

    private void NotifyInstalledPluginsChanged()
    {
        this.DetectAvailablePluginUpdates();
        this.profileManager.NotifyDataChanged();

        this.OnInstalledPluginsChanged?.InvokeSafely();
    }

    internal void NotifyPluginRuntimeStateChanged() => this.OnPluginRuntimeStateChanged?.InvokeSafely();

    private void LoadAndStartLoadSyncPlugins()
    {
        try
        {
            using (Timings.Start("PM Load Plugin Repos"))
            {
                _                              =  this.SetPluginReposFromConfigAsync(false);
                this.OnInstalledPluginsChanged += () => Task.Run(Troubleshooting.LogTroubleshooting);

                Log.Information("Repos loaded!");
            }

            using (Timings.Start("PM Cleanup Plugins"))
            {
                this.CleanupPlugins();
                Log.Information("Plugin cleanup OK!");
            }

            using (Timings.Start("PM Load Sync Plugins"))
            {
                var loadAllPlugins = Task.Run(this.LoadAllPlugins)
                                         .ContinueWith
                                         (t =>
                                             {
                                                 if (t.IsFaulted)
                                                 {
                                                     Log.Error(t.Exception, "Error in LoadAllPlugins()");
                                                 }

                                                 _ = Task.Run(Troubleshooting.LogTroubleshooting);
                                             }
                                         );

                // We wait for all blocking services and tasks to finish before kicking off the main thread in any mode.
                // This means that we don't want to block here if this stupid thing isn't enabled.
                if (this.configuration.IsResumeGameAfterPluginLoad)
                {
                    Log.Verbose("Waiting for all plugins to load before resuming game");
                    loadAllPlugins.Wait();
                }

                Log.Information("Boot load started");
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Plugin load failed");
        }
    }

    /// <summary>
    /// Class representing progress of an update operation.
    /// </summary>
    public record PluginUpdateProgress
    (
        int             PluginsProcessed,
        int             TotalPlugins,
        IPluginManifest CurrentPluginManifest
    );

    /// <summary>
    /// Simple class that tracks the internal names and public names of plugins that we are planning to load at startup,
    /// and are still actively loading.
    /// </summary>
    public class StartupLoadTracker
    {
        private readonly Dictionary<string, string> internalToPublic      = [];
        private readonly ConcurrentBag<string>      allInternalNames      = [];
        private readonly ConcurrentBag<string>      finishedInternalNames = [];

        /// <summary>
        /// Gets a value indicating the total load progress.
        /// </summary>
        public float Progress => (float)this.finishedInternalNames.Count / this.allInternalNames.Count;

        /// <summary>
        /// Calculate a set of internal names that are still pending.
        /// </summary>
        /// <returns>Set of pending InternalNames.</returns>
        public IReadOnlySet<string> GetPendingInternalNames()
        {
            var pending = new HashSet<string>(this.allInternalNames);
            pending.ExceptWith(this.finishedInternalNames);
            return pending;
        }

        /// <summary>
        /// Track a new plugin.
        /// </summary>
        /// <param name="internalName">The plugin's internal name.</param>
        /// <param name="publicName">The plugin's public name.</param>
        public void Add(string internalName, string publicName)
        {
            this.internalToPublic[internalName] = publicName;
            this.allInternalNames.Add(internalName);
        }

        /// <summary>
        /// Mark a plugin as finished loading.
        /// </summary>
        /// <param name="internalName">The internal name of the plugin.</param>
        public void Finish(string internalName)
        {
            this.finishedInternalNames.Add(internalName);
        }

        /// <summary>
        /// Get the public name for a given internal name.
        /// </summary>
        /// <param name="internalName">The internal name to look up.</param>
        /// <returns>The public name.</returns>
        public string? GetPublicName(string internalName)
        {
            return this.internalToPublic.TryGetValue(internalName, out var publicName) ?
                       publicName :
                       null;
        }
    }

    private sealed class RepoPluginKeyComparer : IEqualityComparer<(string RepoUrl, string InternalName)>
    {
        public static readonly RepoPluginKeyComparer Instance = new();

        public bool Equals((string RepoUrl, string InternalName) x, (string RepoUrl, string InternalName) y) =>
            string.Equals(x.RepoUrl,      y.RepoUrl,      StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.InternalName, y.InternalName, StringComparison.Ordinal);

        public int GetHashCode((string RepoUrl, string InternalName) obj) =>
            HashCode.Combine
            (
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.RepoUrl ?? string.Empty),
                StringComparer.Ordinal.GetHashCode(obj.InternalName      ?? string.Empty)
            );
    }

    private static class Locs
    {
        public static string DalamudPluginUpdateSuccessful
        (
            string  name,
            Version version
        ) =>
            $"  \ue06f “{name}”更新到了版本{version}。";

        public static string DalamudPluginUpdateFailed(string name, Version version, string why) =>
            $"  \ue06f 尝试更新“{name}”到版本{version}时发生错误（{why}）。";
    }
}
