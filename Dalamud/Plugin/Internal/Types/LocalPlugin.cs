using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Runtime.Loader;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Interface.Internal;
using Dalamud.IoC.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Exceptions;
using Dalamud.Plugin.Internal.Loader;
using Dalamud.Plugin.Internal.Profiles;
using Dalamud.Plugin.Internal.Types.Manifest;
using Dalamud.Utility.Internal;

namespace Dalamud.Plugin.Internal.Types;

/// <summary>
/// 此类表示一个插件及其生命周期的所有方面。
/// 包括磁盘上的 DLL 文件、依赖项、加载的程序集等。
/// </summary>
internal class LocalPlugin : IAsyncDisposable
{
    /// <summary>
    /// 此插件的底层清单。
    /// </summary>
#pragma warning disable SA1401
    protected LocalPluginManifest manifest;
#pragma warning restore SA1401

    private static readonly ModuleLog Log = ModuleLog.Create<LocalPlugin>();

    private static readonly Version UnknownVersion = new(0, 0, 0, 0);

    private readonly FileInfo manifestFile;
    private readonly FileInfo disabledFile;
    private readonly FileInfo testingFile;

    private readonly SemaphoreSlim pluginLoadStateLock = new(1);

    private bool                    disposed;
    private PluginLoader?           loader;
    private Type?                   pluginType;
    private object?                 instance;
    private IServiceScope?          serviceScope;
    private DalamudPluginInterface? dalamudInterface;

    /// <summary>
    /// 初始化 <see cref="LocalPlugin"/> 类的新实例。
    /// </summary>
    /// <param name="dllFile">DLL 文件的路径。</param>
    /// <param name="manifest">插件清单。</param>
    public LocalPlugin(FileInfo dllFile, LocalPluginManifest manifest)
    {
        if (dllFile.Name == "FFXIVClientStructs.Generators.dll")
        {
            // 虽然可以用其他方式实现，但这是日志中极其常见的错误来源，并且不应该作为插件加载。
            Log.Error("不是插件: {DllFileFullName}", dllFile.FullName);
            throw new InvalidPluginException(dllFile);
        }

        this.DllFile = dllFile;

        // 虽然这里是有条件使用的，但我们需要无论如何都设置初始值。
        this.manifestFile = LocalPluginManifest.GetManifestFile(this.DllFile);
        this.manifest     = manifest;

        if (this.manifest.AssemblyVersion == null)
            Log.Warning
                ("插件 {InternalName} 的清单缺少 AssemblyVersion，版本将显示为 {Version}: {ManifestPath}", this.manifest.InternalName, UnknownVersion, this.manifestFile.FullName);

        this.state = PluginState.Unloaded;

        var needsSaveDueToLegacyFiles = false;

        // 这将 ".disabled" 文件功能转换为清单。
        this.disabledFile = LocalPluginManifest.GetDisabledFile(this.DllFile);

        if (this.disabledFile.Exists)
        {
#pragma warning disable CS0618
            this.manifest.Disabled = true;
#pragma warning restore CS0618
            this.disabledFile.Delete();

            needsSaveDueToLegacyFiles = true;
        }

        // 这将 ".testing" 文件功能转换为清单。
        this.testingFile = LocalPluginManifest.GetTestingFile(this.DllFile);

        if (this.testingFile.Exists)
        {
            this.manifest.Testing = true;
            this.testingFile.Delete();

            needsSaveDueToLegacyFiles = true;
        }

        // 为此插件创建一个安装实例 ID，如果它还没有的话
        if (this.manifest.WorkingPluginId == Guid.Empty && !this.IsDev)
        {
            this.manifest.WorkingPluginId = Guid.NewGuid();

            needsSaveDueToLegacyFiles = true;
        }

#pragma warning disable CS0618
        if (this.manifest.InstalledFromUrl == SpecialPluginSource.MainRepo)
        {
            this.manifest.InstalledFromUrl = Service<DalamudConfiguration>.Get().MigratedFromMainRepoUrl;
            needsSaveDueToLegacyFiles      = true;
        }
#pragma warning restore CS0618

        var pluginManager = Service<PluginManager>.Get();
        this.IsBanned  = pluginManager.IsManifestBanned(this.manifest); // && !this.IsDev;
        this.BanReason = pluginManager.GetBanReason(this.manifest);

        if (needsSaveDueToLegacyFiles)
            this.SaveManifest("legacy");
    }

    /// <summary>
    /// 获取与此插件关联的 <see cref="DalamudPluginInterface"/>。
    /// </summary>
    public DalamudPluginInterface? DalamudInterface => this.dalamudInterface;

    /// <summary>
    /// 获取插件 DLL 的路径。
    /// </summary>
    public FileInfo DllFile { get; }

    /// <summary>
    /// 获取插件清单。
    /// </summary>
    public ILocalPluginManifest Manifest => this.manifest;

    private PluginState state = PluginState.Unloaded;

    /// <summary>
    /// 获取或设置插件的当前状态。
    /// </summary>
    public PluginState State
    {
        get => this.state;
        protected set
        {
            if (this.state == value)
                return;

            this.state = value;
            Service<PluginManager>.GetNullable()?.NotifyPluginRuntimeStateChanged();
        }
    }

    /// <summary>
    /// Gets the plugin's Assembly, populated during <see cref="LoadAsync"/>.
    /// </summary>
    public Assembly? Assembly { get; private set; }

    /// <summary>
    /// 从清单获取插件名称。
    /// </summary>
    public string Name => this.manifest.Name;

    /// <summary>
    /// 从清单获取插件内部名称。
    /// </summary>
    public string InternalName => this.manifest.InternalName;

    /// <summary>
    /// 获取一个可选的原因，如果插件被禁止。
    /// </summary>
    public string BanReason { get; }

    /// <summary>
    /// 获取一个值，表示插件是否曾经开始加载。
    /// </summary>
    public bool HasEverStartedLoad { get; private set; }

    /// <summary>
    /// 获取一个值，表示插件是否已加载并正在运行。
    /// </summary>
    public bool IsLoaded => this.State == PluginState.Loaded;

    /// <summary>
    /// 获取一个值，表示此插件是否可以异步卸载。
    /// </summary>
    public bool CanUnloadAsync => this.Manifest.CanUnloadAsync || this.IsAsyncPlugin;

    private bool IsAsyncPlugin => this.pluginType?.IsAssignableTo(typeof(IAsyncDalamudPlugin)) == true;

    /// <summary>
    /// Gets a value indicating whether this plugin belongs to any custom collection.
    /// </summary>
    public bool IsInAnyProfile =>
        Service<ProfileManager>.Get().IsInAnyCustomProfile(this.EffectiveWorkingPluginId);

    /// <summary>
    /// 获取一个值，表示此插件是否被任何配置文件希望激活。
    /// 包括默认配置文件。
    /// </summary>
    public bool IsWantedByAnyProfile =>
        Service<ProfileManager>.Get().GetWantStateFast(this.EffectiveWorkingPluginId);

    /// <summary>
    /// 获取插件当前的 APILevel
    /// </summary>
    public bool IsOutdated => this.manifest.DalamudApiLevel != PluginManager.DalamudApiLevel;

    /// <summary>
    /// 获取一个值，表示插件是否仅供测试使用。
    /// </summary>
    public bool IsTesting => this.manifest.Testing;

    /// <summary>
    /// 获取一个值，表示此插件是否为孤立插件（属于一个仓库）。
    /// </summary>
    public bool IsOrphaned => false;

    /// <summary>
    /// 获取一个值，表示此插件是否已退役（仓库仍然存在，但插件不再存在）。
    /// </summary>
    public bool IsDecommissioned => false;

    /// <summary>
    /// 获取一个值，表示此插件是否已被禁止。
    /// </summary>
    public bool IsBanned { get; }

    /// <summary>
    /// 获取一个值，表示此插件是否为开发插件。
    /// </summary>
    public bool IsDev => this is LocalDevPlugin;

    /// <summary>
    /// Gets a value indicating whether this plugin should be allowed to load automatically, for example when
    /// profile want states are applied.
    /// Plugins whose last load attempt faulted are excluded here so that automatic load paths don't retry
    /// over and over. User can still reload/retry explicitly through the installer's enable toggle.
    /// </summary>
    public bool ApplicableForAutomaticLoads =>
        !this.IsBanned && !this.IsOutdated && !(!this.IsDev && this.State is PluginState.UnloadError or PluginState.LoadError) && this.CheckPolicy();

    /// <summary>
    /// 获取此插件的有效版本。清单未提供版本号时（常见于手写清单的本地插件）为 0.0.0.0。
    /// </summary>
    public Version EffectiveVersion => this.manifest.AssemblyVersion ?? UnknownVersion;

    /// <summary>
    /// 获取此插件的有效工作插件 ID。
    /// </summary>
    public virtual Guid EffectiveWorkingPluginId => this.manifest.WorkingPluginId;

    /// <summary>
    /// 获取此插件的服务作用域。
    /// </summary>
    public IServiceScope? ServiceScope => this.serviceScope;

    /// <inheritdoc/>
    public virtual async ValueTask DisposeAsync()
    {
        this.disposed = true;
        await this.ClearAndDisposeAllResources(PluginLoaderDisposalMode.ImmediateDispose);
    }

    /// <summary>
    /// 加载此插件。
    /// </summary>
    /// <param name="reason">The reason why this plugin is being loaded.</param>
    /// <param name="reloading">Load while reloading.</param>
    /// <param name="cancellationToken">Token that may be used to cancel the load.</param>
    /// <returns>A task.</returns>
    public async Task LoadAsync(PluginLoadReason reason, bool reloading = false, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(this.disposed, nameof(LocalPlugin));

        // Default timeout, if none is passed
        if (cancellationToken == CancellationToken.None)
        {
            var cts = new CancellationTokenSource();
            cancellationToken = cts.Token;
            cts.CancelAfter(TimeSpan.FromSeconds(60));
        }

        var ioc           = await Service<ServiceContainer>.GetAsync();
        var pluginManager = await Service<PluginManager>.GetAsync();
        var dalamud       = await Service<Dalamud>.GetAsync();

        if (this.manifest.LoadRequiredState == 0)
            _ = await Service<InterfaceManager.InterfaceManagerWithScene>.GetAsync();

        await this.pluginLoadStateLock.WaitAsync(cancellationToken);

        try
        {
            if (reloading)
                this.OnPreReload();

            // 如果我们重新加载插件，我们不想删除它。有道理，对吧？
            if (this.manifest.ScheduledForDeletion)
            {
                this.manifest.ScheduledForDeletion = false;
                this.SaveManifest("计划删除，但正在加载");
            }

            switch (this.State)
            {
                case PluginState.Loaded:
                    throw new InvalidPluginOperationException($"无法加载 {this.Name}，已经加载");
                case PluginState.LoadError:
                    // A previous load attempt has failed. The failure will have cleaned up all of
                    // the plugin's resources, so we can simply try loading again.
                    // Automatic load paths skip plugins in this state via ApplicableForAutomaticLoads,
                    // so the retry must have come from user interaction in that case.
                    if (this.instance is not null)
                    {
                        throw new InternalPluginStateException
                        (
                            "插件加载失败，但是其实例无法被清除"
                        );
                    }

                    break;
                case PluginState.UnloadError:
                    if (!this.IsDev)
                    {
                        throw new InvalidPluginOperationException
                        (
                            $"无法加载 {this.Name}，卸载先前失败，请重启 Dalamud"
                        );
                    }

                    break;
                case PluginState.Unloaded:
                    if (this.instance is not null)
                    {
                        throw new InternalPluginStateException
                        (
                            "插件应该已卸载但实例未清除"
                        );
                    }

                    break;
                case PluginState.Loading:
                case PluginState.Unloading:
                default:
                    throw new ArgumentOutOfRangeException(this.State.ToString());
            }

            // if (pluginManager.IsManifestBanned(this.Manifest) && !this.IsDev)
            if (pluginManager.IsManifestBanned(this.manifest))
                throw new BannedPluginException($"无法加载 {this.Name}，已被禁止");

            if (this.manifest.ApplicableVersion < dalamud.StartInfo.GameVersion)
                throw new PluginPreconditionFailedException($"无法加载 {this.Name}，游戏版本新于适用版本 {this.manifest.ApplicableVersion}");

            // We want to allow loading dev plugins with a lower API level than the current Dalamud API level, for ease of development
            if (!this.IsDev && this.manifest.DalamudApiLevel < PluginManager.DalamudApiLevel)
                throw new PluginPreconditionFailedException($"无法加载 {this.Name}, 不兼容的 API 等级: {this.manifest.DalamudApiLevel}");

            // 我们可能想在这里抛出异常？
            if (!this.IsWantedByAnyProfile)
                Log.Warning("{Name} 正在加载，但不被任何配置文件需要", this.Name);

            if (this.IsOrphaned)
                throw new PluginPreconditionFailedException($"插件 {this.Name} 没有关联的仓库");

            if (!this.CheckPolicy())
                throw new PluginPreconditionFailedException($"由于加载策略禁止，无法加载 {this.Name}");

            if (this.Manifest.MinimumDalamudVersion != null && this.Manifest.MinimumDalamudVersion > Versioning.GetAssemblyVersionParsed())
                throw new PluginPreconditionFailedException($"U无法加载 {this.Name}, Dalamud 版本过低, 要求 {this.Manifest.MinimumDalamudVersion}");

            this.State = PluginState.Loading;
            Log.Information("正在加载 {DllFileName}", this.DllFile.Name);

            var hasExistingLoader = this.loader != null;
            this.EnsureLoader();

            if (this.DllFile.DirectoryName != null &&
                File.Exists(Path.Combine(this.DllFile.DirectoryName, "Dalamud.dll")))
            {
                Log.Error
                (
                    "==== 给 {Author}，{InternalName} 的开发者的重要信息 ====",
                    this.manifest.Author!,
                    this.manifest.InternalName
                );
                Log.Error
                (
                    "你在构建中包含了 DALAMUD 依赖项!!!"
                );
                Log.Error
                (
                    "你可能无法加载你的插件。需要在你的 csproj 中设置 \"<Private>False</Private>\"。"
                );
                Log.Error
                (
                    "如果你使用 ILMerge，请不要合并除了你的直接依赖项以外的任何内容。"
                );
                Log.Error("不要合并 FFXIVClientStructs.Generators.dll。");
                Log.Error
                (
                    "请参考 https://github.com/goatcorp/Dalamud/discussions/603 获取更多信息。"
                );
            }

            this.HasEverStartedLoad = true;

            var shouldReloadLoader = reloading || (this.IsDev && hasExistingLoader);

            if (shouldReloadLoader)
            {
                if (this.IsDev)
                {
                    // If a dev plugin is set to not autoload on boot, but we want to reload it at the arbitrary load
                    // time, we need to essentially "Unload" the plugin, but we can't call plugin.Unload because of the
                    // load state checks. Null any references to the assembly and types, then proceed with regular reload
                    // operations.
                    this.Assembly   = null;
                    this.pluginType = null;
                }

                this.loader!.Reload();
                this.RefreshAssemblyInformation();
            }

            Log.Verbose("{Name} ({Guid}): 具有类型", this.InternalName, this.EffectiveWorkingPluginId);

            // Check for any loaded plugins with the same assembly name
            var assemblyName = this.Assembly!.GetName().Name;

            foreach (var otherPlugin in pluginManager.InstalledPlugins)
            {
                // 在热重载期间，这个插件将在插件列表中，并且实例将已被处置
                if (otherPlugin == this || otherPlugin.instance == null)
                    continue;

                var otherPluginAssemblyName =
                    otherPlugin.instance.GetType().Assembly.GetName().Name;

                if (otherPluginAssemblyName == assemblyName && otherPluginAssemblyName != null)
                {
                    Log.Warning
                    (
                        "Loading {Name}, but another plugin with the same assembly name was already loaded (thisGuid={ThisGuid}, otherGuid={OtherGuid})",
                        this.InternalName,
                        this.EffectiveWorkingPluginId,
                        otherPlugin.EffectiveWorkingPluginId
                    );
                }
            }

            this.dalamudInterface = new(this, reason);

            this.serviceScope = ioc.GetScope();
            this.serviceScope.RegisterPrivateScopes(this); // 添加这个 LocalPlugin 作为私有作用域，以便服务可以获取它

            // 必须在首次执行插件代码之前完成，否则运行时会自行触发模块初始化。
            await JitHookInitGate.Shared.InitializeAsync(this.Assembly, cancellationToken);

            Log.Information("正在创建 {PluginName} 插件的实例 (异步={IsAsync})", this.InternalName, this.IsAsyncPlugin);
            this.instance = await CreatePluginInstance
                            (
                                this.manifest,
                                this.serviceScope,
                                this.pluginType!,
                                this.dalamudInterface,
                                cancellationToken
                            );
            this.State = PluginState.Loaded;
            Log.Information("加载插件 {PluginName} 完成", this.InternalName);

            var manager = Service<PluginManager>.Get();
            manager.NotifyPluginsForStateChange(PluginListInvalidationKind.Loaded, [new ActivePluginsChangedEventArgs.AffectedPlugin(this, null)]);
            this.OnLoaded();
        }
        catch (Exception ex)
        {
            // 这些是"用户错误"，我们不想将插件标记为失败
            if (ex is not InvalidPluginOperationException)
            {
                this.State = PluginState.LoadError;

                // 下面的清理要等到下一帧，因此先隔离遗留的解析回调，避免游戏卡顿期间影响其他插件。
                if (this.loader != null)
                    StaleResolveHandlers.Isolate(this.loader.LoadContext);

                // Immediately clean up whatever the failed load attempt left behind. This guarantees that a
                // plugin in the LoadError state holds no resources and may be loaded again.
                await this.ClearAndDisposeAllResources(PluginLoaderDisposalMode.ImmediateDispose);
            }

            // If a precondition fails, don't record it as an error, as it isn't really.
            if (ex is PluginPreconditionFailedException)
                Log.Warning(ex, "{Message}", ex.Message);
            else
                Log.Error(ex, "加载 {PluginName} 时出错", this.InternalName);

            throw;
        }
        finally
        {
            this.pluginLoadStateLock.Release();
        }
    }

    /// <summary>
    /// 卸载此插件。这与处置相同，但没有"已处置"的含义。此对象应保留在插件列表中，直到它被实际处置。
    /// </summary>
    /// <param name="disposalMode">如何处置加载器。</param>
    /// <returns>任务。</returns>
    public async Task UnloadAsync(PluginLoaderDisposalMode disposalMode = PluginLoaderDisposalMode.WaitBeforeDispose)
    {
        ObjectDisposedException.ThrowIf(this.disposed, nameof(LocalPlugin));

        await this.pluginLoadStateLock.WaitAsync();

        try
        {
            switch (this.State)
            {
                case PluginState.Unloaded:
                    throw new InvalidPluginOperationException($"无法卸载 {this.Name}，已经卸载");
                case PluginState.DependencyResolutionFailed:
                case PluginState.UnloadError:
                    if (!this.IsDev)
                    {
                        throw new InvalidPluginOperationException
                        (
                            $"无法卸载 {this.Name}，卸载先前失败，请重启 Dalamud"
                        );
                    }

                    break;
                case PluginState.Loaded:
                case PluginState.LoadError:
                    break;
                case PluginState.Loading:
                case PluginState.Unloading:
                default:
                    throw new ArgumentOutOfRangeException(this.State.ToString());
            }

            this.State = PluginState.Unloading;
            Log.Information("正在卸载 {PluginName}", this.InternalName);

            if (await this.ClearAndDisposeAllResources(disposalMode) is { } ex)
            {
                this.State = PluginState.UnloadError;
                throw ex;
            }

            this.State = PluginState.Unloaded;
            Log.Information("完成卸载 {PluginName}", this.InternalName);

            var manager = Service<PluginManager>.Get();
            manager.NotifyPluginsForStateChange(PluginListInvalidationKind.Unloaded, [new ActivePluginsChangedEventArgs.AffectedPlugin(this, null)]);
        }
        catch (Exception ex)
        {
            // 这些是"用户错误"，我们不想将插件标记为失败
            if (ex is not InvalidPluginOperationException)
                this.State = PluginState.UnloadError;

            Log.Error(ex, "卸载 {PluginName} 时出错", this.InternalName);

            throw;
        }
        finally
        {
            this.pluginLoadStateLock.Release();
        }
    }

    /// <summary>
    /// 重新加载此插件。
    /// </summary>
    /// <returns>一个任务。</returns>
    public async Task ReloadAsync()
    {
        ObjectDisposedException.ThrowIf(this.disposed, nameof(LocalPlugin));

        // Only unload if the plugin is actually loaded. A plugin that faulted while loading or that
        // was never loaded holds no resources and can be loaded again directly.
        // Plugins with unload errors are not unloaded again either, LoadAsync will throw an error for them.
        if (this.State == PluginState.Loaded)
            await this.UnloadAsync(PluginLoaderDisposalMode.None);

        await this.LoadAsync(PluginLoadReason.Reload, true);
    }

    /// <summary>
    /// 检查是否有任何策略禁止此插件加载。
    /// </summary>
    /// <returns>此插件是否不应该加载。</returns>
    public bool CheckPolicy()
    {
        ObjectDisposedException.ThrowIf(this.disposed, nameof(LocalPlugin));

        var manager = Service<PluginManager>.Get();
        return !manager.SafeMode;
    }

    /// <summary>
    /// 计划在下次清理时删除此插件。
    /// </summary>
    /// <param name="status">计划或取消删除。</param>
    public void ScheduleDeletion(bool status = true)
    {
        ObjectDisposedException.ThrowIf(this.disposed, nameof(LocalPlugin));

        // Only publish the new state once startup cleanup can read it from disk.
        var updated = this.manifest with
        {
            ScheduledForDeletion = status
        };
        updated.Save(this.manifestFile, "计划删除");
        this.manifest.ScheduledForDeletion = status;
    }

    /// <summary>
    /// 获取此插件安装来源的仓库。
    /// </summary>
    /// <returns>此插件安装来源的插件仓库，如果它不再存在或者插件是开发插件，则返回 null。</returns>
    public PluginRepository? GetSourceRepository()
    {
        ObjectDisposedException.ThrowIf(this.disposed, nameof(LocalPlugin));

        if (this.IsDev)
            return null;

        var repos = Service<PluginManager>.Get().Repos;
        return repos.FirstOrDefault(x => string.Equals(x.PluginMasterUrl, this.manifest.InstalledFromUrl, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Checks whether this plugin loads in the given load context.
    /// </summary>
    /// <param name="context">The load context to check.</param>
    /// <returns>Whether this plugin loads in the given load context.</returns>
    public bool LoadsIn(AssemblyLoadContext context)
    {
        ObjectDisposedException.ThrowIf(this.disposed, nameof(LocalPlugin));
        return this.loader?.LoadContext == context;
    }

    /// <summary>
    /// Updates the source repository URL recorded in this plugin's manifest and persists it to disk.
    /// </summary>
    /// <param name="newUrl">The new repository URL.</param>
    internal void UpdateInstalledFromUrl(string newUrl)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(newUrl);
        var previousUrl = this.manifest.InstalledFromUrl;
        this.manifest.InstalledFromUrl = newUrl;

        try
        {
            this.SaveManifest("repo-url-migration");
        }
        catch
        {
            this.manifest.InstalledFromUrl = previousUrl;
            throw;
        }
    }

    /// <summary>
    /// Save this plugin manifest.
    /// </summary>
    /// <param name="reason">为什么应该保存。</param>
    protected void SaveManifest(string reason) => this.manifest.Save(this.manifestFile, reason);

    /// <summary>
    /// 在插件重新加载前调用。
    /// </summary>
    protected virtual void OnPreReload()
    {
    }

    /// <summary>
    /// 在插件加载成功后调用。
    /// </summary>
    protected virtual void OnLoaded()
    {
    }

    private static Type? FindPluginImpl(Assembly assembly) =>
        assembly.GetTypes().FirstOrDefault
        (type => type.IsAssignableTo(typeof(IDalamudPlugin)) ||
                 type.IsAssignableTo(typeof(IAsyncDalamudPlugin))
        );

    /// <summary>Creates a new instance of the plugin.</summary>
    /// <param name="manifest">Plugin manifest.</param>
    /// <param name="scope">Service scope.</param>
    /// <param name="type">Type of the plugin main class.</param>
    /// <param name="dalamudInterface">Instance of <see cref="IDalamudPluginInterface"/>.</param>
    /// <param name="cancellationToken">Token that may be used to cancel the load.</param>
    /// <returns>A new instance of the plugin.</returns>
    private static async Task<object> CreatePluginInstance
    (
        LocalPluginManifest    manifest,
        IServiceScope          scope,
        Type                   type,
        DalamudPluginInterface dalamudInterface,
        CancellationToken      cancellationToken = default
    )
    {
        if (type.IsAssignableTo(typeof(IDalamudPlugin)))
        {
            // Legacy load
            var framework            = await Service<Framework>.GetAsync();
            var forceFrameworkThread = manifest.LoadSync && manifest.LoadRequiredState is 0 or 1;
            var newInstanceTask = forceFrameworkThread ?
                                      framework.RunOnFrameworkThread(Create) :
                                      Create();
            return await newInstanceTask.ConfigureAwait(false);

            async Task<IDalamudPlugin> Create() => (IDalamudPlugin)await scope.CreateAsync(type, ObjectInstanceVisibility.ExposedToPlugins, dalamudInterface);
        }

        if (type.IsAssignableTo(typeof(IAsyncDalamudPlugin)))
        {
            var plugin = (IAsyncDalamudPlugin)await scope.CreateAsync(type, ObjectInstanceVisibility.ExposedToPlugins, dalamudInterface).ConfigureAwait(false);

            // TODO: Unlike plugin ctors, which ServiceContainer.CreateAsync invokes on a dedicated LongRunning thread,
            // LoadAsync runs on regular thread pool threads. A plugin that blocks synchronously in LoadAsync (which it
            // should't since it can await) occupies a pool thread for the duration of the load, and plugins can load
            // in parallel. If this is ever a problem (probably will be), we should wrap this call in a similar
            // LongRunning + Unwrap task to protect ourselves from deadlocks.
            await plugin.LoadAsync(cancellationToken).ConfigureAwait(false);
            return plugin;
        }

        throw new Exception($"Unknown plugin type: {type}");
    }

    private static void SetupLoaderConfig(LoaderConfig config)
    {
        config.IsUnloadable      = true;
        config.LoadInMemory      = true;
        config.PreferSharedTypes = false;

        // 确保插件不加载自己的 Dalamud 程序集。
        // 我们不递归固定这个；如果插件加载自己的 Dalamud 程序集，这总是错误的，
        // 但插件可能加载 Dalamud 依赖的其他程序集的其他版本。
        config.SharedAssemblies.Add((typeof(EntryPoint).Assembly.GetName(), false));
        config.SharedAssemblies.Add((typeof(Common.DalamudStartInfo).Assembly.GetName(), false));

        // 固定 Lumina，因为我们将其作为 API 表面公开。在有人再次删除这个之前，请参阅 #1598。
        // 对 Lumina 的更改应该尽可能地上游，如果有人想重新添加未固定的 Lumina，
        // 我们需要将其置于某种功能标志之后。
        config.SharedAssemblies.Add((typeof(Lumina.GameData).Assembly.GetName(), true));
        config.SharedAssemblies.Add((typeof(Excel.Sheets.Action).Assembly.GetName(), true));
    }

    private void EnsureLoader()
    {
        if (this.loader != null)
            return;

        this.DllFile.Refresh();
        if (!this.DllFile.Exists)
            throw new Exception($"Plugin DLL file at '{this.DllFile.FullName}' did not exist, cannot load.");

        try
        {
            this.loader = PluginLoader.CreateFromAssemblyFile(this.DllFile.FullName, SetupLoaderConfig);
        }
        catch (InvalidOperationException ex)
        {
            Log.Error(ex, "Loader.CreateFromAssemblyFile() 失败");
            this.State = PluginState.DependencyResolutionFailed;
            throw;
        }

        this.RefreshAssemblyInformation();
    }

    private void RefreshAssemblyInformation()
    {
        if (this.loader == null)
            throw new InvalidOperationException("未找到可用的加载器");

        try
        {
            this.Assembly = this.loader.LoadDefaultAssembly();
        }
        catch (Exception ex)
        {
            this.ResetLoader();
            Log.Error(ex, "非插件: {DllFileFullName}", this.DllFile.FullName);
            throw new InvalidPluginException(this.DllFile);
        }

        if (this.Assembly == null)
        {
            this.ResetLoader();
            Log.Error("插件程序集为空: {DllFileFullName}", this.DllFile.FullName);
            throw new InvalidPluginException(this.DllFile);
        }

        try
        {
            this.pluginType = FindPluginImpl(this.Assembly);
        }
        catch (ReflectionTypeLoadException ex)
        {
            this.ResetLoader();
            Log.Error(ex, "在搜索 IDalamudPlugin 时无法加载一个或多个类: {DllFileFullName}", this.DllFile.FullName);
            throw;
        }

        if (this.pluginType == null)
        {
            this.ResetLoader();
            Log.Error("没有任何类继承自 IDalamudPlugin 或 IAsyncDalamudPlugin: {DllFileFullName}", this.DllFile.FullName);
            throw new InvalidPluginException(this.DllFile);
        }
    }

    private void ResetLoader()
    {
        this.Assembly   = null;
        this.pluginType = null;
        this.loader?.Dispose();
        this.loader = null;
    }

    /// <summary>清除并处置与插件实例相关联的所有资源。</summary>
    /// <param name="disposalMode">是否清除并处置 <see cref="loader"/>。</param>
    private async Task<AggregateException?> ClearAndDisposeAllResources(PluginLoaderDisposalMode disposalMode)
    {
        List<Exception>? exceptions = null;
        Log.Verbose
        (
            "{Name}({Id}): {Fn}(处置模式={DisposalMode}) async={IsAsync}",
            this.InternalName,
            this.EffectiveWorkingPluginId,
            nameof(this.ClearAndDisposeAllResources),
            disposalMode,
            this.IsAsyncPlugin
        );

        // 首先清除插件实例。
        if (!await AttemptCleanup
             (
                 nameof(this.instance),
                 Interlocked.Exchange(ref this.instance, null),
                 this.manifest,
                 static async (inst, manifest) =>
                 {
                     var framework = Service<Framework>.GetNullable();

                     switch (inst)
                     {
                         // Sync plugins that can unload async will unload async, if we are in off the main thread.
                         case IDalamudPlugin syncInstance when manifest.CanUnloadAsync || framework is null:
                             syncInstance.Dispose();
                             break;

                         case IDalamudPlugin syncInstance:
                             await framework.RunOnFrameworkThread(syncInstance.Dispose).ConfigureAwait(false);
                             break;

                         // Async plugins always unload async.
                         case IAsyncDalamudPlugin asyncDalamudPlugin:
                             await asyncDalamudPlugin.DisposeAsync().ConfigureAwait(false);
                             break;
                     }
                 }
             ))
        {
            // 插件未加载；加载器无论如何都不会被引用，所以不需要等待。
            disposalMode = PluginLoaderDisposalMode.ImmediateDispose;
        }

        // 下面的字段预期在插件被（尝试）处置之前保持活动状态。
        // 在此点之后清除它们。
        this.pluginType = null;
        this.Assembly   = null;

        await AttemptCleanup
        (
            nameof(this.serviceScope),
            Interlocked.Exchange(ref this.serviceScope, null),
            0,
            static (x, _) => x.DisposeAsync()
        );

        await AttemptCleanup
        (
            nameof(this.dalamudInterface),
            Interlocked.Exchange(ref this.dalamudInterface, null),
            0,
            static (x, _) =>
            {
                x.Dispose();
                return ValueTask.CompletedTask;
            }
        );

        if (disposalMode != PluginLoaderDisposalMode.None)
        {
            await AttemptCleanup
            (
                nameof(this.loader),
                Interlocked.Exchange(ref this.loader, null),
                disposalMode == PluginLoaderDisposalMode.WaitBeforeDispose ?
                    Service<DalamudConfiguration>.Get().PluginWaitBeforeFree ??
                    PluginManager.PluginWaitBeforeFreeDefault :
                    0,
                static async (ldr, waitBeforeDispose) =>
                {
                    // 以防插件仍然有它们在本应该取消时没有取消的运行任务，
                    // 给它们一些时间来完成它。
                    // 这有助于避免重新加载的插件与自己之前的实例发生冲突。
                    await Task.Delay(waitBeforeDispose);

                    ldr.Dispose();
                }
            );
        }

        return exceptions is not null ?
                   (AggregateException)ExceptionDispatchInfo.SetCurrentStackTrace(new AggregateException(exceptions)) :
                   null;

        async ValueTask<bool> AttemptCleanup<T, TContext>
        (
            string                       name,
            T?                           what,
            TContext                     context,
            Func<T, TContext, ValueTask> cb
        )
            where T : class
        {
            if (what is null)
                return false;

            try
            {
                await cb.Invoke(what, context);
                Log.Verbose("{Name}({Id}): {What} 已处置", this.InternalName, this.EffectiveWorkingPluginId, name);
            }
            catch (Exception ex)
            {
                exceptions ??= [];
                exceptions.Add(ex);
                Log.Error
                (
                    ex,
                    "{Name}({Id}): 处置 {What} 失败",
                    this.InternalName,
                    this.EffectiveWorkingPluginId,
                    name
                );
            }

            return true;
        }
    }
}
