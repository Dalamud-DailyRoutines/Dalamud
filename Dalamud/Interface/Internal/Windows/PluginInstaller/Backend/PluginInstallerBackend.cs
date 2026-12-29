using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
///     插件安装器后端组合根（无 ImGui/UI 渲染依赖），负责装配共享运行时与各领域服务。
/// </summary>
internal sealed class PluginInstallerBackend : IDisposable
{
    private readonly InstallerRuntimeContext runtime;

    /// <summary>
    ///     Initializes a new instance of the <see cref="PluginInstallerBackend" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public PluginInstallerBackend(DalamudConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var catalogQueryEngine = new PluginCatalogQuery();
        runtime = new InstallerRuntimeContext(configuration, catalogQueryEngine);

        var operationRunner = new PluginOperationRunner(runtime);

        Catalog     = new CatalogQueryService(runtime);
        Operations  = new PluginOperationService(runtime, operationRunner, Catalog);
        Repos       = new RepoManagementService(runtime);
        Profiles    = new ProfilePresetService(runtime, Operations);
        Preferences = new PluginPreferenceService(runtime);
        AutoUpdate  = new AutoUpdatePreferenceService(runtime);
        Host        = new PluginHostService(runtime);
        Changelogs  = new ChangelogUpdateService(runtime);
    }

    /// <summary>
    ///     当目录、仓库、合集、偏好或更新日志状态发生变化时触发。
    /// </summary>
    public event Action<InstallerStateChangeKind>? StateChanged
    {
        add => runtime.StateChanged += value;
        remove => runtime.StateChanged -= value;
    }

    /// <summary>
    ///     当插件操作队列或进度发生变化时触发（不触发目录或详情缓存重建）。
    /// </summary>
    public event Action? OperationsChanged
    {
        add => runtime.OperationsChanged += value;
        remove => runtime.OperationsChanged -= value;
    }

    /// <summary>
    ///     Gets 插件目录查询与详情服务。
    /// </summary>
    public CatalogQueryService Catalog { get; }

    /// <summary>
    ///     Gets 插件生命周期操作与任务队列服务。
    /// </summary>
    public PluginOperationService Operations { get; }

    /// <summary>
    ///     Gets 插件仓库管理服务。
    /// </summary>
    public RepoManagementService Repos { get; }

    /// <summary>
    ///     Gets 插件合集管理服务。
    /// </summary>
    public ProfilePresetService Profiles { get; }

    /// <summary>
    ///     Gets 插件用户偏好与标记服务。
    /// </summary>
    public PluginPreferenceService Preferences { get; }

    /// <summary>
    ///     Gets 插件自动更新策略服务。
    /// </summary>
    public AutoUpdatePreferenceService AutoUpdate { get; }

    /// <summary>
    ///     Gets 本地开发插件扫描与宿主交互服务。
    /// </summary>
    public PluginHostService Host { get; }

    /// <summary>
    ///     Gets 更新日志与 Dalamud 版本检查服务。
    /// </summary>
    public ChangelogUpdateService Changelogs { get; }

    /// <summary>
    ///     Gets a value indicating whether 插件管理器已就绪且已加载本地插件。
    /// </summary>
    public bool IsReady => runtime.IsReady;

    /// <summary>
    ///     Gets a value indicating whether 当前处于安全模式。
    /// </summary>
    public bool SafeMode => runtime.SafeMode;

    /// <inheritdoc />
    public void Dispose()
    {
        Repos.Dispose();
        Profiles.Dispose();
        runtime.Dispose();
    }
}
