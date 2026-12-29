using System.Threading.Tasks;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 本地开发版插件扫描与宿主交互服务（打开插件界面、配置文件与目录）。
/// </summary>
internal sealed class PluginHostService
{
    private static readonly ModuleLog Log = ModuleLog.Create<PluginHostService>();

    private readonly InstallerRuntimeContext runtime;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginHostService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    public PluginHostService(InstallerRuntimeContext runtime) =>
        this.runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));

    /// <summary>
    /// 重新扫描本地开发版插件目录。发现新插件时总会通知。
    /// </summary>
    /// <param name="isUserInitiated">是否由用户主动触发；自动扫描没有结果时不通知，失败时只写日志。</param>
    public void ScanDevPlugins(bool isUserInitiated)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return;

        _ = Task.Run
        (async () =>
            {
                try
                {
                    var result = await pm.ScanDevPluginsAsync().ConfigureAwait(false);

                    if (result.AddedCount > 0)
                        InstallerRuntimeContext.NotifyUser($"发现了{result.AddedCount}个新的本地插件。", "扫描本地插件", NotificationType.Success);
                    else if (isUserInitiated)
                    {
                        InstallerRuntimeContext.NotifyUser
                        (
                            !result.HasConfiguredPaths ?
                                "尚未配置本地插件路径，请在“设置 → 插件 → 本地插件”中添加 .dll 路径。" :
                                "未发现新的本地插件。",
                            "扫描本地插件",
                            NotificationType.Info
                        );
                    }
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "扫描本地开发版插件失败");
                    if (isUserInitiated)
                        InstallerRuntimeContext.NotifyUser("扫描本地插件失败，请查看日志。", "扫描本地插件", NotificationType.Error);
                }
                finally
                {
                    this.runtime.InvalidateListAndDetail(InstallerStateChangeKind.Catalog);
                }
            }
        );
    }

    /// <summary>
    /// 打开指定插件的主界面。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>是否成功调用打开回调。</returns>
    public bool OpenMainUI(string pluginKey)
    {
        if (this.runtime.FindLocalPlugin(pluginKey) is not { State: PluginState.Loaded } plugin)
            return false;

        var uiBuilder = plugin.DalamudInterface?.LocalUiBuilder;
        if (uiBuilder is not { HasMainUi: true })
            return false;

        try
        {
            uiBuilder.OpenMain();
            return true;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "打开“{PluginName}”的主界面失败。", plugin.Name);
            return false;
        }
    }

    /// <summary>
    /// 打开指定插件的配置界面。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <returns>是否成功调用打开回调。</returns>
    public bool OpenConfigUI(string pluginKey)
    {
        if (this.runtime.FindLocalPlugin(pluginKey) is not { State: PluginState.Loaded } plugin)
            return false;

        var uiBuilder = plugin.DalamudInterface?.LocalUiBuilder;
        if (uiBuilder is not { HasConfigUi: true })
            return false;

        try
        {
            uiBuilder.OpenConfig();
            return true;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "打开“{PluginName}”的配置界面失败。", plugin.Name);
            return false;
        }
    }

    /// <summary>
    /// 打开指定插件相关目录或配置文件。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="kind">目标类型。</param>
    /// <returns>是否成功发起打开。</returns>
    public bool OpenFolder(string pluginKey, PluginFolderKind kind)
    {
        var pm     = this.runtime.GetPluginManager();
        var plugin = this.runtime.FindLocalPlugin(pluginKey);
        if (pm == null || plugin == null)
            return false;

        try
        {
            switch (kind)
            {
                case PluginFolderKind.PluginDirectory:
                    if (plugin.DllFile.Directory is { Exists: true } pluginDir)
                    {
                        Util.OpenLink(pluginDir.FullName);
                        return true;
                    }

                    return false;
                case PluginFolderKind.ConfigFile:
                    var configFile = pm.PluginConfigs.GetConfigFile(plugin.InternalName);

                    if (configFile.Exists)
                    {
                        Util.OpenLink(configFile.FullName);
                        return true;
                    }

                    return false;
                case PluginFolderKind.ConfigDirectory:
                    var configDir = pm.PluginConfigs.GetConfigDirectory(plugin.InternalName);

                    if (configDir.Exists)
                    {
                        Util.OpenLink(configDir.FullName);
                        return true;
                    }

                    return false;
                default:
                    return false;
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "打开插件 {InternalName} 路径失败（{Kind}）", plugin.InternalName, kind);
            return false;
        }
    }
}
