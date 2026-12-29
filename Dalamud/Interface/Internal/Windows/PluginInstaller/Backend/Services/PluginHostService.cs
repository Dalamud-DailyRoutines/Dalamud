using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Dalamud.Configuration;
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
                                "尚未配置本地插件路径，请在“插件设置 → 本地插件”中添加 .dll 路径。" :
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
    /// 获取所有已配置的本地开发版插件路径列表。
    /// </summary>
    /// <returns>本地插件路径投影列表。</returns>
    public IReadOnlyList<DevPluginLocationItem> GetDevPluginLocations() =>
        this.runtime.WithLock
        (() =>
            {
                var locations = this.runtime.Configuration.DevPluginLoadLocations;
                var items     = new List<DevPluginLocationItem>(locations.Count);

                for (var i = 0; i < locations.Count; i++)
                {
                    var loc      = locations[i];
                    var path     = loc.Path ?? string.Empty;
                    var fileName = Path.GetFileName(path);

                    items.Add
                    (
                        new DevPluginLocationItem
                        (
                            i,
                            path,
                            string.IsNullOrEmpty(fileName) ?
                                path :
                                fileName,
                            loc.IsEnabled,
                            !string.IsNullOrWhiteSpace(path) && File.Exists(path)
                        )
                    );
                }

                return items;
            }
        );

    /// <summary>
    /// 添加一个本地开发版插件 .dll 路径并触发扫描。
    /// </summary>
    /// <param name="rawPath">输入的路径。</param>
    /// <returns>操作结果。</returns>
    public CommandResult AddDevPluginLocation(string rawPath)
    {
        var path = NormalizeDevPluginPath(rawPath);
        if (!IsValidDevPluginPath(path))
            return CommandResult.Fail("请输入有效的 .dll 文件绝对路径。");

        var duplicate = false;
        this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.DevPluginLoadLocations.Any(x => string.Equals(x.Path, path, StringComparison.OrdinalIgnoreCase)))
                {
                    duplicate = true;
                    return false;
                }

                config.DevPluginLoadLocations.Add
                (
                    new DevPluginLocationSettings
                    {
                        Path      = path,
                        IsEnabled = true
                    }
                );
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

        if (duplicate)
            return CommandResult.Fail("该路径已存在。");

        this.ScanDevPlugins(false);
        return CommandResult.Ok();
    }

    /// <summary>
    /// 修改指定索引处的本地开发版插件路径并触发扫描。
    /// </summary>
    /// <param name="index">列表索引。</param>
    /// <param name="rawPath">新路径。</param>
    /// <returns>操作结果。</returns>
    public CommandResult UpdateDevPluginLocation(int index, string rawPath)
    {
        var path = NormalizeDevPluginPath(rawPath);
        if (!IsValidDevPluginPath(path))
            return CommandResult.Fail("请输入有效的 .dll 文件绝对路径。");

        string? error = null;
        var changed = this.runtime.MutateConfiguration
        (
            config =>
            {
                var list = config.DevPluginLoadLocations;

                if (index < 0 || index >= list.Count)
                {
                    error = "目标路径不存在。";
                    return false;
                }

                if (string.Equals(list[index].Path, path, StringComparison.Ordinal))
                    return false;

                for (var i = 0; i < list.Count; i++)
                {
                    if (i != index && string.Equals(list[i].Path, path, StringComparison.OrdinalIgnoreCase))
                    {
                        error = "该路径已存在。";
                        return false;
                    }
                }

                list[index].Path = path;
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

        if (error != null)
            return CommandResult.Fail(error);

        if (changed)
            this.ScanDevPlugins(false);

        return CommandResult.Ok();
    }

    /// <summary>
    /// 切换指定本地开发版插件路径的启用状态并触发扫描。
    /// </summary>
    /// <param name="index">列表索引。</param>
    /// <param name="enabled">是否启用。</param>
    public void SetDevPluginLocationEnabled(int index, bool enabled)
    {
        var changed = this.runtime.MutateConfiguration
        (
            config =>
            {
                var list = config.DevPluginLoadLocations;
                if (index < 0 || index >= list.Count || list[index].IsEnabled == enabled)
                    return false;

                list[index].IsEnabled = enabled;
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

        if (changed)
            this.ScanDevPlugins(false);
    }

    /// <summary>
    /// 移除指定索引处的本地开发版插件路径并触发扫描。
    /// </summary>
    /// <param name="index">列表索引。</param>
    public void RemoveDevPluginLocation(int index)
    {
        var changed = this.runtime.MutateConfiguration
        (
            config =>
            {
                var list = config.DevPluginLoadLocations;
                if (index < 0 || index >= list.Count)
                    return false;

                list.RemoveAt(index);
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

        if (changed)
            this.ScanDevPlugins(false);
    }

    /// <summary>
    /// 打开指定本地插件路径所在的文件夹。
    /// </summary>
    /// <param name="path">本地插件 .dll 路径。</param>
    /// <returns>是否成功发起打开。</returns>
    public bool OpenDevPluginDirectory(string path)
    {
        try
        {
            var directory = Path.GetDirectoryName(path);

            if (!string.IsNullOrEmpty(directory) && Directory.Exists(directory))
            {
                Util.OpenLink(directory);
                return true;
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "打开本地插件目录失败：{Path}", path);
        }

        return false;
    }

    private static string NormalizeDevPluginPath(string rawPath) =>
        (rawPath ?? string.Empty).Trim().Trim('"');

    private static bool IsValidDevPluginPath(string path) =>
        !string.IsNullOrEmpty(path) &&
        Path.IsPathRooted(path)     &&
        string.Equals(Path.GetExtension(path), ".dll", StringComparison.OrdinalIgnoreCase);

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
