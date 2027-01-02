using System.Collections.Generic;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 插件用户偏好与标记状态服务（测试版订阅、隐藏、开发版插件选项）。
/// </summary>
internal sealed class PluginPreferenceService
{
    private readonly InstallerRuntimeContext runtime;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginPreferenceService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    public PluginPreferenceService(InstallerRuntimeContext runtime) =>
        this.runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));

    /// <summary>
    /// 设置全局是否允许接收插件测试版更新。
    /// </summary>
    /// <param name="enabled">是否启用。</param>
    public void SetGlobalTestingEnabled(bool enabled)
    {
        var changed = this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.DoPluginTest == enabled)
                    return false;

                config.DoPluginTest = enabled;
                return true;
            },
            InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Preferences,
            markCatalogDirty: true
        );

        if (changed)
            this.runtime.GetPluginManager()?.NotifyLocalCatalogChanged();
    }

    /// <summary>
    /// 清空所有已隐藏的插件记录。
    /// </summary>
    public void ClearHiddenPlugins()
    {
        var changed = this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.HiddenPluginInternalName.Count == 0)
                    return false;

                config.HiddenPluginInternalName.Clear();
                return true;
            },
            InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Preferences,
            markCatalogDirty: true
        );

        if (changed)
            this.runtime.GetPluginManager()?.NotifyLocalCatalogChanged();
    }

    /// <summary>
    /// 设置指定插件是否接收测试版更新。仅触发本地目录重算，不发起全仓库网络刷新。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="optIn">是否订阅测试版。</param>
    /// <returns>操作结果及是否需要提示降级。</returns>
    public SetTestingOptInResult SetTestingOptIn(string pluginKey, bool optIn)
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return new SetTestingOptInResult(false, false, "插件管理器尚未就绪。");

        var (localPlugin, remoteManifest) = this.runtime.WithCatalog
        (
            pm,
            currentCatalog =>
            {
                var local = currentCatalog.InstalledByKey.GetValueOrDefault(pluginKey);
                var remote = local != null ?
                                 currentCatalog.FindAvailableManifest(local) :
                                 currentCatalog.AvailableByKey.GetValueOrDefault(pluginKey);
                return (local, remote);
            }
        );

        var internalName = localPlugin?.InternalName ?? remoteManifest?.InternalName;
        if (string.IsNullOrEmpty(internalName))
            return new SetTestingOptInResult(false, false, "未找到指定插件。");

        var shouldWarnDowngrade = !optIn                                         &&
                                  remoteManifest?.TestingAssemblyVersion != null &&
                                  remoteManifest.AssemblyVersion         != null &&
                                  remoteManifest.TestingAssemblyVersion  > remoteManifest.AssemblyVersion;

        pm.SetTestingOptIn(internalName, optIn);
        pm.NotifyLocalCatalogChanged();
        this.runtime.MarkCatalogDirty(InstallerStateChangeKind.Catalog | InstallerStateChangeKind.Preferences);

        return new SetTestingOptInResult(true, shouldWarnDowngrade);
    }

    /// <summary>
    /// 设置插件隐藏状态。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="hidden">是否隐藏。</param>
    public void SetHidden(string pluginKey, bool hidden)
    {
        var internalName = this.runtime.ResolveInternalName(pluginKey);
        if (string.IsNullOrEmpty(internalName))
            return;

        this.runtime.MutateConfiguration
        (
            config => UpdateStringList(config.HiddenPluginInternalName, internalName, hidden),
            InstallerStateChangeKind.Preferences
        );
    }

    /// <summary>
    /// 更新开发版插件选项。
    /// </summary>
    /// <param name="pluginKey">插件键。</param>
    /// <param name="startOnBoot">启动时自动加载。</param>
    /// <param name="autoReload">文件变更时自动重载。</param>
    /// <param name="notifyErrors">错误通知。</param>
    public void SetDevPluginOptions
    (
        string pluginKey,
        bool?  startOnBoot  = null,
        bool?  autoReload   = null,
        bool?  notifyErrors = null
    )
    {
        if (this.runtime.FindLocalPlugin(pluginKey) is not LocalDevPlugin devPlugin)
            return;

        var changed = false;

        if (startOnBoot.HasValue && devPlugin.StartOnBoot != startOnBoot.Value)
        {
            devPlugin.StartOnBoot = startOnBoot.Value;
            changed               = true;
        }

        if (autoReload.HasValue && devPlugin.AutomaticReload != autoReload.Value)
        {
            devPlugin.AutomaticReload = autoReload.Value;
            changed                   = true;
        }

        if (notifyErrors.HasValue && devPlugin.NotifyForErrors != notifyErrors.Value)
        {
            devPlugin.NotifyForErrors = notifyErrors.Value;
            changed                   = true;
        }

        if (changed)
        {
            this.runtime.Configuration.QueueSave();
            this.runtime.InvalidateDetail();
        }
    }

    private static bool UpdateStringList(List<string> list, string value, bool present)
    {
        if (present)
        {
            if (list.Contains(value))
                return false;

            list.Add(value);
            return true;
        }

        return list.Remove(value);
    }
}
