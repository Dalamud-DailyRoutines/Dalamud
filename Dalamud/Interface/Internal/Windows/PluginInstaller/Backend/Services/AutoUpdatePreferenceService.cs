using System.Collections.Generic;
using System.Linq;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Core;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.AutoUpdate;
using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;

/// <summary>
/// 插件自动更新全局策略与单插件覆写规则服务。
/// </summary>
internal sealed class AutoUpdatePreferenceService
{
    private readonly InstallerRuntimeContext runtime;

    /// <summary>
    /// Initializes a new instance of the <see cref="AutoUpdatePreferenceService"/> class.
    /// </summary>
    /// <param name="runtime">共享运行时上下文。</param>
    public AutoUpdatePreferenceService(InstallerRuntimeContext runtime) =>
        this.runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));

    /// <summary>
    /// 获取当前自动更新设置与单插件覆写规则快照。
    /// </summary>
    /// <returns>不可变设置快照。</returns>
    public AutoUpdateSettingsSnapshot GetSettings()
    {
        var pm = this.runtime.GetPluginManager();

        return this.runtime.WithLock
        (() =>
            {
                var config = this.runtime.Configuration;
                var byID   = new Dictionary<Guid, LocalPlugin>();

                if (pm != null)
                {
                    var catalog = this.runtime.EnsureCatalogLocked(pm);

                    foreach (var plugin in catalog.Installed)
                    {
                        var id = plugin.EffectiveWorkingPluginId;
                        if (id != Guid.Empty)
                            byID.TryAdd(id, plugin);
                    }
                }

                var rules = new List<AutoUpdateRuleItem>(config.PluginAutoUpdatePreferences.Count);

                foreach (var pref in config.PluginAutoUpdatePreferences)
                {
                    if (byID.TryGetValue(pref.WorkingPluginId, out var plugin))
                    {
                        rules.Add
                        (
                            new AutoUpdateRuleItem
                            (
                                pref.WorkingPluginId,
                                PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId),
                                plugin.Name,
                                true,
                                pref.Kind
                            )
                        );
                    }
                    else
                    {
                        rules.Add
                        (
                            new AutoUpdateRuleItem
                            (
                                pref.WorkingPluginId,
                                null,
                                pref.WorkingPluginId.ToString("D"),
                                false,
                                pref.Kind
                            )
                        );
                    }
                }

                return new AutoUpdateSettingsSnapshot
                (
                    config.AutoUpdateBehavior ?? AutoUpdateBehavior.None,
                    config.UpdateDisabledPlugins,
                    config.UpdateDisabledPluginsOnManualUpdate,
                    config.SendUpdateNotificationToChat,
                    config.CheckPeriodicallyForUpdates,
                    rules
                );
            }
        );
    }

    /// <summary>
    /// 获取尚未设置单独更新规则的已安装非开发版插件列表。
    /// </summary>
    /// <returns>候选插件列表。</returns>
    public IReadOnlyList<AutoUpdatePluginCandidate> GetAddablePlugins()
    {
        var pm = this.runtime.GetPluginManager();
        if (pm == null)
            return [];

        return this.runtime.WithLock
        (() =>
            {
                var existing = this.runtime.Configuration.PluginAutoUpdatePreferences
                                   .Select(x => x.WorkingPluginId)
                                   .ToHashSet();
                var catalog    = this.runtime.EnsureCatalogLocked(pm);
                var candidates = new List<AutoUpdatePluginCandidate>();

                foreach (var plugin in catalog.Installed)
                {
                    if (plugin.IsDev)
                        continue;

                    var id = plugin.EffectiveWorkingPluginId;
                    if (id == Guid.Empty || existing.Contains(id))
                        continue;

                    candidates.Add
                    (
                        new AutoUpdatePluginCandidate
                        (
                            id,
                            PluginOperationKeys.GetInstalledPluginKey(plugin.EffectiveWorkingPluginId),
                            plugin.Name
                        )
                    );
                }

                candidates.Sort((a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase));
                return candidates;
            }
        );
    }

    /// <summary>
    /// 设置游戏启动时的自动更新行为。
    /// </summary>
    /// <param name="behavior">目标行为。</param>
    public void SetBehavior(AutoUpdateBehavior behavior) =>
        this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.AutoUpdateBehavior == behavior)
                    return false;

                config.AutoUpdateBehavior = behavior;
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

    /// <summary>
    /// 设置自动更新时是否包含已禁用插件。
    /// </summary>
    /// <param name="enabled">是否启用。</param>
    public void SetUpdateDisabledPlugins(bool enabled) =>
        this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.UpdateDisabledPlugins == enabled)
                    return false;

                config.UpdateDisabledPlugins = enabled;
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

    /// <summary>
    /// 设置手动全部更新时是否包含已禁用插件。
    /// </summary>
    /// <param name="enabled">是否启用。</param>
    public void SetUpdateDisabledPluginsOnManualUpdate(bool enabled) =>
        this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.UpdateDisabledPluginsOnManualUpdate == enabled)
                    return false;

                config.UpdateDisabledPluginsOnManualUpdate = enabled;
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

    /// <summary>
    /// 设置是否在聊天栏发送可用更新通知。
    /// </summary>
    /// <param name="enabled">是否启用。</param>
    public void SetSendUpdateNotificationToChat(bool enabled) =>
        this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.SendUpdateNotificationToChat == enabled)
                    return false;

                config.SendUpdateNotificationToChat = enabled;
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

    /// <summary>
    /// 设置游戏运行时是否定期检查更新。
    /// </summary>
    /// <param name="enabled">是否启用。</param>
    public void SetCheckPeriodicallyForUpdates(bool enabled) =>
        this.runtime.MutateConfiguration
        (
            config =>
            {
                if (config.CheckPeriodicallyForUpdates == enabled)
                    return false;

                config.CheckPeriodicallyForUpdates = enabled;
                return true;
            },
            InstallerStateChangeKind.Preferences
        );

    /// <summary>
    /// 设置或移除单个插件的自动更新覆写规则。
    /// </summary>
    /// <param name="workingPluginID">插件工作 ID。</param>
    /// <param name="kind">目标策略；为 <see langword="null"/> 时移除覆写并恢复跟随全局。</param>
    public void SetPluginPreference(Guid workingPluginID, AutoUpdatePreference.OptKind? kind)
    {
        if (workingPluginID == Guid.Empty)
            return;

        this.runtime.MutateConfiguration
        (
            config =>
            {
                var list     = config.PluginAutoUpdatePreferences;
                var existing = list.FirstOrDefault(x => x.WorkingPluginId == workingPluginID);

                if (kind == null)
                    return existing != null && list.Remove(existing);

                if (existing != null)
                {
                    if (existing.Kind == kind.Value)
                        return false;

                    existing.Kind = kind.Value;
                    return true;
                }

                list.Add
                (
                    new AutoUpdatePreference(workingPluginID)
                    {
                        Kind = kind.Value
                    }
                );
                return true;
            },
            InstallerStateChangeKind.Preferences
        );
    }
}
