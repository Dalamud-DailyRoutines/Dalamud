using System.Collections.Generic;
using Dalamud.Plugin.Internal.AutoUpdate;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 自动更新设置的不可变快照。
/// </summary>
/// <param name="Behavior">游戏启动时的更新行为。</param>
/// <param name="UpdateDisabledPlugins">自动更新时是否包含已禁用插件。</param>
/// <param name="UpdateDisabledPluginsOnManualUpdate">手动全部更新时是否包含已禁用插件。</param>
/// <param name="SendUpdateNotificationToChat">是否在聊天栏发送可用更新通知。</param>
/// <param name="CheckPeriodicallyForUpdates">游戏运行时是否定期检查更新。</param>
/// <param name="Rules">单插件覆写规则列表。</param>
internal sealed record AutoUpdateSettingsSnapshot
(
    AutoUpdateBehavior                Behavior,
    bool                              UpdateDisabledPlugins,
    bool                              UpdateDisabledPluginsOnManualUpdate,
    bool                              SendUpdateNotificationToChat,
    bool                              CheckPeriodicallyForUpdates,
    IReadOnlyList<AutoUpdateRuleItem> Rules
);
