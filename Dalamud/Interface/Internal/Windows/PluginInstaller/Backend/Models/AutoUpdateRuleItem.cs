using Dalamud.Configuration.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 单条插件自动更新覆写规则的投影模型。
/// </summary>
/// <param name="WorkingPluginID">插件工作 ID。</param>
/// <param name="PluginKey">已安装插件键（未安装时为空）。</param>
/// <param name="DisplayName">插件显示名称。</param>
/// <param name="IsInstalled">对应插件当前是否已安装。</param>
/// <param name="Kind">更新策略。</param>
internal sealed record AutoUpdateRuleItem
(
    Guid                         WorkingPluginID,
    string?                      PluginKey,
    string                       DisplayName,
    bool                         IsInstalled,
    AutoUpdatePreference.OptKind Kind
);
