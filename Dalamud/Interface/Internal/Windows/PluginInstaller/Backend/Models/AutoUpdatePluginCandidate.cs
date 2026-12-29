namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 可添加自动更新单独规则的插件候选项。
/// </summary>
/// <param name="WorkingPluginID">插件工作 ID。</param>
/// <param name="PluginKey">插件键。</param>
/// <param name="DisplayName">插件显示名称。</param>
internal sealed record AutoUpdatePluginCandidate
(
    Guid   WorkingPluginID,
    string PluginKey,
    string DisplayName
);
