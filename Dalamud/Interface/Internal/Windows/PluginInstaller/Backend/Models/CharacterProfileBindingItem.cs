namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 角色与插件方案 1 对 1 绑定的 UI 展示快照。
/// </summary>
internal sealed record CharacterProfileBindingItem
(
    ulong  ContentID,
    string DisplayName,
    string ServerName,
    Guid   ProfileGUID,
    string ProfileName
);
