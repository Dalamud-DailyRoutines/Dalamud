namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件在单个配置合集中的归属状态。
/// </summary>
internal sealed record PluginProfileMembership
(
    Guid   ProfileGUID,
    string ProfileName,
    bool   IsProfileEnabled,
    bool   IsActiveForCurrentCharacter,
    bool   IsPluginEnabledInProfile
);
