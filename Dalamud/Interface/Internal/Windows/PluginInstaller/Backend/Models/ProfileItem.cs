namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件方案列表项快照。
/// </summary>
internal sealed record ProfileItem
(
    Guid   GUID,
    string Name,
    bool   IsDefault,
    bool   IsActive,
    int    EnabledPluginCount,
    bool   IsBoundToCurrentCharacter
);
