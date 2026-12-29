namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 合集中声明的单个插件条目。
/// </summary>
internal sealed record PresetPluginItem
(
    Guid   WorkingPluginID,
    string InternalName,
    string DisplayName,
    bool   TargetEnabled,
    bool   IsInstalled,
    bool   IsCurrentlyLoaded,
    bool   IsCurrentlyWanted
);
