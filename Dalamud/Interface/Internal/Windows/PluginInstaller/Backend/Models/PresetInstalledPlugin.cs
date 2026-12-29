namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 合集编辑选择器中的已安装插件摘要。
/// </summary>
internal sealed record PresetInstalledPlugin
(
    Guid   WorkingPluginID,
    string InternalName,
    string DisplayName,
    string Author,
    string VersionText,
    bool   IsLoaded,
    bool   IsWanted,
    bool   IsDev
);
