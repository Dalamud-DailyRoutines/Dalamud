namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 已安装插件列表筛选条件。
/// </summary>
internal enum InstalledPluginListFilter
{
    None,
    Updateable,
    Dev,
    Enabled,
    Disabled,
    Incompatible,
    Favorite
}
