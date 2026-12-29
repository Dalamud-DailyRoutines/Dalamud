namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件安装器后端状态变更类别。
/// </summary>
[Flags]
internal enum InstallerStateChangeKind
{
    None        = 0,
    Catalog     = 1 << 0,
    Repos       = 1 << 1,
    Profiles    = 1 << 2,
    Preferences = 1 << 3,
    Changelogs  = 1 << 4,
    All         = Catalog | Repos | Profiles | Preferences | Changelogs
}
