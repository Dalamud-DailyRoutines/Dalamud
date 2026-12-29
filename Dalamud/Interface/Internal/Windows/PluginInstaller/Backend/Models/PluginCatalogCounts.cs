namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件目录统计计数快照。
/// </summary>
internal readonly record struct PluginCatalogCounts
(
    int  Installed,
    int  Updatable,
    int  Enabled,
    int  Disabled,
    int  Incompatible,
    int  Favorite,
    int  Testing,
    int  Dev,
    bool HasDevPlugins,
    bool HasHiddenPlugins,
    int  ReadyUpdatable = 0
);
