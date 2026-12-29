namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Design;

/// <summary>
/// 按钮层级。
/// </summary>
internal enum ButtonKind
{
    /// <summary>
    /// 主操作：每行、每个页头最多一个。
    /// </summary>
    Primary,

    /// <summary>
    /// 次要操作。
    /// </summary>
    Secondary,

    /// <summary>
    /// 文字操作：提示条、任务栏等低干扰场景。
    /// </summary>
    Ghost,

    /// <summary>
    /// 危险操作：仅用于确认弹窗。
    /// </summary>
    Danger
}
