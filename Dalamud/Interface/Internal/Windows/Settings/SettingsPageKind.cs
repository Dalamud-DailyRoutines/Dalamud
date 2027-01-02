namespace Dalamud.Interface.Internal.Windows.Settings;

/// <summary>
/// 设置窗口内部页面标识。
/// </summary>
internal enum SettingsPageKind
{
    /// <summary>
    /// 常规。
    /// </summary>
    General,

    /// <summary>
    /// 界面外观。
    /// </summary>
    LookAndFeel,

    /// <summary>
    /// 音频。
    /// </summary>
    Audio,

    /// <summary>
    /// 基本情报。
    /// </summary>
    ServerInfoBar,

    /// <summary>
    /// 道具帮助。
    /// </summary>
    Tooltips,

    /// <summary>
    /// 其他。
    /// </summary>
    Experimental
}
