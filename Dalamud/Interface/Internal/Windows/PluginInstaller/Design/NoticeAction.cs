namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Design;

/// <summary>
/// 提示条右侧的操作。
/// </summary>
/// <param name="Label">操作文本；为空时不绘制。</param>
/// <param name="Enabled">是否可点击。</param>
internal readonly record struct NoticeAction
(
    string? Label,
    bool    Enabled = true
);
