using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;

namespace Dalamud.Interface.Internal.Windows.StyleEditor;

/// <summary>
///     样式编辑器页面抽象基类。
/// </summary>
internal abstract class StyleEditorPageBase
{
    /// <summary>
    ///     Gets 页面标识。
    /// </summary>
    public abstract StyleEditorPageKind Kind { get; }

    /// <summary>
    ///     Gets 页面显示标题。
    /// </summary>
    public abstract string Title { get; }

    /// <summary>
    ///     Gets 页面侧栏图标。
    /// </summary>
    public abstract FontAwesomeIcon Icon { get; }

    /// <summary>
    ///     Gets a value indicating whether 页头右侧显示当前样式快速切换下拉框。
    /// </summary>
    public virtual bool ShowStyleSwitcher => false;

    /// <summary>
    ///     获取侧栏右侧辅助计数文本。
    /// </summary>
    /// <param name="state">共享状态。</param>
    /// <returns>计数文本；无需显示时为空。</returns>
    public virtual string? GetSidebarTrailing(StyleEditorState state) => null;

    /// <summary>
    ///     获取页头标题右侧的弱化说明文本。
    /// </summary>
    /// <param name="state">共享状态。</param>
    /// <returns>说明文本；无需显示时为空。</returns>
    public virtual string? GetTitleDetail(StyleEditorState state) => null;

    /// <summary>
    ///     页面打开或切换为当前页时调用。
    /// </summary>
    public virtual void OnOpen()
    {
        // ignored
    }

    /// <summary>
    ///     页面关闭或切换离开时调用。
    /// </summary>
    public virtual void OnClose()
    {
        // ignored
    }

    /// <summary>
    ///     绘制页头右侧附加操作按钮，返回剩余可供标题与切换器使用的右边界 X 坐标。
    /// </summary>
    /// <param name="state">共享状态。</param>
    /// <param name="headerStart">页头左上角屏幕坐标。</param>
    /// <param name="rightX">页头当前可用右边界 X 坐标。</param>
    /// <returns>新的右边界 X 坐标。</returns>
    public virtual float DrawHeaderActions(StyleEditorState state, Vector2 headerStart, float rightX) => rightX;

    /// <summary>
    ///     绘制页面主体内容。
    /// </summary>
    /// <param name="state">共享状态。</param>
    public abstract void Draw(StyleEditorState state);

    /// <summary>
    ///     绘制页面关联的模态弹窗。
    /// </summary>
    /// <param name="state">共享状态。</param>
    public virtual void DrawModals(StyleEditorState state)
    {
        // ignored
    }

    /// <summary>
    ///     当当前选中为内置样式时绘制只读提醒条与一键复制操作。
    /// </summary>
    /// <param name="state">共享状态。</param>
    /// <param name="id">提示条控件标识。</param>
    protected static void DrawBuiltInNotice(StyleEditorState state, string id)
    {
        if (!state.IsActiveBuiltIn)
            return;

        if (UIWidgets.Notice(id, NoticeTone.Warning, "当前为内置样式，无法直接修改。", new NoticeAction("复制为自定义样式")) == 0)
            state.DuplicateAsEditable(state.ActiveStyle);

        ImGuiHelpers.ScaledDummy(8f);
    }

    /// <summary>
    ///     绘制固定宽度的单项还原图标按钮占位。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="isVisible">是否显示按钮。</param>
    /// <param name="enabled">是否可点击。</param>
    /// <param name="tooltip">悬停提示文本。</param>
    /// <returns>是否被点击。</returns>
    protected static bool DrawResetButton(string id, bool isVisible, bool enabled, string tooltip = "还原默认值")
    {
        var size = UIWidgets.IconButtonSize;

        if (!isVisible)
        {
            ImGui.Dummy(new Vector2(size, size));
            return false;
        }

        return UIWidgets.IconButton(id, FontAwesomeIcon.Undo, tooltip, UITheme.TextMuted, enabled);
    }
}
