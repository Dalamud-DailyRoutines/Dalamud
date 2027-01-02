using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.DesignSystem;

internal static partial class UIWidgets
{
    /// <summary>
    /// 绘制全宽细分隔线。
    /// </summary>
    public static void Divider()
    {
        var start = ImGui.GetCursorScreenPos();
        var width = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        ImGui.GetWindowDrawList().AddLine
        (
            start,
            start with
            {
                X = start.X + width
            },
            UITheme.U32(UITheme.Divider),
            1f
        );
        ImGui.Dummy(new Vector2(width, 1f));
    }

    /// <summary>
    /// 绘制设置区块标题与可选弱化说明。
    /// </summary>
    /// <param name="title">区块标题。</param>
    /// <param name="description">可选弱化说明。</param>
    public static void SectionHeader(string title, string? description = null)
    {
        ImGui.TextColored(UITheme.Text, title);

        if (!string.IsNullOrEmpty(description))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + MathF.Max(1f, ImGui.GetContentRegionAvail().X));
            using (ImRaii.PushColor(ImGuiCol.Text, UITheme.TextMuted))
                ImGui.TextUnformatted(description);
            ImGui.PopTextWrapPos();
        }

        ImGuiHelpers.ScaledDummy(UITheme.ByDensity(4f, 2f));
    }

    /// <summary>
    /// 绘制左侧标题说明、右侧开关的设置行；点击整行或开关均可切换。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="title">设置项标题。</param>
    /// <param name="description">可选弱化说明。</param>
    /// <param name="value">当前开关值。</param>
    /// <param name="enabled">是否可用。</param>
    /// <param name="badge">可选标题右侧徽章文本。</param>
    /// <param name="badgeColor">徽章颜色；为空时使用强调色。</param>
    /// <param name="tooltip">悬停提示；禁用时同样显示。</param>
    /// <returns>是否被点击切换。</returns>
    public static bool SettingToggleRow
    (
        string   id,
        string   title,
        string?  description,
        bool     value,
        bool     enabled    = true,
        string?  badge      = null,
        Vector4? badgeColor = null,
        string?  tooltip    = null
    )
    {
        using var scope = ImRaii.PushId(id);
        var       scale = UITheme.Scale;
        var       padX  = UITheme.ByDensity(8f, 6f) * scale;
        var       padY  = UITheme.ByDensity(7f, 4f) * scale;
        var       start = ImGui.GetCursorScreenPos();
        var       width = MathF.Max(1f,          ImGui.GetContentRegionAvail().X);
        var       textW = MathF.Max(40f * scale, width - (padX * 2f) - ToggleWidth - (14f * scale));

        var contentH = MeasureSettingTextHeight(title, description, textW, badge);
        var rowH     = MathF.Max(UITheme.ControlHeight + (padY * 2f), contentH + (padY * 2f));

        using var disabled = ImRaii.Disabled(!enabled);
        var       clicked  = ImGui.InvisibleButton("##row", new Vector2(width, rowH));
        var       hovered  = enabled && ImGui.IsItemHovered();

        if (hovered)
            ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);

        var drawList = ImGui.GetWindowDrawList();

        if (hovered)
        {
            drawList.AddRectFilled
            (
                start,
                start + new Vector2(width, rowH),
                UITheme.U32(UITheme.RowHover),
                UITheme.Rounding
            );
        }

        var textStart = new Vector2(start.X + padX, start.Y + ((rowH - contentH) * 0.5f));
        DrawSettingText(drawList, textStart, textW, title, description, badge, badgeColor);

        var togglePos = new Vector2
        (
            start.X + width - padX - ToggleWidth,
            start.Y         + ((rowH - UITheme.ControlHeight) * 0.5f)
        );
        ImGui.SetCursorScreenPos(togglePos);
        clicked |= Toggle("##toggle", value, enabled, tooltip);

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, rowH));
        Tooltip(tooltip);
        return clicked;
    }

    /// <summary>
    /// 绘制左侧标题说明、右侧固定宽度控件的设置行；空间不足时自动将控件换行到下方。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="title">设置项标题。</param>
    /// <param name="description">可选弱化说明。</param>
    /// <param name="controlWidth">右侧控件期望宽度（像素）。</param>
    /// <param name="drawControl">绘制控件的回调；参数为控件实际可用宽度。</param>
    /// <param name="badge">可选标题右侧徽章文本。</param>
    /// <param name="badgeColor">徽章颜色；为空时使用强调色。</param>
    public static void SettingControlRow
    (
        string        id,
        string        title,
        string?       description,
        float         controlWidth,
        Action<float> drawControl,
        string?       badge      = null,
        Vector4?      badgeColor = null
    )
    {
        using var scope = ImRaii.PushId(id);
        var       scale = UITheme.Scale;
        var       padX  = UITheme.ByDensity(8f, 6f) * scale;
        var       padY  = UITheme.ByDensity(7f, 4f) * scale;
        var       gap   = 14f                       * scale;
        var       start = ImGui.GetCursorScreenPos();
        var       width = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var       inner = MathF.Max(1f, width - (padX * 2f));

        var inlineTextW = inner - controlWidth - gap;
        var stacked     = inlineTextW < 180f * scale;
        var textW = stacked ?
                        inner :
                        MathF.Max(40f * scale, inlineTextW);
        var actualControlW = stacked ?
                                 MathF.Min
                                 (
                                     inner,
                                     controlWidth > 0f ?
                                         controlWidth :
                                         inner
                                 ) :
                                 controlWidth;

        var textH    = MeasureSettingTextHeight(title, description, textW, badge);
        var drawList = ImGui.GetWindowDrawList();

        if (!stacked)
        {
            var rowH      = MathF.Max(UITheme.ControlHeight + (padY * 2f), textH + (padY           * 2f));
            var textStart = new Vector2(start.X             + padX, start.Y      + ((rowH - textH) * 0.5f));
            DrawSettingText(drawList, textStart, textW, title, description, badge, badgeColor);

            ImGui.SetCursorScreenPos
            (
                new Vector2
                (
                    start.X + width - padX - actualControlW,
                    start.Y         + ((rowH - UITheme.ControlHeight) * 0.5f)
                )
            );
            drawControl(actualControlW);

            var actualBottom = MathF.Max(start.Y + rowH, ImGui.GetItemRectMax().Y + padY);
            ImGui.SetCursorScreenPos(start);
            ImGui.Dummy(new Vector2(width, actualBottom - start.Y));
            return;
        }

        var topY = start.Y + padY;
        DrawSettingText(drawList, new Vector2(start.X + padX, topY), textW, title, description, badge, badgeColor);

        var controlY = topY + textH + (6f * scale);
        ImGui.SetCursorScreenPos(new Vector2(start.X + padX, controlY));
        drawControl(actualControlW);

        var bottom = MathF.Max(controlY + UITheme.ControlHeight, ImGui.GetItemRectMax().Y) + padY;
        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, bottom - start.Y));
    }

    /// <summary>
    /// 压入与设计系统统一的滑块配色。
    /// </summary>
    /// <returns>释放时还原颜色。</returns>
    public static ImRaii.ColorDisposable PushSliderColors() =>
        ImRaii.PushColor(ImGuiCol.FrameBg, UITheme.Control)
              .Push(ImGuiCol.FrameBgHovered,   UITheme.Hover)
              .Push(ImGuiCol.FrameBgActive,    UITheme.Pressed)
              .Push(ImGuiCol.SliderGrab,       UITheme.AccentText)
              .Push(ImGuiCol.SliderGrabActive, UITheme.Mix(UITheme.AccentText, Vector4.One, 0.15f));

    /// <summary>
    /// 绘制统一风格的浮点滑块。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="value">当前值。</param>
    /// <param name="min">最小值。</param>
    /// <param name="max">最大值。</param>
    /// <param name="format">显示格式。</param>
    /// <param name="width">宽度；为 0 时使用可用宽度。</param>
    /// <param name="flags">滑块标志。</param>
    /// <returns>值是否发生变化。</returns>
    public static bool SliderFloat
    (
        string           id,
        ref float        value,
        float            min,
        float            max,
        string           format,
        float            width = 0f,
        ImGuiSliderFlags flags = ImGuiSliderFlags.AlwaysClamp
    )
    {
        using var style  = PushInputStyle().Push(ImGuiStyleVar.FrameBorderSize, 0f);
        using var colors = PushSliderColors();
        ImGui.SetNextItemWidth
        (
            width > 0f ?
                width :
                -1f
        );
        return ImGui.SliderFloat(id, ref value, min, max, format, flags);
    }

    /// <summary>
    /// 绘制统一风格的双分量浮点滑块。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="value">当前值。</param>
    /// <param name="min">最小值。</param>
    /// <param name="max">最大值。</param>
    /// <param name="format">显示格式。</param>
    /// <param name="width">宽度；为 0 时使用可用宽度。</param>
    /// <param name="flags">滑块标志。</param>
    /// <returns>值是否发生变化。</returns>
    public static bool SliderFloat2
    (
        string           id,
        ref Vector2      value,
        float            min,
        float            max,
        string           format,
        float            width = 0f,
        ImGuiSliderFlags flags = ImGuiSliderFlags.AlwaysClamp
    )
    {
        using var style  = PushInputStyle().Push(ImGuiStyleVar.FrameBorderSize, 0f);
        using var colors = PushSliderColors();
        ImGui.SetNextItemWidth
        (
            width > 0f ?
                width :
                -1f
        );
        return ImGui.SliderFloat2(id, ref value, min, max, format, flags);
    }

    /// <summary>
    /// 绘制统一风格的 RGBA 颜色编辑控件。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="color">当前颜色值。</param>
    /// <param name="flags">颜色编辑器标志。</param>
    /// <param name="width">宽度；为 0 时使用可用宽度。</param>
    /// <returns>颜色是否发生变化。</returns>
    public static bool ColorEdit4
    (
        string              id,
        ref Vector4         color,
        ImGuiColorEditFlags flags = ImGuiColorEditFlags.AlphaBar | ImGuiColorEditFlags.AlphaPreviewHalf,
        float               width = 0f
    )
    {
        using var style  = PushInputStyle().Push(ImGuiStyleVar.FrameBorderSize, 0f);
        using var colors = PushInputColors();
        ImGui.SetNextItemWidth
        (
            width > 0f ?
                width :
                -1f
        );
        return ImGui.ColorEdit4(id, ref color, flags);
    }

    /// <summary>
    /// 绘制统一风格的整数滑块。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="value">当前值。</param>
    /// <param name="min">最小值。</param>
    /// <param name="max">最大值。</param>
    /// <param name="format">显示格式。</param>
    /// <param name="width">宽度；为 0 时使用可用宽度。</param>
    /// <param name="flags">滑块标志。</param>
    /// <returns>值是否发生变化。</returns>
    public static bool SliderInt
    (
        string           id,
        ref int          value,
        int              min,
        int              max,
        string           format = "%d",
        float            width  = 0f,
        ImGuiSliderFlags flags  = ImGuiSliderFlags.AlwaysClamp
    )
    {
        using var style  = PushInputStyle().Push(ImGuiStyleVar.FrameBorderSize, 0f);
        using var colors = PushSliderColors();
        ImGui.SetNextItemWidth
        (
            width > 0f ?
                width :
                -1f
        );
        return ImGui.SliderInt(id, ref value, min, max, format, flags);
    }

    /// <summary>
    /// 绘制带实时电平背景层的音频音量滑块。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="percent">音量百分比（0–100）。</param>
    /// <param name="level">当前峰值电平（0–1）。</param>
    /// <param name="width">滑块宽度。</param>
    /// <returns>音量是否发生变化。</returns>
    public static bool AudioLevelSlider(string id, ref float percent, float level, float width)
    {
        var drawList = ImGui.GetWindowDrawList();
        drawList.ChannelsSplit(2);
        drawList.ChannelsSetCurrent(1);

        bool changed;

        using (PushInputStyle().Push(ImGuiStyleVar.FrameBorderSize, 0f))
        using (PushSliderColors())
        using (ImRaii.PushColor(ImGuiCol.FrameBg, Vector4.Zero)
                     .Push(ImGuiCol.FrameBgHovered, Vector4.Zero)
                     .Push(ImGuiCol.FrameBgActive,  Vector4.Zero))
        {
            ImGui.SetNextItemWidth(width);
            changed = ImGui.SliderFloat(id, ref percent, 0f, 100f, "%.0f%%", ImGuiSliderFlags.AlwaysClamp);
        }

        var min      = ImGui.GetItemRectMin();
        var max      = ImGui.GetItemRectMax();
        var rounding = UITheme.Rounding;
        var hovered  = ImGui.IsItemHovered();
        var active   = ImGui.IsItemActive();

        drawList.ChannelsSetCurrent(0);

        var trackColor = active ?
                             UITheme.Pressed :
                             hovered ?
                                 UITheme.Hover :
                                 UITheme.Control;
        drawList.AddRectFilled(min, max, UITheme.U32(trackColor), rounding);

        if (level > 0f)
        {
            var clamped = Math.Clamp(level, 0f, 1f);
            var levelMax = max with
            {
                X = min.X + ((max.X - min.X) * clamped)
            };
            drawList.AddRectFilled
            (
                min,
                levelMax,
                UITheme.U32
                (
                    UITheme.Success with
                    {
                        W = 0.38f
                    }
                ),
                rounding
            );
        }

        drawList.ChannelsMerge();
        return changed;
    }

    /// <summary>
    /// 绘制统一风格的下拉选择框。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="selectedIndex">当前选中索引。</param>
    /// <param name="labels">选项标签。</param>
    /// <param name="width">宽度；为 0 时使用可用宽度。</param>
    /// <returns>选中项是否发生变化。</returns>
    public static bool Combo(string id, ref int selectedIndex, ReadOnlySpan<string> labels, float width = 0f)
    {
        if (labels.Length == 0)
            return false;

        var safeIndex = Math.Clamp(selectedIndex, 0, labels.Length - 1);
        var changed   = false;

        using var style  = PushInputStyle().Push(ImGuiStyleVar.FrameBorderSize, 0f);
        using var colors = PushInputColors();
        using var menuColors = ImRaii.PushColor(ImGuiCol.PopupBg, UITheme.Popup)
                                     .Push(ImGuiCol.Header,        UITheme.Selected)
                                     .Push(ImGuiCol.HeaderHovered, UITheme.RowHover)
                                     .Push(ImGuiCol.HeaderActive,  UITheme.Hover);
        using var menuStyle = PushMenuStyle();

        ImGui.SetNextItemWidth
        (
            width > 0f ?
                width :
                -1f
        );

        using var combo = ImRaii.Combo(id, labels[safeIndex]);
        if (!combo)
            return false;

        for (var i = 0; i < labels.Length; i++)
        {
            var isSelected = i == safeIndex;

            if (ImGui.Selectable(labels[i], isSelected) && i != selectedIndex)
            {
                selectedIndex = i;
                changed       = true;
            }

            if (isSelected)
                ImGui.SetItemDefaultFocus();
        }

        return changed;
    }

    /// <summary>
    /// 绘制统一风格的整数输入框，并在回车或失焦后报告提交。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="value">当前整数值。</param>
    /// <param name="min">最小值。</param>
    /// <param name="max">最大值。</param>
    /// <param name="width">宽度（像素）。</param>
    /// <param name="committed">用户是否按回车或结束编辑。</param>
    /// <returns>输入值是否发生变化。</returns>
    public static bool InputInt
    (
        string   id,
        ref int  value,
        int      min,
        int      max,
        float    width,
        out bool committed
    )
    {
        var  start  = ImGui.GetCursorScreenPos();
        var  height = UITheme.ControlHeight;
        bool changed;
        bool enterPressed;

        using (PushInputStyle().Push(ImGuiStyleVar.FrameBorderSize, 0f))
        using (PushInputColors())
        {
            ImGui.SetNextItemWidth(width);
            enterPressed = ImGui.InputInt(id, ref value, 1, 100, "%d", ImGuiInputTextFlags.EnterReturnsTrue);
            changed      = enterPressed || ImGui.IsItemEdited();
        }

        value = Math.Clamp(value, min, max);
        var active = ImGui.IsItemActive();
        committed = enterPressed || ImGui.IsItemDeactivatedAfterEdit();

        if (active)
        {
            ImGui.GetWindowDrawList().AddRect
            (
                start,
                start + new Vector2(width, height),
                UITheme.U32
                (
                    UITheme.AccentText with
                    {
                        W = 0.7f
                    }
                ),
                UITheme.Rounding
            );
        }

        return changed;
    }

    private static float MeasureSettingTextHeight(string title, string? description, float textWidth, string? badge)
    {
        var scale  = UITheme.Scale;
        var titleW = textWidth;
        if (!string.IsNullOrEmpty(badge))
            titleW = MathF.Max(40f * scale, textWidth - GetBadgeWidth(badge) - (8f * scale));

        var height = ImGui.CalcTextSize(title, false, titleW).Y;

        if (!string.IsNullOrEmpty(description))
            height += (2f * scale) + ImGui.CalcTextSize(description, false, textWidth).Y;

        return height;
    }

    private static void DrawSettingText
    (
        ImDrawListPtr drawList,
        Vector2       start,
        float         textWidth,
        string        title,
        string?       description,
        string?       badge,
        Vector4?      badgeColor
    )
    {
        var scale  = UITheme.Scale;
        var hasTag = !string.IsNullOrEmpty(badge);
        var titleW = hasTag ?
                         MathF.Max(40f * scale, textWidth - GetBadgeWidth(badge!) - (8f * scale)) :
                         textWidth;

        var titleSize = ImGui.CalcTextSize(title, false, titleW);
        ImGui.SetCursorScreenPos(start);

        using (ImRaii.PushColor(ImGuiCol.Text, UITheme.Text))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + titleW + scale);
            ImGui.TextUnformatted(title);
            ImGui.PopTextWrapPos();
        }

        if (hasTag)
        {
            var singleLine = titleSize.Y <= ImGui.GetTextLineHeight() * 1.25f;
            var tagPos = singleLine ?
                             start with
                             {
                                 X = start.X + MathF.Min(titleSize.X, titleW) + (8f * scale)
                             } :
                             start with
                             {
                                 X = start.X + titleW + (8f * scale)
                             };
            DrawBadge(drawList, badge!, badgeColor ?? UITheme.AccentText, tagPos);
        }

        if (string.IsNullOrEmpty(description))
            return;

        ImGui.SetCursorScreenPos
        (
            start with
            {
                Y = start.Y + titleSize.Y + (2f * scale)
            }
        );

        using (ImRaii.PushColor(ImGuiCol.Text, UITheme.TextMuted))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + textWidth + scale);
            ImGui.TextUnformatted(description);
            ImGui.PopTextWrapPos();
        }
    }
}
