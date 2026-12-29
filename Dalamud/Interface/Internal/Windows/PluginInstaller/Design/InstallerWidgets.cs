using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Design;

/// <summary>
/// 插件安装器统一控件集。
/// </summary>
internal static class InstallerWidgets
{
    /// <summary>
    /// Gets 图标按钮的边长（像素）。
    /// </summary>
    public static float IconButtonSize => InstallerTheme.ControlHeight;

    /// <summary>
    /// Gets 开关宽度（像素）。
    /// </summary>
    public static float ToggleWidth => TOGGLE_BASE_WIDTH * InstallerTheme.Scale;

    /// <summary>
    /// 计算文字按钮宽度。
    /// </summary>
    /// <param name="text">按钮文本。</param>
    /// <param name="icon">可选图标。</param>
    /// <returns>宽度（像素）。</returns>
    public static float GetButtonWidth(string text, FontAwesomeIcon? icon = null)
    {
        var scale = InstallerTheme.Scale;
        var width = ImGui.CalcTextSize(text).X + (22f * scale);
        return icon is { } value ?
                   width + CalcIconSize(value).X + (6f * scale) :
                   width;
    }

    /// <summary>
    /// 绘制文字按钮。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="text">按钮文本。</param>
    /// <param name="kind">按钮层级。</param>
    /// <param name="icon">可选图标。</param>
    /// <param name="enabled">是否可用。</param>
    /// <param name="tooltip">悬停提示；禁用时同样显示。</param>
    /// <param name="width">固定宽度；为 0 时按内容计算。</param>
    /// <returns>是否被点击。</returns>
    public static bool Button
    (
        string           id,
        string           text,
        ButtonKind       kind    = ButtonKind.Secondary,
        FontAwesomeIcon? icon    = null,
        bool             enabled = true,
        string?          tooltip = null,
        float            width   = 0f
    )
    {
        var scale = InstallerTheme.Scale;
        var size = new Vector2
        (
            width > 0f ?
                width :
                GetButtonWidth(text, icon),
            InstallerTheme.ControlHeight
        );
        var colors = GetButtonColors(kind);

        using var disabled = ImRaii.Disabled(!enabled);
        var       clicked  = DrawButtonBase(id, size, colors.Fill, colors.Hover, colors.Active);

        var min      = ImGui.GetItemRectMin();
        var drawList = ImGui.GetWindowDrawList();
        var iconSize = icon is { } iconValue ?
                           CalcIconSize(iconValue) :
                           Vector2.Zero;
        var iconAdvance = icon.HasValue ?
                              iconSize.X + (6f * scale) :
                              0f;
        var label   = InstallerText.Fit(text, size.X - iconAdvance - (8f * scale));
        var x       = min.X + ((size.X - iconAdvance - label.Width) * 0.5f);
        var centerY = min.Y + (size.Y                               * 0.5f);
        var color   = InstallerTheme.U32(colors.Foreground);

        if (icon is { } drawnIcon)
            DrawIcon(drawList, drawnIcon, new Vector2(x + (iconSize.X * 0.5f), centerY), colors.Foreground);

        if (label.Text != null)
            drawList.AddText(new Vector2(x + iconAdvance, centerY - (ImGui.GetTextLineHeight() * 0.5f)), color, label.Text);

        Tooltip
        (
            tooltip ??
            (label.IsTruncated ?
                 text :
                 null)
        );
        return clicked;
    }

    /// <summary>
    /// 绘制无底色图标按钮。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="icon">图标。</param>
    /// <param name="tooltip">悬停提示；图标按钮必须提供。</param>
    /// <param name="color">图标颜色；为空时使用次级文本色。</param>
    /// <param name="enabled">是否可用。</param>
    /// <param name="selected">是否处于选中（按下）状态。</param>
    /// <param name="filled">是否带底色，用于与输入框并排的工具按钮。</param>
    /// <returns>是否被点击。</returns>
    public static bool IconButton
    (
        string          id,
        FontAwesomeIcon icon,
        string          tooltip,
        Vector4?        color    = null,
        bool            enabled  = true,
        bool            selected = false,
        bool            filled   = false
    )
    {
        var size = new Vector2(IconButtonSize);
        var fill = (selected, filled) switch
        {
            (true, _) => InstallerTheme.Selected,
            (_, true) => InstallerTheme.Control,
            _         => Vector4.Zero
        };
        var foreground = color ??
                         (selected ?
                              InstallerTheme.AccentText :
                              InstallerTheme.TextSecondary);

        using var disabled = ImRaii.Disabled(!enabled);
        var clicked = DrawButtonBase
        (
            id,
            size,
            fill,
            selected ?
                InstallerTheme.AccentText with
                {
                    W = 0.24f
                } :
                InstallerTheme.Hover,
            InstallerTheme.Pressed
        );
        DrawIcon(ImGui.GetWindowDrawList(), icon, ImGui.GetItemRectMin() + (size * 0.5f), foreground);
        Tooltip(tooltip);
        return clicked;
    }

    /// <summary>
    /// 绘制开关。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="value">当前值。</param>
    /// <param name="enabled">是否可用。</param>
    /// <param name="tooltip">悬停提示；禁用时同样显示。</param>
    /// <returns>是否被点击；调用方据此切换取值。</returns>
    public static bool Toggle(string id, bool value, bool enabled = true, string? tooltip = null)
    {
        var scale   = InstallerTheme.Scale;
        var hitSize = new Vector2(ToggleWidth, InstallerTheme.ControlHeight);

        using var disabled  = ImRaii.Disabled(!enabled);
        var       clicked   = DrawButtonBase(id, hitSize, Vector4.Zero, Vector4.Zero, Vector4.Zero);
        var       isHovered = ImGui.IsItemHovered();

        var progress = Animate
        (
            ImGuiP.GetItemID(),
            value ?
                1f :
                0f,
            TOGGLE_ANIMATION_SECONDS
        );
        var trackSize  = new Vector2(ToggleWidth, TOGGLE_BASE_HEIGHT * scale);
        var min        = ImGui.GetItemRectMin() + new Vector2(0f, (hitSize.Y - trackSize.Y) * 0.5f);
        var radius     = trackSize.Y * 0.5f;
        var knobRadius = radius - (2.5f * scale);
        var drawList   = ImGui.GetWindowDrawList();

        var off = InstallerTheme.Text with
        {
            W = isHovered ?
                    0.28f :
                    0.20f
        };
        var on = isHovered ?
                     InstallerTheme.Mix(InstallerTheme.ToggleOn, Vector4.One, 0.12f) :
                     InstallerTheme.ToggleOn;
        drawList.AddRectFilled(min, min + trackSize, InstallerTheme.U32(Vector4.Lerp(off, on, progress)), radius);

        var knobX = min.X + radius + ((trackSize.X - (radius * 2f)) * progress);
        var knob  = Vector4.Lerp(InstallerTheme.TextSecondary, Vector4.One, progress);
        drawList.AddCircleFilled(new Vector2(knobX, min.Y + radius), knobRadius, InstallerTheme.U32(knob), 24);

        Tooltip(tooltip);
        return clicked;
    }

    /// <summary>
    /// 绘制带说明文字的开关，点击开关或文字均可切换。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="label">说明文字。</param>
    /// <param name="value">当前值。</param>
    /// <param name="enabled">是否可用。</param>
    /// <param name="tooltip">悬停提示；禁用时同样显示。</param>
    /// <returns>是否被点击；调用方据此切换取值。</returns>
    public static bool ToggleRow(string id, string label, bool value, bool enabled = true, string? tooltip = null)
    {
        using var disabled = ImRaii.Disabled(!enabled);
        var       scale    = InstallerTheme.Scale;
        var       clicked  = Toggle(id, value, enabled, tooltip);
        ImGui.SameLine(0f, 10f * scale);

        var labelStart = ImGui.GetCursorScreenPos();
        var labelSize  = new Vector2(ImGui.CalcTextSize(label).X, InstallerTheme.ControlHeight);
        clicked |= ImGui.InvisibleButton($"{id}_label", labelSize);

        var hovered = enabled && ImGui.IsItemHovered();
        if (hovered)
            ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);

        var textColor = hovered ?
                            InstallerTheme.Text :
                            InstallerTheme.TextSecondary;
        ImGui.GetWindowDrawList().AddText
        (
            labelStart with
            {
                Y = labelStart.Y + ((labelSize.Y - ImGui.GetTextLineHeight()) * 0.5f)
            },
            InstallerTheme.U32(textColor),
            label
        );
        Tooltip(tooltip);
        return clicked;
    }

    /// <summary>
    /// 绘制横向分段选择控件。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="selectedIndex">当前选中索引。</param>
    /// <param name="labels">选项标签列表。</param>
    /// <param name="newIndex">输出变更后的选中索引。</param>
    /// <param name="width">总宽度；为 0 时按内容自适应。</param>
    /// <returns>选中项是否发生变化。</returns>
    public static bool SegmentedControl
    (
        string               id,
        int                  selectedIndex,
        ReadOnlySpan<string> labels,
        out int              newIndex,
        float                width = 0f
    )
    {
        newIndex = selectedIndex;
        if (labels.Length == 0)
            return false;

        using var scope    = ImRaii.PushId(id);
        var       scale    = InstallerTheme.Scale;
        var       pad      = 2f * scale;
        var       height   = InstallerTheme.ControlHeight;
        var       innerH   = height - (pad * 2f);
        var       rounding = InstallerTheme.Rounding;
        var       drawList = ImGui.GetWindowDrawList();
        var       start    = ImGui.GetCursorScreenPos();

        var maxLabelW = 0f;
        foreach (var label in labels)
            maxLabelW = MathF.Max(maxLabelW, ImGui.CalcTextSize(label).X);

        var minSegW = maxLabelW + (18f * scale);
        var totalW = width > 0f ?
                         width :
                         (minSegW * labels.Length) + (pad * 2f);
        var segW = (totalW - (pad * 2f)) / labels.Length;

        drawList.AddRectFilled(start, start + new Vector2(totalW, height), InstallerTheme.U32(InstallerTheme.Control), rounding);

        var changed = false;

        for (var i = 0; i < labels.Length; i++)
        {
            var segMin = new Vector2(start.X  + pad + (i * segW), start.Y  + pad);
            var segMax = new Vector2(segMin.X + segW,             segMin.Y + innerH);

            ImGui.SetCursorScreenPos(segMin);

            if (ImGui.InvisibleButton($"##seg{i}", new Vector2(segW, innerH)) && i != selectedIndex)
            {
                newIndex = i;
                changed  = true;
            }

            var hovered  = ImGui.IsItemHovered();
            var selected = i == selectedIndex;

            if (hovered)
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);

            if (selected)
            {
                drawList.AddRectFilled(segMin, segMax, InstallerTheme.U32(InstallerTheme.Selected), MathF.Max(2f, rounding - (1f * scale)));
            }
            else if (hovered)
            {
                drawList.AddRectFilled(segMin, segMax, InstallerTheme.U32(InstallerTheme.Hover), MathF.Max(2f, rounding - (1f * scale)));
            }

            var fitted = InstallerText.Fit(labels[i], MathF.Max(1f, segW - (8f * scale)));
            var textPos = new Vector2
            (
                segMin.X + ((segW   - fitted.Width)              * 0.5f),
                segMin.Y + ((innerH - ImGui.GetTextLineHeight()) * 0.5f)
            );
            drawList.AddText
            (
                textPos,
                InstallerTheme.U32
                (
                    selected ?
                        InstallerTheme.AccentText :
                        hovered ?
                            InstallerTheme.Text :
                            InstallerTheme.TextSecondary
                ),
                fitted.Text ?? string.Empty
            );
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(totalW, height));
        return changed;
    }

    /// <summary>
    /// 绘制下划线式轻量分页栏。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="selectedIndex">当前选中索引。</param>
    /// <param name="labels">分页标签列表。</param>
    /// <param name="newIndex">输出变更后的选中索引。</param>
    /// <returns>是否切换了分页。</returns>
    public static bool UnderlineTabs
    (
        string               id,
        int                  selectedIndex,
        ReadOnlySpan<string> labels,
        out int              newIndex
    )
    {
        newIndex = selectedIndex;
        if (labels.Length == 0)
            return false;

        using var scope    = ImRaii.PushId(id);
        var       scale    = InstallerTheme.Scale;
        var       drawList = ImGui.GetWindowDrawList();
        var       start    = ImGui.GetCursorScreenPos();
        var       availW   = ImGui.GetContentRegionAvail().X;
        var       height   = InstallerTheme.ControlHeight;
        var       x        = start.X;
        var       changed  = false;

        drawList.AddLine
        (
            start with
            {
                Y = start.Y + height
            },
            new Vector2(start.X + availW, start.Y + height),
            InstallerTheme.U32(InstallerTheme.Divider),
            1f
        );

        for (var i = 0; i < labels.Length; i++)
        {
            var label = labels[i];
            var textW = ImGui.CalcTextSize(label).X;
            var tabW  = textW + (16f * scale);
            var tabMin = start with
            {
                X = x
            };

            ImGui.SetCursorScreenPos(tabMin);

            if (ImGui.InvisibleButton($"##tab{i}", new Vector2(tabW, height)) && i != selectedIndex)
            {
                newIndex = i;
                changed  = true;
            }

            var hovered  = ImGui.IsItemHovered();
            var selected = i == selectedIndex;

            if (hovered)
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);

            var color = selected ?
                            InstallerTheme.AccentText :
                            hovered ?
                                InstallerTheme.Text :
                                InstallerTheme.TextSecondary;
            drawList.AddText
            (
                new Vector2(x + (8f * scale), start.Y + ((height - ImGui.GetTextLineHeight()) * 0.5f)),
                InstallerTheme.U32(color),
                label
            );

            if (selected)
            {
                drawList.AddRectFilled
                (
                    new Vector2(x + (4f * scale), start.Y + height - (2f * scale)),
                    new Vector2(x                         + tabW   - (4f * scale), start.Y + height),
                    InstallerTheme.U32(InstallerTheme.AccentText),
                    1f
                );
            }

            x += tabW + (4f * scale);
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(availW, height + (2f * scale)));
        return changed;
    }

    /// <summary>
    /// 绘制与同行控件垂直居中的文本。
    /// </summary>
    /// <param name="text">文本。</param>
    /// <param name="color">颜色。</param>
    public static void InlineText(string text, Vector4 color)
    {
        var start = ImGui.GetCursorScreenPos();
        var size  = new Vector2(ImGui.CalcTextSize(text).X, InstallerTheme.ControlHeight);
        ImGui.Dummy(size);
        ImGui.GetWindowDrawList().AddText
        (
            start with
            {
                Y = start.Y + ((size.Y - ImGui.GetTextLineHeight()) * 0.5f)
            },
            InstallerTheme.U32(color),
            text
        );
    }

    /// <summary>
    /// 绘制搜索框：图标内嵌左侧，非空时在右侧显示清空按钮。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="hint">占位文本。</param>
    /// <param name="text">搜索文本。</param>
    /// <param name="width">宽度（像素）。</param>
    /// <returns>文本是否发生变化（含清空）。</returns>
    public static bool SearchBox(string id, string hint, ref string text, float width)
    {
        using var searchId = ImRaii.PushId(id);
        var       scale    = InstallerTheme.Scale;
        var       height   = InstallerTheme.ControlHeight;
        var       start    = ImGui.GetCursorScreenPos();
        var       hasText  = text.Length > 0;
        var trailing = hasText ?
                           height :
                           0f;
        var drawList = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(start, start              + new Vector2(width,         height), InstallerTheme.U32(InstallerTheme.Control), InstallerTheme.Rounding);
        DrawIcon(drawList, FontAwesomeIcon.Search, start + new Vector2(height * 0.5f, height * 0.5f), InstallerTheme.TextMuted);

        bool changed;
        ImGui.SetCursorScreenPos(start + new Vector2(height, 0f));
        ImGui.SetNextItemWidth(MathF.Max(20f * scale, width - height - trailing));

        using (PushInputStyle())
        using (ImRaii.PushColor(ImGuiCol.FrameBg, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgHovered, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgActive, Vector4.Zero))
        using (ImRaii.PushStyle(ImGuiStyleVar.FrameBorderSize, 0f))
        {
            changed = ImGui.InputTextWithHint("##input", hint, ref text, 256, ImGuiInputTextFlags.AutoSelectAll);
        }

        var isActive = ImGui.IsItemActive();
        var clear    = isActive && ImGui.IsKeyPressed(ImGuiKey.Escape);

        if (hasText)
        {
            ImGui.SetCursorScreenPos(start + new Vector2(width - height, 0f));
            clear |= IconButton("##clear", FontAwesomeIcon.Times, "清空搜索", InstallerTheme.TextMuted);
        }

        if (isActive)
            drawList.AddRect
            (
                start,
                start + new Vector2(width, height),
                InstallerTheme.U32
                (
                    InstallerTheme.AccentText with
                    {
                        W = 0.7f
                    }
                ),
                InstallerTheme.Rounding
            );

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, height));

        if (clear && text.Length > 0)
        {
            text = string.Empty;
            return true;
        }

        return changed;
    }

    /// <summary>
    /// 绘制提示条：左侧语气图标与文本，右侧文字操作。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="tone">语气。</param>
    /// <param name="text">提示文本，过长时自动换行。</param>
    /// <param name="actions">操作列表，按从左到右排列。</param>
    /// <returns>被点击的操作序号；未点击时为 -1。</returns>
    public static int Notice(string id, NoticeTone tone, string text, params ReadOnlySpan<NoticeAction> actions)
    {
        using var noticeId      = ImRaii.PushId(id);
        var       scale         = InstallerTheme.Scale;
        var       start         = ImGui.GetCursorScreenPos();
        var       width         = ImGui.GetContentRegionAvail().X;
        var       controlHeight = InstallerTheme.ControlHeight;
        var (icon, color) = GetToneVisual(tone);

        var actionsWidth = 0f;

        foreach (var action in actions)
        {
            if (!string.IsNullOrEmpty(action.Label))
                actionsWidth += GetButtonWidth(action.Label);
        }

        var padX        = 10f * scale;
        var padY        = 3f  * scale;
        var textX       = padX  + (22f * InstallerTheme.GlyphScale);
        var inlineWidth = width - textX - actionsWidth - padX;

        // 空间不足时操作换到文本下方，避免文本被挤成窄列
        var stacked = actionsWidth > 0f && inlineWidth < 150f * scale && ImGui.CalcTextSize(text).X > inlineWidth;
        var textWidth = MathF.Max
        (
            40f * scale,
            stacked ?
                width - textX - padX :
                inlineWidth
        );
        var textHeight    = ImGui.CalcTextSize(text, false, textWidth).Y;
        var textRowHeight = MathF.Max(controlHeight, textHeight + (6f * scale));
        var height = textRowHeight +
                     (padY * 2f)   +
                     (stacked ?
                          controlHeight :
                          0f);

        var drawList = ImGui.GetWindowDrawList();
        drawList.AddRectFilled
        (
            start,
            start + new Vector2(width, height),
            InstallerTheme.U32
            (
                color with
                {
                    W = 0.11f
                }
            ),
            InstallerTheme.Rounding
        );
        DrawIcon(drawList, icon, start + new Vector2(padX + (7f * InstallerTheme.GlyphScale), padY + (controlHeight * 0.5f)), color);

        ImGui.SetCursorScreenPos(start + new Vector2(textX, padY + ((textRowHeight - textHeight) * 0.5f)));

        using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.Text))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + textWidth + scale);
            ImGui.TextUnformatted(text);
            ImGui.PopTextWrapPos();
        }

        var clicked = -1;
        var x = stacked ?
                    start.X + textX - (11f               * scale) :
                    start.X + width - actionsWidth - (4f * scale);
        var y = start.Y +
                padY    +
                (stacked ?
                     textRowHeight :
                     0f);

        for (var i = 0; i < actions.Length; i++)
        {
            var action = actions[i];
            if (string.IsNullOrEmpty(action.Label))
                continue;

            ImGui.SetCursorScreenPos(new Vector2(x, y));
            if (Button($"##action{i}", action.Label, ButtonKind.Ghost, enabled: action.Enabled))
                clicked = i;
            x += GetButtonWidth(action.Label);
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, height));
        return clicked;
    }

    /// <summary>
    /// 绘制带底色的文本面板，高度随内容变化。
    /// </summary>
    /// <param name="title">面板标题。</param>
    /// <param name="text">正文。</param>
    /// <param name="fill">底色。</param>
    public static void TextPanel(string title, string text, Vector4 fill)
    {
        var padding     = ImGuiHelpers.ScaledVector2(12f, 10f);
        var start       = ImGui.GetCursorScreenPos();
        var width       = MathF.Max(40f * InstallerTheme.Scale, ImGui.GetContentRegionAvail().X);
        var wrapWidth   = width                     - (padding.X * 2f);
        var titleHeight = ImGui.GetTextLineHeight() + (6f        * InstallerTheme.Scale);
        var size        = new Vector2(width, (padding.Y * 2f) + titleHeight + ImGui.CalcTextSize(text, false, wrapWidth).Y);
        ImGui.GetWindowDrawList().AddRectFilled(start, start + size, InstallerTheme.U32(fill), InstallerTheme.Rounding);

        ImGui.SetCursorScreenPos(start + padding);
        ImGui.TextColored(InstallerTheme.Text, title);
        ImGui.SetCursorScreenPos(start              + padding   + new Vector2(0f, titleHeight));
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + wrapWidth + 1f);
        using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.TextSecondary))
            ImGui.TextUnformatted(text);
        ImGui.PopTextWrapPos();

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(size);
    }

    /// <summary>
    /// 绘制居中的空状态。
    /// </summary>
    /// <param name="icon">图标。</param>
    /// <param name="title">标题。</param>
    /// <param name="hint">下一步提示；可为空。</param>
    /// <param name="actionLabel">操作按钮文本；可为空。</param>
    /// <returns>操作按钮是否被点击。</returns>
    public static bool EmptyState(FontAwesomeIcon icon, string title, string? hint = null, string? actionLabel = null)
    {
        var scale      = InstallerTheme.Scale;
        var avail      = ImGui.GetContentRegionAvail();
        var iconCenter = ImGui.GetCursorScreenPos() + new Vector2(avail.X * 0.5f, MathF.Max(48f * scale, avail.Y * 0.28f));
        DrawIcon(ImGui.GetWindowDrawList(), icon, iconCenter, InstallerTheme.TextMuted, 2f);

        ImGui.SetCursorScreenPos(new Vector2(ImGui.GetCursorScreenPos().X, iconCenter.Y + (30f * scale)));
        CenteredText(title, InstallerTheme.Text);
        if (!string.IsNullOrEmpty(hint))
            CenteredText(hint, InstallerTheme.TextMuted);

        if (string.IsNullOrEmpty(actionLabel))
            return false;

        ImGuiHelpers.ScaledDummy(6f);
        ImGui.SetCursorPosX(ImGui.GetCursorPosX() + MathF.Max(0f, (avail.X - GetButtonWidth(actionLabel)) * 0.5f));
        return Button("##empty_action", actionLabel, ButtonKind.Primary);
    }

    /// <summary>
    /// 计算完整显示一个展开的导航项所需的宽度。
    /// </summary>
    /// <param name="label">名称。</param>
    /// <param name="trailing">右侧文字；可为空。</param>
    /// <returns>宽度（像素）。</returns>
    public static float GetNavItemWidth(string label, string? trailing)
    {
        var width = ImGui.CalcTextSize(label).X + (NAV_TEXT_LEFT * InstallerTheme.GlyphScale) + (NAV_PADDING_RIGHT * InstallerTheme.Scale);
        if (!string.IsNullOrEmpty(trailing))
            width += ImGui.CalcTextSize(trailing).X + (NAV_TRAILING_GAP * InstallerTheme.Scale);
        return MathF.Ceiling(width);
    }

    /// <summary>
    /// 获取导航项图标中心相对左边缘的偏移。
    /// </summary>
    /// <param name="expansion">展开程度，0 为图标条。</param>
    /// <returns>偏移（像素）。</returns>
    public static float GetNavIconCenter(float expansion) =>
        float.Lerp(NAV_RAIL_ICON_CENTER * InstallerTheme.Scale, NAV_ICON_CENTER * InstallerTheme.GlyphScale, expansion);

    /// <summary>
    /// 绘制侧栏导航项。
    /// </summary>
    /// <param name="id">控件标识。</param>
    /// <param name="icon">图标。</param>
    /// <param name="label">文本。</param>
    /// <param name="trailing">右侧计数或状态；可为空。</param>
    /// <param name="selected">是否为当前页。</param>
    /// <param name="trailingColor">右侧文本颜色；为空时使用弱化色。</param>
    /// <param name="expansion">展开程度：1 显示完整内容；0 仅显示图标，文本与计数改由悬停提示给出；其间为过渡。</param>
    /// <param name="hasChevron">是否在右侧绘制展开箭头并为其预留宽度。</param>
    /// <returns>是否被点击。</returns>
    public static bool NavItem
    (
        string          id,
        FontAwesomeIcon icon,
        string          label,
        string?         trailing,
        bool            selected,
        Vector4?        trailingColor = null,
        float           expansion     = 1f,
        bool            hasChevron    = false
    )
    {
        var scale = InstallerTheme.Scale;
        var size  = new Vector2(MathF.Max(1f, ImGui.GetContentRegionAvail().X), InstallerTheme.ControlHeight);
        var clicked = DrawButtonBase
        (
            id,
            size,
            selected ?
                InstallerTheme.Selected :
                Vector4.Zero,
            selected ?
                InstallerTheme.Selected :
                InstallerTheme.RowHover,
            InstallerTheme.Hover
        );

        var min      = ImGui.GetItemRectMin();
        var drawList = ImGui.GetWindowDrawList();
        var centerY  = min.Y   + (size.Y                    * 0.5f);
        var textY    = centerY - (ImGui.GetTextLineHeight() * 0.5f);
        var iconX    = min.X   + GetNavIconCenter(expansion);
        var iconColor = selected ?
                            InstallerTheme.AccentText :
                            Vector4.Lerp(InstallerTheme.TextSecondary, InstallerTheme.TextMuted, expansion);
        DrawIcon(drawList, icon, new Vector2(iconX, centerY), iconColor, float.Lerp(0.95f, 0.86f, expansion));

        // 收起时用圆点保留“有更新 / 有失败”这类需要处理的信号
        if (expansion < 1f && trailingColor is { } signal && !string.IsNullOrEmpty(trailing))
        {
            var dotOffset = MathF.Min(9f * InstallerTheme.GlyphScale, (NAV_RAIL_ICON_CENTER - 4f) * scale);
            drawList.AddCircleFilled
            (
                new Vector2(iconX + dotOffset, centerY - (7f * InstallerTheme.GlyphScale)),
                3.5f * scale,
                InstallerTheme.U32
                (
                    signal with
                    {
                        W = signal.W * (1f - expansion)
                    }
                ),
                16
            );
        }

        if (expansion <= 0f)
        {
            Tooltip
            (
                string.IsNullOrEmpty(trailing) ?
                    label :
                    $"{label}  {trailing}"
            );
            return clicked;
        }

        using var alpha = PushAlpha(expansion);
        var       right = min.X + size.X - (NAV_PADDING_RIGHT * scale);

        if (hasChevron)
        {
            var chevronCenterX = min.X + size.X - (13f * InstallerTheme.GlyphScale);
            DrawIcon(drawList, FontAwesomeIcon.ChevronRight, new Vector2(chevronCenterX, centerY), InstallerTheme.TextMuted, 0.7f);
            right = chevronCenterX - (8f * InstallerTheme.GlyphScale);
        }

        if (!string.IsNullOrEmpty(trailing))
        {
            right -= ImGui.CalcTextSize(trailing).X;
            drawList.AddText(new Vector2(right, textY), InstallerTheme.U32(trailingColor ?? InstallerTheme.TextMuted), trailing);
            right -= NAV_TRAILING_GAP * scale;
        }

        var textX  = min.X + (NAV_TEXT_LEFT * InstallerTheme.GlyphScale);
        var fitted = InstallerText.Fit(label, right - textX);
        var color = selected ?
                        InstallerTheme.Text :
                        InstallerTheme.TextSecondary;
        if (fitted.Text != null)
            drawList.AddText(new Vector2(textX, textY), InstallerTheme.U32(color), fitted.Text);
        if (fitted.IsTruncated)
            Tooltip(label);

        return clicked;
    }

    /// <summary>
    /// 绘制页面标题与计数。
    /// </summary>
    /// <param name="title">标题。</param>
    /// <param name="detail">标题右侧的弱化说明；可为空。</param>
    /// <param name="maxWidth">可用宽度（像素）。</param>
    public static void PageTitle(string title, string? detail, float maxWidth)
    {
        const float TITLE_SCALE = 1.25f;

        var start         = ImGui.GetCursorScreenPos();
        var height        = InstallerTheme.ControlHeight;
        var drawList      = ImGui.GetWindowDrawList();
        var fontSize      = ImGui.GetFontSize();
        var titleFontSize = fontSize * TITLE_SCALE;
        var clampedWidth  = MathF.Max(1f, maxWidth);

        var fittedTitle = InstallerText.Fit(title, clampedWidth / TITLE_SCALE);
        var titleWidth  = fittedTitle.Width * TITLE_SCALE;
        var titleY      = start.Y + ((height - titleFontSize) * 0.5f);

        if (fittedTitle.Text != null)
        {
            drawList.AddText
            (
                ImGui.GetFont(),
                titleFontSize,
                start with
                {
                    Y = titleY
                },
                InstallerTheme.U32(InstallerTheme.Text),
                fittedTitle.Text
            );
        }

        if (!string.IsNullOrEmpty(detail))
        {
            var x      = start.X + titleWidth + (9f * InstallerTheme.Scale);
            var fitted = InstallerText.Fit(detail, clampedWidth - (x - start.X));
            if (fitted.Text != null)
                drawList.AddText(new Vector2(x, titleY + ((titleFontSize - fontSize) * 0.75f)), InstallerTheme.U32(InstallerTheme.TextMuted), fitted.Text);
        }

        ImGui.Dummy(new Vector2(clampedWidth, height));
        if (fittedTitle.IsTruncated)
            Tooltip(title);
    }

    /// <summary>
    /// 绘制区块标题。
    /// </summary>
    /// <param name="title">标题。</param>
    public static void SectionTitle(string title)
    {
        ImGui.TextColored(InstallerTheme.Text, title);
        ImGuiHelpers.ScaledDummy(2f);
    }

    /// <summary>
    /// 绘制“名称 / 值”纵向信息项；提供提示文本时点击即可复制。
    /// </summary>
    /// <param name="label">名称。</param>
    /// <param name="value">值。</param>
    /// <param name="tooltip">悬停提示；非空时表示可点击复制。</param>
    /// <returns>值是否被点击。</returns>
    public static bool KeyValue(string label, string value, string? tooltip = null)
    {
        var scale     = InstallerTheme.Scale;
        var availW    = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var labelPos  = ImGui.GetCursorScreenPos();
        var lineH     = ImGui.GetTextLineHeight();
        var drawList  = ImGui.GetWindowDrawList();
        var clickable = tooltip != null;

        drawList.AddText(labelPos, InstallerTheme.U32(InstallerTheme.TextMuted), label);

        var valueY = labelPos.Y + lineH + (1f * scale);
        var valueMin = labelPos with
        {
            Y = valueY
        };
        ImGui.SetCursorScreenPos(valueMin);

        var valueSize = ImGui.CalcTextSize(value, false, availW);
        var valueMax  = new Vector2(labelPos.X + MathF.Min(availW, valueSize.X + (4f * scale)), valueY + valueSize.Y);
        var isHovered = clickable && ImGui.IsWindowHovered() && ImGui.IsMouseHoveringRect(valueMin, valueMax);

        if (isHovered)
        {
            drawList.AddRectFilled
            (
                valueMin - new Vector2(3f * scale, scale),
                valueMax + new Vector2(3f * scale, scale),
                InstallerTheme.U32(InstallerTheme.RowHover),
                MathF.Min(InstallerTheme.Rounding, 4f * scale)
            );
            ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
        }

        using (ImRaii.PushColor
               (
                   ImGuiCol.Text,
                   isHovered ?
                       InstallerTheme.Text :
                       InstallerTheme.TextSecondary
               ))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + availW);
            ImGui.TextUnformatted(value);
            ImGui.PopTextWrapPos();
        }

        var clicked = false;

        if (clickable && ImGui.IsItemHovered())
        {
            ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
            ImGui.SetTooltip(tooltip);
            clicked = ImGui.IsItemClicked();
        }

        ImGuiHelpers.ScaledDummy(4f);
        return clicked;
    }

    /// <summary>
    /// 计算标签宽度。
    /// </summary>
    /// <param name="label">标签文本。</param>
    /// <returns>宽度（像素）。</returns>
    public static float GetBadgeWidth(string label) => ImGui.CalcTextSize(label).X + (12f * InstallerTheme.Scale);

    /// <summary>
    /// 在指定位置绘制标签。
    /// </summary>
    /// <param name="drawList">绘制列表。</param>
    /// <param name="label">标签文本。</param>
    /// <param name="color">标签颜色。</param>
    /// <param name="position">与同行文本对齐的左上角。</param>
    public static void DrawBadge(ImDrawListPtr drawList, string label, Vector4 color, Vector2 position)
    {
        var scale = InstallerTheme.Scale;
        var min   = position - new Vector2(0f,                   scale);
        var max   = position + new Vector2(GetBadgeWidth(label), ImGui.GetTextLineHeight() + scale);
        drawList.AddRectFilled
        (
            min,
            max,
            InstallerTheme.U32
            (
                color with
                {
                    W = 0.15f
                }
            ),
            MathF.Min(InstallerTheme.Rounding, 4f * scale)
        );
        drawList.AddText(position + new Vector2(6f * scale, 0f), InstallerTheme.U32(color), label);
    }

    /// <summary>
    /// 绘制细进度线。
    /// </summary>
    /// <param name="drawList">绘制列表。</param>
    /// <param name="min">左上角。</param>
    /// <param name="size">尺寸。</param>
    /// <param name="fraction">进度，范围 0 至 1。</param>
    /// <param name="drawTrack">是否绘制底轨。</param>
    public static void DrawProgressLine(ImDrawListPtr drawList, Vector2 min, Vector2 size, float fraction, bool drawTrack = true)
    {
        var radius = size.Y * 0.5f;
        if (drawTrack)
            drawList.AddRectFilled(min, min + size, InstallerTheme.U32(InstallerTheme.Hover), radius);

        var filled = size.X * Math.Clamp(fraction, 0f, 1f);
        if (filled >= 1f)
            drawList.AddRectFilled
            (
                min,
                min +
                size with
                {
                    X = filled
                },
                InstallerTheme.U32(InstallerTheme.AccentText),
                radius
            );
    }

    /// <summary>
    /// 以指定中心点绘制图标。
    /// </summary>
    /// <param name="drawList">绘制列表。</param>
    /// <param name="icon">图标。</param>
    /// <param name="center">中心点。</param>
    /// <param name="color">颜色。</param>
    /// <param name="sizeFactor">相对当前字号的倍率。</param>
    public static void DrawIcon(ImDrawListPtr drawList, FontAwesomeIcon icon, Vector2 center, Vector4 color, float sizeFactor = 0.92f)
    {
        using (ImRaii.PushFont(InterfaceManager.IconFont))
        {
            var text = icon.ToIconString();
            var size = ImGui.CalcTextSize(text)                   * sizeFactor;
            drawList.AddText(ImGui.GetFont(), ImGui.GetFontSize() * sizeFactor, center - (size * 0.5f), InstallerTheme.U32(color), text);
        }
    }

    /// <summary>
    /// 在当前不透明度上叠加一层，用于淡入淡出。
    /// </summary>
    /// <param name="alpha">不透明度，范围 0 至 1。</param>
    /// <returns>释放时还原样式。</returns>
    public static ImRaii.StyleDisposable PushAlpha(float alpha) =>
        ImRaii.PushStyle(ImGuiStyleVar.Alpha, ImGui.GetStyle().Alpha * alpha);

    /// <summary>
    /// 压入与 <see cref="InstallerTheme.ControlHeight"/> 等高的输入框、下拉框样式。
    /// </summary>
    /// <returns>释放时还原样式。</returns>
    public static ImRaii.StyleDisposable PushInputStyle()
    {
        var padding = ImGui.GetStyle().FramePadding;
        return ImRaii.PushStyle
        (
            ImGuiStyleVar.FramePadding,
            new Vector2(MathF.Max(padding.X, 6f * InstallerTheme.Scale), MathF.Max(0f, (InstallerTheme.ControlHeight - ImGui.GetFontSize()) * 0.5f))
        );
    }

    /// <summary>
    /// 压入输入框、下拉框与复选框配色。
    /// </summary>
    /// <returns>释放时还原颜色。</returns>
    public static ImRaii.ColorDisposable PushInputColors() =>
        ImRaii.PushColor(ImGuiCol.FrameBg, InstallerTheme.Control)
              .Push(ImGuiCol.FrameBgHovered, InstallerTheme.Hover)
              .Push(ImGuiCol.FrameBgActive,  InstallerTheme.Pressed)
              .Push(ImGuiCol.CheckMark,      InstallerTheme.AccentText)
              .Push(ImGuiCol.Button,         InstallerTheme.Control)
              .Push(ImGuiCol.ButtonHovered,  InstallerTheme.Hover)
              .Push(ImGuiCol.ButtonActive,   InstallerTheme.Pressed);

    /// <summary>
    /// 压入菜单与浮层样式。须在打开浮层前压入。
    /// </summary>
    /// <returns>释放时还原样式。</returns>
    public static ImRaii.StyleDisposable PushMenuStyle() =>
        ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, ImGuiHelpers.ScaledVector2(10f, 8f))
              .Push(ImGuiStyleVar.ItemSpacing, ImGuiHelpers.ScaledVector2(8f,         6f));

    /// <summary>
    /// 绘制确认弹窗底部的右对齐按钮组。
    /// </summary>
    /// <param name="confirmLabel">确认按钮文本，应为具体动作。</param>
    /// <param name="kind">确认按钮层级。</param>
    /// <param name="cancelled">是否点击了取消。</param>
    /// <param name="canConfirm">确认按钮是否可用。</param>
    /// <returns>是否点击了确认。</returns>
    public static bool ModalFooter(string confirmLabel, ButtonKind kind, out bool cancelled, bool canConfirm = true)
    {
        const string CANCEL_LABEL = "取消";
        var          scale        = InstallerTheme.Scale;
        var          cancelWidth  = MathF.Max(80f * scale, GetButtonWidth(CANCEL_LABEL));
        var          confirmWidth = MathF.Max(80f * scale, GetButtonWidth(confirmLabel));
        var          gap          = 8f * scale;

        ImGuiHelpers.ScaledDummy(8f);
        ImGui.SetCursorPosX(ImGui.GetCursorPosX() + MathF.Max(0f, ImGui.GetContentRegionAvail().X - cancelWidth - confirmWidth - gap));
        cancelled = Button("##modal_cancel", CANCEL_LABEL, width: cancelWidth);
        ImGui.SameLine(0f, gap);
        return Button("##modal_confirm", confirmLabel, kind, enabled: canConfirm, width: confirmWidth);
    }

    /// <summary>
    /// 为上一个控件设置悬停提示，禁用时同样生效。
    /// </summary>
    /// <param name="text">提示文本；为空时忽略。</param>
    public static void Tooltip(string? text)
    {
        if (!string.IsNullOrEmpty(text) && ImGui.IsItemHovered(ImGuiHoveredFlags.AllowWhenDisabled))
            ImGui.SetTooltip(text);
    }

    private static bool DrawButtonBase(string id, Vector2 size, Vector4 fill, Vector4 hover, Vector4 active)
    {
        using var color = ImRaii.PushColor(ImGuiCol.Button, fill)
                                .Push(ImGuiCol.ButtonHovered, hover)
                                .Push(ImGuiCol.ButtonActive,  active);
        using var style = ImRaii.PushStyle(ImGuiStyleVar.FrameBorderSize, 0f);
        return ImGui.Button(id, size);
    }

    private static ButtonColors GetButtonColors(ButtonKind kind)
    {
        switch (kind)
        {
            case ButtonKind.Primary:
                var fill = InstallerTheme.AccentFill;
                return new ButtonColors
                    (fill, InstallerTheme.Mix(fill, Vector4.One, 0.12f), InstallerTheme.Mix(fill, new Vector4(0f, 0f, 0f, 1f), 0.12f), InstallerTheme.OnAccent);
            case ButtonKind.Danger:
                var error = InstallerTheme.Error;
                return new ButtonColors
                (
                    error with
                    {
                        W = 0.16f
                    },
                    error with
                    {
                        W = 0.26f
                    },
                    error with
                    {
                        W = 0.36f
                    },
                    error
                );
            case ButtonKind.Ghost:
                return new ButtonColors(Vector4.Zero, InstallerTheme.Hover, InstallerTheme.Pressed, InstallerTheme.AccentText);
            default:
                return new ButtonColors
                (
                    InstallerTheme.Control,
                    InstallerTheme.Text with
                    {
                        W = 0.14f
                    },
                    InstallerTheme.Text with
                    {
                        W = 0.19f
                    },
                    InstallerTheme.Text
                );
        }
    }

    private static (FontAwesomeIcon Icon, Vector4 Color) GetToneVisual(NoticeTone tone) => tone switch
    {
        NoticeTone.Error   => (FontAwesomeIcon.ExclamationTriangle, InstallerTheme.Error),
        NoticeTone.Warning => (FontAwesomeIcon.ExclamationTriangle, InstallerTheme.Warning),
        _                  => (FontAwesomeIcon.InfoCircle, InstallerTheme.AccentText)
    };

    private static Vector2 CalcIconSize(FontAwesomeIcon icon)
    {
        using (ImRaii.PushFont(InterfaceManager.IconFont))
            return ImGui.CalcTextSize(icon.ToIconString()) * 0.92f;
    }

    private static void CenteredText(string text, Vector4 color)
    {
        var fitted = InstallerText.Fit(text, ImGui.GetContentRegionAvail().X);
        ImGui.SetCursorPosX(ImGui.GetCursorPosX() + MathF.Max(0f, (ImGui.GetContentRegionAvail().X - fitted.Width) * 0.5f));
        ImGui.TextColored(color, fitted.Text ?? string.Empty);
    }

    private static float Animate(uint id, float target, float seconds)
    {
        ref var value = ref ImGui.GetStateStorage().GetFloatRef(id, target);
        if (value.Equals(target))
            return target;

        if (Service<DalamudConfiguration>.Get().ReduceMotions ?? false)
            return value = target;

        var step = ImGui.GetIO().DeltaTime / seconds;
        value = value < target ?
                    MathF.Min(target, value + step) :
                    MathF.Max(target, value - step);
        return value;
    }

    private readonly record struct ButtonColors
    (
        Vector4 Fill,
        Vector4 Hover,
        Vector4 Active,
        Vector4 Foreground
    );

    #region 常量

    private const float NAV_RAIL_ICON_CENTER = 16f;
    private const float NAV_ICON_CENTER      = 17f;
    private const float NAV_TEXT_LEFT        = 33f;
    private const float NAV_PADDING_RIGHT    = 9f;
    private const float NAV_TRAILING_GAP     = 6f;

    private const float TOGGLE_BASE_WIDTH        = 34f;
    private const float TOGGLE_BASE_HEIGHT       = 18f;
    private const float TOGGLE_ANIMATION_SECONDS = 0.12f;

    #endregion
}
