using System.Collections.Generic;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.Settings;

/// <summary>
/// 基本情报与道具帮助共用的拖拽排序开关列表绘制辅助类。
/// </summary>
internal static class SettingsReorderHelper
{
    /// <summary>
    /// 绘制可拖拽调整顺序并切换显示状态的条目列表。
    /// </summary>
    /// <param name="idPrefix">控件 ID 前缀。</param>
    /// <param name="order">当前可见条目的有序键列表。</param>
    /// <param name="ignore">当前隐藏条目的键集合。</param>
    /// <param name="draggingKey">当前正在拖拽的条目键。</param>
    /// <param name="getLabel">将键映射为显示名称。</param>
    /// <param name="onOrderChanged">顺序变更回调。</param>
    /// <param name="onVisibilityChanged">显隐切换回调（参数为键与是否显示）。</param>
    public static void DrawList
    (
        string               idPrefix,
        List<string>         order,
        HashSet<string>      ignore,
        ref string?          draggingKey,
        Func<string, string> getLabel,
        Action               onOrderChanged,
        Action<string, bool> onVisibilityChanged
    )
    {
        if (!ImGui.IsMouseDown(ImGuiMouseButton.Left))
            draggingKey = null;

        if (order.Count == 0)
            return;

        var scale        = UITheme.Scale;
        var rowHeight    = UITheme.ByDensity(42f, 34f) * scale;
        var drawList     = ImGui.GetWindowDrawList();
        var mouseY       = ImGui.GetMousePos().Y;
        var orderChanged = false;

        using var scope = ImRaii.PushId(idPrefix);

        for (var i = 0; i < order.Count; i++)
        {
            var       key        = order[i];
            var       label      = getLabel(key);
            var       isDragging = string.Equals(draggingKey, key, StringComparison.Ordinal);
            using var rowID      = ImRaii.PushId(key);

            var rowMin  = ImGui.GetCursorScreenPos();
            var rowW    = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
            var rowMax  = new Vector2(rowMin.X + rowW, rowMin.Y + rowHeight);
            var centerY = (rowMin.Y + rowMax.Y) * 0.5f;

            if (i > 0 && !isDragging)
            {
                drawList.AddLine
                (
                    rowMin,
                    rowMin with
                    {
                        X = rowMax.X
                    },
                    UITheme.U32(UITheme.Divider),
                    1f
                );
            }

            var isHoveredRow = draggingKey == null     &&
                               ImGui.IsWindowHovered() &&
                               ImGui.IsMouseHoveringRect(rowMin, rowMax);

            if (isDragging || isHoveredRow)
            {
                drawList.AddRectFilled
                (
                    rowMin,
                    rowMax,
                    UITheme.U32
                    (
                        isDragging ?
                            UITheme.Selected :
                            UITheme.RowHover
                    ),
                    UITheme.Rounding
                );
            }

            var toggleX   = rowMax.X - UIWidgets.ToggleWidth - (6f * scale);
            var dragAreaW = MathF.Max(1f, toggleX - rowMin.X - (8f * scale));

            ImGui.SetCursorScreenPos(rowMin);
            ImGui.InvisibleButton("##drag", new Vector2(dragAreaW, rowHeight));
            var dragHovered = ImGui.IsItemHovered();
            var dragActive  = ImGui.IsItemActive();

            if (dragActive)
                draggingKey = key;

            if (dragHovered || isDragging)
                ImGui.SetMouseCursor(ImGuiMouseCursor.ResizeNs);

            var gripX = rowMin.X + (10f * scale);
            var gripColor = isDragging || dragHovered ?
                                UITheme.Text :
                                UITheme.TextMuted;
            UIWidgets.DrawIcon
            (
                drawList,
                FontAwesomeIcon.GripVertical,
                new Vector2(gripX + (4f * UITheme.GlyphScale), centerY),
                gripColor,
                0.72f
            );

            var isShown  = !ignore.Contains(key);
            var textLeft = gripX + (18f * UITheme.GlyphScale);
            var textMaxW = MathF.Max(1f, toggleX - textLeft - (10f * scale));
            var fitted   = UIText.Fit(label, textMaxW);
            var textY    = centerY - (ImGui.GetTextLineHeight() * 0.5f);

            var textColor = isShown ?
                                UITheme.Text :
                                UITheme.TextMuted;
            drawList.AddText(new Vector2(textLeft, textY), UITheme.U32(textColor), fitted.Text ?? string.Empty);

            if (fitted.IsTruncated      &&
                draggingKey == null     &&
                ImGui.IsWindowHovered() &&
                ImGui.IsMouseHoveringRect
                (
                    rowMin with
                    {
                        X = textLeft
                    },
                    rowMax with
                    {
                        X = textLeft + fitted.Width
                    }
                ))
                ImGui.SetTooltip(label);

            var ctrlY = centerY - (UITheme.ControlHeight * 0.5f);
            ImGui.SetCursorScreenPos(new Vector2(toggleX, ctrlY));
            if (UIWidgets.Toggle
                (
                    "##show",
                    isShown,
                    tooltip: isShown ?
                                 "隐藏" :
                                 "显示"
                ))
                onVisibilityChanged(key, !isShown);

            if (!orderChanged && isDragging && ImGui.IsMouseDown(ImGuiMouseButton.Left))
            {
                if (mouseY < rowMin.Y && i > 0)
                {
                    (order[i], order[i - 1]) = (order[i - 1], order[i]);
                    orderChanged             = true;
                }
                else if (mouseY > rowMax.Y && i < order.Count - 1)
                {
                    (order[i], order[i + 1]) = (order[i + 1], order[i]);
                    orderChanged             = true;
                }
            }

            ImGui.SetCursorScreenPos(rowMin);
            ImGui.Dummy(new Vector2(rowW, rowHeight));
        }

        if (orderChanged)
            onOrderChanged();
    }
}
