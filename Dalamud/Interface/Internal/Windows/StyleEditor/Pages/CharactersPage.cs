using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.Player;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.StyleEditor.Pages;

/// <summary>
/// 角色样式自动分配页面。
/// </summary>
internal sealed class CharactersPage : StyleEditorPageBase
{
    /// <inheritdoc/>
    public override StyleEditorPageKind Kind => StyleEditorPageKind.Characters;

    /// <inheritdoc/>
    public override string Title => "角色分配";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Users;

    /// <inheritdoc/>
    public override string? GetSidebarTrailing(StyleEditorState state)
    {
        var count = state.Configuration.CharacterStyleAssignments.Count(x => !string.IsNullOrEmpty(x.StyleName));
        return count > 0 ?
                   count.ToString() :
                   null;
    }

    /// <inheritdoc/>
    public override string? GetTitleDetail(StyleEditorState state)
    {
        var count = state.Configuration.CharacterStyleAssignments.Count;
        return count > 0 ?
                   $"{count}个记录" :
                   null;
    }

    /// <inheritdoc/>
    public override void Draw(StyleEditorState state)
    {
        UIWidgets.Notice("##chars_hint", NoticeTone.Info, "为角色指定样式后，该角色登录时会自动应用对应样式。");
        ImGuiHelpers.ScaledDummy(8f);

        var config   = state.Configuration;
        var player   = Service<PlayerState>.GetNullable();
        var isLoaded = player is { IsLoaded: true };
        var currentID = isLoaded ?
                            player!.ContentId :
                            0ul;
        var assignments = config.CharacterStyleAssignments;

        if (!isLoaded && assignments.Count == 0)
        {
            UIWidgets.EmptyState(FontAwesomeIcon.User, "暂无角色分配记录", "登录游戏后即可在此为当前角色指定样式。");
            return;
        }

        var styleNames = state.GetStyleNames();
        var comboItems = new string[styleNames.Length + 1];
        comboItems[0] = DEFAULT_OPTION_LABEL;
        Array.Copy(styleNames, 0, comboItems, 1, styleNames.Length);

        if (isLoaded)
        {
            var serverName = player!.HomeWorld.Value.Name.ToString();
            var label      = FormatCharacterLabel(currentID, player.CharacterName, serverName);
            var existing   = assignments.FirstOrDefault(x => x.ContentId == currentID);

            UIWidgets.SectionHeader("当前登录角色");
            DrawCharacterRow
            (
                "##online_char",
                label,
                true,
                existing?.StyleName,
                styleNames,
                comboItems,
                false,
                nextStyle => UpdateAssignment(config, currentID, player.CharacterName, serverName, nextStyle),
                null
            );

            ImGuiHelpers.ScaledDummy(10f);
            UIWidgets.Divider();
            ImGuiHelpers.ScaledDummy(10f);
        }

        var others = assignments.Where(x => x.ContentId != currentID).ToArray();

        UIWidgets.SectionHeader("已记录角色");

        if (others.Length == 0)
        {
            ImGui.TextColored(UITheme.TextMuted, "暂无其他角色的样式分配记录。");
            return;
        }

        ulong? removeID = null;

        foreach (var entry in others)
        {
            var label = FormatCharacterLabel(entry.ContentId, entry.DisplayName, entry.ServerName);

            DrawCharacterRow
            (
                $"##char_{entry.ContentId}",
                label,
                false,
                entry.StyleName,
                styleNames,
                comboItems,
                true,
                nextStyle =>
                {
                    entry.StyleName = nextStyle;
                    config.QueueSave();
                },
                () => removeID = entry.ContentId
            );
        }

        if (!removeID.HasValue)
            return;

        assignments.RemoveAll(x => x.ContentId == removeID.Value);
        config.QueueSave();
    }

    private static void UpdateAssignment
    (
        DalamudConfiguration config,
        ulong                contentID,
        string               displayName,
        string               serverName,
        string?              styleName
    )
    {
        var existing = config.CharacterStyleAssignments.FirstOrDefault(x => x.ContentId == contentID);

        if (string.IsNullOrEmpty(styleName))
        {
            if (existing == null)
                return;

            config.CharacterStyleAssignments.Remove(existing);
            config.QueueSave();
            return;
        }

        if (existing == null)
        {
            existing = new CharacterStyleAssignment(displayName, contentID, serverName);
            config.CharacterStyleAssignments.Add(existing);
        }
        else
        {
            existing.DisplayName = displayName;
            existing.ServerName  = serverName;
        }

        existing.StyleName = styleName;
        config.QueueSave();
    }

    private static string FormatCharacterLabel(ulong contentID, string? name, string? server)
    {
        if (string.IsNullOrWhiteSpace(name))
            return $"角色 {contentID}";

        return string.IsNullOrWhiteSpace(server) ?
                   name :
                   $"{name}@{server}";
    }

    private static void DrawStatusDot(ImDrawListPtr drawList, Vector2 center, Vector4 color, bool filled)
    {
        var radius = 3.5f * UITheme.Scale;

        if (filled)
            drawList.AddCircleFilled(center, radius, UITheme.U32(color), 16);
        else
            drawList.AddCircle(center, radius, UITheme.U32(color), 16, 1.5f * UITheme.Scale);
    }

    private static void DrawCharacterRow
    (
        string          id,
        string          characterLabel,
        bool            isOnline,
        string?         assignedStyle,
        string[]        styleNames,
        string[]        comboItems,
        bool            showRemoveButton,
        Action<string?> onChanged,
        Action?         onRemove
    )
    {
        using var scope     = ImRaii.PushId(id);
        var       scale     = UITheme.Scale;
        var       drawList  = ImGui.GetWindowDrawList();
        var       min       = ImGui.GetCursorScreenPos();
        var       rowHeight = UITheme.ControlHeight + (8f * scale);
        var       size      = new Vector2(MathF.Max(1f, ImGui.GetContentRegionAvail().X), rowHeight);
        var       max       = min + size;
        var       centerY   = MathF.Round(min.Y + (size.Y * 0.5f));
        var       controlY  = centerY - (UITheme.ControlHeight     * 0.5f);
        var       textY     = centerY - (ImGui.GetTextLineHeight() * 0.5f);

        if (ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) && ImGui.IsMouseHoveringRect(min, max))
            drawList.AddRectFilled(min, max, UITheme.U32(UITheme.RowHover), UITheme.Rounding);

        var removeW = UIWidgets.IconButtonSize;
        var gap     = 6f * scale;
        var comboW  = MathF.Min(220f * scale, MathF.Max(140f * scale, size.X * 0.36f));
        var rightX  = max.X - (10f * scale);

        rightX -= removeW;

        if (showRemoveButton && onRemove != null)
        {
            ImGui.SetCursorScreenPos(new Vector2(rightX, controlY));
            if (UIWidgets.IconButton("##remove", FontAwesomeIcon.Times, "移除记录", UITheme.TextMuted))
                onRemove();
        }

        rightX -= comboW + gap;
        ImGui.SetCursorScreenPos(new Vector2(rightX, controlY));

        var selectedIndex = 0;

        if (!string.IsNullOrEmpty(assignedStyle))
        {
            var found = Array.IndexOf(styleNames, assignedStyle);
            if (found >= 0)
                selectedIndex = found + 1;
        }

        if (UIWidgets.Combo("##style_combo", ref selectedIndex, comboItems, comboW))
        {
            onChanged
            (
                selectedIndex == 0 ?
                    null :
                    styleNames[selectedIndex - 1]
            );
        }

        var dotX = min.X + (16f * scale);
        DrawStatusDot
        (
            drawList,
            new Vector2(dotX, centerY),
            isOnline ?
                UITheme.Success :
                UITheme.TextMuted,
            isOnline
        );

        var textLeft = dotX + (12f * scale);
        var fitted   = UIText.Fit(characterLabel, MathF.Max(40f * scale, rightX - textLeft - (12f * scale)));
        drawList.AddText
        (
            new Vector2(textLeft, textY),
            UITheme.U32
            (
                isOnline ?
                    UITheme.Text :
                    UITheme.TextSecondary
            ),
            fitted.Text ?? string.Empty
        );

        ImGui.SetCursorScreenPos(min);
        ImGui.Dummy(size);
    }

    #region 常量

    private const string DEFAULT_OPTION_LABEL = "跟随最后选择的样式";

    #endregion
}
