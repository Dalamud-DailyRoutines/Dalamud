using System.Collections.Generic;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Style;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.StyleEditor.Pages;

/// <summary>
/// 样式方案管理页面，支持切换、新建、复制、重命名、导入、导出、重置与删除。
/// </summary>
internal sealed class StylesPage : StyleEditorPageBase
{
    private string? errorText;

    private bool   createBarOpen;
    private bool   focusCreateInput;
    private string createName = string.Empty;
    private int    createSourceIndex;

    private int    renamingIndex = -1;
    private bool   focusRenameInput;
    private string renamingName = string.Empty;

    private int    confirmDeleteIndex = -1;
    private double confirmDeleteUntil;

    private bool        importModalOpen;
    private bool        openImportModalNextFrame;
    private string      importCode = string.Empty;
    private string      importName = string.Empty;
    private StyleModel? importPreview;
    private string?     importError;

    /// <inheritdoc/>
    public override StyleEditorPageKind Kind => StyleEditorPageKind.Styles;

    /// <inheritdoc/>
    public override string Title => "样式方案";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Swatchbook;

    /// <inheritdoc/>
    public override string GetSidebarTrailing(StyleEditorState state) => state.Styles.Count.ToString();

    /// <inheritdoc/>
    public override void OnClose()
    {
        this.renamingIndex      = -1;
        this.confirmDeleteIndex = -1;
        base.OnClose();
    }

    /// <inheritdoc/>
    public override float DrawHeaderActions(StyleEditorState state, Vector2 headerStart, float rightX)
    {
        const string IMPORT_LABEL = "导入";
        const string CREATE_LABEL = "新建样式";

        var scale   = UITheme.Scale;
        var gap     = 6f * scale;
        var createW = UIWidgets.GetButtonWidth(CREATE_LABEL, FontAwesomeIcon.Plus);
        var importW = UIWidgets.GetButtonWidth(IMPORT_LABEL, FontAwesomeIcon.FileImport);

        var x = rightX - createW;
        ImGui.SetCursorScreenPos
        (
            headerStart with
            {
                X = x
            }
        );

        if (UIWidgets.Button("##styles_new", CREATE_LABEL, ButtonKind.Primary, FontAwesomeIcon.Plus))
        {
            if (this.createBarOpen)
            {
                this.createBarOpen = false;
            }
            else
            {
                this.createBarOpen      = true;
                this.focusCreateInput   = true;
                this.createName         = string.Empty;
                this.createSourceIndex  = state.ActiveIndex;
                this.renamingIndex      = -1;
                this.confirmDeleteIndex = -1;
            }
        }

        x -= importW + gap;
        ImGui.SetCursorScreenPos
        (
            headerStart with
            {
                X = x
            }
        );

        if (UIWidgets.Button("##styles_import", IMPORT_LABEL, ButtonKind.Secondary, FontAwesomeIcon.FileImport))
            this.OpenImportModal();

        return x - (10f * scale);
    }

    /// <inheritdoc/>
    public override void Draw(StyleEditorState state)
    {
        if (this.confirmDeleteIndex >= 0 && ImGui.GetTime() > this.confirmDeleteUntil)
            this.confirmDeleteIndex = -1;

        if (!string.IsNullOrEmpty(this.errorText))
        {
            if (UIWidgets.Notice("##styles_error", NoticeTone.Error, this.errorText, new NoticeAction("知道了")) == 0)
                this.errorText = null;

            ImGuiHelpers.ScaledDummy(8f);
        }

        if (this.createBarOpen)
        {
            this.DrawCreateBar(state);
            ImGuiHelpers.ScaledDummy(8f);
        }

        var styles       = state.Styles;
        var boundByStyle = BuildBoundCharactersMap(state);
        var builtInLimit = Math.Min(StyleEditorState.BUILT_IN_STYLE_COUNT, styles.Count);

        UIWidgets.SectionHeader("内置样式", "内置样式为只读预设，可复制为自定义样式后修改。");

        for (var i = 0; i < builtInLimit; i++)
        {
            using var id = ImRaii.PushId($"style_row_{i}");
            boundByStyle.TryGetValue(styles[i].Name, out var boundChars);
            this.DrawStyleRow(state, i, styles[i], true, boundChars);
        }

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("自定义样式");

        if (styles.Count <= StyleEditorState.BUILT_IN_STYLE_COUNT)
        {
            UIWidgets.EmptyState
            (
                FontAwesomeIcon.Swatchbook,
                "还没有自定义样式",
                "可点击右上角“新建样式”，或复制任意内置样式开始调整。"
            );
            return;
        }

        for (var i = StyleEditorState.BUILT_IN_STYLE_COUNT; i < styles.Count; i++)
        {
            using var id = ImRaii.PushId($"style_row_{i}");
            boundByStyle.TryGetValue(styles[i].Name, out var boundChars);
            this.DrawStyleRow(state, i, styles[i], false, boundChars);
        }

        ImGuiHelpers.ScaledDummy(6f);
    }

    /// <inheritdoc/>
    public override void DrawModals(StyleEditorState state)
    {
        if (!this.importModalOpen && !this.openImportModalNextFrame)
            return;

        if (this.openImportModalNextFrame)
        {
            ImGui.OpenPopup(IMPORT_MODAL_TITLE);
            this.openImportModalNextFrame = false;
            this.importModalOpen          = true;
        }

        using var popupBg    = ImRaii.PushColor(ImGuiCol.PopupBg, UITheme.Popup);
        using var modalStyle = UIWidgets.PushMenuStyle();

        if (!ImGui.BeginPopupModal(IMPORT_MODAL_TITLE, ref this.importModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
            return;

        var scale  = UITheme.Scale;
        var width  = 430f * scale;
        var pasteW = UIWidgets.GetButtonWidth("粘贴");
        var inputW = MathF.Max(160f * scale, width - pasteW - (6f * scale));
        var dirty  = false;

        ImGui.SetNextItemWidth(inputW);

        using (UIWidgets.PushInputStyle())
        using (UIWidgets.PushInputColors())
        {
            if (ImGui.InputTextWithHint("##import_code", "粘贴 DS1 开头的样式分享码", ref this.importCode, 65536))
                dirty = true;
        }

        ImGui.SameLine(0f, 6f * scale);

        if (UIWidgets.Button("##import_paste", "粘贴"))
        {
            this.importCode = ImGui.GetClipboardText() ?? string.Empty;
            dirty           = true;
        }

        if (dirty)
            this.RefreshImportPreview();

        if (!string.IsNullOrEmpty(this.importError))
        {
            ImGuiHelpers.ScaledDummy(6f);
            ImGui.TextColored(UITheme.Error, this.importError);
        }
        else if (this.importPreview != null)
        {
            ImGuiHelpers.ScaledDummy(8f);
            var previewPos  = ImGui.GetCursorScreenPos();
            var previewH    = UITheme.ControlHeight * 0.72f;
            var previewDraw = ImGui.GetWindowDrawList();
            var swatchWidth = StyleEditorState.DrawStyleSwatches(previewDraw, previewPos, previewH, this.importPreview);
            var textPos     = previewPos + new Vector2(swatchWidth + (10f * scale), (previewH - ImGui.GetTextLineHeight()) * 0.5f);
            previewDraw.AddText(textPos, UITheme.U32(UITheme.TextSecondary), "样式预览");
            ImGui.Dummy(new Vector2(width, previewH));

            ImGuiHelpers.ScaledDummy(6f);
            ImGui.SetNextItemWidth(width);

            using (UIWidgets.PushInputStyle())
            using (UIWidgets.PushInputColors())
                ImGui.InputTextWithHint("##import_name", "样式名称（留空则沿用原名称）", ref this.importName, 128);
        }

        var canImport = this.importPreview != null;

        if (UIWidgets.ModalFooter("导入", ButtonKind.Primary, out var cancelled, canImport))
        {
            var (success, error) = state.ImportStyle(this.importCode, this.importName);

            if (success)
            {
                this.errorText       = null;
                this.importModalOpen = false;
                ImGui.CloseCurrentPopup();
            }
            else
            {
                this.importError = error;
            }
        }
        else if (cancelled)
        {
            this.importModalOpen = false;
            ImGui.CloseCurrentPopup();
        }

        ImGui.EndPopup();
    }

    private static Dictionary<string, List<string>> BuildBoundCharactersMap(StyleEditorState state)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        foreach (var assignment in state.Configuration.CharacterStyleAssignments)
        {
            if (string.IsNullOrEmpty(assignment.StyleName))
                continue;

            if (!map.TryGetValue(assignment.StyleName, out var list))
            {
                list                      = [];
                map[assignment.StyleName] = list;
            }

            var label = string.IsNullOrEmpty(assignment.DisplayName) ?
                            $"角色 {assignment.ContentId}" :
                            string.IsNullOrEmpty(assignment.ServerName) ?
                                assignment.DisplayName :
                                $"{assignment.DisplayName}@{assignment.ServerName}";
            list.Add(label);
        }

        return map;
    }

    private void OpenImportModal()
    {
        this.importCode    = string.Empty;
        this.importName    = string.Empty;
        this.importPreview = null;
        this.importError   = null;

        var clipboard = ImGui.GetClipboardText();

        if (!string.IsNullOrWhiteSpace(clipboard) && clipboard.TrimStart().StartsWith(StyleModelV1.SerializedPrefix, StringComparison.Ordinal))
        {
            this.importCode = clipboard.Trim();
            this.RefreshImportPreview();
        }

        this.importModalOpen          = true;
        this.openImportModalNextFrame = true;
    }

    private void RefreshImportPreview()
    {
        var (model, error) = StyleEditorState.PreviewImport(this.importCode);
        this.importPreview = model;
        this.importError   = error;

        if (model != null)
            this.importName = model.Name ?? string.Empty;
    }

    private void DrawCreateBar(StyleEditorState state)
    {
        var scale      = UITheme.Scale;
        var gap        = 6f  * scale;
        var padding    = 10f * scale;
        var availWidth = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var barHeight  = UITheme.ControlHeight + (padding * 2f);
        var min        = ImGui.GetCursorScreenPos();
        var max        = min + new Vector2(availWidth, barHeight);
        var drawList   = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(min, max, UITheme.U32(UITheme.Raised), UITheme.Rounding);

        var innerY     = min.Y + padding;
        var innerLeft  = min.X + padding;
        var innerRight = max.X - padding;

        const string CREATE_LABEL = "创建";
        var          closeW       = UIWidgets.IconButtonSize;
        var          createW      = UIWidgets.GetButtonWidth(CREATE_LABEL);
        var          sourceW      = MathF.Min(180f * scale, MathF.Max(110f * scale, availWidth * 0.28f));
        var          inputW       = MathF.Max(100f * scale, innerRight - innerLeft - sourceW - createW - closeW - (gap * 3f));

        ImGui.SetCursorScreenPos(new Vector2(innerLeft, innerY));
        ImGui.SetNextItemWidth(inputW);

        if (this.focusCreateInput)
        {
            ImGui.SetKeyboardFocusHere();
            this.focusCreateInput = false;
        }

        bool submitted;

        using (UIWidgets.PushInputStyle())
        using (UIWidgets.PushInputColors())
            submitted = ImGui.InputTextWithHint("##create_style_name", "样式名称", ref this.createName, 128, ImGuiInputTextFlags.EnterReturnsTrue);

        if (ImGui.IsItemFocused() && ImGui.IsKeyPressed(ImGuiKey.Escape))
            this.createBarOpen = false;

        var styles = state.Styles;
        if ((uint)this.createSourceIndex >= (uint)styles.Count)
            this.createSourceIndex = 0;

        ImGui.SetCursorScreenPos(new Vector2(innerLeft + inputW + gap, innerY));
        var styleNames = state.GetStyleNames();
        UIWidgets.Combo("##create_style_source", ref this.createSourceIndex, styleNames, sourceW);

        var canSubmit = !string.IsNullOrWhiteSpace(this.createName);
        ImGui.SetCursorScreenPos(new Vector2(innerLeft + inputW + sourceW + (gap * 2f), innerY));
        submitted |= UIWidgets.Button
        (
            "##confirm_create_style",
            CREATE_LABEL,
            canSubmit ?
                ButtonKind.Primary :
                ButtonKind.Secondary,
            enabled: canSubmit
        );

        ImGui.SetCursorScreenPos(new Vector2(innerRight - closeW, innerY));
        if (UIWidgets.IconButton("##cancel_create_style", FontAwesomeIcon.Times, "取消", UITheme.TextMuted))
            this.createBarOpen = false;

        if (submitted && canSubmit)
        {
            var source = styles[this.createSourceIndex];
            var (success, error) = state.CreateStyle(this.createName, source);

            if (success)
            {
                this.errorText     = null;
                this.createBarOpen = false;
                this.createName    = string.Empty;
            }
            else
            {
                this.errorText = error;
            }
        }

        ImGui.SetCursorScreenPos(min);
        ImGui.Dummy(new Vector2(availWidth, barHeight));
    }

    private void DrawStyleRow
    (
        StyleEditorState       state,
        int                    index,
        StyleModel             style,
        bool                   isBuiltIn,
        IReadOnlyList<string>? boundCharacters
    )
    {
        var scale     = UITheme.Scale;
        var drawList  = ImGui.GetWindowDrawList();
        var min       = ImGui.GetCursorScreenPos();
        var rowHeight = MathF.Round(MathF.Max(UITheme.ByDensity(50f, 38f) * scale, UITheme.ControlHeight + (12f * scale)));
        var size      = new Vector2(MathF.Max(1f,                                  ImGui.GetContentRegionAvail().X), rowHeight);
        var max       = min + size;
        var centerY   = MathF.Round(min.Y + (size.Y * 0.5f));
        var controlY  = centerY - (UITheme.ControlHeight     * 0.5f);
        var textY     = centerY - (ImGui.GetTextLineHeight() * 0.5f);
        var isActive  = index == state.ActiveIndex;

        var isHovered = ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) &&
                        ImGui.IsMouseHoveringRect(min, max);

        if (isActive)
        {
            drawList.AddRectFilled(min + new Vector2(0f, scale), max - new Vector2(0f, scale), UITheme.U32(UITheme.Selected), UITheme.Rounding);
            drawList.AddRectFilled
            (
                min + new Vector2(0f, 5f * scale),
                new Vector2(min.X + (3f * scale), max.Y - (5f * scale)),
                UITheme.U32(UITheme.AccentText),
                1.5f * scale
            );
        }
        else if (isHovered)
        {
            drawList.AddRectFilled(min + new Vector2(0f, scale), max - new Vector2(0f, scale), UITheme.U32(UITheme.RowHover), UITheme.Rounding);
        }

        var btnSize = UIWidgets.IconButtonSize;
        var gap     = 4f * scale;
        var x       = max.X - (10f * scale);

        // 右侧固定列：更多 / 删除 / 重命名 / 导出 / 复制 / 应用
        x -= btnSize;

        if (!isBuiltIn)
        {
            ImGui.SetCursorScreenPos(new Vector2(x, controlY));
            DrawMoreMenu(state, index);
        }

        x -= btnSize + gap;

        if (!isBuiltIn)
        {
            ImGui.SetCursorScreenPos(new Vector2(x, controlY));
            var isConfirming = this.confirmDeleteIndex == index;

            if (UIWidgets.IconButton
                (
                    "##delete",
                    isConfirming ?
                        FontAwesomeIcon.Check :
                        FontAwesomeIcon.TrashAlt,
                    isConfirming ?
                        "再次点击确认删除" :
                        "删除样式",
                    UITheme.Error,
                    selected: isConfirming,
                    filled: isConfirming
                ))
            {
                if (isConfirming)
                {
                    this.confirmDeleteIndex = -1;
                    this.renamingIndex      = -1;
                    state.DeleteStyle(index);
                }
                else
                {
                    this.confirmDeleteIndex = index;
                    this.confirmDeleteUntil = ImGui.GetTime() + DELETE_CONFIRM_SECONDS;
                }
            }
        }

        x -= btnSize + gap;

        if (!isBuiltIn)
        {
            ImGui.SetCursorScreenPos(new Vector2(x, controlY));
            var isRenaming = this.renamingIndex == index;

            if (UIWidgets.IconButton
                (
                    "##rename",
                    FontAwesomeIcon.Pen,
                    "重命名",
                    isRenaming ?
                        UITheme.AccentText :
                        UITheme.TextMuted,
                    selected: isRenaming
                ))
            {
                if (isRenaming)
                {
                    this.renamingIndex = -1;
                }
                else
                {
                    this.renamingIndex      = index;
                    this.renamingName       = style.Name;
                    this.focusRenameInput   = true;
                    this.confirmDeleteIndex = -1;
                }
            }
        }

        x -= btnSize + gap;
        ImGui.SetCursorScreenPos(new Vector2(x, controlY));
        if (UIWidgets.IconButton("##export", FontAwesomeIcon.FileExport, "导出到剪贴板", UITheme.TextMuted))
            StyleEditorState.ExportStyle(style);

        x -= btnSize + gap;
        ImGui.SetCursorScreenPos(new Vector2(x, controlY));

        if (UIWidgets.IconButton("##clone", FontAwesomeIcon.Copy, "复制样式", UITheme.TextMuted))
        {
            this.errorText = null;
            state.DuplicateAsEditable(style);
        }

        const string APPLY_LABEL = "应用";
        var          applyW      = UIWidgets.GetButtonWidth(APPLY_LABEL);
        x -= applyW + (8f * scale);

        if (!isActive)
        {
            ImGui.SetCursorScreenPos(new Vector2(x, controlY));
            if (UIWidgets.Button("##apply", APPLY_LABEL, width: applyW))
                state.SelectStyle(index);
        }

        var contentLeft  = min.X + (14f * scale);
        var contentRight = x     - (12f * scale);

        if (this.renamingIndex == index)
        {
            this.DrawInlineRename(state, index, contentLeft, contentRight, controlY);
        }
        else
        {
            var swatchH = MathF.Round(MathF.Min(UITheme.ControlHeight * 0.68f, 20f * scale));
            var swatchW = StyleEditorState.DrawStyleSwatches(drawList, new Vector2(contentLeft, centerY - (swatchH * 0.5f)), swatchH, style);
            var infoX   = contentLeft + swatchW + (12f * scale);

            DrawStyleRowInfo(style, isActive, boundCharacters, infoX, contentRight, textY, drawList);

            if (!isActive)
            {
                ImGui.SetCursorScreenPos(min);
                if (ImGui.InvisibleButton("##row_select", new Vector2(MathF.Max(1f, contentRight - min.X), rowHeight)))
                    state.SelectStyle(index);
            }
        }

        ImGui.SetCursorScreenPos(min);
        ImGui.Dummy(size);
    }

    private void DrawInlineRename(StyleEditorState state, int index, float left, float right, float controlY)
    {
        var scale  = UITheme.Scale;
        var gap    = 4f * scale;
        var btnW   = UIWidgets.IconButtonSize;
        var inputW = MathF.Max(80f * scale, right - left - (btnW * 2f) - (gap * 2f));

        ImGui.SetCursorScreenPos(new Vector2(left, controlY));
        ImGui.SetNextItemWidth(inputW);

        if (this.focusRenameInput)
        {
            ImGui.SetKeyboardFocusHere();
            this.focusRenameInput = false;
        }

        bool submitted;

        using (UIWidgets.PushInputStyle())
        using (UIWidgets.PushInputColors())
            submitted = ImGui.InputText("##rename_input", ref this.renamingName, 128, ImGuiInputTextFlags.EnterReturnsTrue | ImGuiInputTextFlags.AutoSelectAll);

        if (ImGui.IsItemFocused() && ImGui.IsKeyPressed(ImGuiKey.Escape))
        {
            this.renamingIndex = -1;
            return;
        }

        var canSave = !string.IsNullOrWhiteSpace(this.renamingName);
        ImGui.SetCursorScreenPos(new Vector2(left + inputW + gap, controlY));
        submitted |= UIWidgets.IconButton("##save_rename", FontAwesomeIcon.Check, "保存", UITheme.AccentText, canSave);

        ImGui.SetCursorScreenPos(new Vector2(left + inputW + btnW + (gap * 2f), controlY));

        if (UIWidgets.IconButton("##cancel_rename", FontAwesomeIcon.Times, "取消", UITheme.TextMuted))
        {
            this.renamingIndex = -1;
            return;
        }

        if (!submitted || !canSave)
            return;

        var (success, error) = state.RenameStyle(index, this.renamingName);

        if (success)
        {
            this.errorText     = null;
            this.renamingIndex = -1;
        }
        else
        {
            this.errorText = error;
        }
    }

    private static void DrawStyleRowInfo
    (
        StyleModel             style,
        bool                   isActive,
        IReadOnlyList<string>? boundCharacters,
        float                  left,
        float                  right,
        float                  textY,
        ImDrawListPtr          drawList
    )
    {
        var scale   = UITheme.Scale;
        var cursorX = left;
        var activeBadgeWidth = isActive ?
                                   UIWidgets.GetBadgeWidth("当前") :
                                   0f;
        var activeBadgeW = isActive ?
                               activeBadgeWidth + (8f * scale) :
                               0f;

        string? charChipText  = null;
        var     charChipWidth = 0f;
        var     charChipW     = 0f;

        if (boundCharacters is { Count: > 0 })
        {
            charChipText = boundCharacters.Count == 1 ?
                               boundCharacters[0] :
                               $"{boundCharacters[0]} +{boundCharacters.Count - 1}";
            charChipWidth = UIWidgets.GetBadgeWidth(charChipText);
            charChipW     = charChipWidth + (8f * scale);
        }

        var reservedW = activeBadgeW + (10f                                                    * scale);
        var showChip  = charChipText != null && right - cursorX - reservedW - charChipW >= 80f * scale;
        if (showChip)
            reservedW += charChipW;

        var name = UIText.Fit(style.Name, MathF.Max(40f * scale, right - cursorX - reservedW));
        drawList.AddText
        (
            new Vector2(cursorX, textY),
            UITheme.U32
            (
                isActive ?
                    UITheme.Text :
                    UITheme.TextSecondary
            ),
            name.Text ?? string.Empty
        );
        cursorX += name.Width + (8f * scale);

        if (isActive)
        {
            UIWidgets.DrawBadge(drawList, "当前", UITheme.AccentText, new Vector2(cursorX, textY));
            cursorX += activeBadgeWidth + (8f * scale);
        }

        if (!showChip || charChipText == null)
            return;

        var chipPos = new Vector2(cursorX, textY);
        UIWidgets.DrawBadge(drawList, charChipText, UITheme.TextSecondary, chipPos);
        var chipMin = chipPos - new Vector2(0f,            scale);
        var chipMax = chipPos + new Vector2(charChipWidth, ImGui.GetTextLineHeight() + scale);

        if (ImGui.IsWindowHovered(ImGuiHoveredFlags.AllowWhenBlockedByActiveItem) &&
            ImGui.IsMouseHoveringRect(chipMin, chipMax)                           &&
            boundCharacters is { Count: > 1 })
            ImGui.SetTooltip(string.Join('\n', boundCharacters));
    }

    private static void DrawMoreMenu(StyleEditorState state, int index)
    {
        const string POPUP_ID = "##style_more";

        if (UIWidgets.IconButton("##more", FontAwesomeIcon.EllipsisH, "更多操作", UITheme.TextMuted))
            ImGui.OpenPopup(POPUP_ID);

        using var menuStyle = UIWidgets.PushMenuStyle();
        using var popup     = ImRaii.Popup(POPUP_ID, ImGuiWindowFlags.AlwaysAutoResize);
        if (!popup)
            return;

        foreach (var preset in ResetPresets)
        {
            if (ImGui.MenuItem($"重置为“{preset.Name}”"))
                state.ResetStyleToPreset(index, preset);
        }
    }

    #region 常量

    private const double DELETE_CONFIRM_SECONDS = 3.0;
    private const string IMPORT_MODAL_TITLE     = "导入样式###StyleEditorImportModal";

    private static readonly StyleModel[] ResetPresets =
    [
        StyleModelV1.DalamudStandard,
        StyleModelV1.DalamudClassic,
        StyleModelV1.DalamudHazy
    ];

    #endregion
}
