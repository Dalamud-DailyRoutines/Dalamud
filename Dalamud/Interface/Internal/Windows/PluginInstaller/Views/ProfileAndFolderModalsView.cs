using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 方案管理、文件夹命名与分享码导入等轻量模态弹窗视图。
/// </summary>
internal sealed class ProfileAndFolderModalsView
{
    private readonly string         ownerWindowName;
    private readonly ProfileService profiles;
    private readonly Action<string> showError;

    // 通用文本输入弹窗状态
    private bool            textPromptOpen;
    private bool            openTextPromptNextFrame;
    private string          textPromptTitle        = string.Empty;
    private string          textPromptConfirmLabel = string.Empty;
    private string          textPromptValue        = string.Empty;
    private Action<string>? textPromptOnConfirm;

    // 导入分享码弹窗状态
    private          bool                       importModalOpen;
    private          bool                       openImportModalNextFrame;
    private          string                     importShareCode      = string.Empty;
    private          string                     importFolderName     = string.Empty;
    private          bool                       importInstallMissing = true;
    private          ShareBundleImportPreview?  importPreview;
    private          string?                    importError;
    private readonly Dictionary<string, string> importSelectedSources = new(StringComparer.OrdinalIgnoreCase);

    // 文件夹缺失插件补装弹窗状态
    private          bool                               missingModalOpen;
    private          bool                               openMissingModalNextFrame;
    private          Guid                               missingFolderGUID;
    private          string                             missingFolderName      = string.Empty;
    private          IReadOnlyList<MissingFolderPlugin> missingPlugins         = [];
    private readonly Dictionary<string, string>         missingSelectedSources = new(StringComparer.OrdinalIgnoreCase);

    // 文件夹排序弹窗状态
    private bool folderOrderModalOpen;
    private bool openFolderOrderModalNextFrame;
    private Guid draggingFolderGUID;

    // 删除文件夹二次确认弹窗状态
    private bool   deleteFolderModalOpen;
    private bool   openDeleteFolderModalNextFrame;
    private Guid   deleteFolderGUID;
    private string deleteFolderName = string.Empty;

    /// <summary>
    /// Initializes a new instance of the <see cref="ProfileAndFolderModalsView"/> class.
    /// </summary>
    /// <param name="ownerWindowName">宿主窗口名称。</param>
    /// <param name="profiles">方案与文件夹服务。</param>
    /// <param name="showError">错误提示回调。</param>
    public ProfileAndFolderModalsView(string ownerWindowName, ProfileService profiles, Action<string> showError)
    {
        this.ownerWindowName = ownerWindowName;
        this.profiles        = profiles ?? throw new ArgumentNullException(nameof(profiles));
        this.showError       = showError;
    }

    /// <summary>
    /// 打开通用名称输入弹窗（新建/重命名文件夹或方案）。
    /// </summary>
    /// <param name="title">弹窗标题。</param>
    /// <param name="initialValue">初始文本。</param>
    /// <param name="confirmLabel">确认按钮文本。</param>
    /// <param name="onConfirm">确认回调。</param>
    public void ShowTextPrompt(string title, string initialValue, string confirmLabel, Action<string> onConfirm)
    {
        this.textPromptTitle         = title;
        this.textPromptValue         = initialValue;
        this.textPromptConfirmLabel  = confirmLabel;
        this.textPromptOnConfirm     = onConfirm;
        this.textPromptOpen          = true;
        this.openTextPromptNextFrame = true;
    }

    /// <summary>
    /// 打开导入分享码（DP2/DP1）弹窗。
    /// </summary>
    public void ShowImportShareCode()
    {
        this.importShareCode      = string.Empty;
        this.importFolderName     = string.Empty;
        this.importInstallMissing = true;
        this.importPreview        = null;
        this.importError          = null;
        this.importSelectedSources.Clear();
        this.importModalOpen          = true;
        this.openImportModalNextFrame = true;
    }

    /// <summary>
    /// 打开指定文件夹的缺失插件安装弹窗。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="folderName">文件夹名称。</param>
    public void ShowFolderMissingPlugins(Guid folderGUID, string folderName)
    {
        this.missingFolderGUID = folderGUID;
        this.missingFolderName = folderName;
        this.missingPlugins    = this.profiles.GetFolderMissingPlugins(folderGUID);
        this.missingSelectedSources.Clear();
        InitDefaultSelections(this.missingPlugins, this.missingSelectedSources);
        this.missingModalOpen          = true;
        this.openMissingModalNextFrame = true;
    }

    /// <summary>
    /// 打开调整文件夹顺序的模态弹窗。
    /// </summary>
    public void ShowFolderOrderModal()
    {
        this.draggingFolderGUID            = Guid.Empty;
        this.folderOrderModalOpen          = true;
        this.openFolderOrderModalNextFrame = true;
    }

    /// <summary>
    /// 打开删除文件夹的二次确认模态弹窗。
    /// </summary>
    /// <param name="folderGUID">文件夹 GUID。</param>
    /// <param name="folderName">文件夹名称。</param>
    public void ShowDeleteFolderConfirm(Guid folderGUID, string folderName)
    {
        this.deleteFolderGUID               = folderGUID;
        this.deleteFolderName               = folderName ?? string.Empty;
        this.deleteFolderModalOpen          = true;
        this.openDeleteFolderModalNextFrame = true;
    }

    /// <summary>
    /// 绘制所有激活中的弹窗。
    /// </summary>
    public void Draw()
    {
        this.DrawTextPromptModal();
        this.DrawImportShareCodeModal();
        this.DrawFolderMissingModal();
        this.DrawFolderOrderModal();
        this.DrawDeleteFolderConfirmModal();
    }

    private static void InitDefaultSelections(IReadOnlyList<MissingFolderPlugin> items, Dictionary<string, string> selections)
    {
        foreach (var item in items)
        {
            if (item.Candidates.Count > 0)
                selections[item.InternalName] = item.Candidates[0].PluginKey;
        }
    }

    private static void DrawMissingPluginsList
    (
        IReadOnlyList<MissingFolderPlugin> items,
        Dictionary<string, string>         selections,
        float                              width
    )
    {
        var scale  = InstallerTheme.Scale;
        var height = MathF.Min(220f * scale, (items.Count * (InstallerTheme.ControlHeight + (6f * scale))) + (12f * scale));

        using var child = ImRaii.Child("##missing_list"u8, new Vector2(width, height), true);
        if (!child)
            return;

        foreach (var item in items)
        {
            using var id = ImRaii.PushId(item.InternalName);
            ImGui.AlignTextToFramePadding();

            switch (item.Candidates.Count)
            {
                case 0:
                    ImGui.TextColored(InstallerTheme.TextMuted, $"{item.InternalName}（暂无可用来源）");
                    continue;

                case 1:
                {
                    var c = item.Candidates[0];
                    ImGui.TextUnformatted(c.DisplayName);
                    ImGui.SameLine();
                    ImGui.TextColored(InstallerTheme.TextMuted, $"{c.RepoDisplayName} · {c.Version}");
                    continue;
                }
            }

            ImGui.TextUnformatted(item.InternalName);
            ImGui.SameLine();

            if (!selections.TryGetValue(item.InternalName, out var selectedKey))
                selectedKey = item.Candidates[0].PluginKey;

            var current = item.Candidates.FirstOrDefault(c => c.PluginKey == selectedKey) ?? item.Candidates[0];
            ImGui.SetNextItemWidth(MathF.Max(140f * scale, ImGui.GetContentRegionAvail().X));
            using var padding = InstallerWidgets.PushInputStyle();
            using var colors  = InstallerWidgets.PushInputColors();
            using var combo   = ImRaii.Combo("##src", $"{current.RepoDisplayName} · {current.Version}");
            if (!combo)
                continue;

            foreach (var candidate in item.Candidates)
            {
                if (ImGui.Selectable($"{candidate.RepoDisplayName} · {candidate.Version}", candidate.PluginKey == current.PluginKey))
                    selections[item.InternalName] = candidate.PluginKey;
            }
        }
    }

    private void DrawTextPromptModal()
    {
        if (this.textPromptOnConfirm == null)
            return;

        if (this.openTextPromptNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(TEXT_PROMPT_MODAL_ID);
            this.openTextPromptNextFrame = false;
            this.textPromptOpen          = true;
        }

        if (ImGui.BeginPopupModal
                ($"{this.textPromptTitle}{TEXT_PROMPT_MODAL_ID}", ref this.textPromptOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var width = 320f * InstallerTheme.Scale;
            ImGui.SetNextItemWidth(width);

            if (ImGui.IsWindowAppearing())
                ImGui.SetKeyboardFocusHere();

            bool submitted;

            using (InstallerWidgets.PushInputStyle())
            using (InstallerWidgets.PushInputColors())
            {
                submitted = ImGui.InputText("##prompt_input", ref this.textPromptValue, 128, ImGuiInputTextFlags.EnterReturnsTrue);
            }

            var canSubmit = !string.IsNullOrWhiteSpace(this.textPromptValue);
            var confirmed = InstallerWidgets.ModalFooter(this.textPromptConfirmLabel, ButtonKind.Primary, out var cancelled, canSubmit);

            if ((confirmed || (submitted && canSubmit)) && canSubmit)
            {
                var callback = this.textPromptOnConfirm;
                var value    = this.textPromptValue.Trim();
                this.textPromptOnConfirm = null;
                ImGui.CloseCurrentPopup();
                callback(value);
            }
            else if (cancelled)
            {
                this.textPromptOnConfirm = null;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
        else if (!this.textPromptOpen)
        {
            this.textPromptOnConfirm = null;
        }
    }

    private void DrawImportShareCodeModal()
    {
        if (!this.importModalOpen && !this.openImportModalNextFrame)
            return;

        if (this.openImportModalNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(IMPORT_MODAL_TITLE);
            this.openImportModalNextFrame = false;
            this.importModalOpen          = true;
        }

        if (ImGui.BeginPopupModal(IMPORT_MODAL_TITLE, ref this.importModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var scale     = InstallerTheme.Scale;
            var width     = 420f * scale;
            var pasteW    = InstallerWidgets.GetButtonWidth("粘贴");
            var inputW    = MathF.Max(160f * scale, width - pasteW - (6f * scale));
            var codeDirty = false;

            ImGui.SetNextItemWidth(inputW);

            using (InstallerWidgets.PushInputStyle())
            using (InstallerWidgets.PushInputColors())
            {
                if (ImGui.InputTextWithHint("##share_code", "粘贴分享码", ref this.importShareCode, 32768))
                    codeDirty = true;
            }

            ImGui.SameLine(0f, 6f * scale);

            if (InstallerWidgets.Button("##paste_share", "粘贴"))
            {
                this.importShareCode = ImGui.GetClipboardText() ?? string.Empty;
                codeDirty            = true;
            }

            if (codeDirty)
                this.RefreshImportPreview();

            if (!string.IsNullOrEmpty(this.importError))
            {
                ImGuiHelpers.ScaledDummy(4f);
                ImGui.TextColored(InstallerTheme.Error, this.importError);
            }
            else if (this.importPreview is { } preview)
            {
                ImGuiHelpers.ScaledDummy(4f);
                ImGui.SetNextItemWidth(width);
                using (InstallerWidgets.PushInputStyle())
                using (InstallerWidgets.PushInputColors())
                    ImGui.InputTextWithHint("##folder_name", "文件夹名称", ref this.importFolderName, 128);

                ImGuiHelpers.ScaledDummy(4f);
                var summaryText = (preview.InstalledCount, preview.MissingPlugins.Count) switch
                {
                    (_, 0) => $"共{preview.TotalCount}个插件，均已安装。",
                    (0, _) => $"共{preview.TotalCount}个插件，均未安装。",
                    _      => $"共{preview.TotalCount}个插件，已安装{preview.InstalledCount}个，缺失{preview.MissingPlugins.Count}个。"
                };
                ImGui.TextColored(InstallerTheme.TextSecondary, summaryText);

                if (preview.MissingPlugins.Count > 0)
                {
                    ImGuiHelpers.ScaledDummy(4f);
                    DrawMissingPluginsList(preview.MissingPlugins, this.importSelectedSources, width);
                    ImGuiHelpers.ScaledDummy(4f);
                    using (InstallerWidgets.PushInputColors())
                        ImGui.Checkbox("同时安装缺失插件", ref this.importInstallMissing);
                }
            }

            var canImport = this.importPreview != null;

            if (InstallerWidgets.ModalFooter("导入", ButtonKind.Primary, out var cancelled, canImport))
            {
                var result = this.profiles.ConfirmImportShareCode
                (
                    this.importShareCode,
                    this.importFolderName,
                    this.importSelectedSources,
                    this.importInstallMissing
                );

                this.importModalOpen = false;
                ImGui.CloseCurrentPopup();

                if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                    this.showError(result.ErrorMessage);
            }
            else if (cancelled)
            {
                this.importModalOpen = false;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
    }

    private void DrawFolderMissingModal()
    {
        if (!this.missingModalOpen && !this.openMissingModalNextFrame)
            return;

        if (this.openMissingModalNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(MISSING_MODAL_TITLE);
            this.openMissingModalNextFrame = false;
            this.missingModalOpen          = true;
        }

        if (ImGui.BeginPopupModal(MISSING_MODAL_TITLE, ref this.missingModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var width = 420f * InstallerTheme.Scale;

            if (this.missingPlugins.Count > 0)
            {
                ImGui.TextUnformatted($"{this.missingFolderName} · 缺失{this.missingPlugins.Count}个插件");
                ImGuiHelpers.ScaledDummy(4f);
                DrawMissingPluginsList(this.missingPlugins, this.missingSelectedSources, width);
            }
            else
            {
                ImGui.TextColored(InstallerTheme.TextSecondary, "该文件夹没有缺失的插件。");
            }

            var hasInstallable = this.missingPlugins.Any(m => m.Candidates.Count > 0);

            if (InstallerWidgets.ModalFooter("全部安装", ButtonKind.Primary, out var cancelled, hasInstallable))
            {
                var result = this.profiles.InstallFolderMissingPlugins(this.missingFolderGUID, this.missingSelectedSources);
                this.missingModalOpen = false;
                ImGui.CloseCurrentPopup();

                if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                    this.showError(result.ErrorMessage);
            }
            else if (cancelled)
            {
                this.missingModalOpen = false;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
    }

    private void DrawFolderOrderModal()
    {
        if (!this.folderOrderModalOpen && !this.openFolderOrderModalNextFrame)
            return;

        if (this.openFolderOrderModalNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(FOLDER_ORDER_MODAL_TITLE);
            this.openFolderOrderModalNextFrame = false;
            this.folderOrderModalOpen          = true;
        }

        if (ImGui.BeginPopupModal(FOLDER_ORDER_MODAL_TITLE, ref this.folderOrderModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var scale   = InstallerTheme.Scale;
            var width   = 360f * scale;
            var folders = this.profiles.GetFolders();

            if (!ImGui.IsMouseDown(ImGuiMouseButton.Left))
                this.draggingFolderGUID = Guid.Empty;

            if (folders.Count == 0)
            {
                ImGui.Dummy(new Vector2(width, 1f));
                ImGui.TextColored(InstallerTheme.TextSecondary, "尚未创建文件夹");
                ImGuiHelpers.ScaledDummy(4f);
            }
            else
            {
                var rowHeight   = InstallerTheme.ByDensity(36f, 32f) * scale;
                var rowGap      = 2f                                 * scale;
                var padY        = ImGui.GetStyle().WindowPadding.Y;
                var contentH    = (folders.Count * rowHeight) + (Math.Max(0, folders.Count - 1) * rowGap);
                var fullH       = contentH                    + (padY                           * 2f) + (2f * scale);
                var maxListH    = 300f * scale;
                var needsScroll = fullH > maxListH;
                var listH = needsScroll ?
                                maxListH :
                                fullH;
                var childFlags = needsScroll ?
                                     ImGuiWindowFlags.None :
                                     ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse;

                using var child = ImRaii.Child("##folder_order_list"u8, new Vector2(width, listH), true, childFlags);

                if (child)
                {
                    using var spacing  = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, new Vector2(0f, rowGap));
                    var       drawList = ImGui.GetWindowDrawList();
                    var       btnSize  = InstallerWidgets.IconButtonSize;
                    var       btnGap   = 2f * scale;
                    var       mouseY   = ImGui.GetMousePos().Y;

                    for (var i = 0; i < folders.Count; i++)
                    {
                        var       folder = folders[i];
                        using var rowID  = ImRaii.PushId(folder.GUID.ToString("N"));

                        var rowMin     = ImGui.GetCursorScreenPos();
                        var rowW       = ImGui.GetContentRegionAvail().X;
                        var rowMax     = new Vector2(rowMin.X + rowW, rowMin.Y + rowHeight);
                        var centerY    = (rowMin.Y + rowMax.Y) * 0.5f;
                        var isDragging = this.draggingFolderGUID == folder.GUID;

                        var downX     = rowMax.X - btnSize - (4f * scale);
                        var upX       = downX    - btnSize - btnGap;
                        var dragAreaW = MathF.Max(1f, upX - rowMin.X - (6f * scale));
                        var isMouseIn = ImGui.IsMouseHoveringRect(rowMin, rowMax);

                        if (isDragging || isMouseIn)
                        {
                            drawList.AddRectFilled
                            (
                                rowMin,
                                rowMax,
                                InstallerTheme.U32
                                (
                                    isDragging ?
                                        InstallerTheme.Selected :
                                        InstallerTheme.RowHover
                                ),
                                InstallerTheme.Rounding
                            );
                        }

                        ImGui.SetCursorScreenPos(rowMin);
                        ImGui.InvisibleButton("##drag", new Vector2(dragAreaW, rowHeight));
                        var dragHovered = ImGui.IsItemHovered();
                        var dragActive  = ImGui.IsItemActive();

                        if (dragActive)
                            this.draggingFolderGUID = folder.GUID;

                        if (dragHovered || isDragging)
                            ImGui.SetMouseCursor(ImGuiMouseCursor.ResizeNs);

                        var x = rowMin.X + (8f * scale);
                        InstallerWidgets.DrawIcon
                        (
                            drawList,
                            FontAwesomeIcon.GripVertical,
                            new Vector2(x + (5f * InstallerTheme.GlyphScale), centerY),
                            isDragging || dragHovered ?
                                InstallerTheme.Text :
                                InstallerTheme.TextMuted,
                            0.72f
                        );
                        x += 18f * InstallerTheme.GlyphScale;

                        InstallerWidgets.DrawIcon
                        (
                            drawList,
                            FontAwesomeIcon.Folder,
                            new Vector2(x + (6f * InstallerTheme.GlyphScale), centerY),
                            InstallerTheme.AccentText,
                            0.76f
                        );
                        x += 20f * InstallerTheme.GlyphScale;

                        var countText = $"{folder.InstalledCount + folder.MissingCount}";
                        var countW    = ImGui.CalcTextSize(countText).X;
                        var textY     = centerY - (ImGui.GetTextLineHeight() * 0.5f);
                        var nameMaxW  = MathF.Max(20f * scale, upX - x - countW - (14f * scale));
                        var fitted    = InstallerText.Fit(folder.Name, nameMaxW);

                        drawList.AddText(new Vector2(x, textY), InstallerTheme.U32(InstallerTheme.Text), fitted.Text ?? string.Empty);
                        drawList.AddText
                        (
                            new Vector2(x + fitted.Width + (8f * scale), textY),
                            InstallerTheme.U32(InstallerTheme.TextMuted),
                            countText
                        );

                        var ctrlY = centerY - (btnSize * 0.5f);
                        ImGui.SetCursorScreenPos(new Vector2(upX, ctrlY));

                        if (InstallerWidgets.IconButton("##move_up", FontAwesomeIcon.ArrowUp, "上移", enabled: i > 0))
                        {
                            var result = this.profiles.MoveFolder(folder.GUID, i - 1);
                            if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                                this.showError(result.ErrorMessage);
                        }

                        ImGui.SetCursorScreenPos(new Vector2(downX, ctrlY));

                        if (InstallerWidgets.IconButton("##move_down", FontAwesomeIcon.ArrowDown, "下移", enabled: i < folders.Count - 1))
                        {
                            var result = this.profiles.MoveFolder(folder.GUID, i + 1);
                            if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                                this.showError(result.ErrorMessage);
                        }

                        if (this.draggingFolderGUID == folder.GUID && ImGui.IsMouseDown(ImGuiMouseButton.Left))
                        {
                            if (mouseY < rowMin.Y && i > 0)
                                this.profiles.MoveFolder(folder.GUID, i - 1);
                            else if (mouseY > rowMax.Y && i < folders.Count - 1)
                                this.profiles.MoveFolder(folder.GUID, i + 1);
                        }

                        ImGui.SetCursorScreenPos(rowMin);
                        ImGui.Dummy(new Vector2(rowW, rowHeight));
                    }
                }
            }

            ImGuiHelpers.ScaledDummy(6f);
            var doneW = InstallerWidgets.GetButtonWidth("完成");
            var curX  = ImGui.GetCursorPosX() + MathF.Max(0f, ImGui.GetContentRegionAvail().X - doneW);
            ImGui.SetCursorPosX(curX);

            if (InstallerWidgets.Button("##folder_order_done", "完成", ButtonKind.Primary))
            {
                this.draggingFolderGUID   = Guid.Empty;
                this.folderOrderModalOpen = false;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
        else if (!this.folderOrderModalOpen)
        {
            this.draggingFolderGUID = Guid.Empty;
        }
    }

    private void DrawDeleteFolderConfirmModal()
    {
        if (this.deleteFolderGUID == Guid.Empty)
            return;

        if (this.openDeleteFolderModalNextFrame)
        {
            ImGui.SetWindowFocus(this.ownerWindowName);
            ImGui.OpenPopup(DELETE_FOLDER_MODAL_TITLE);
            this.openDeleteFolderModalNextFrame = false;
            this.deleteFolderModalOpen          = true;
        }

        if (ImGui.BeginPopupModal(DELETE_FOLDER_MODAL_TITLE, ref this.deleteFolderModalOpen, ImGuiWindowFlags.AlwaysAutoResize | ImGuiWindowFlags.NoScrollbar))
        {
            var width = 360f * InstallerTheme.Scale;
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
            ImGui.TextUnformatted($"确定要删除文件夹“{this.deleteFolderName}”吗？");
            ImGuiHelpers.ScaledDummy(2f);
            ImGui.TextColored(InstallerTheme.TextSecondary, "此操作仅删除文件夹分组，不会卸载或禁用其中的插件。");
            ImGui.PopTextWrapPos();
            ImGui.Dummy(new Vector2(width, 1f));

            if (InstallerWidgets.ModalFooter("删除", ButtonKind.Danger, out var cancelled))
            {
                var targetGUID = this.deleteFolderGUID;
                this.deleteFolderGUID = Guid.Empty;
                this.deleteFolderName = string.Empty;
                ImGui.CloseCurrentPopup();

                var result = this.profiles.DeleteFolder(targetGUID);
                if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
                    this.showError(result.ErrorMessage);
            }
            else if (cancelled)
            {
                this.deleteFolderGUID = Guid.Empty;
                this.deleteFolderName = string.Empty;
                ImGui.CloseCurrentPopup();
            }

            ImGui.EndPopup();
        }
        else if (!this.deleteFolderModalOpen)
        {
            this.deleteFolderGUID = Guid.Empty;
            this.deleteFolderName = string.Empty;
        }
    }

    private void RefreshImportPreview()
    {
        this.importPreview = null;
        this.importError   = null;
        this.importSelectedSources.Clear();

        if (string.IsNullOrWhiteSpace(this.importShareCode))
            return;

        var result = this.profiles.PreviewImportShareCode(this.importShareCode);

        if (!result.Success || result.Value == null)
        {
            this.importError = result.ErrorMessage ?? "分享码无效。";
            return;
        }

        this.importPreview    = result.Value;
        this.importFolderName = result.Value.SuggestedFolderName;
        InitDefaultSelections(result.Value.MissingPlugins, this.importSelectedSources);
    }

    #region 常量

    private const string TEXT_PROMPT_MODAL_ID      = "###InstallerTextPrompt";
    private const string IMPORT_MODAL_TITLE        = "导入分享码###InstallerImportShareCode";
    private const string MISSING_MODAL_TITLE       = "安装缺失插件###InstallerFolderMissingPlugins";
    private const string FOLDER_ORDER_MODAL_TITLE  = "调整文件夹顺序###InstallerFolderOrderModal";
    private const string DELETE_FOLDER_MODAL_TITLE = "删除文件夹###InstallerDeleteFolderConfirm";

    #endregion
}
