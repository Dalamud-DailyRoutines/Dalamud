using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Views;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller;

/// <summary>
///     插件合集管理视图（左右分栏，基于 <see cref="ProfilePresetService" />）。
/// </summary>
internal sealed class ProfileManagerWidget : IDisposable
{
    private readonly ProfilePresetService                         profiles;
    private readonly Action<string>                               showError;
    private readonly Dictionary<Guid, Dictionary<string, string>> selectedMissingSourcesByPreset = [];

    private          PresetOverview?                       cachedOverview;
    private          IReadOnlyList<PresetInstalledPlugin>? cachedInstalledPlugins;
    private volatile bool                                  overviewDirty         = true;
    private volatile bool                                  installedPluginsDirty = true;

    private Guid?  selectedPresetGUID;
    private Guid?  lastSyncedNameGUID;
    private string presetNameEdit = string.Empty;

    private string pluginSearch = string.Empty;
    private bool   onlyShowEnabled;
    private bool   onlyShowInPreset;

    private bool   openImportModalNextFrame;
    private string importCodeInput = string.Empty;
    private string importError     = string.Empty;

    private Guid?  pendingDeletePresetGUID;
    private string pendingDeletePresetName = string.Empty;
    private bool   openDeleteConfirmNextFrame;

    /// <summary>
    ///     Initializes a new instance of the <see cref="ProfileManagerWidget" /> class.
    /// </summary>
    /// <param name="profiles">合集管理服务。</param>
    /// <param name="showError">错误提示回调。</param>
    public ProfileManagerWidget(ProfilePresetService profiles, Action<string> showError)
    {
        this.profiles                 =  profiles  ?? throw new ArgumentNullException(nameof(profiles));
        this.showError                =  showError ?? throw new ArgumentNullException(nameof(showError));
        this.profiles.OverviewChanged += OnOverviewChanged;
    }

    /// <summary>
    ///     取消订阅合集状态变更事件。
    /// </summary>
    public void Dispose() =>
        profiles.OverviewChanged -= OnOverviewChanged;

    /// <summary>
    ///     绘制合集管理视图。
    /// </summary>
    public void Draw()
    {
        if (!profiles.IsEnabled)
        {
            DrawEnablePrompt();
            return;
        }

        var overview = GetOverview();
        EnsureSelection(overview);

        using var id = ImRaii.PushId("XlPresetManagerWidget"u8);
        DrawTitle(overview);

        var selected = overview.Presets.FirstOrDefault(p => p.GUID == selectedPresetGUID);

        if (selected == null)
            InstallerWidgets.EmptyState(FontAwesomeIcon.LayerGroup, "尚未创建插件合集", "合集可一次性切换一组插件的启用状态，点击右上角“新建合集”即可开始。");
        else
        {
            var gap       = 14f * InstallerTheme.Scale;
            var avail     = ImGui.GetContentRegionAvail();
            var listWidth = Math.Clamp(avail.X * 0.3f, 170f * InstallerTheme.Scale, 260f * InstallerTheme.Scale);

            using (var list = ImRaii.Child
                   (
                       "##PresetListPane"u8,
                       avail with
                       {
                           X = listWidth
                       },
                       false
                   ))
            {
                if (list)
                    DrawPresetList(overview);
            }

            ImGui.SameLine(0f, gap);

            using (var detail = ImRaii.Child
                   (
                       "##PresetDetailPane"u8,
                       avail with
                       {
                           X = -1
                       },
                       false,
                       ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse
                   ))
            {
                if (detail)
                    DrawPresetDetail(overview, selected);
            }
        }

        DrawImportModal();
        DrawDeleteConfirmModal();
    }

    /// <summary>
    ///     重置筛选与编辑状态。
    /// </summary>
    public void Reset()
    {
        selectedPresetGUID      = null;
        lastSyncedNameGUID      = null;
        presetNameEdit          = string.Empty;
        pluginSearch            = string.Empty;
        onlyShowEnabled         = false;
        onlyShowInPreset        = false;
        importCodeInput         = string.Empty;
        importError             = string.Empty;
        pendingDeletePresetGUID = null;
        pendingDeletePresetName = string.Empty;
        overviewDirty           = true;
        installedPluginsDirty   = true;
    }

    private static PresetRunState GetPresetRunState(PresetItem preset)
    {
        if (preset.DeclaredCount == 0 || preset.InstalledCount == 0)
            return PresetRunState.Inactive;

        if (preset.MissingCount == 0 && preset.MatchingCount == preset.InstalledCount)
            return PresetRunState.Active;

        if (preset.MatchingRunningCount > 0 || preset.PendingRunningCount > 0)
            return PresetRunState.Partial;

        if (preset.DeclaredEnabledCount == 0 && preset.MatchingCount > 0)
            return PresetRunState.Partial;

        return PresetRunState.Inactive;
    }

    private static Vector4 GetRunStateColor(PresetRunState state) => state switch
    {
        PresetRunState.Active  => InstallerTheme.Success,
        PresetRunState.Partial => InstallerTheme.Warning,
        _                      => InstallerTheme.TextMuted
    };

    private static string GetPresetStatusSummary(PresetItem preset)
    {
        if (preset.DeclaredCount == 0)
            return "空合集";

        if (preset.DeclaredEnabledCount == preset.DeclaredCount)
            return $"{preset.MatchingRunningCount}/{preset.DeclaredEnabledCount}运行中";

        return preset.DeclaredEnabledCount == 0 ?
                   $"{preset.MatchingCount}/{preset.DeclaredCount}已禁用" :
                   $"{preset.MatchingCount}/{preset.DeclaredCount}已生效";
    }

    private static bool CanDeactivate(PresetItem preset) =>
        preset.MatchingRunningCount > 0 || preset.PendingRunningCount > 0;

    private static bool ShouldQuickDeactivate(PresetItem preset) =>
        preset.InstalledEnabledCount > 0 && preset.MatchingRunningCount == preset.InstalledEnabledCount && CanDeactivate(preset);

    private static bool DrawTargetStateButton(bool targetEnabled, bool hasPendingChange, Vector2 size)
    {
        var label = targetEnabled ?
                        "启用" :
                        "禁用";

        Vector4 fill;
        Vector4 hover;
        Vector4 active;
        Vector4 foreground;

        if (hasPendingChange)
        {
            fill = InstallerTheme.AccentText with
            {
                W = 0.16f
            };
            hover = InstallerTheme.AccentText with
            {
                W = 0.24f
            };
            active = InstallerTheme.AccentText with
            {
                W = 0.32f
            };
            foreground = InstallerTheme.AccentText;
        }
        else
        {
            fill   = InstallerTheme.Control;
            hover  = InstallerTheme.Hover;
            active = InstallerTheme.Pressed;
            foreground = targetEnabled ?
                             InstallerTheme.TextSecondary :
                             InstallerTheme.TextMuted;
        }

        bool clicked;

        using (ImRaii.PushColor(ImGuiCol.Button, fill)
                     .Push(ImGuiCol.ButtonHovered, hover)
                     .Push(ImGuiCol.ButtonActive,  active))
        using (ImRaii.PushStyle(ImGuiStyleVar.FrameBorderSize, 0f))
            clicked = ImGui.Button("##target", size);

        var min      = ImGui.GetItemRectMin();
        var textSize = ImGui.CalcTextSize(label);
        ImGui.GetWindowDrawList().AddText
        (
            min + ((size - textSize) * 0.5f),
            InstallerTheme.U32(foreground),
            label
        );
        InstallerWidgets.Tooltip
        (
            targetEnabled ?
                "应用合集时启用，点击切换为禁用" :
                "应用合集时禁用，点击切换为启用"
        );
        return clicked;
    }

    private static void Notify(string message, string title, NotificationType type) =>
        Service<NotificationManager>.GetNullable()?.AddNotification(message, title, type);

    private void OnOverviewChanged()
    {
        overviewDirty         = true;
        installedPluginsDirty = true;
    }

    private void Report(CommandResult result)
    {
        if (!result.Success && !string.IsNullOrEmpty(result.ErrorMessage))
            showError(result.ErrorMessage);
    }

    private void SelectCreated(CommandResult<Guid> result)
    {
        if (!result.Success)
        {
            if (!string.IsNullOrEmpty(result.ErrorMessage))
                showError(result.ErrorMessage);
            return;
        }

        selectedPresetGUID = result.Value;
        lastSyncedNameGUID = null;
        overviewDirty      = true;
    }

    private void DrawEnablePrompt()
    {
        if (InstallerWidgets.EmptyState(FontAwesomeIcon.LayerGroup, "插件合集", "按场景分组管理插件，可一键切换，也能通过分享码分享。", "启用插件合集"))
        {
            profiles.SetEnabled(true);
            overviewDirty         = true;
            installedPluginsDirty = true;
        }
    }

    private PresetOverview GetOverview()
    {
        if (cachedOverview == null || overviewDirty)
        {
            overviewDirty  = false;
            cachedOverview = profiles.GetOverview();
        }

        return cachedOverview;
    }

    private IReadOnlyList<PresetInstalledPlugin> GetInstalledPlugins()
    {
        if (cachedInstalledPlugins == null || installedPluginsDirty)
        {
            installedPluginsDirty  = false;
            cachedInstalledPlugins = profiles.GetInstalledPlugins();
        }

        return cachedInstalledPlugins;
    }

    private void EnsureSelection(PresetOverview overview)
    {
        if (overview.Presets.Count == 0)
        {
            selectedPresetGUID = null;
            lastSyncedNameGUID = null;
            presetNameEdit     = string.Empty;
            return;
        }

        if (selectedPresetGUID == null || overview.Presets.All(p => p.GUID != selectedPresetGUID))
        {
            var first = overview.Presets[0];
            selectedPresetGUID = first.GUID;
            lastSyncedNameGUID = first.GUID;
            presetNameEdit     = first.Name;
        }
    }

    private void SelectPreset(PresetOverview overview, PresetItem preset)
    {
        if (selectedPresetGUID is { } oldGUID &&
            oldGUID            != preset.GUID &&
            lastSyncedNameGUID == oldGUID)
        {
            var oldPreset = overview.Presets.FirstOrDefault(p => p.GUID == oldGUID);

            if (oldPreset != null)
            {
                var trimmed = presetNameEdit.Trim();

                if (trimmed.Length > 0 && !string.Equals(trimmed, oldPreset.Name, StringComparison.Ordinal))
                {
                    Report(profiles.Rename(oldGUID, trimmed));
                    overviewDirty = true;
                }
            }
        }

        selectedPresetGUID = preset.GUID;
        lastSyncedNameGUID = preset.GUID;
        presetNameEdit     = preset.Name;
    }

    private void DrawTitle(PresetOverview overview)
    {
        const string CREATE_LABEL    = "新建合集";
        const string CREATE_POPUP_ID = "##create_preset";

        var start = ImGui.GetCursorScreenPos();
        var x     = start.X + ImGui.GetContentRegionAvail().X - InstallerWidgets.GetButtonWidth(CREATE_LABEL, FontAwesomeIcon.Plus);

        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = x
            }
        );
        if (InstallerWidgets.Button("##create", CREATE_LABEL, icon: FontAwesomeIcon.Plus, enabled: !overview.IsBusy))
            ImGui.OpenPopup(CREATE_POPUP_ID);

        var popupPos = new Vector2(ImGui.GetItemRectMax().X,                  ImGui.GetItemRectMax().Y + (4f * InstallerTheme.Scale));
        ImGui.SetNextWindowPos(popupPos, ImGuiCond.Appearing, new Vector2(1f, 0f));

        using (InstallerWidgets.PushMenuStyle())
        using (var popup = ImRaii.Popup(CREATE_POPUP_ID))
        {
            if (popup)
            {
                if (ImGui.MenuItem("空白合集"))
                    SelectCreated(profiles.CreateBlank());
                if (ImGui.MenuItem("使用当前已启用的插件"))
                    SelectCreated(profiles.CreateFromCurrentlyEnabled());
                ImGui.Separator();

                if (ImGui.MenuItem("导入分享码……"))
                {
                    importCodeInput          = string.Empty;
                    importError              = string.Empty;
                    openImportModalNextFrame = true;
                }
            }
        }

        ImGui.SetCursorScreenPos(start);
        var detail = overview.IsBusy ?
                         "正在应用合集" :
                         $"{overview.Presets.Count}";
        InstallerWidgets.PageTitle("插件合集", detail, x - start.X - (8f * InstallerTheme.Scale));
        ImGuiHelpers.ScaledDummy(4f);
    }

    private void DrawPresetList(PresetOverview overview)
    {
        var       scale    = InstallerTheme.Scale;
        var       height   = MathF.Max(InstallerTheme.ByDensity(52f, 42f) * scale, (ImGui.GetTextLineHeight() * 2f) + (8f * scale));
        var       drawList = ImGui.GetWindowDrawList();
        using var spacing  = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, ImGuiHelpers.ScaledVector2(0f, 2f));

        foreach (var preset in overview.Presets)
        {
            using var id         = ImRaii.PushId(preset.GUID.ToString("N"));
            var       min        = ImGui.GetCursorScreenPos();
            var       width      = ImGui.GetContentRegionAvail().X;
            var       isSelected = preset.GUID == selectedPresetGUID;
            var       buttonSize = InstallerWidgets.IconButtonSize;
            var       textRight  = min.X + width - buttonSize - (10f * scale);
            var       runState   = GetPresetRunState(preset);
            var       stateColor = GetRunStateColor(runState);

            if (ImGui.InvisibleButton("##select", new Vector2(MathF.Max(1f, textRight - min.X), height)))
                SelectPreset(overview, preset);

            if (isSelected || ImGui.IsItemHovered())
            {
                drawList.AddRectFilled
                (
                    min,
                    min + new Vector2(width, height),
                    InstallerTheme.U32
                    (
                        isSelected ?
                            InstallerTheme.Selected :
                            InstallerTheme.RowHover
                    ),
                    InstallerTheme.Rounding
                );
            }

            if (runState != PresetRunState.Inactive)
            {
                var barInsetY = 8f * scale;
                drawList.AddRectFilled
                (
                    min + new Vector2(3f * scale, barInsetY),
                    min + new Vector2(6f * scale, height - barInsetY),
                    InstallerTheme.U32(stateColor),
                    1.5f * scale
                );
            }

            var x       = min.X + (12f    * scale);
            var centerY = min.Y + (height * 0.5f);
            var line1Y  = MathF.Round(centerY - ImGui.GetTextLineHeight() - scale);
            var line2Y  = MathF.Round(centerY + (2f * scale));
            var autoWidth = preset.AutoApplyForCharacters ?
                                22f * InstallerTheme.GlyphScale :
                                0f;
            var name = InstallerText.Fit(preset.Name, textRight - x - autoWidth);
            drawList.AddText(new Vector2(x, line1Y), InstallerTheme.U32(InstallerTheme.Text), name.Text ?? string.Empty);

            if (preset.AutoApplyForCharacters)
            {
                InstallerWidgets.DrawIcon
                (
                    drawList,
                    FontAwesomeIcon.UserCheck,
                    new Vector2(x + name.Width + (14f * InstallerTheme.GlyphScale), line1Y + (ImGui.GetTextLineHeight() * 0.5f)),
                    InstallerTheme.TextMuted,
                    0.72f
                );
            }

            var missingText = preset.MissingCount > 0 ?
                                  $"缺少{preset.MissingCount}个" :
                                  null;
            var missingWidth = missingText == null ?
                                   0f :
                                   ImGui.CalcTextSize(missingText).X + (8f * scale);
            var summary = InstallerText.Fit(GetPresetStatusSummary(preset), textRight - x - missingWidth);
            drawList.AddText(new Vector2(x, line2Y), InstallerTheme.U32(stateColor), summary.Text ?? string.Empty);
            if (missingText != null)
                drawList.AddText(new Vector2(x + summary.Width + (8f * scale), line2Y), InstallerTheme.U32(InstallerTheme.Warning), missingText);

            ImGui.SetCursorScreenPos(new Vector2(textRight + (4f * scale), centerY - (buttonSize * 0.5f)));

            if (ShouldQuickDeactivate(preset))
            {
                if (InstallerWidgets.IconButton("##quick_deactivate", FontAwesomeIcon.Stop, "停用合集", enabled: !overview.IsBusy))
                {
                    Report(profiles.Deactivate(preset.GUID));
                    overviewDirty = true;
                }
            }
            else
            {
                var canApply = preset.InstalledCount > 0;
                var tooltip = canApply ?
                                  "应用合集" :
                                  "合集中没有已安装的插件";

                if (InstallerWidgets.IconButton("##quick_apply", FontAwesomeIcon.Play, tooltip, enabled: !overview.IsBusy && canApply))
                {
                    Report(profiles.Apply(preset.GUID));
                    overviewDirty = true;
                }
            }

            ImGui.SetCursorScreenPos(min);
            ImGui.Dummy(new Vector2(width, height));
        }
    }

    private void DrawPresetDetail(PresetOverview overview, PresetItem preset)
    {
        using var presetId = ImRaii.PushId(preset.GUID.ToString("N"));

        if (lastSyncedNameGUID != preset.GUID)
        {
            lastSyncedNameGUID = preset.GUID;
            presetNameEdit     = preset.Name;
        }

        DrawDetailHeader(overview, preset);
        ImGuiHelpers.ScaledDummy(6f);
        DrawAutoApplySettings(overview, preset);
        ImGuiHelpers.ScaledDummy(6f);

        if (preset.MissingPlugins.Count > 0)
        {
            DrawMissingPluginsSection(overview, preset);
            ImGuiHelpers.ScaledDummy(6f);
        }

        DrawPluginSelector(preset);
    }

    private void DrawDetailHeader(PresetOverview overview, PresetItem preset)
    {
        const string APPLY_LABEL      = "应用";
        const string DEACTIVATE_LABEL = "停用";
        const string MENU_ID          = "##preset_menu";

        var gap = 6f * InstallerTheme.Scale;
        var actionsWidth = InstallerWidgets.GetButtonWidth(APPLY_LABEL)      +
                           InstallerWidgets.GetButtonWidth(DEACTIVATE_LABEL) +
                           InstallerWidgets.IconButtonSize                   +
                           (gap * 3f);

        ImGui.SetNextItemWidth(MathF.Max(80f * InstallerTheme.Scale, ImGui.GetContentRegionAvail().X - actionsWidth));
        bool enterPressed;
        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
            enterPressed = ImGui.InputText("##PresetNameInput"u8, ref presetNameEdit, 255, ImGuiInputTextFlags.EnterReturnsTrue);

        if (enterPressed || ImGui.IsItemDeactivatedAfterEdit())
        {
            var trimmed = presetNameEdit.Trim();

            if (trimmed.Length > 0 && !string.Equals(trimmed, preset.Name, StringComparison.Ordinal))
            {
                Report(profiles.Rename(preset.GUID, trimmed));
                overviewDirty = true;
            }
            else
                presetNameEdit = preset.Name;
        }

        ImGui.SameLine(0f, gap);
        var canApply = preset.InstalledCount > 0;

        if (InstallerWidgets.Button
            (
                "##apply",
                APPLY_LABEL,
                ButtonKind.Primary,
                enabled: !overview.IsBusy && canApply,
                tooltip: canApply ?
                             "仅修改合集内插件的启用状态。" :
                             "合集中没有已安装的插件。"
            ))
        {
            Report(profiles.Apply(preset.GUID));
            overviewDirty = true;
        }

        ImGui.SameLine(0f, gap);
        var canDeactivate = CanDeactivate(preset);

        if (InstallerWidgets.Button
            (
                "##deactivate",
                DEACTIVATE_LABEL,
                enabled: !overview.IsBusy && canDeactivate,
                tooltip: canDeactivate ?
                             "禁用合集中设为启用的插件。" :
                             "合集中没有正在运行的插件。"
            ))
        {
            Report(profiles.Deactivate(preset.GUID));
            overviewDirty = true;
        }

        ImGui.SameLine(0f, gap);
        if (InstallerWidgets.IconButton("##more", FontAwesomeIcon.EllipsisH, "更多操作"))
            ImGui.OpenPopup(MENU_ID);

        using var style = InstallerWidgets.PushMenuStyle();
        using var menu  = ImRaii.Popup(MENU_ID);
        if (menu)
            DrawPresetMenu(overview, preset);
    }

    private void DrawPresetMenu(PresetOverview overview, PresetItem preset)
    {
        var canApplyExclusively = preset.InstalledEnabledCount > 0;

        if (ImGui.MenuItem("仅启用此合集", false, !overview.IsBusy && canApplyExclusively))
        {
            Report(profiles.Apply(preset.GUID, true));
            overviewDirty = true;
        }

        InstallerWidgets.Tooltip
        (
            canApplyExclusively ?
                "启用此合集内的插件，并禁用其他所有插件。" :
                "合集中没有可启用的已安装插件。"
        );

        ImGui.Separator();
        if (ImGui.MenuItem("复制合集"))
            SelectCreated(profiles.Clone(preset.GUID));

        if (ImGui.MenuItem("复制分享码"))
        {
            var shareResult = profiles.ExportShareCode(preset.GUID);
            if (shareResult.Success && !string.IsNullOrEmpty(shareResult.Value))
                InstallerClipboard.Copy(shareResult.Value, "合集分享码");
            else
                showError(shareResult.ErrorMessage ?? "无法导出此合集的分享码。");
        }

        ImGui.Separator();

        using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.Error))
        {
            if (ImGui.MenuItem("删除合集……"))
            {
                pendingDeletePresetGUID    = preset.GUID;
                pendingDeletePresetName    = preset.Name;
                openDeleteConfirmNextFrame = true;
            }
        }
    }

    private void DrawAutoApplySettings(PresetOverview overview, PresetItem preset)
    {
        if (InstallerWidgets.ToggleRow("##auto_apply", "登录指定角色时自动应用", preset.AutoApplyForCharacters))
        {
            Report(profiles.SetCharacterAutoApply(preset.GUID, !preset.AutoApplyForCharacters));
            overviewDirty = true;
        }

        if (!preset.AutoApplyForCharacters)
            return;

        using var indent          = ImRaii.PushIndent(InstallerWidgets.ToggleWidth + (10f * InstallerTheme.Scale), false);
        ulong?    removeCharacter = null;

        foreach (var (contentID, name) in preset.EnabledCharacters)
        {
            using var id = ImRaii.PushId(contentID.ToString());
            if (InstallerWidgets.IconButton("##remove", FontAwesomeIcon.Times, "移除角色", InstallerTheme.TextMuted))
                removeCharacter = contentID;
            ImGui.SameLine(0f, 4f * InstallerTheme.Scale);
            InstallerWidgets.InlineText
            (
                string.IsNullOrWhiteSpace(name) ?
                    contentID.ToString() :
                    name,
                InstallerTheme.TextSecondary
            );
        }

        if (removeCharacter is { } removed)
        {
            Report(profiles.RemoveCharacter(preset.GUID, removed));
            overviewDirty = true;
        }

        if (overview.CurrentCharacterContentID == 0 || string.IsNullOrEmpty(overview.CurrentCharacterName))
            ImGui.TextColored(InstallerTheme.TextMuted, "登录角色后可在此添加。");
        else if (preset.EnabledCharacters.All(c => c.ContentID != overview.CurrentCharacterContentID) &&
                 InstallerWidgets.Button("##add_character", $"添加 {overview.CurrentCharacterName}", ButtonKind.Ghost, FontAwesomeIcon.Plus))
        {
            Report
            (
                profiles.AddCharacter
                (
                    preset.GUID,
                    overview.CurrentCharacterName,
                    overview.CurrentCharacterContentID,
                    overview.CurrentCharacterServerName ?? string.Empty
                )
            );
            overviewDirty = true;
        }

        ImGui.TextColoredWrapped(InstallerTheme.TextMuted, "登录其他角色时，此合集中启用的插件会自动停用。");
    }

    private void DrawPluginSelector(PresetItem preset)
    {
        var scale       = InstallerTheme.Scale;
        var gap         = 6f * scale;
        var searchWidth = ImGui.GetContentRegionAvail().X - (InstallerWidgets.IconButtonSize * 2f) - (gap * 2f);
        InstallerWidgets.SearchBox("##PresetPluginSearch", "搜索已安装插件", ref pluginSearch, searchWidth);

        ImGui.SameLine(0f, gap);
        if (InstallerWidgets.IconButton("##only_in_preset", FontAwesomeIcon.LayerGroup, "仅显示合集内的插件", selected: onlyShowInPreset, filled: true))
            onlyShowInPreset = !onlyShowInPreset;

        ImGui.SameLine(0f, gap);
        if (InstallerWidgets.IconButton("##only_enabled", FontAwesomeIcon.PowerOff, "仅显示已启用的插件", selected: onlyShowEnabled, filled: true))
            onlyShowEnabled = !onlyShowEnabled;

        var (rows, inPresetCount) = FilterInstalledPlugins(preset);
        ImGuiHelpers.ScaledDummy(2f);

        using var child = ImRaii.Child("##PresetPluginSelectorList"u8, new Vector2(-1, -1), false);
        if (!child)
            return;

        if (rows.Count == 0)
        {
            InstallerWidgets.EmptyState
            (
                FontAwesomeIcon.Search,
                "没有符合条件的插件",
                onlyShowInPreset ?
                    "取消“仅显示合集内的插件”即可添加插件。" :
                    null
            );
            return;
        }

        DrawPluginSelectorRows(preset, rows, inPresetCount);
    }

    private (List<(PresetInstalledPlugin Plugin, PresetPluginItem? Entry)> Rows, int InPresetCount) FilterInstalledPlugins(PresetItem preset)
    {
        var installedPlugins = GetInstalledPlugins();
        var search           = pluginSearch.Trim();
        var entriesByID      = new Dictionary<Guid, PresetPluginItem>(preset.Plugins.Count);
        foreach (var entry in preset.Plugins)
            entriesByID.TryAdd(entry.WorkingPluginID, entry);

        var inPresetRows    = new List<(PresetInstalledPlugin Plugin, PresetPluginItem? Entry)>();
        var notInPresetRows = new List<(PresetInstalledPlugin Plugin, PresetPluginItem? Entry)>();

        foreach (var plugin in installedPlugins)
        {
            if (search.Length > 0                                                         &&
                !plugin.DisplayName.Contains(search, StringComparison.OrdinalIgnoreCase)  &&
                !plugin.InternalName.Contains(search, StringComparison.OrdinalIgnoreCase) &&
                !plugin.Author.Contains(search, StringComparison.OrdinalIgnoreCase))
                continue;

            entriesByID.TryGetValue(plugin.WorkingPluginID, out var entry);
            if ((onlyShowEnabled && !plugin.IsLoaded && !plugin.IsWanted) || (onlyShowInPreset && entry == null))
                continue;

            if (entry != null)
                inPresetRows.Add((plugin, entry));
            else
                notInPresetRows.Add((plugin, null));
        }

        var inPresetCount = inPresetRows.Count;
        inPresetRows.AddRange(notInPresetRows);
        return (inPresetRows, inPresetCount);
    }

    private void DrawPluginSelectorRows(PresetItem preset, List<(PresetInstalledPlugin Plugin, PresetPluginItem? Entry)> rows, int inPresetCount)
    {
        var scale             = InstallerTheme.Scale;
        var width             = ImGui.GetContentRegionAvail().X;
        var targetButtonWidth = 54f * scale;
        var targetX           = width                        - targetButtonWidth - (4f * scale);
        var stateX            = targetX                      - (76f                    * scale);
        var nameX             = InstallerTheme.ControlHeight + (10f                    * scale);
        var rowHeight         = MathF.Max(InstallerTheme.ByDensity(36f, 28f) * scale, InstallerTheme.ControlHeight);
        var drawList          = ImGui.GetWindowDrawList();

        var header = ImGui.GetCursorScreenPos();
        drawList.AddText(header + new Vector2(nameX,   0f), InstallerTheme.U32(InstallerTheme.TextMuted), "插件");
        drawList.AddText(header + new Vector2(stateX,  0f), InstallerTheme.U32(InstallerTheme.TextMuted), "当前");
        drawList.AddText(header + new Vector2(targetX, 0f), InstallerTheme.U32(InstallerTheme.TextMuted), "应用后");
        ImGui.Dummy(new Vector2(width, ImGui.GetTextLineHeight()));

        using var spacing    = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, Vector2.Zero);
        using var colors     = InstallerWidgets.PushInputColors();
        var       hasDivider = inPresetCount > 0 && inPresetCount < rows.Count;

        for (var i = 0; i < rows.Count; i++)
        {
            if (hasDivider && i == inPresetCount)
            {
                var divPos  = ImGui.GetCursorScreenPos();
                var divPadY = 4f * scale;
                var lineY   = MathF.Round(divPos.Y + divPadY);
                drawList.AddLine
                (
                    new Vector2(divPos.X         + (4f * scale), lineY),
                    new Vector2(divPos.X + width - (4f * scale), lineY),
                    InstallerTheme.U32(InstallerTheme.Divider)
                );
                ImGui.Dummy(new Vector2(width, (divPadY * 2f) + 1f));
            }

            var (plugin, entry) = rows[i];

            using var id = ImRaii.PushId
            (
                plugin.WorkingPluginID != Guid.Empty ?
                    plugin.WorkingPluginID.ToString("N") :
                    plugin.InternalName
            );
            var min   = ImGui.GetCursorScreenPos();
            var max   = min   + new Vector2(width, rowHeight);
            var textY = min.Y + ((rowHeight - ImGui.GetTextLineHeight()) * 0.5f);
            if (ImGui.IsWindowHovered() && ImGui.IsMouseHoveringRect(min, max))
                drawList.AddRectFilled(min, max, InstallerTheme.U32(InstallerTheme.RowHover), InstallerTheme.Rounding);

            ImGui.SetCursorScreenPos(min + new Vector2(4f * scale, (rowHeight - ImGui.GetFrameHeight()) * 0.5f));
            var inPreset = entry != null;

            if (ImGui.Checkbox("##in_preset"u8, ref inPreset))
            {
                Report
                (
                    inPreset ?
                        profiles.SetPluginState(preset.GUID, plugin.WorkingPluginID, plugin.InternalName, true) :
                        profiles.RemovePlugin(preset.GUID, plugin.WorkingPluginID, plugin.InternalName)
                );
                overviewDirty = true;
            }

            var name = InstallerText.Fit
            (
                plugin.IsDev ?
                    $"{plugin.DisplayName}（本地）" :
                    plugin.DisplayName,
                stateX - nameX - (8f * scale)
            );
            drawList.AddText
            (
                new Vector2(min.X + nameX, textY),
                InstallerTheme.U32
                (
                    entry != null ?
                        InstallerTheme.Text :
                        InstallerTheme.TextSecondary
                ),
                name.Text ?? string.Empty
            );

            var (stateText, stateColor) = plugin switch
            {
                { IsLoaded: true } => ("运行中", InstallerTheme.Success),
                { IsWanted: true } => ("等待启用", InstallerTheme.Warning),
                _                  => ("已禁用", InstallerTheme.TextMuted)
            };
            drawList.AddText(new Vector2(min.X + stateX, textY), InstallerTheme.U32(stateColor), stateText);

            if (entry != null)
            {
                var targetButtonHeight = MathF.Max(ImGui.GetTextLineHeight() + (6f * scale), rowHeight - (8f                               * scale));
                ImGui.SetCursorScreenPos(new Vector2(min.X                   + targetX, min.Y          + ((rowHeight - targetButtonHeight) * 0.5f)));

                var isActiveOrPending = plugin.IsLoaded || plugin.IsWanted;
                var hasPendingChange  = entry.TargetEnabled != isActiveOrPending;

                if (DrawTargetStateButton(entry.TargetEnabled, hasPendingChange, new Vector2(targetButtonWidth, targetButtonHeight)))
                {
                    Report(profiles.SetPluginState(preset.GUID, plugin.WorkingPluginID, plugin.InternalName, !entry.TargetEnabled));
                    overviewDirty = true;
                }
            }

            ImGui.SetCursorScreenPos(min);
            ImGui.Dummy(max - min);
        }
    }

    private void DrawMissingPluginsSection(PresetOverview overview, PresetItem preset)
    {
        var selectedSources = ResolveMissingSources(preset);
        var scale           = InstallerTheme.Scale;
        var installLabel = selectedSources.Count > 0 ?
                               $"安装{selectedSources.Count}个" :
                               "安装";

        if (InstallerWidgets.Notice
            (
                "##missing",
                NoticeTone.Warning,
                $"缺少{preset.MissingPlugins.Count}个插件",
                new NoticeAction(installLabel, selectedSources.Count > 0 && !overview.IsBusy)
            ) ==
            0)
        {
            Report(profiles.InstallMissingPlugins(preset.GUID, selectedSources));
            overviewDirty = true;
        }

        var                  rowHeight = InstallerTheme.ControlHeight + (4f * scale);
        var                  height    = MathF.Min(preset.MissingPlugins.Count * rowHeight, MathF.Max(rowHeight * 2f, ImGui.GetContentRegionAvail().Y * 0.35f));
        MissingPresetPlugin? toRemove  = null;
        using var            spacing   = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, Vector2.Zero);

        using (var list = ImRaii.Child("##MissingPluginsScroll"u8, new Vector2(-1, height), false))
        {
            if (list)
            {
                var removeWidth = InstallerWidgets.IconButtonSize;
                var removeGap   = 4f * scale;

                foreach (var missing in preset.MissingPlugins)
                {
                    using var id          = ImRaii.PushId(missing.InternalName);
                    var       start       = ImGui.GetCursorScreenPos();
                    var       width       = ImGui.GetContentRegionAvail().X;
                    var       removeX     = width - removeWidth;
                    var       sourceWidth = MathF.Min(220f * scale, MathF.Max(80f * scale, (removeX - removeGap) * 0.5f));
                    var       sourceX     = removeX - removeGap - sourceWidth;

                    ImGui.SetCursorScreenPos(start + new Vector2(10f * scale, 0f));
                    var name = InstallerText.Fit
                    (
                        missing.TargetEnabled ?
                            missing.InternalName :
                            $"{missing.InternalName}（应用后禁用）",
                        sourceX - (18f * scale)
                    );
                    InstallerWidgets.InlineText(name.Text ?? string.Empty, InstallerTheme.TextSecondary);

                    ImGui.SetCursorScreenPos(start + new Vector2(sourceX, 0f));
                    DrawMissingSource(missing, selectedSources, sourceWidth);

                    ImGui.SetCursorScreenPos(start + new Vector2(removeX, 0f));
                    if (InstallerWidgets.IconButton("##remove_missing", FontAwesomeIcon.Times, "从合集移除", InstallerTheme.TextMuted))
                        toRemove = missing;

                    ImGui.SetCursorScreenPos(start);
                    ImGui.Dummy(new Vector2(width, rowHeight));
                }
            }
        }

        if (toRemove != null)
        {
            Report(profiles.RemovePlugin(preset.GUID, toRemove.WorkingPluginID, toRemove.InternalName));
            overviewDirty = true;
        }
    }

    private static string FormatCandidate(MissingPluginCandidate candidate) =>
        string.IsNullOrEmpty(candidate.Version) ?
            candidate.RepoDisplayName :
            $"{candidate.RepoDisplayName}  {candidate.Version}";

    private static void DrawMissingSource(MissingPresetPlugin missing, Dictionary<string, string> selectedSources, float width)
    {
        switch (missing.Candidates.Count)
        {
            case 0:
                InstallerWidgets.InlineText("没有可用来源", InstallerTheme.TextMuted);
                return;
            case 1:
                InstallerWidgets.InlineText(InstallerText.Fit(FormatCandidate(missing.Candidates[0]), width).Text ?? string.Empty, InstallerTheme.TextMuted);
                return;
        }

        selectedSources.TryGetValue(missing.InternalName, out var currentKey);
        var current = missing.Candidates.FirstOrDefault(c => string.Equals(c.PluginKey, currentKey, StringComparison.Ordinal));
        ImGui.SetNextItemWidth(width);
        using var padding = InstallerWidgets.PushInputStyle();
        using var colors  = InstallerWidgets.PushInputColors();
        using var combo = ImRaii.Combo
        (
            "##source",
            current == null ?
                "选择来源" :
                FormatCandidate(current)
        );
        if (!combo)
            return;

        foreach (var candidate in missing.Candidates)
        {
            using var id = ImRaii.PushId(candidate.PluginKey);
            if (ImGui.Selectable(FormatCandidate(candidate), candidate == current))
                selectedSources[missing.InternalName] = candidate.PluginKey;
        }
    }

    /// <summary>
    ///     只有一个来源时自动选中；存在多个来源时须由用户选择。
    /// </summary>
    private Dictionary<string, string> ResolveMissingSources(PresetItem preset)
    {
        if (!selectedMissingSourcesByPreset.TryGetValue(preset.GUID, out var selectedSources))
        {
            selectedSources                             = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            selectedMissingSourcesByPreset[preset.GUID] = selectedSources;
        }

        foreach (var name in selectedSources.Keys.ToList())
        {
            if (preset.MissingPlugins.All(m => !string.Equals(m.InternalName, name, StringComparison.OrdinalIgnoreCase)))
                selectedSources.Remove(name);
        }

        foreach (var missing in preset.MissingPlugins)
        {
            if (missing.Candidates.Count == 1)
                selectedSources[missing.InternalName] = missing.Candidates[0].PluginKey;
            else if (selectedSources.TryGetValue(missing.InternalName, out var key) &&
                     missing.Candidates.All(c => !string.Equals(c.PluginKey, key, StringComparison.Ordinal)))
                selectedSources.Remove(missing.InternalName);
        }

        return selectedSources;
    }

    private void DrawImportModal()
    {
        if (openImportModalNextFrame)
        {
            ImGui.OpenPopup(IMPORT_MODAL_ID);
            openImportModalNextFrame = false;
        }

        var       open  = true;
        using var modal = ImRaii.PopupModal(IMPORT_MODAL_ID, ref open, ImGuiWindowFlags.AlwaysAutoResize);
        if (!modal)
            return;

        var width = 440f * InstallerTheme.Scale;

        if (InstallerWidgets.Button("##paste", "从剪贴板粘贴", icon: FontAwesomeIcon.Paste))
        {
            importCodeInput = ImGui.GetClipboardText();
            importError     = string.Empty;
        }

        using (InstallerWidgets.PushInputColors())
            ImGui.InputTextMultiline("##ImportCodeInput"u8, ref importCodeInput, 65535, new Vector2(width, 120f * InstallerTheme.Scale));

        if (!string.IsNullOrEmpty(importError))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
            ImGui.TextColored(InstallerTheme.Error, importError);
            ImGui.PopTextWrapPos();
        }

        if (InstallerWidgets.ModalFooter("导入", ButtonKind.Primary, out var cancelled, !string.IsNullOrWhiteSpace(importCodeInput)))
        {
            var imported = profiles.Import(importCodeInput.Trim());

            if (imported.Success)
            {
                SelectCreated(imported);
                importCodeInput = string.Empty;
                importError     = string.Empty;
                Notify("导入了合集。", "导入分享码", NotificationType.Success);
                ImGui.CloseCurrentPopup();
            }
            else
                importError = imported.ErrorMessage ?? "分享码无效或不受支持。";
        }
        else if (cancelled)
        {
            importError = string.Empty;
            ImGui.CloseCurrentPopup();
        }
    }

    private void DrawDeleteConfirmModal()
    {
        if (openDeleteConfirmNextFrame)
        {
            ImGui.OpenPopup(DELETE_CONFIRM_MODAL_ID);
            openDeleteConfirmNextFrame = false;
        }

        var       open  = true;
        using var modal = ImRaii.PopupModal(DELETE_CONFIRM_MODAL_ID, ref open, ImGuiWindowFlags.AlwaysAutoResize);
        if (!modal)
            return;

        var width = 340f * InstallerTheme.Scale;
        ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
        ImGui.TextUnformatted($"即将删除合集“{pendingDeletePresetName}”，此操作无法撤销。");
        ImGui.PopTextWrapPos();
        ImGui.Dummy(new Vector2(width, 1f));

        var confirmed = InstallerWidgets.ModalFooter("删除合集", ButtonKind.Danger, out var cancelled);

        if (confirmed && pendingDeletePresetGUID is { } guid)
        {
            selectedMissingSourcesByPreset.Remove(guid);
            Report(profiles.Delete(guid));

            if (selectedPresetGUID == guid)
            {
                selectedPresetGUID = null;
                lastSyncedNameGUID = null;
            }

            overviewDirty = true;
        }

        if (confirmed || cancelled)
        {
            pendingDeletePresetGUID = null;
            pendingDeletePresetName = string.Empty;
            ImGui.CloseCurrentPopup();
        }
    }

    private enum PresetRunState
    {
        Inactive,
        Partial,
        Active
    }

    #region 常量

    private const string IMPORT_MODAL_ID         = "导入合集分享码###XlImportPresetModal";
    private const string DELETE_CONFIRM_MODAL_ID = "删除合集###XlDeletePresetConfirmModal";

    #endregion
}
