using System.Collections.Generic;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiFileDialog;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Design;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Plugin.Internal.AutoUpdate;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Views;

/// <summary>
/// 插件设置页：集中承载自动更新、测试版偏好与本地开发版插件路径管理。
/// </summary>
internal sealed class PluginSettingsView
{
    private readonly AutoUpdatePreferenceService autoUpdate;
    private readonly PluginPreferenceService     preferences;
    private readonly PluginHostService           host;
    private readonly DalamudConfiguration        configuration;
    private readonly FileDialogManager           fileDialogManager;

    private SettingsTab activeTab;
    private string      rulePickerSearch = string.Empty;

    private string addDevPath   = string.Empty;
    private string addDevError  = string.Empty;
    private int    editingIndex = -1;
    private string editingPath  = string.Empty;
    private string editingError = string.Empty;
    private bool   openEditModalPending;

    /// <summary>
    /// Initializes a new instance of the <see cref="PluginSettingsView"/> class.
    /// </summary>
    /// <param name="autoUpdate">自动更新偏好服务。</param>
    /// <param name="preferences">用户偏好服务。</param>
    /// <param name="host">本地插件宿主服务。</param>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="fileDialogManager">文件选择对话框管理器。</param>
    public PluginSettingsView
    (
        AutoUpdatePreferenceService autoUpdate,
        PluginPreferenceService     preferences,
        PluginHostService           host,
        DalamudConfiguration        configuration,
        FileDialogManager           fileDialogManager
    )
    {
        this.autoUpdate        = autoUpdate        ?? throw new ArgumentNullException(nameof(autoUpdate));
        this.preferences       = preferences       ?? throw new ArgumentNullException(nameof(preferences));
        this.host              = host              ?? throw new ArgumentNullException(nameof(host));
        this.configuration     = configuration     ?? throw new ArgumentNullException(nameof(configuration));
        this.fileDialogManager = fileDialogManager ?? throw new ArgumentNullException(nameof(fileDialogManager));
    }

    /// <summary>
    /// 插件设置子分页。
    /// </summary>
    public enum SettingsTab
    {
        /// <summary>
        /// 更新与偏好。
        /// </summary>
        General,

        /// <summary>
        /// 本地插件路径。
        /// </summary>
        LocalPlugins
    }

    /// <summary>
    /// 切换到指定子分页。
    /// </summary>
    /// <param name="tab">目标子分页。</param>
    public void OpenTab(SettingsTab tab) => this.activeTab = tab;

    /// <summary>
    /// 重置临时编辑状态，打开安装器时调用。
    /// </summary>
    public void Reset()
    {
        this.addDevError          = string.Empty;
        this.editingIndex         = -1;
        this.editingPath          = string.Empty;
        this.editingError         = string.Empty;
        this.openEditModalPending = false;
        this.rulePickerSearch     = string.Empty;
    }

    /// <summary>
    /// 绘制插件设置页。
    /// </summary>
    public void Draw()
    {
        using var id = ImRaii.PushId("XlPluginSettingsView"u8);

        this.DrawTitle();

        if (InstallerWidgets.UnderlineTabs("##settings_tabs", (int)this.activeTab, TabLabels, out var nextTab))
            this.activeTab = (SettingsTab)nextTab;

        ImGuiHelpers.ScaledDummy(6f);

        using (var scroll = ImRaii.Child("##XlPluginSettingsScroll"u8, new Vector2(-1, -1), false))
        {
            if (scroll)
            {
                if (this.activeTab == SettingsTab.General)
                    this.DrawGeneralTab();
                else
                    this.DrawLocalPluginsTab();
            }
        }

        this.DrawEditDevLocationModal();
    }

    private void DrawTitle()
    {
        var start = ImGui.GetCursorScreenPos();
        var x     = start.X + ImGui.GetContentRegionAvail().X;

        if (this.activeTab == SettingsTab.LocalPlugins)
        {
            const string SCAN_LABEL = "重新扫描";
            x -= InstallerWidgets.GetButtonWidth(SCAN_LABEL, FontAwesomeIcon.Sync);
            ImGui.SetCursorScreenPos
            (
                start with
                {
                    X = x
                }
            );

            if (InstallerWidgets.Button("##rescan_dev", SCAN_LABEL, icon: FontAwesomeIcon.Sync))
                this.host.ScanDevPlugins(true);
        }

        ImGui.SetCursorScreenPos(start);
        InstallerWidgets.PageTitle("插件设置", null, MathF.Max(1f, x - start.X));
        ImGuiHelpers.ScaledDummy(2f);
    }

    private void DrawGeneralTab()
    {
        var snapshot = this.autoUpdate.GetSettings();
        var scale    = InstallerTheme.Scale;

        DrawSectionTitle("启动时更新");
        ImGuiHelpers.ScaledDummy(4f);

        var behaviorIndex = snapshot.Behavior switch
        {
            AutoUpdateBehavior.None       => 0,
            AutoUpdateBehavior.OnlyNotify => 1,
            AutoUpdateBehavior.UpdateAll  => 2,
            _                             => 0
        };

        if (InstallerWidgets.SegmentedControl("##startup_behavior", behaviorIndex, BehaviorLabels, out var nextBehavior))
        {
            var mapped = nextBehavior switch
            {
                1 => AutoUpdateBehavior.OnlyNotify,
                2 => AutoUpdateBehavior.UpdateAll,
                _ => AutoUpdateBehavior.None
            };
            this.autoUpdate.SetBehavior(mapped);
        }

        ImGuiHelpers.ScaledDummy(8f);

        var canAutoUpdateDisabled = snapshot.Behavior == AutoUpdateBehavior.UpdateAll;
        if (InstallerWidgets.ToggleRow
            (
                "##update_disabled",
                "自动更新已禁用插件",
                snapshot.UpdateDisabledPlugins,
                canAutoUpdateDisabled,
                "启动自动更新时一并更新已禁用的插件"
            ))
            this.autoUpdate.SetUpdateDisabledPlugins(!snapshot.UpdateDisabledPlugins);

        ImGuiHelpers.ScaledDummy(2f);

        if (InstallerWidgets.ToggleRow("##update_disabled_manual", "手动全部更新时包含已禁用插件", snapshot.UpdateDisabledPluginsOnManualUpdate))
            this.autoUpdate.SetUpdateDisabledPluginsOnManualUpdate(!snapshot.UpdateDisabledPluginsOnManualUpdate);

        ImGuiHelpers.ScaledDummy(2f);

        if (InstallerWidgets.ToggleRow("##chat_notify", "聊天栏更新通知", snapshot.SendUpdateNotificationToChat))
            this.autoUpdate.SetSendUpdateNotificationToChat(!snapshot.SendUpdateNotificationToChat);

        ImGuiHelpers.ScaledDummy(2f);

        if (InstallerWidgets.ToggleRow
            (
                "##check_periodically",
                "运行时定期检查更新",
                snapshot.CheckPeriodicallyForUpdates,
                tooltip: "仅在游戏空闲时检查并通知可用更新"
            ))
            this.autoUpdate.SetCheckPeriodicallyForUpdates(!snapshot.CheckPeriodicallyForUpdates);

        ImGuiHelpers.ScaledDummy(12f);
        DrawDivider();
        ImGuiHelpers.ScaledDummy(10f);

        this.DrawAutoUpdateRulesSection(snapshot.Rules, scale);

        ImGuiHelpers.ScaledDummy(12f);
        DrawDivider();
        ImGuiHelpers.ScaledDummy(10f);

        DrawSectionTitle("测试版本");
        ImGuiHelpers.ScaledDummy(4f);

        var receiveTest = this.configuration.DoPluginTest;
        if (InstallerWidgets.ToggleRow
            (
                "##receive_testing",
                "接收插件测试版",
                receiveTest,
                tooltip: "开启后，可在单个插件中启用测试版频道。测试版可能存在不稳定或数据风险。"
            ))
            this.preferences.SetGlobalTestingEnabled(!receiveTest);

        if (receiveTest)
        {
            ImGui.SameLine(0f, 8f * scale);
            var iconPos = ImGui.GetCursorScreenPos();
            var iconDim = InstallerTheme.ControlHeight;
            ImGui.Dummy(new Vector2(iconDim, iconDim));
            InstallerWidgets.DrawIcon
            (
                ImGui.GetWindowDrawList(),
                FontAwesomeIcon.ExclamationTriangle,
                iconPos + new Vector2(iconDim * 0.5f, iconDim * 0.5f),
                InstallerTheme.Warning,
                0.85f
            );
            InstallerWidgets.Tooltip("测试版插件可能出现不稳定、崩溃或数据丢失，请自行承担风险。");
        }

        ImGuiHelpers.ScaledDummy(8f);
    }

    private void DrawAutoUpdateRulesSection(IReadOnlyList<AutoUpdateRuleItem> rules, float scale)
    {
        var headerStart = ImGui.GetCursorScreenPos();
        var availW      = ImGui.GetContentRegionAvail().X;
        var addW        = InstallerWidgets.GetButtonWidth("添加规则", FontAwesomeIcon.Plus);

        ImGui.SetCursorScreenPos
        (
            headerStart with
            {
                X = headerStart.X + availW - addW
            }
        );

        if (InstallerWidgets.Button("##add_rule", "添加规则", icon: FontAwesomeIcon.Plus))
        {
            this.rulePickerSearch = string.Empty;
            ImGui.OpenPopup(RULE_PICKER_POPUP_ID);
        }

        var popupPos = new Vector2(ImGui.GetItemRectMax().X,                  ImGui.GetItemRectMax().Y + (4f * scale));
        ImGui.SetNextWindowPos(popupPos, ImGuiCond.Appearing, new Vector2(1f, 0f));
        this.DrawRulePickerPopup(scale);

        ImGui.SetCursorScreenPos(headerStart);
        var title = rules.Count > 0 ?
                        $"单独规则（{rules.Count}）" :
                        "单独规则";
        InstallerWidgets.InlineText(title, InstallerTheme.Text);

        if (rules.Count == 0)
            return;

        ImGuiHelpers.ScaledDummy(4f);

        var rowHeight = InstallerTheme.ByDensity(40f, 34f) * scale;
        var segWidth  = 148f                               * scale;
        var drawList  = ImGui.GetWindowDrawList();

        for (var i = 0; i < rules.Count; i++)
        {
            var       rule  = rules[i];
            using var rowID = ImRaii.PushId(rule.WorkingPluginID.ToString("N"));

            var rowMin = ImGui.GetCursorScreenPos();
            var rowW   = ImGui.GetContentRegionAvail().X;
            var rowMax = new Vector2(rowMin.X + rowW, rowMin.Y + rowHeight);

            if (i > 0)
            {
                drawList.AddLine
                (
                    new Vector2(rowMin.X, rowMin.Y),
                    new Vector2(rowMax.X, rowMin.Y),
                    InstallerTheme.U32(InstallerTheme.Divider),
                    1f
                );
            }

            var ctrlY    = rowMin.Y + ((rowHeight - InstallerTheme.ControlHeight) * 0.5f);
            var removeX  = rowMax.X - InstallerWidgets.IconButtonSize;
            var segX     = removeX  - segWidth - (6f * scale);
            var textMaxW = MathF.Max(1f, segX - rowMin.X - (10f * scale));

            var displayLabel = rule.IsInstalled ?
                                   rule.DisplayName :
                                   $"{rule.DisplayName}（未安装）";
            var fitted = InstallerText.Fit(displayLabel, textMaxW);
            var textY  = rowMin.Y + ((rowHeight - ImGui.GetTextLineHeight()) * 0.5f);
            drawList.AddText
            (
                new Vector2(rowMin.X + (4f * scale), textY),
                InstallerTheme.U32
                (
                    rule.IsInstalled ?
                        InstallerTheme.Text :
                        InstallerTheme.TextMuted
                ),
                fitted.Text ?? string.Empty
            );

            ImGui.SetCursorScreenPos(new Vector2(segX, ctrlY));
            var optIndex = rule.Kind == AutoUpdatePreference.OptKind.AlwaysUpdate ?
                               0 :
                               1;

            if (InstallerWidgets.SegmentedControl("##rule_kind", optIndex, RuleKindLabels, out var nextOpt, segWidth))
            {
                var nextKind = nextOpt == 0 ?
                                   AutoUpdatePreference.OptKind.AlwaysUpdate :
                                   AutoUpdatePreference.OptKind.NeverUpdate;
                this.autoUpdate.SetPluginPreference(rule.WorkingPluginID, nextKind);
            }

            ImGui.SetCursorScreenPos(new Vector2(removeX, ctrlY));
            if (InstallerWidgets.IconButton("##remove_rule", FontAwesomeIcon.Times, "移除规则", InstallerTheme.TextMuted))
                this.autoUpdate.SetPluginPreference(rule.WorkingPluginID, null);

            ImGui.SetCursorScreenPos(rowMin);
            ImGui.Dummy(new Vector2(rowW, rowHeight));
        }
    }

    private void DrawRulePickerPopup(float scale)
    {
        using var menuStyle = InstallerWidgets.PushMenuStyle();
        using var popup     = ImRaii.Popup(RULE_PICKER_POPUP_ID, ImGuiWindowFlags.AlwaysAutoResize);
        if (!popup)
            return;

        var width = 260f * scale;
        InstallerWidgets.SearchBox("##rule_search", "搜索已安装插件", ref this.rulePickerSearch, width);
        ImGuiHelpers.ScaledDummy(4f);

        var candidates = this.autoUpdate.GetAddablePlugins();
        var filter     = this.rulePickerSearch.Trim();
        var listHeight = MathF.Min(240f * scale, MathF.Max(36f * scale, candidates.Count * (InstallerTheme.ControlHeight + (2f * scale))));

        using var child = ImRaii.Child("##rule_candidates", new Vector2(width, listHeight), false);
        if (!child)
            return;

        var anyShown = false;

        foreach (var candidate in candidates)
        {
            if (filter.Length > 0 && !candidate.DisplayName.Contains(filter, StringComparison.OrdinalIgnoreCase))
                continue;

            anyShown = true;
            using var itemID = ImRaii.PushId(candidate.WorkingPluginID.ToString("N"));

            if (ImGui.Selectable(candidate.DisplayName))
            {
                this.autoUpdate.SetPluginPreference(candidate.WorkingPluginID, AutoUpdatePreference.OptKind.NeverUpdate);
                ImGui.CloseCurrentPopup();
            }
        }

        if (!anyShown)
        {
            using (ImRaii.PushColor(ImGuiCol.Text, InstallerTheme.TextMuted))
                ImGui.TextUnformatted("无可用插件");
        }
    }

    private void DrawLocalPluginsTab()
    {
        var scale  = InstallerTheme.Scale;
        var gap    = 6f * scale;
        var availW = ImGui.GetContentRegionAvail().X;
        var addW   = InstallerWidgets.GetButtonWidth("添加", FontAwesomeIcon.Plus);
        var inputW = MathF.Max(120f * scale, availW - InstallerWidgets.IconButtonSize - addW - (gap * 2f));

        bool submit;

        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
        {
            ImGui.SetNextItemWidth(inputW);
            submit = ImGui.InputTextWithHint("##add_dev_path", "输入或浏览本地 .dll 路径", ref this.addDevPath, 1024, ImGuiInputTextFlags.EnterReturnsTrue);
            if (ImGui.IsItemEdited())
                this.addDevError = string.Empty;
        }

        ImGui.SameLine(0f, gap);

        if (InstallerWidgets.IconButton("##browse_dev", FontAwesomeIcon.FolderOpen, "选择本地 .dll 文件", filled: true))
        {
            this.addDevError = string.Empty;
            this.fileDialogManager.OpenFileDialog
            (
                "选择本地插件 (.dll)",
                ".dll",
                (ok, selectedPath) =>
                {
                    if (!ok || string.IsNullOrWhiteSpace(selectedPath))
                        return;

                    var result = this.host.AddDevPluginLocation(selectedPath);
                    this.addDevError = result.Success ?
                                           string.Empty :
                                           result.ErrorMessage ?? "添加路径失败。";
                }
            );
        }

        ImGui.SameLine(0f, gap);
        var canAdd = !string.IsNullOrWhiteSpace(this.addDevPath);
        submit &= canAdd;

        if (InstallerWidgets.Button("##add_dev_btn", "添加", ButtonKind.Primary, FontAwesomeIcon.Plus, canAdd) || submit)
        {
            var result = this.host.AddDevPluginLocation(this.addDevPath);

            if (result.Success)
            {
                this.addDevPath  = string.Empty;
                this.addDevError = string.Empty;
            }
            else
            {
                this.addDevError = result.ErrorMessage ?? "添加路径失败。";
            }
        }

        if (!string.IsNullOrEmpty(this.addDevError))
        {
            ImGuiHelpers.ScaledDummy(4f);
            InstallerWidgets.Notice("##add_dev_error", NoticeTone.Error, this.addDevError);
        }

        ImGuiHelpers.ScaledDummy(8f);

        var locations = this.host.GetDevPluginLocations();

        if (locations.Count == 0)
        {
            InstallerWidgets.EmptyState(FontAwesomeIcon.Wrench, "尚未配置本地插件");
            return;
        }

        var rowHeight = InstallerTheme.ByDensity(54f, 46f) * scale;
        var drawList  = ImGui.GetWindowDrawList();
        var iconSize  = InstallerWidgets.IconButtonSize;
        var btnGap    = 4f * scale;

        for (var i = 0; i < locations.Count; i++)
        {
            var       item  = locations[i];
            using var rowID = ImRaii.PushId(i);

            var rowMin = ImGui.GetCursorScreenPos();
            var rowW   = ImGui.GetContentRegionAvail().X;
            var rowMax = new Vector2(rowMin.X + rowW, rowMin.Y + rowHeight);

            if (i > 0)
            {
                drawList.AddLine
                (
                    new Vector2(rowMin.X, rowMin.Y),
                    new Vector2(rowMax.X, rowMin.Y),
                    InstallerTheme.U32(InstallerTheme.Divider),
                    1f
                );
            }

            var ctrlY   = rowMin.Y + ((rowHeight - InstallerTheme.ControlHeight) * 0.5f);
            var delX    = rowMax.X - iconSize;
            var editX   = delX     - iconSize                     - btnGap;
            var dirX    = editX    - iconSize                     - btnGap;
            var toggleX = dirX     - InstallerWidgets.ToggleWidth - (8f * scale);

            var textLeft = rowMin.X + (4f * scale);
            var textMaxW = MathF.Max(1f, toggleX - textLeft - (10f * scale));
            var lineH    = ImGui.GetTextLineHeight();
            var lineGap  = 3f * scale;
            var line1Y   = rowMin.Y + ((rowHeight - (lineH * 2f) - lineGap) * 0.5f);
            var line2Y   = line1Y   + lineH + lineGap;

            var nameColor = item.IsEnabled ?
                                InstallerTheme.Text :
                                InstallerTheme.TextSecondary;
            var missingTag = !item.FileExists ?
                                 "文件缺失" :
                                 null;
            var missingTagW = missingTag != null ?
                                  ImGui.CalcTextSize(missingTag).X + (8f * scale) :
                                  0f;
            var nameFitted = InstallerText.Fit(item.FileName, MathF.Max(1f, textMaxW - missingTagW));

            drawList.AddText(new Vector2(textLeft, line1Y), InstallerTheme.U32(nameColor), nameFitted.Text ?? string.Empty);

            if (missingTag != null)
            {
                drawList.AddText
                (
                    new Vector2(textLeft + nameFitted.Width + (8f * scale), line1Y),
                    InstallerTheme.U32(InstallerTheme.Error),
                    missingTag
                );
            }

            var pathFitted = InstallerText.Fit(item.Path, textMaxW);
            ImGui.SetCursorScreenPos(new Vector2(textLeft, line2Y));
            ImGui.TextColored(InstallerTheme.TextMuted, pathFitted.Text ?? string.Empty);

            if (ImGui.IsItemHovered())
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                ImGui.SetTooltip($"{item.Path}\n点击复制路径");
            }

            if (ImGui.IsItemClicked())
                InstallerClipboard.Copy(item.Path, "本地插件路径");

            ImGui.SetCursorScreenPos(new Vector2(toggleX, ctrlY));
            if (InstallerWidgets.Toggle
                (
                    "##dev_toggle",
                    item.IsEnabled,
                    tooltip: item.IsEnabled ?
                                 "禁用" :
                                 "启用"
                ))
                this.host.SetDevPluginLocationEnabled(item.Index, !item.IsEnabled);

            ImGui.SetCursorScreenPos(new Vector2(dirX, ctrlY));
            if (InstallerWidgets.IconButton("##open_dir", FontAwesomeIcon.FolderOpen, "打开所在文件夹", enabled: item.FileExists))
                this.host.OpenDevPluginDirectory(item.Path);

            ImGui.SetCursorScreenPos(new Vector2(editX, ctrlY));

            if (InstallerWidgets.IconButton("##edit_dev", FontAwesomeIcon.Pen, "编辑路径"))
            {
                this.editingIndex         = item.Index;
                this.editingPath          = item.Path;
                this.editingError         = string.Empty;
                this.openEditModalPending = true;
            }

            ImGui.SetCursorScreenPos(new Vector2(delX, ctrlY));
            if (InstallerWidgets.IconButton("##del_dev", FontAwesomeIcon.Trash, "移除路径", InstallerTheme.Error))
                this.host.RemoveDevPluginLocation(item.Index);

            ImGui.SetCursorScreenPos(rowMin);
            ImGui.Dummy(new Vector2(rowW, rowHeight));
        }
    }

    private void DrawEditDevLocationModal()
    {
        if (this.openEditModalPending)
        {
            this.openEditModalPending = false;
            ImGui.OpenPopup(EDIT_DEV_MODAL_ID);
        }

        if (this.editingIndex < 0)
            return;

        var       open  = true;
        using var modal = ImRaii.PopupModal(EDIT_DEV_MODAL_ID, ref open, ImGuiWindowFlags.AlwaysAutoResize);
        if (!modal)
            return;

        var  width = 460f * InstallerTheme.Scale;
        bool submit;

        using (InstallerWidgets.PushInputStyle())
        using (InstallerWidgets.PushInputColors())
        {
            ImGui.SetNextItemWidth(width);
            submit = ImGui.InputText("##edit_dev_input", ref this.editingPath, 1024, ImGuiInputTextFlags.EnterReturnsTrue);
            if (ImGui.IsItemEdited())
                this.editingError = string.Empty;
        }

        if (!string.IsNullOrEmpty(this.editingError))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
            ImGui.TextColored(InstallerTheme.Error, this.editingError);
            ImGui.PopTextWrapPos();
        }

        var canSave = !string.IsNullOrWhiteSpace(this.editingPath);
        submit &= canSave;
        submit |= InstallerWidgets.ModalFooter("保存", ButtonKind.Primary, out var cancelled, canSave);

        if (submit)
        {
            var result = this.host.UpdateDevPluginLocation(this.editingIndex, this.editingPath);

            if (!result.Success)
            {
                this.editingError = result.ErrorMessage ?? "修改路径失败。";
                return;
            }
        }

        if (submit || cancelled)
        {
            this.editingIndex = -1;
            this.editingPath  = string.Empty;
            this.editingError = string.Empty;
            ImGui.CloseCurrentPopup();
        }
    }

    private static void DrawSectionTitle(string title) =>
        ImGui.TextColored(InstallerTheme.Text, title);

    private static void DrawDivider()
    {
        var start = ImGui.GetCursorScreenPos();
        var width = ImGui.GetContentRegionAvail().X;
        ImGui.GetWindowDrawList().AddLine
        (
            start,
            start with
            {
                X = start.X + width
            },
            InstallerTheme.U32(InstallerTheme.Divider),
            1f
        );
        ImGui.Dummy(new Vector2(width, 1f));
    }

    #region 常量

    private const string RULE_PICKER_POPUP_ID = "##auto_update_rule_picker";
    private const string EDIT_DEV_MODAL_ID    = "编辑本地插件路径###XlDevPluginEditModal";

    private static readonly string[] TabLabels =
    [
        "更新与偏好",
        "本地插件"
    ];

    private static readonly string[] BehaviorLabels =
    [
        "不检查",
        "仅通知",
        "自动更新"
    ];

    private static readonly string[] RuleKindLabels =
    [
        "总是更新",
        "从不更新"
    ];

    #endregion
}
