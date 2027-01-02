using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.ImGuiFileDialog;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Services;
using Dalamud.Interface.Internal.DesignSystem;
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
    }

    /// <summary>
    /// 绘制插件设置页。
    /// </summary>
    public void Draw()
    {
        using var id = ImRaii.PushId("XlPluginSettingsView"u8);

        this.DrawTitle();

        if (UIWidgets.UnderlineTabs("##settings_tabs", (int)this.activeTab, TabLabels, out var nextTab))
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
            x -= UIWidgets.GetButtonWidth(SCAN_LABEL, FontAwesomeIcon.Sync);
            ImGui.SetCursorScreenPos
            (
                start with
                {
                    X = x
                }
            );

            if (UIWidgets.Button("##rescan_dev", SCAN_LABEL, icon: FontAwesomeIcon.Sync))
                this.host.ScanDevPlugins(true);
        }

        ImGui.SetCursorScreenPos(start);
        UIWidgets.PageTitle("插件设置", null, MathF.Max(1f, x - start.X));
        ImGuiHelpers.ScaledDummy(2f);
    }

    private void DrawGeneralTab()
    {
        var snapshot = this.autoUpdate.GetSettings();
        var scale    = UITheme.Scale;

        DrawSectionTitle("启动时更新");
        ImGuiHelpers.ScaledDummy(4f);

        var behaviorIndex = snapshot.Behavior switch
        {
            AutoUpdateBehavior.None       => 0,
            AutoUpdateBehavior.OnlyNotify => 1,
            AutoUpdateBehavior.UpdateAll  => 2,
            _                             => 0
        };

        if (UIWidgets.SegmentedControl("##startup_behavior", behaviorIndex, BehaviorLabels, out var nextBehavior))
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
        if (UIWidgets.ToggleRow
            (
                "##update_disabled",
                "自动更新已禁用插件",
                snapshot.UpdateDisabledPlugins,
                canAutoUpdateDisabled,
                "启动自动更新时一并更新已禁用的插件"
            ))
            this.autoUpdate.SetUpdateDisabledPlugins(!snapshot.UpdateDisabledPlugins);

        ImGuiHelpers.ScaledDummy(2f);

        if (UIWidgets.ToggleRow("##update_disabled_manual", "手动全部更新时包含已禁用插件", snapshot.UpdateDisabledPluginsOnManualUpdate))
            this.autoUpdate.SetUpdateDisabledPluginsOnManualUpdate(!snapshot.UpdateDisabledPluginsOnManualUpdate);

        ImGuiHelpers.ScaledDummy(2f);

        if (UIWidgets.ToggleRow("##chat_notify", "聊天栏更新通知", snapshot.SendUpdateNotificationToChat))
            this.autoUpdate.SetSendUpdateNotificationToChat(!snapshot.SendUpdateNotificationToChat);

        ImGuiHelpers.ScaledDummy(2f);

        if (UIWidgets.ToggleRow
            (
                "##check_periodically",
                "运行时定期检查更新",
                snapshot.CheckPeriodicallyForUpdates,
                tooltip: "仅在游戏空闲时检查并通知可用更新"
            ))
            this.autoUpdate.SetCheckPeriodicallyForUpdates(!snapshot.CheckPeriodicallyForUpdates);

        ImGuiHelpers.ScaledDummy(12f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        DrawSectionTitle("测试版本");
        ImGuiHelpers.ScaledDummy(4f);

        var receiveTest = this.configuration.DoPluginTest;
        if (UIWidgets.ToggleRow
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
            var iconDim = UITheme.ControlHeight;
            ImGui.Dummy(new Vector2(iconDim, iconDim));
            UIWidgets.DrawIcon
            (
                ImGui.GetWindowDrawList(),
                FontAwesomeIcon.ExclamationTriangle,
                iconPos + new Vector2(iconDim * 0.5f, iconDim * 0.5f),
                UITheme.Warning,
                0.85f
            );
            UIWidgets.Tooltip("测试版插件可能出现不稳定、崩溃或数据丢失，请自行承担风险。");
        }

        ImGuiHelpers.ScaledDummy(12f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        DrawSectionTitle("界面偏好");
        ImGuiHelpers.ScaledDummy(4f);

        var openInstalled = this.configuration.PluginInstallerOpen == PluginInstallerOpenKind.InstalledPlugins;

        if (UIWidgets.ToggleRow
            (
                "##installer_default_installed",
                "默认打开“已安装”页",
                openInstalled,
                tooltip: "打开“插件安装器”时默认进入“已安装”页，而非“全部插件”页。"
            ))
        {
            this.configuration.PluginInstallerOpen = openInstalled ?
                                                         PluginInstallerOpenKind.AllPlugins :
                                                         PluginInstallerOpenKind.InstalledPlugins;
            this.configuration.QueueSave();
        }

        ImGuiHelpers.ScaledDummy(8f);
    }

    private void DrawLocalPluginsTab()
    {
        var scale  = UITheme.Scale;
        var gap    = 6f * scale;
        var availW = ImGui.GetContentRegionAvail().X;
        var addW   = UIWidgets.GetButtonWidth("添加", FontAwesomeIcon.Plus);
        var inputW = MathF.Max(120f * scale, availW - UIWidgets.IconButtonSize - addW - (gap * 2f));

        bool submit;

        using (UIWidgets.PushInputStyle())
        using (UIWidgets.PushInputColors())
        {
            ImGui.SetNextItemWidth(inputW);
            submit = ImGui.InputTextWithHint("##add_dev_path", "输入或浏览本地 .dll 路径", ref this.addDevPath, 1024, ImGuiInputTextFlags.EnterReturnsTrue);
            if (ImGui.IsItemEdited())
                this.addDevError = string.Empty;
        }

        ImGui.SameLine(0f, gap);

        if (UIWidgets.IconButton("##browse_dev", FontAwesomeIcon.FolderOpen, "选择本地 .dll 文件", filled: true))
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

        if (UIWidgets.Button("##add_dev_btn", "添加", ButtonKind.Primary, FontAwesomeIcon.Plus, canAdd) || submit)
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
            UIWidgets.Notice("##add_dev_error", NoticeTone.Error, this.addDevError);
        }

        ImGuiHelpers.ScaledDummy(8f);

        var locations = this.host.GetDevPluginLocations();

        if (locations.Count == 0)
        {
            UIWidgets.EmptyState(FontAwesomeIcon.Wrench, "尚未配置本地插件");
            return;
        }

        var rowHeight = UITheme.ByDensity(54f, 46f) * scale;
        var drawList  = ImGui.GetWindowDrawList();
        var iconSize  = UIWidgets.IconButtonSize;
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
                    UITheme.U32(UITheme.Divider),
                    1f
                );
            }

            var ctrlY   = rowMin.Y + ((rowHeight - UITheme.ControlHeight) * 0.5f);
            var delX    = rowMax.X - iconSize;
            var editX   = delX     - iconSize              - btnGap;
            var dirX    = editX    - iconSize              - btnGap;
            var toggleX = dirX     - UIWidgets.ToggleWidth - (8f * scale);

            var textLeft = rowMin.X + (4f * scale);
            var textMaxW = MathF.Max(1f, toggleX - textLeft - (10f * scale));
            var lineH    = ImGui.GetTextLineHeight();
            var lineGap  = 3f * scale;
            var line1Y   = rowMin.Y + ((rowHeight - (lineH * 2f) - lineGap) * 0.5f);
            var line2Y   = line1Y   + lineH + lineGap;

            var nameColor = item.IsEnabled ?
                                UITheme.Text :
                                UITheme.TextSecondary;
            var missingTag = !item.FileExists ?
                                 "文件缺失" :
                                 null;
            var missingTagW = missingTag != null ?
                                  ImGui.CalcTextSize(missingTag).X + (8f * scale) :
                                  0f;
            var nameFitted = UIText.Fit(item.FileName, MathF.Max(1f, textMaxW - missingTagW));

            drawList.AddText(new Vector2(textLeft, line1Y), UITheme.U32(nameColor), nameFitted.Text ?? string.Empty);

            if (missingTag != null)
            {
                drawList.AddText
                (
                    new Vector2(textLeft + nameFitted.Width + (8f * scale), line1Y),
                    UITheme.U32(UITheme.Error),
                    missingTag
                );
            }

            var pathFitted = UIText.Fit(item.Path, textMaxW);
            ImGui.SetCursorScreenPos(new Vector2(textLeft, line2Y));
            ImGui.TextColored(UITheme.TextMuted, pathFitted.Text ?? string.Empty);

            if (ImGui.IsItemHovered())
            {
                ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);
                ImGui.SetTooltip($"{item.Path}\n点击复制路径");
            }

            if (ImGui.IsItemClicked())
                UIClipboard.Copy(item.Path, "本地插件路径");

            ImGui.SetCursorScreenPos(new Vector2(toggleX, ctrlY));
            if (UIWidgets.Toggle
                (
                    "##dev_toggle",
                    item.IsEnabled,
                    tooltip: item.IsEnabled ?
                                 "禁用" :
                                 "启用"
                ))
                this.host.SetDevPluginLocationEnabled(item.Index, !item.IsEnabled);

            ImGui.SetCursorScreenPos(new Vector2(dirX, ctrlY));
            if (UIWidgets.IconButton("##open_dir", FontAwesomeIcon.FolderOpen, "打开所在文件夹", enabled: item.FileExists))
                this.host.OpenDevPluginDirectory(item.Path);

            ImGui.SetCursorScreenPos(new Vector2(editX, ctrlY));

            if (UIWidgets.IconButton("##edit_dev", FontAwesomeIcon.Pen, "编辑路径"))
            {
                this.editingIndex         = item.Index;
                this.editingPath          = item.Path;
                this.editingError         = string.Empty;
                this.openEditModalPending = true;
            }

            ImGui.SetCursorScreenPos(new Vector2(delX, ctrlY));
            if (UIWidgets.IconButton("##del_dev", FontAwesomeIcon.Trash, "移除路径", UITheme.Error))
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

        var  width = 460f * UITheme.Scale;
        bool submit;

        using (UIWidgets.PushInputStyle())
        using (UIWidgets.PushInputColors())
        {
            ImGui.SetNextItemWidth(width);
            submit = ImGui.InputText("##edit_dev_input", ref this.editingPath, 1024, ImGuiInputTextFlags.EnterReturnsTrue);
            if (ImGui.IsItemEdited())
                this.editingError = string.Empty;
        }

        if (!string.IsNullOrEmpty(this.editingError))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + width);
            ImGui.TextColored(UITheme.Error, this.editingError);
            ImGui.PopTextWrapPos();
        }

        var canSave = !string.IsNullOrWhiteSpace(this.editingPath);
        submit &= canSave;
        submit |= UIWidgets.ModalFooter("保存", ButtonKind.Primary, out var cancelled, canSave);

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
        ImGui.TextColored(UITheme.Text, title);

    #region 常量

    private const string EDIT_DEV_MODAL_ID = "编辑本地插件路径###XlDevPluginEditModal";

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

    #endregion
}
