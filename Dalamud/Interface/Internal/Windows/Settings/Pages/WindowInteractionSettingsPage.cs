using System.Collections.Generic;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game.ClientState.GamePad;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 窗口与交互设置页面，包含窗口行为、界面自动隐藏与输入控制配置。
/// </summary>
internal sealed class WindowInteractionSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly SettingsSearchEntry[] searchEntries;

    /// <summary>
    /// Initializes a new instance of the <see cref="WindowInteractionSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public WindowInteractionSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration = configuration;

        this.searchEntries =
        [
            new SettingsSearchEntry
            (
                FOCUS_MGMT_TITLE,
                FOCUS_MGMT_DESC,
                WINDOW_BEHAVIOR_SECTION,
                "escape focus close",
                this.DrawFocusManagementRow
            ),
            new SettingsSearchEntry
            (
                VIEWPORTS_TITLE,
                VIEWPORTS_DESC,
                WINDOW_BEHAVIOR_SECTION,
                "viewport multi monitor",
                this.DrawViewportsRow
            ),
            new SettingsSearchEntry
            (
                DOCKING_TITLE,
                DOCKING_DESC,
                WINDOW_BEHAVIOR_SECTION,
                "docking tab merge",
                this.DrawDockingRow
            ),
            new SettingsSearchEntry
            (
                EXTRA_OPTIONS_TITLE,
                EXTRA_OPTIONS_DESC,
                WINDOW_BEHAVIOR_SECTION,
                "pin clickthrough opacity titlebar",
                this.DrawAdditionalOptionsRow
            ),
            new SettingsSearchEntry
            (
                HIDE_UI_TITLE,
                HIDE_UI_DESC,
                AUTO_HIDE_SECTION,
                "hide ui overlay",
                this.DrawHideWithGameUIRow
            ),
            new SettingsSearchEntry
            (
                HIDE_CUTSCENE_TITLE,
                HIDE_CUTSCENE_DESC,
                AUTO_HIDE_SECTION,
                "hide cutscene",
                this.DrawHideInCutscenesRow
            ),
            new SettingsSearchEntry
            (
                HIDE_GPOSE_TITLE,
                HIDE_GPOSE_DESC,
                AUTO_HIDE_SECTION,
                "hide gpose",
                this.DrawHideInGposeRow
            ),
            new SettingsSearchEntry
            (
                GAMEPAD_NAV_TITLE,
                GAMEPAD_NAV_DESC,
                INPUT_CONTROL_SECTION,
                "gamepad controller navigation 手柄",
                this.DrawGamepadNavigationRow
            ),
            new SettingsSearchEntry
            (
                GAMEPAD_AUTO_EXIT_TITLE,
                GAMEPAD_AUTO_EXIT_DESC,
                INPUT_CONTROL_SECTION,
                "gamepad auto exit 手柄",
                this.DrawGamepadAutoExitRow
            ),
            new SettingsSearchEntry
            (
                IME_OPACITY_TITLE,
                IME_OPACITY_DESC,
                INPUT_CONTROL_SECTION,
                "ime opacity cjk 输入法",
                this.DrawIMEOpacityRow
            )
        ];
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.WindowAndInteraction;

    /// <inheritdoc/>
    public override string Title => "窗口与交互";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.WindowRestore;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <inheritdoc/>
    public override void Draw()
    {
        UIWidgets.SectionHeader(WINDOW_BEHAVIOR_SECTION);
        this.DrawFocusManagementRow();
        this.DrawViewportsRow();
        this.DrawDockingRow();
        this.DrawAdditionalOptionsRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader(AUTO_HIDE_SECTION);
        UIWidgets.Notice("##ui_hide_note", NoticeTone.Info, "插件可选择不受下面的设置影响。");
        ImGuiHelpers.ScaledDummy(4f);
        this.DrawHideWithGameUIRow();
        this.DrawHideInCutscenesRow();
        this.DrawHideInGposeRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader(INPUT_CONTROL_SECTION);
        this.DrawGamepadNavigationRow();
        this.DrawGamepadAutoExitRow();
        this.DrawIMEOpacityRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private void DrawFocusManagementRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##focus_mgmt",
                FOCUS_MGMT_TITLE,
                FOCUS_MGMT_DESC,
                this.configuration.IsFocusManagementEnabled
            ))
            return;

        this.configuration.IsFocusManagementEnabled = !this.configuration.IsFocusManagementEnabled;
        this.configuration.QueueSave();
    }

    private void DrawViewportsRow()
    {
        var enabled = !this.configuration.IsDisableViewport;

        if (!UIWidgets.SettingToggleRow
            (
                "##viewports",
                VIEWPORTS_TITLE,
                VIEWPORTS_DESC,
                enabled
            ))
            return;

        this.configuration.IsDisableViewport = enabled;
        this.configuration.QueueSave();
    }

    private void DrawDockingRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##docking",
                DOCKING_TITLE,
                DOCKING_DESC,
                this.configuration.IsDocking
            ))
            return;

        var next = !this.configuration.IsDocking;
        this.configuration.IsDocking = next;

        if (next)
            ImGui.GetIO().ConfigFlags |= ImGuiConfigFlags.DockingEnable;
        else
            ImGui.GetIO().ConfigFlags &= ~ImGuiConfigFlags.DockingEnable;

        this.configuration.QueueSave();
    }

    private void DrawAdditionalOptionsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##ui_extra_options",
                EXTRA_OPTIONS_TITLE,
                EXTRA_OPTIONS_DESC,
                this.configuration.EnablePluginUiAdditionalOptions
            ))
            return;

        this.configuration.EnablePluginUiAdditionalOptions = !this.configuration.EnablePluginUiAdditionalOptions;
        this.configuration.QueueSave();
    }

    private void DrawHideWithGameUIRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##hide_ui",
                HIDE_UI_TITLE,
                HIDE_UI_DESC,
                this.configuration.ToggleUiHide
            ))
            return;

        this.configuration.ToggleUiHide = !this.configuration.ToggleUiHide;
        this.configuration.QueueSave();
    }

    private void DrawHideInCutscenesRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##hide_cutscene",
                HIDE_CUTSCENE_TITLE,
                HIDE_CUTSCENE_DESC,
                this.configuration.ToggleUiHideDuringCutscenes
            ))
            return;

        this.configuration.ToggleUiHideDuringCutscenes = !this.configuration.ToggleUiHideDuringCutscenes;
        this.configuration.QueueSave();
    }

    private void DrawHideInGposeRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##hide_gpose",
                HIDE_GPOSE_TITLE,
                HIDE_GPOSE_DESC,
                this.configuration.ToggleUiHideDuringGpose
            ))
            return;

        this.configuration.ToggleUiHideDuringGpose = !this.configuration.ToggleUiHideDuringGpose;
        this.configuration.QueueSave();
    }

    private void DrawGamepadNavigationRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##gamepad_nav",
                GAMEPAD_NAV_TITLE,
                GAMEPAD_NAV_DESC,
                this.configuration.IsGamepadNavigationEnabled
            ))
            return;

        var next = !this.configuration.IsGamepadNavigationEnabled;
        this.configuration.IsGamepadNavigationEnabled = next;

        if (next)
        {
            ImGui.GetIO().BackendFlags |= ImGuiBackendFlags.HasGamepad;
            ImGui.GetIO().ConfigFlags  |= ImGuiConfigFlags.NavEnableSetMousePos;
        }
        else
        {
            ImGui.GetIO().BackendFlags                   &= ~ImGuiBackendFlags.HasGamepad;
            ImGui.GetIO().ConfigFlags                    &= ~ImGuiConfigFlags.NavEnableSetMousePos;
            Service<GamepadState>.Get().EnableGamepadNav =  false;
        }

        this.configuration.QueueSave();
    }

    private void DrawGamepadAutoExitRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##gamepad_auto_exit",
                GAMEPAD_AUTO_EXIT_TITLE,
                GAMEPAD_AUTO_EXIT_DESC,
                this.configuration.AutoExitGamepadNavigation,
                this.configuration.IsGamepadNavigationEnabled
            ))
            return;

        this.configuration.AutoExitGamepadNavigation = !this.configuration.AutoExitGamepadNavigation;
        this.configuration.QueueSave();
    }

    private void DrawIMEOpacityRow()
    {
        var scale        = UITheme.Scale;
        var sliderWidth  = 160f * scale;
        var previewWidth = ImGui.CalcTextSize(IME_PREVIEW_TEXT).X;
        var gap          = 10f * scale;

        UIWidgets.SettingControlRow
        (
            "##ime_opacity",
            IME_OPACITY_TITLE,
            IME_OPACITY_DESC,
            sliderWidth + previewWidth + gap,
            _ =>
            {
                var percent = this.configuration.ImeStateIndicatorOpacity * 100f;

                if (UIWidgets.SliderFloat("##ime_slider", ref percent, 0f, 100f, "%.0f%%", sliderWidth))
                    this.configuration.ImeStateIndicatorOpacity = percent / 100f;

                if (ImGui.IsItemDeactivatedAfterEdit())
                    this.configuration.QueueSave();

                ImGui.SameLine(0f, gap);

                using (ImRaii.PushStyle(ImGuiStyleVar.Alpha, Math.Clamp(percent / 100f, 0f, 1f)))
                    UIWidgets.InlineText(IME_PREVIEW_TEXT, UITheme.Text);
            }
        );
    }

    #region 常量

    private const string WINDOW_BEHAVIOR_SECTION = "窗口行为";
    private const string AUTO_HIDE_SECTION       = "界面自动隐藏";
    private const string INPUT_CONTROL_SECTION   = "输入与控制";

    private const string FOCUS_MGMT_TITLE        = "Esc 键可关闭 Dalamud 窗口";
    private const string FOCUS_MGMT_DESC         = "按下 Esc 键时可以逐个关闭 Dalamud 窗口。";
    private const string VIEWPORTS_TITLE         = "多显示器窗口";
    private const string VIEWPORTS_DESC          = "普通窗口模式与窗口全屏模式下，可以将 Dalamud 窗口移动到其他显示器。";
    private const string DOCKING_TITLE           = "组合 Dalamud 窗口";
    private const string DOCKING_DESC            = "可以将多个 Dalamud 窗口吸附组合成单一的多标签页窗口。";
    private const string EXTRA_OPTIONS_TITLE     = "窗口标题栏附加选项";
    private const string EXTRA_OPTIONS_DESC      = "Dalamud 窗口标题栏将显示附加选项按钮，点击后可在弹出界面中置顶窗口、设置鼠标穿透与调整透明度。";
    private const string HIDE_UI_TITLE           = "Dalamud 窗口跟随游戏窗口隐藏";
    private const string HIDE_UI_DESC            = "游戏内隐藏所有窗口时，一并隐藏所有 Dalamud 窗口。";
    private const string HIDE_CUTSCENE_TITLE     = "过场动画期间隐藏 Dalamud 窗口";
    private const string HIDE_CUTSCENE_DESC      = "播放过场动画时，隐藏所有 Dalamud 窗口。";
    private const string HIDE_GPOSE_TITLE        = "集体动作期间隐藏 Dalamud 窗口";
    private const string HIDE_GPOSE_DESC         = "集体动作（拍照模式）下，隐藏所有 Dalamud 窗口。";
    private const string GAMEPAD_NAV_TITLE       = "手柄控制 Dalamud 窗口";
    private const string GAMEPAD_NAV_DESC        = "可使用 R3 键开关“插件安装器”，使用 L1+L3 切换交互游戏或 Dalamud 窗口。";
    private const string GAMEPAD_AUTO_EXIT_TITLE = "自动退出手柄控制";
    private const string GAMEPAD_AUTO_EXIT_DESC  = "关闭最后一个 Dalamud 窗口时，自动退出手柄控制模式。";
    private const string IME_OPACITY_TITLE       = "输入法状态指示器不透明度";
    private const string IME_OPACITY_DESC        = "调整使用中日韩输入法时显示的状态标记的不透明度。";
    private const string IME_PREVIEW_TEXT        = "\uE020\uE021\uE022\uE023\uE024\uE025\uE026\uE027";

    #endregion
}
