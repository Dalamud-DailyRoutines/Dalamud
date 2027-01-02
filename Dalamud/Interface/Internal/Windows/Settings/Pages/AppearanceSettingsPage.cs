using System.Collections.Generic;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility;
using Dalamud.Utility;
using Serilog;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
/// 外观设置页面，包含缩放、字体、主题与视觉特效配置。
/// </summary>
internal sealed class AppearanceSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration    configuration;
    private readonly DisplayFontSettingsCard displayFontCard;
    private readonly SettingsSearchEntry[]   searchEntries;

    /// <summary>
    /// Initializes a new instance of the <see cref="AppearanceSettingsPage"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public AppearanceSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration   = configuration;
        this.displayFontCard = new DisplayFontSettingsCard(configuration);

        this.searchEntries =
        [
            new SettingsSearchEntry
            (
                DisplayFontSettingsCard.SCALE_TITLE,
                DisplayFontSettingsCard.SCALE_DESC,
                SCALE_FONT_SECTION,
                "scale dpi zoom 缩放",
                this.displayFontCard.Draw,
                GroupKey: DISPLAY_FONT_GROUP_KEY
            ),
            new SettingsSearchEntry
            (
                DisplayFontSettingsCard.FONT_TITLE,
                DisplayFontSettingsCard.FONT_DESC,
                SCALE_FONT_SECTION,
                "font typeface reset 默认字体",
                this.displayFontCard.Draw,
                GroupKey: DISPLAY_FONT_GROUP_KEY
            ),
            new SettingsSearchEntry
            (
                DisplayFontSettingsCard.FONT_SIZE_TITLE,
                DisplayFontSettingsCard.FONT_SIZE_DESC,
                SCALE_FONT_SECTION,
                "font size pt 字号 大小",
                this.displayFontCard.Draw,
                GroupKey: DISPLAY_FONT_GROUP_KEY
            ),
            new SettingsSearchEntry
            (
                STYLE_EDITOR_TITLE,
                STYLE_EDITOR_DESC,
                THEME_VISUAL_SECTION,
                "style theme editor color",
                DrawStyleEditorRow
            ),
            new SettingsSearchEntry
            (
                IMMERSIVE_TITLE,
                IMMERSIVE_DESC,
                THEME_VISUAL_SECTION,
                "dark immersive titlebar windows",
                this.DrawImmersiveModeRow,
                Util.IsWindows11
            ),
            new SettingsSearchEntry
            (
                BLUR_TITLE,
                BLUR_DESC,
                THEME_VISUAL_SECTION,
                "blur acrylic glass 毛玻璃",
                this.DrawBlurStrengthRow
            ),
            new SettingsSearchEntry
            (
                REDUCE_MOTIONS_TITLE,
                REDUCE_MOTIONS_DESC,
                THEME_VISUAL_SECTION,
                "reduce motion animation 动画",
                this.DrawReduceMotionsRow
            )
        ];
    }

    /// <inheritdoc/>
    public override SettingsPageKind Kind => SettingsPageKind.Appearance;

    /// <inheritdoc/>
    public override string Title => "外观";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Palette;

    /// <inheritdoc/>
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => this.searchEntries;

    /// <inheritdoc/>
    public override void OnClose()
    {
        this.displayFontCard.ResetSyncState();
        base.OnClose();
    }

    /// <inheritdoc/>
    public override void Draw()
    {
        UIWidgets.SectionHeader(SCALE_FONT_SECTION);
        this.displayFontCard.Draw();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader(THEME_VISUAL_SECTION);
        DrawStyleEditorRow();
        this.DrawImmersiveModeRow();
        this.DrawBlurStrengthRow();
        this.DrawReduceMotionsRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private static void DrawStyleEditorRow()
    {
        const string LABEL = "打开编辑器";

        UIWidgets.SettingControlRow
        (
            "##style_editor",
            STYLE_EDITOR_TITLE,
            STYLE_EDITOR_DESC,
            UIWidgets.GetButtonWidth(LABEL),
            width =>
            {
                if (UIWidgets.Button("##open_style_editor", LABEL, width: width))
                    Service<DalamudInterface>.Get().OpenStyleEditor();
            }
        );
    }

    private void DrawImmersiveModeRow()
    {
        if (!Util.IsWindows11())
            return;

        if (!UIWidgets.SettingToggleRow
            (
                "##immersive_mode",
                IMMERSIVE_TITLE,
                IMMERSIVE_DESC,
                this.configuration.WindowIsImmersive
            ))
            return;

        var next = !this.configuration.WindowIsImmersive;
        this.configuration.WindowIsImmersive = next;
        this.configuration.QueueSave();

        try
        {
            if (next)
                Service<InterfaceManager>.GetNullable()?.SetImmersiveModeFromSystemTheme();
            else
                Service<InterfaceManager>.GetNullable()?.SetImmersiveMode(false);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not toggle immersive mode");
        }
    }

    private void DrawBlurStrengthRow()
    {
        var strength = this.configuration.PluginUiBackgroundBlurStrength;

        UIWidgets.SettingControlRow
        (
            "##blur_strength",
            BLUR_TITLE,
            BLUR_DESC,
            180f * UITheme.Scale,
            width =>
            {
                if (UIWidgets.SliderFloat("##blur_slider", ref strength, 0f, 10f, "%.1f", width))
                    this.configuration.PluginUiBackgroundBlurStrength = strength;

                if (ImGui.IsItemDeactivatedAfterEdit())
                    this.configuration.QueueSave();
            }
        );
    }

    private void DrawReduceMotionsRow()
    {
        var reduce = this.configuration.ReduceMotions ?? false;

        if (!UIWidgets.SettingToggleRow
            (
                "##reduce_motions",
                REDUCE_MOTIONS_TITLE,
                REDUCE_MOTIONS_DESC,
                reduce
            ))
            return;

        this.configuration.ReduceMotions = !reduce;
        this.configuration.QueueSave();
    }

    #region 常量

    private const string DISPLAY_FONT_GROUP_KEY = "display_font_card";
    private const string SCALE_FONT_SECTION     = "缩放与字体";
    private const string THEME_VISUAL_SECTION   = "主题与视觉效果";

    private const string STYLE_EDITOR_TITLE   = "样式编辑器";
    private const string STYLE_EDITOR_DESC    = "调整 Dalamud 窗口的外观配色与布局参数。";
    private const string IMMERSIVE_TITLE      = "沉浸式窗口标题栏";
    private const string IMMERSIVE_DESC       = "Dalamud 窗口标题栏将会跟随系统颜色设置，自适应切换为深色模式。";
    private const string BLUR_TITLE           = "窗口毛玻璃效果强度系数";
    private const string BLUR_DESC            = "控制插件窗口背景的毛玻璃效果强度，设置为0以禁用。本效果需要各插件主动适配。";
    private const string REDUCE_MOTIONS_TITLE = "减少 Dalamud 窗口动画";
    private const string REDUCE_MOTIONS_DESC  = "减弱诸如通知弹出、展开侧边栏与开关 Dalamud 窗口界面时播放的过渡用动画效果。";

    #endregion
}
