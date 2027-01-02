using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Game.ClientState.GamePad;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.ImGuiFontChooserDialog;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Utility;
using Serilog;

namespace Dalamud.Interface.Internal.Windows.Settings.Pages;

/// <summary>
///     界面外观设置页面。
/// </summary>
internal sealed class LookSettingsPage : SettingsPageBase
{
    private readonly DalamudConfiguration  configuration;
    private readonly SettingsSearchEntry[] searchEntries;

    private string scaleInputText       = string.Empty;
    private float  lastSyncedScale      = -1f;
    private string fontSizeInputText    = string.Empty;
    private float  lastSyncedFontSizePt = -1f;
    private bool   showFontErrorDetails;

    /// <summary>
    ///     Initializes a new instance of the <see cref="LookSettingsPage" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public LookSettingsPage(DalamudConfiguration configuration)
    {
        this.configuration = configuration;
        searchEntries =
        [
            new SettingsSearchEntry
            (
                "界面缩放",
                "整体缩放窗口、按钮与文字倍率（80%–300%）。",
                "缩放与字体",
                "scale dpi zoom 缩放",
                DrawDisplayAndFontCard
            ),
            new SettingsSearchEntry
            (
                "默认字体",
                "选择或重置 Dalamud 使用的默认字体。",
                "缩放与字体",
                "font typeface reset 默认字体",
                DrawDisplayAndFontCard
            ),
            new SettingsSearchEntry
            (
                "字体大小",
                "仅调整文字渲染字号（1–127 pt），不改变控件布局比例。",
                "缩放与字体",
                "font size pt 字号 大小",
                DrawDisplayAndFontCard
            ),
            new SettingsSearchEntry
            (
                "样式编辑器",
                "调整 Dalamud 窗口的外观配色与布局参数。",
                "外观与通知",
                "style theme editor color",
                DrawStyleEditorRow
            ),
            new SettingsSearchEntry
            (
                "通知位置",
                "调整 Dalamud 通知窗口在屏幕上的出现位置。",
                "外观与通知",
                "notification toast position",
                DrawNotificationPositionRow
            ),
            new SettingsSearchEntry
            (
                "沉浸式窗口标题栏",
                "Dalamud 窗口标题栏将会跟随系统颜色设置，自适应切换为深色模式。",
                "外观与通知",
                "dark immersive titlebar windows",
                DrawImmersiveModeRow
            ),
            new SettingsSearchEntry
            (
                "Dalamud 窗口跟随游戏窗口隐藏",
                "游戏内隐藏所有窗口时，一并隐藏所有 Dalamud 窗口。",
                "界面自动隐藏",
                "hide ui overlay",
                DrawHideWithGameUIRow
            ),
            new SettingsSearchEntry
            (
                "过场动画期间隐藏 Dalamud 窗口",
                "播放过程动画时，隐藏所有 Dalamud 窗口。",
                "界面自动隐藏",
                "hide cutscene",
                DrawHideInCutscenesRow
            ),
            new SettingsSearchEntry
            (
                "集体动作期间隐藏 Dalamud 窗口",
                "集体动作（拍照模式）下，隐藏所有 Dalamud 窗口。",
                "界面自动隐藏",
                "hide gpose",
                DrawHideInGposeRow
            ),
            new SettingsSearchEntry
            (
                "Esc 键可关闭 Dalamud 窗口",
                "按下 Esc 键时可以逐个关闭 Dalamud 窗口。",
                "窗口与交互",
                "escape focus close",
                DrawFocusManagementRow
            ),
            new SettingsSearchEntry
            (
                "多显示器窗口",
                "普通窗口模式与窗口全屏模式下，可以将 Dalamud 窗口移动到其他显示器。",
                "窗口与交互",
                "viewport multi monitor",
                DrawViewportsRow
            ),
            new SettingsSearchEntry
            (
                "组合 Dalamud 窗口",
                "可以将多个 Dalamud 窗口吸附组合成单一的多标签页窗口。",
                "窗口与交互",
                "docking tab merge",
                DrawDockingRow
            ),
            new SettingsSearchEntry
            (
                "窗口标题栏附加选项",
                "在插件窗口标题栏添加置顶、鼠标穿透与透明度调整按钮。",
                "窗口与交互",
                "pin clickthrough opacity titlebar",
                DrawAdditionalOptionsRow
            ),
            new SettingsSearchEntry
            (
                "窗口音效",
                "启用或禁用插件界面触发的系统音效（受游戏系统音量影响）。",
                "窗口与交互",
                "sound effect sfx",
                DrawSoundEffectsRow
            ),
            new SettingsSearchEntry
            (
                "在标题界面显示菜单",
                "允许在标题界面访问部分 Dalamud 与插件功能；关闭后会同时隐藏版本号。",
                "窗口与交互",
                "title screen menu tsm",
                DrawTitleScreenMenuRow
            ),
            new SettingsSearchEntry
            (
                "“插件安装器”默认打开“已安装”页",
                "打开”插件安装器“时默认进入“已安装”页，而非“全部插件”页。",
                "窗口与交互",
                "installer default page",
                DrawInstallerDefaultRow
            ),
            new SettingsSearchEntry
            (
                "减少 Dalamud 窗口动画",
                "减弱诸如通知弹出、展开侧边栏与开关 Dalamud 窗口界面时播放的过渡用动画效果。",
                "窗口与交互",
                "reduce motion animation",
                DrawReduceMotionsRow
            ),
            new SettingsSearchEntry
            (
                "显示季节活动",
                "Dalamud 与部分插件会在部分节日（如愚人节）期间展示特殊外观或执行特殊逻辑。",
                "窗口与交互",
                "seasonal event april",
                DrawSeasonalEventsRow
            ),
            new SettingsSearchEntry
            (
                "手柄控制 Dalamud 窗口",
                "可使用 R3 键开关“插件安装器”，使用 L1+L3 切换交互游戏或 Dalamud 窗口。",
                "手柄控制",
                "gamepad controller navigation",
                DrawGamepadNavigationRow
            ),
            new SettingsSearchEntry
            (
                "自动退出手柄控制",
                "关闭最后一个 Dalamud 窗口时，自动退出手柄控制模式。",
                "手柄控制",
                "gamepad auto exit",
                DrawGamepadAutoExitRow
            ),
            new SettingsSearchEntry
            (
                "输入法状态指示器不透明度",
                "调整使用中日韩输入法时显示的状态标记的不透明度。",
                "输入法",
                "ime opacity cjk",
                DrawIMEOpacityRow
            )
        ];
    }

    /// <inheritdoc />
    public override SettingsPageKind Kind => SettingsPageKind.LookAndFeel;

    /// <inheritdoc />
    public override string Title => "界面外观";

    /// <inheritdoc />
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Palette;

    /// <inheritdoc />
    public override IReadOnlyList<SettingsSearchEntry> SearchEntries => searchEntries;

    /// <inheritdoc />
    public override void OnClose()
    {
        lastSyncedScale      = -1f;
        lastSyncedFontSizePt = -1f;
        base.OnClose();
    }

    /// <inheritdoc />
    public override void Draw()
    {
        UIWidgets.SectionHeader("缩放与字体");
        DrawDisplayAndFontCard();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("外观与通知");
        DrawStyleEditorRow();
        DrawNotificationPositionRow();
        DrawImmersiveModeRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("界面自动隐藏");
        UIWidgets.Notice("##ui_hide_note", NoticeTone.Info, "插件可选择不受下面的设置影响。");
        ImGuiHelpers.ScaledDummy(4f);
        DrawHideWithGameUIRow();
        DrawHideInCutscenesRow();
        DrawHideInGposeRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("窗口与交互");
        DrawFocusManagementRow();
        DrawViewportsRow();
        DrawDockingRow();
        DrawAdditionalOptionsRow();
        DrawSoundEffectsRow();
        DrawTitleScreenMenuRow();
        DrawInstallerDefaultRow();
        DrawReduceMotionsRow();
        DrawSeasonalEventsRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("手柄控制");
        DrawGamepadNavigationRow();
        DrawGamepadAutoExitRow();

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("输入法");
        DrawIMEOpacityRow();
        ImGuiHelpers.ScaledDummy(6f);
    }

    private void DrawDisplayAndFontCard()
    {
        var interfaceManager = Service<InterfaceManager>.Get();
        var fontAtlasFactory = Service<FontAtlasFactory>.Get();
        var fontBuildTask    = interfaceManager.FontBuildTask;
        var scale            = UITheme.Scale;

        var currentScale     = configuration.GlobalUiScale;
        var currentScalePct  = (int)MathF.Round(currentScale * 100f);
        var currentScaleText = currentScalePct.ToString();

        var currentSpec     = fontAtlasFactory.DefaultFontSpec as SingleFontSpec;
        var currentFontSize = currentSpec?.SizePt ?? 0f;
        var currentFontText = currentSpec != null ?
                                  $"{currentFontSize:0.##}" :
                                  string.Empty;

        if (Math.Abs(currentScale - lastSyncedScale) > 0.0001f)
        {
            scaleInputText  = currentScaleText;
            lastSyncedScale = currentScale;
        }

        if (currentSpec != null && Math.Abs(currentFontSize - lastSyncedFontSizePt) > 0.001f)
        {
            fontSizeInputText    = currentFontText;
            lastSyncedFontSizePt = currentFontSize;
        }

        var padX      = 14f * scale;
        var padY      = 12f * scale;
        var cardStart = ImGui.GetCursorScreenPos();
        var cardW     = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var innerW    = MathF.Max(1f, cardW - (padX * 2f));
        var innerX    = cardStart.X + padX;
        var y         = cardStart.Y + padY;
        var drawList  = ImGui.GetWindowDrawList();

        var scaleTrimmed = scaleInputText.Trim();
        var scaleParsed  = int.TryParse(scaleTrimmed, out var parsedScalePct);
        var scaleValid   = scaleParsed && parsedScalePct is >= MIN_SCALE_PERCENT and <= MAX_SCALE_PERCENT;
        var scaleStep = ImGui.GetIO().KeyShift ?
                            SCALE_STEP_FINE :
                            SCALE_STEP_NORMAL;
        var scaleStepBase = scaleParsed ?
                                parsedScalePct :
                                currentScalePct;

        var fontTrimmed = fontSizeInputText.Trim();
        var fontParsed  = float.TryParse(fontTrimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsedFontSize);
        var fontValid   = currentSpec == null || (fontParsed && parsedFontSize is >= MIN_FONT_SIZE_PT and <= MAX_FONT_SIZE_PT);
        var fontStep = ImGui.GetIO().KeyShift ?
                           FONT_STEP_FINE :
                           FONT_STEP_NORMAL;
        var fontStepBase = fontParsed ?
                               parsedFontSize :
                               currentFontSize;

        drawList.ChannelsSplit(2);
        drawList.ChannelsSetCurrent(1);

        var stepInputW = (UITheme.ControlHeight * 2f) + (96f * scale) + (8f * scale);

        var scaleInvalid = scaleTrimmed.Length > 0     && !scaleValid;
        var fontInvalid  = currentSpec         != null && fontTrimmed.Length > 0 && !fontValid;

        y = DrawCardHeaderWithControl
        (
            new Vector2(innerX, y),
            innerW,
            "界面缩放",
            "整体缩放窗口、按钮与文字倍率（80%–300%）。",
            stepInputW,
            () => DrawStepInput
            (
                "##scale_step",
                ref scaleInputText,
                currentScaleText,
                "%",
                "减少 5%（按住 Shift 为 1%）",
                "增加 5%（按住 Shift 为 1%）",
                scaleStepBase > MIN_SCALE_PERCENT,
                scaleStepBase < MAX_SCALE_PERCENT,
                scaleInvalid,
                () => scaleInputText = Math.Clamp(scaleStepBase - scaleStep, MIN_SCALE_PERCENT, MAX_SCALE_PERCENT).ToString(),
                () => scaleInputText = Math.Clamp(scaleStepBase + scaleStep, MIN_SCALE_PERCENT, MAX_SCALE_PERCENT).ToString()
            )
        );

        y += 8f * scale;

        var selectedScalePreset = -1;

        for (var i = 0; i < ScalePresets.Length; i++)
            if (scaleValid && Math.Abs((parsedScalePct / 100f) - ScalePresets[i]) < 0.005f)
            {
                selectedScalePreset = i;
                break;
            }

        ImGui.SetCursorScreenPos(new Vector2(innerX, y));

        if (UIWidgets.SegmentedControl("##scale_presets", selectedScalePreset, ScalePresetLabels, out var nextScalePreset, innerW))
            scaleInputText = ((int)MathF.Round(ScalePresets[nextScalePreset] * 100f)).ToString();

        y += UITheme.ControlHeight + (12f * scale);
        DrawCardDivider(drawList, new Vector2(innerX, y), innerW);
        y += 12f * scale;

        var gap         = 6f * scale;
        var chooseWidth = UIWidgets.GetButtonWidth("选择字体");
        var resetWidth  = UIWidgets.GetButtonWidth("重置");
        var fontSummary = BuildFontSummary(currentSpec);

        y = DrawCardHeaderWithControl
        (
            new Vector2(innerX, y),
            innerW,
            "默认字体",
            fontSummary,
            chooseWidth + resetWidth + gap,
            () =>
            {
                if (UIWidgets.Button("##choose_font", "选择字体"))
                    OpenFontChooser();

                ImGui.SameLine(0f, gap);

                if (UIWidgets.Button("##reset_font", "重置", tooltip: "恢复默认字体与字号。"))
                    ResetFont();
            }
        );

        if (currentSpec != null)
        {
            y += 10f * scale;

            y = DrawCardHeaderWithControl
            (
                new Vector2(innerX, y),
                innerW,
                "字体大小",
                "仅调整文字渲染字号（1–127 pt），不改变控件布局比例。",
                stepInputW,
                () => DrawStepInput
                (
                    "##font_size_step",
                    ref fontSizeInputText,
                    currentFontText,
                    "pt",
                    "减小 1 pt（按住 Shift 为 0.5 pt）",
                    "增大 1 pt（按住 Shift 为 0.5 pt）",
                    fontStepBase > MIN_FONT_SIZE_PT,
                    fontStepBase < MAX_FONT_SIZE_PT,
                    fontInvalid,
                    () => fontSizeInputText = FormatFontSize(Math.Clamp(fontStepBase - fontStep, MIN_FONT_SIZE_PT, MAX_FONT_SIZE_PT)),
                    () => fontSizeInputText = FormatFontSize(Math.Clamp(fontStepBase + fontStep, MIN_FONT_SIZE_PT, MAX_FONT_SIZE_PT))
                )
            );

            y += 8f * scale;

            var selectedFontPreset = -1;

            for (var i = 0; i < FontSizePresets.Length; i++)
                if (fontParsed && Math.Abs(parsedFontSize - FontSizePresets[i]) < 0.01f)
                {
                    selectedFontPreset = i;
                    break;
                }

            ImGui.SetCursorScreenPos(new Vector2(innerX, y));

            if (UIWidgets.SegmentedControl("##font_size_presets", selectedFontPreset, FontSizePresetLabels, out var nextFontPreset, innerW))
                fontSizeInputText = FormatFontSize(FontSizePresets[nextFontPreset]);

            y += UITheme.ControlHeight;
        }

        y += 12f * scale;
        DrawCardDivider(drawList, new Vector2(innerX, y), innerW);
        y += 10f * scale;

        scaleTrimmed = scaleInputText.Trim();
        scaleParsed  = int.TryParse(scaleTrimmed, out parsedScalePct);
        scaleValid   = scaleParsed && parsedScalePct is >= MIN_SCALE_PERCENT and <= MAX_SCALE_PERCENT;

        fontTrimmed = fontSizeInputText.Trim();
        fontParsed  = float.TryParse(fontTrimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out parsedFontSize);
        fontValid   = currentSpec == null || (fontParsed && parsedFontSize is >= MIN_FONT_SIZE_PT and <= MAX_FONT_SIZE_PT);

        var scaleChanged    = scaleValid && Math.Abs((parsedScalePct / 100f) - currentScale) > 0.005f;
        var fontSizeChanged = currentSpec != null && fontValid && Math.Abs(parsedFontSize - currentFontSize) > 0.01f;
        var canApply        = scaleValid && fontValid && (scaleChanged || fontSizeChanged);
        var hasAnyEdit = !string.Equals(scaleTrimmed, currentScaleText, StringComparison.Ordinal) ||
                         (currentSpec != null && !string.Equals(fontTrimmed, currentFontText, StringComparison.Ordinal));

        var revertWidth = hasAnyEdit ?
                              UIWidgets.GetButtonWidth("还原") + gap :
                              0f;
        var applyWidth = MathF.Max(76f * scale, UIWidgets.GetButtonWidth("应用"));
        var actionsW   = revertWidth + applyWidth;
        var statusMaxW = MathF.Max(1f, innerW - actionsW - (12f * scale));

        string  statusText;
        Vector4 statusColor;

        if (!scaleValid)
        {
            statusText  = "界面缩放需在 80% 至 300% 之间。";
            statusColor = UITheme.Error;
        }
        else if (!fontValid)
        {
            statusText  = "字体大小需在 1 至 127 pt 之间。";
            statusColor = UITheme.Error;
        }
        else if (canApply)
        {
            var changes = new List<string>(2);
            if (scaleChanged)
                changes.Add($"界面缩放 {currentScalePct}% → {parsedScalePct}%");
            if (fontSizeChanged)
                changes.Add($"字体大小 {FormatFontSize(currentFontSize)} pt → {FormatFontSize(parsedFontSize)} pt");
            statusText  = $"待应用：{string.Join(" · ", changes)}";
            statusColor = UITheme.AccentText;
        }
        else
        {
            statusText  = "调整后点击右侧“应用”生效。";
            statusColor = UITheme.TextMuted;
        }

        var fittedStatus = UIText.Fit(statusText, statusMaxW);
        drawList.AddText
        (
            new Vector2(innerX, y + ((UITheme.ControlHeight - ImGui.GetTextLineHeight()) * 0.5f)),
            UITheme.U32(statusColor),
            fittedStatus.Text ?? string.Empty
        );

        var buttonX = innerX + innerW - actionsW;
        ImGui.SetCursorScreenPos(new Vector2(buttonX, y));

        if (hasAnyEdit)
        {
            if (UIWidgets.Button("##display_revert", "还原", tooltip: "放弃未应用的修改。"))
            {
                scaleInputText    = currentScaleText;
                fontSizeInputText = currentFontText;
            }

            ImGui.SameLine(0f, gap);
        }

        var applyKind = canApply ?
                            ButtonKind.Primary :
                            ButtonKind.Secondary;

        if (UIWidgets.Button("##display_apply", "应用", applyKind, enabled: canApply, width: applyWidth))
        {
            ApplyDisplayChanges
            (
                scaleChanged ?
                    parsedScalePct / 100f :
                    null,
                fontSizeChanged ?
                    parsedFontSize :
                    null
            );
        }

        if (fittedStatus.IsTruncated &&
            ImGui.IsWindowHovered()  &&
            ImGui.IsMouseHoveringRect(new Vector2(innerX, y), new Vector2(innerX + fittedStatus.Width, y + UITheme.ControlHeight)))
            ImGui.SetTooltip(statusText);

        var cardHeight = y + UITheme.ControlHeight + padY - cardStart.Y;

        drawList.ChannelsSetCurrent(0);
        drawList.AddRectFilled
        (
            cardStart,
            cardStart + new Vector2(cardW, cardHeight),
            UITheme.U32(UITheme.Raised),
            UITheme.Rounding
        );
        drawList.ChannelsMerge();

        ImGui.SetCursorScreenPos(cardStart);
        ImGui.Dummy(new Vector2(cardW, cardHeight));

        if (!fontBuildTask.IsCompleted)
        {
            ImGuiHelpers.ScaledDummy(6f);
            UIWidgets.Notice("##font_building", NoticeTone.Info, "正在构建字体…");
        }

        if (!fontBuildTask.IsFaulted && !fontBuildTask.IsCanceled)
            return;

        ImGuiHelpers.ScaledDummy(6f);
        var hasException = fontBuildTask.Exception != null;
        var action = hasException ?
                         new NoticeAction
                         (
                             showFontErrorDetails ?
                                 "收起详情" :
                                 "查看详情"
                         ) :
                         default;

        if (UIWidgets.Notice("##font_build_failed", NoticeTone.Error, "加载字体失败。", action) == 0 && hasException)
            showFontErrorDetails = !showFontErrorDetails;

        if (!showFontErrorDetails || fontBuildTask.Exception == null)
            return;

        ImGuiHelpers.ScaledDummy(2f);
        var details = string.Join("\n\n", fontBuildTask.Exception.InnerExceptions);
        UIWidgets.TextPanel("字体构建异常", details, UITheme.Raised);
    }

    private static float DrawCardHeaderWithControl
    (
        Vector2 start,
        float   width,
        string  title,
        string  description,
        float   controlWidth,
        Action  drawControl
    )
    {
        var scale       = UITheme.Scale;
        var gap         = 12f * scale;
        var inlineTextW = width - controlWidth - gap;
        var stacked     = inlineTextW < 150f * scale;
        var textW = stacked ?
                        width :
                        MathF.Max(40f * scale, inlineTextW);

        var titleSize = ImGui.CalcTextSize(title,       false, textW);
        var descSize  = ImGui.CalcTextSize(description, false, textW);
        var textH     = titleSize.Y + (2f * scale) + descSize.Y;

        ImGui.SetCursorScreenPos(start);

        using (ImRaii.PushColor(ImGuiCol.Text, UITheme.Text))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + textW + scale);
            ImGui.TextUnformatted(title);
            ImGui.PopTextWrapPos();
        }

        ImGui.SetCursorScreenPos
        (
            start with
            {
                Y = start.Y + titleSize.Y + (2f * scale)
            }
        );

        using (ImRaii.PushColor(ImGuiCol.Text, UITheme.TextMuted))
        {
            ImGui.PushTextWrapPos(ImGui.GetCursorPosX() + textW + scale);
            ImGui.TextUnformatted(description);
            ImGui.PopTextWrapPos();
        }

        if (!stacked)
        {
            var rowH = MathF.Max(UITheme.ControlHeight, textH);
            ImGui.SetCursorScreenPos
            (
                new Vector2
                (
                    start.X + width - controlWidth,
                    start.Y         + ((rowH - UITheme.ControlHeight) * 0.5f)
                )
            );
            drawControl();
            return start.Y + rowH;
        }

        var controlY = start.Y + textH + (6f * scale);
        ImGui.SetCursorScreenPos
        (
            start with
            {
                Y = controlY
            }
        );
        drawControl();
        return controlY + UITheme.ControlHeight;
    }

    private static void DrawStepInput
    (
        string     id,
        ref string text,
        string     revertText,
        string     suffix,
        string     decTooltip,
        string     incTooltip,
        bool       decEnabled,
        bool       incEnabled,
        bool       isInvalid,
        Action     onDecrement,
        Action     onIncrement
    )
    {
        using var scope = ImRaii.PushId(id);
        var       scale = UITheme.Scale;

        if (UIWidgets.IconButton("##dec", FontAwesomeIcon.Minus, decTooltip, enabled: decEnabled, filled: true))
            onDecrement();

        ImGui.SameLine(0f, 4f * scale);

        var inputWidth  = 96f * scale;
        var inputHeight = UITheme.ControlHeight;
        var inputStart  = ImGui.GetCursorScreenPos();
        var drawList    = ImGui.GetWindowDrawList();
        var suffixWidth = ImGui.CalcTextSize(suffix).X + (12f * scale);

        drawList.AddRectFilled
        (
            inputStart,
            inputStart + new Vector2(inputWidth, inputHeight),
            UITheme.U32(UITheme.Control),
            UITheme.Rounding
        );

        using (UIWidgets.PushInputStyle())
        using (ImRaii.PushColor(ImGuiCol.FrameBg, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgHovered, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgActive, Vector4.Zero))
        using (ImRaii.PushStyle(ImGuiStyleVar.FrameBorderSize, 0f))
        {
            ImGui.SetNextItemWidth(MathF.Max(20f * scale, inputWidth - suffixWidth));
            ImGui.InputText
            (
                "##input",
                ref text,
                12,
                ImGuiInputTextFlags.CharsDecimal | ImGuiInputTextFlags.AutoSelectAll
            );
        }

        var inputActive = ImGui.IsItemActive();

        drawList.AddText
        (
            new Vector2
            (
                inputStart.X + inputWidth - suffixWidth + (4f                                        * scale),
                inputStart.Y                            + ((inputHeight - ImGui.GetTextLineHeight()) * 0.5f)
            ),
            UITheme.U32(UITheme.TextMuted),
            suffix
        );

        if (isInvalid)
        {
            drawList.AddRect
            (
                inputStart,
                inputStart + new Vector2(inputWidth, inputHeight),
                UITheme.U32
                (
                    UITheme.Error with
                    {
                        W = 0.8f
                    }
                ),
                UITheme.Rounding
            );
        }
        else if (inputActive)
        {
            drawList.AddRect
            (
                inputStart,
                inputStart + new Vector2(inputWidth, inputHeight),
                UITheme.U32
                (
                    UITheme.AccentText with
                    {
                        W = 0.7f
                    }
                ),
                UITheme.Rounding
            );
        }

        if (inputActive && ImGui.IsKeyPressed(ImGuiKey.Escape))
            text = revertText;

        ImGui.SetCursorScreenPos(inputStart);
        ImGui.Dummy(new Vector2(inputWidth, inputHeight));
        ImGui.SameLine(0f, 4f * scale);

        if (UIWidgets.IconButton("##inc", FontAwesomeIcon.Plus, incTooltip, enabled: incEnabled, filled: true))
            onIncrement();
    }

    private static void DrawCardDivider(ImDrawListPtr drawList, Vector2 start, float width) =>
        drawList.AddLine
        (
            start,
            start with
            {
                X = start.X + width
            },
            UITheme.U32(UITheme.Divider),
            1f
        );

    private static string FormatFontSize(float sizePt) =>
        sizePt.ToString("0.##", CultureInfo.InvariantCulture);

    private static string BuildFontSummary(SingleFontSpec? spec)
    {
        if (spec == null)
            return "当前使用自定义组合字体。";

        var lang       = Service<DalamudConfiguration>.Get().EffectiveLanguage;
        var familyName = spec.FontId.Family.GetLocalizedName(lang);
        var styleName  = spec.FontId.GetLocalizedName(lang);
        var name = string.Equals(familyName, styleName, StringComparison.Ordinal) ?
                       familyName :
                       $"{familyName}（{styleName}）";
        var summary = $"{name} · {FormatFontSize(spec.SizePt)} pt";

        var hasCustomLayout = Math.Abs(spec.LineHeight - 1f) > 0.0001f  ||
                              spec.GlyphOffset               != default ||
                              spec.LetterSpacing             != 0f;

        if (hasCustomLayout)
            summary += " · 自定义排版";

        return summary;
    }

    private static void DrawStyleEditorRow()
    {
        const string LABEL = "打开编辑器";

        UIWidgets.SettingControlRow
        (
            "##style_editor",
            "样式编辑器",
            "调整 Dalamud 窗口的外观配色与布局参数。",
            UIWidgets.GetButtonWidth(LABEL),
            width =>
            {
                if (UIWidgets.Button("##open_style_editor", LABEL, width: width))
                    Service<DalamudInterface>.Get().OpenStyleEditor();
            }
        );
    }

    private static void DrawNotificationPositionRow()
    {
        const string LABEL = "调整位置";

        UIWidgets.SettingControlRow
        (
            "##notif_pos",
            "通知位置",
            "调整 Dalamud 通知窗口在屏幕上的出现位置。",
            UIWidgets.GetButtonWidth(LABEL),
            width =>
            {
                if (UIWidgets.Button("##open_notif_pos", LABEL, width: width))
                    Service<NotificationManager>.Get().StartPositionChooser();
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
                "沉浸式窗口标题栏",
                "Dalamud 窗口标题栏将会跟随系统颜色设置，自适应切换为深色模式。",
                configuration.WindowIsImmersive
            ))
            return;

        var next = !configuration.WindowIsImmersive;
        configuration.WindowIsImmersive = next;
        configuration.QueueSave();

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

    private void DrawHideWithGameUIRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##hide_ui",
                "Dalamud 窗口跟随游戏窗口隐藏",
                "游戏内隐藏所有窗口时，一并隐藏所有 Dalamud 窗口。",
                configuration.ToggleUiHide
            ))
            return;

        configuration.ToggleUiHide = !configuration.ToggleUiHide;
        configuration.QueueSave();
    }

    private void DrawHideInCutscenesRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##hide_cutscene",
                "过场动画期间隐藏 Dalamud 窗口",
                "播放过程动画时，隐藏所有 Dalamud 窗口。",
                configuration.ToggleUiHideDuringCutscenes
            ))
            return;

        configuration.ToggleUiHideDuringCutscenes = !configuration.ToggleUiHideDuringCutscenes;
        configuration.QueueSave();
    }

    private void DrawHideInGposeRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##hide_gpose",
                "集体动作期间隐藏 Dalamud 窗口",
                "集体动作（拍照模式）下，隐藏所有 Dalamud 窗口。",
                configuration.ToggleUiHideDuringGpose
            ))
            return;

        configuration.ToggleUiHideDuringGpose = !configuration.ToggleUiHideDuringGpose;
        configuration.QueueSave();
    }

    private void DrawFocusManagementRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##focus_mgmt",
                "Esc 键可关闭 Dalamud 窗口",
                "按下 Esc 键时可以逐个关闭 Dalamud 窗口。",
                configuration.IsFocusManagementEnabled
            ))
            return;

        configuration.IsFocusManagementEnabled = !configuration.IsFocusManagementEnabled;
        configuration.QueueSave();
    }

    private void DrawViewportsRow()
    {
        var enabled = !configuration.IsDisableViewport;
        if (!UIWidgets.SettingToggleRow
            (
                "##viewports",
                "多显示器窗口",
                "普通窗口模式与窗口全屏模式下，可以将 Dalamud 窗口移动到其他显示器。",
                enabled
            ))
            return;

        configuration.IsDisableViewport = enabled;
        configuration.QueueSave();
    }

    private void DrawDockingRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##docking",
                "组合 Dalamud 窗口",
                "可以将多个 Dalamud 窗口吸附组合成单一的多标签页窗口。",
                configuration.IsDocking
            ))
            return;

        var next = !configuration.IsDocking;
        configuration.IsDocking = next;

        if (next)
            ImGui.GetIO().ConfigFlags |= ImGuiConfigFlags.DockingEnable;
        else
            ImGui.GetIO().ConfigFlags &= ~ImGuiConfigFlags.DockingEnable;

        configuration.QueueSave();
    }

    private void DrawAdditionalOptionsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##ui_extra_options",
                "窗口标题栏附加选项",
                "Dalamud 窗口标题栏将显示附加选项按钮，点击后可在弹出界面中置顶窗口、设置鼠标穿透与调整透明度。",
                configuration.EnablePluginUiAdditionalOptions
            ))
            return;

        configuration.EnablePluginUiAdditionalOptions = !configuration.EnablePluginUiAdditionalOptions;
        configuration.QueueSave();
    }

    private void DrawSoundEffectsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##ui_sfx",
                "窗口音效",
                "打开或关闭 Dalamud 界面时将会播放同打开或关闭游戏窗口时一致的系统音效。",
                configuration.EnablePluginUISoundEffects
            ))
            return;

        configuration.EnablePluginUISoundEffects = !configuration.EnablePluginUISoundEffects;
        configuration.QueueSave();
    }

    private void DrawTitleScreenMenuRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##show_tsm",
                "在标题界面显示菜单",
                "允许在标题界面访问部分 Dalamud 与插件功能；关闭后会同时隐藏版本号。",
                configuration.ShowTsm
            ))
            return;

        configuration.ShowTsm = !configuration.ShowTsm;
        configuration.QueueSave();
    }

    private void DrawInstallerDefaultRow()
    {
        var openInstalled = configuration.PluginInstallerOpen == PluginInstallerOpenKind.InstalledPlugins;
        if (!UIWidgets.SettingToggleRow
            (
                "##installer_default",
                "“插件安装器”默认打开“已安装”页",
                "打开”插件安装器“时默认进入“已安装”页，而非“全部插件”页。",
                openInstalled
            ))
            return;

        configuration.PluginInstallerOpen = openInstalled ?
                                                PluginInstallerOpenKind.AllPlugins :
                                                PluginInstallerOpenKind.InstalledPlugins;
        configuration.QueueSave();
    }

    private void DrawReduceMotionsRow()
    {
        var reduce = configuration.ReduceMotions ?? false;
        if (!UIWidgets.SettingToggleRow
            (
                "##reduce_motions",
                "减少 Dalamud 窗口动画",
                "减弱诸如通知弹出、展开侧边栏与开关 Dalamud 窗口界面时播放的过渡用动画效果。",
                reduce
            ))
            return;

        configuration.ReduceMotions = !reduce;
        configuration.QueueSave();
    }

    private void DrawSeasonalEventsRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##seasonal_events",
                "显示季节活动",
                "Dalamud 与部分插件会在部分节日（如愚人节）期间展示特殊外观或执行特殊逻辑。",
                configuration.AllowSeasonalEvents
            ))
            return;

        configuration.AllowSeasonalEvents = !configuration.AllowSeasonalEvents;
        configuration.QueueSave();
    }

    private void DrawGamepadNavigationRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##gamepad_nav",
                "手柄控制 Dalamud 窗口",
                "可使用 R3 键开关“插件安装器”，使用 L1+L3 切换交互游戏或 Dalamud 窗口。",
                configuration.IsGamepadNavigationEnabled
            ))
            return;

        var next = !configuration.IsGamepadNavigationEnabled;
        configuration.IsGamepadNavigationEnabled = next;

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

        configuration.QueueSave();
    }

    private void DrawGamepadAutoExitRow()
    {
        if (!UIWidgets.SettingToggleRow
            (
                "##gamepad_auto_exit",
                "自动退出手柄控制",
                "关闭最后一个 Dalamud 窗口时，自动退出手柄控制模式。",
                configuration.AutoExitGamepadNavigation,
                configuration.IsGamepadNavigationEnabled
            ))
            return;

        configuration.AutoExitGamepadNavigation = !configuration.AutoExitGamepadNavigation;
        configuration.QueueSave();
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
            "输入法状态指示器不透明度",
            "调整使用中日韩输入法时显示的状态标记的不透明度。",
            sliderWidth + previewWidth + gap,
            _ =>
            {
                var percent = configuration.ImeStateIndicatorOpacity * 100f;
                if (UIWidgets.SliderFloat("##ime_slider", ref percent, 0f, 100f, "%.0f%%", sliderWidth))
                    configuration.ImeStateIndicatorOpacity = percent / 100f;

                if (ImGui.IsItemDeactivatedAfterEdit())
                    configuration.QueueSave();

                ImGui.SameLine(0f, gap);
                using (ImRaii.PushStyle(ImGuiStyleVar.Alpha, Math.Clamp(percent / 100f, 0f, 1f)))
                    UIWidgets.InlineText(IME_PREVIEW_TEXT, UITheme.Text);
            }
        );
    }

    private void ApplyDisplayChanges(float? newScale, float? newFontSizePt)
    {
        var interfaceManager = Service<InterfaceManager>.Get();
        var fontAtlasFactory = Service<FontAtlasFactory>.Get();
        var changed          = false;
        var scaleChanged     = false;
        var fontChanged      = false;

        if (newScale is { } targetScale && Math.Abs(configuration.GlobalUiScale - targetScale) > float.Epsilon)
        {
            configuration.GlobalUiScale   = targetScale;
            lastSyncedScale               = targetScale;
            scaleInputText                = ((int)MathF.Round(targetScale * 100f)).ToString();
            ImGui.GetIO().FontGlobalScale = targetScale;
            changed                       = true;
            scaleChanged                  = true;
        }

        if (newFontSizePt is { } targetFontSize && fontAtlasFactory.DefaultFontSpec is SingleFontSpec spec)
        {
            var updatedSpec = spec with
            {
                SizePt = targetFontSize
            };
            fontAtlasFactory.DefaultFontSpecOverride = updatedSpec;
            configuration.DefaultFontSpec            = updatedSpec;
            lastSyncedFontSizePt                     = targetFontSize;
            fontSizeInputText                        = FormatFontSize(targetFontSize);
            changed                                  = true;
            fontChanged                              = true;
        }

        if (!changed)
            return;

        configuration.QueueSave();
        UIText.ClearCache();
        interfaceManager.RebuildFonts();

        if (scaleChanged)
            interfaceManager.InvokeGlobalScaleChanged();
        if (fontChanged)
            interfaceManager.InvokeFontChanged();
    }

    private void OpenFontChooser()
    {
        var interfaceManager = Service<InterfaceManager>.Get();
        var fontAtlasFactory = Service<FontAtlasFactory>.Get();
        var dialog           = new SingleFontChooserDialog(fontAtlasFactory, $"{nameof(LookSettingsPage)}:Default");
        var initialSpec      = (SingleFontSpec)fontAtlasFactory.DefaultFontSpec;

        if (float.TryParse(fontSizeInputText.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var pendingSize) &&
            pendingSize is >= MIN_FONT_SIZE_PT and <= MAX_FONT_SIZE_PT)
        {
            initialSpec = initialSpec with
            {
                SizePt = pendingSize
            };
        }

        dialog.SelectedFont            = initialSpec;
        dialog.FontFamilyExcludeFilter = x => x is DalamudDefaultFontAndFamilyId;
        dialog.SetPopupPositionAndSizeToCurrentWindowCenter();
        interfaceManager.Draw += dialog.Draw;
        dialog.ResultTask.ContinueWith
        (result => Service<Framework>.Get().RunOnFrameworkThread
         (() =>
             {
                 interfaceManager.Draw -= dialog.Draw;
                 dialog.Dispose();

                 _ = result.Exception;
                 if (!result.IsCompletedSuccessfully)
                     return;

                 fontAtlasFactory.DefaultFontSpecOverride = result.Result;
                 configuration.DefaultFontSpec            = result.Result;
                 lastSyncedFontSizePt                     = result.Result.SizePt;
                 fontSizeInputText                        = FormatFontSize(result.Result.SizePt);
                 configuration.QueueSave();
                 UIText.ClearCache();
                 interfaceManager.RebuildFonts();
                 interfaceManager.InvokeFontChanged();
             }
         )
        );
    }

    private void ResetFont()
    {
        var interfaceManager = Service<InterfaceManager>.Get();
        var fontAtlasFactory = Service<FontAtlasFactory>.Get();
        fontAtlasFactory.DefaultFontSpecOverride = FontAtlasFactory.FallbackDefaultFontSpec;
        configuration.DefaultFontSpec            = FontAtlasFactory.FallbackDefaultFontSpec;
        lastSyncedFontSizePt                     = -1f;
        configuration.QueueSave();
        UIText.ClearCache();
        interfaceManager.RebuildFonts();
        interfaceManager.InvokeFontChanged();
    }

    #region 常量

    private const int    MIN_SCALE_PERCENT = 80;
    private const int    MAX_SCALE_PERCENT = 300;
    private const int    SCALE_STEP_NORMAL = 5;
    private const int    SCALE_STEP_FINE   = 1;
    private const float  MIN_FONT_SIZE_PT  = 1f;
    private const float  MAX_FONT_SIZE_PT  = 127f;
    private const float  FONT_STEP_NORMAL  = 1f;
    private const float  FONT_STEP_FINE    = 0.5f;
    private const string IME_PREVIEW_TEXT  = "\uE020\uE021\uE022\uE023\uE024\uE025\uE026\uE027";

    private static readonly float[] ScalePresets =
    [
        0.8f,
        1f,
        14f / 12f,
        1.5f,
        2f,
        3f
    ];

    private static readonly string[] ScalePresetLabels =
    [
        "80%",
        "100%",
        "117%",
        "150%",
        "200%",
        "300%"
    ];

    private static readonly float[] FontSizePresets =
    [
        10f,
        12f,
        14f,
        16f,
        18f,
        20f,
        24f
    ];

    private static readonly string[] FontSizePresetLabels =
    [
        "10 pt",
        "12 pt",
        "14 pt",
        "16 pt",
        "18 pt",
        "20 pt",
        "24 pt"
    ];

    #endregion
}
