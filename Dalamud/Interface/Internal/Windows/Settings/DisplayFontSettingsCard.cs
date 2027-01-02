using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.ImGuiFontChooserDialog;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Internal.Windows.Settings.Pages;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.Settings;

/// <summary>
/// 缩放与字体复合设置卡片。
/// </summary>
internal sealed class DisplayFontSettingsCard
{
    private readonly DalamudConfiguration configuration;

    private string scaleInputText       = string.Empty;
    private float  lastSyncedScale      = -1f;
    private string fontSizeInputText    = string.Empty;
    private float  lastSyncedFontSizePt = -1f;
    private bool   showFontErrorDetails;

    /// <summary>
    /// Initializes a new instance of the <see cref="DisplayFontSettingsCard"/> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public DisplayFontSettingsCard(DalamudConfiguration configuration) => this.configuration = configuration;

    /// <summary>
    /// 重置输入同步状态，在页面关闭或切换时调用。
    /// </summary>
    public void ResetSyncState()
    {
        this.lastSyncedScale      = -1f;
        this.lastSyncedFontSizePt = -1f;
    }

    /// <summary>
    /// 绘制缩放与字体卡片。
    /// </summary>
    public void Draw()
    {
        var interfaceManager = Service<InterfaceManager>.Get();
        var fontAtlasFactory = Service<FontAtlasFactory>.Get();
        var fontBuildTask    = interfaceManager.FontBuildTask;
        var scale            = UITheme.Scale;

        var currentScale     = this.configuration.GlobalUiScale;
        var currentScalePct  = (int)MathF.Round(currentScale * 100f);
        var currentScaleText = currentScalePct.ToString();

        var currentSpec     = fontAtlasFactory.DefaultFontSpec as SingleFontSpec;
        var currentFontSize = currentSpec?.SizePt ?? 0f;
        var currentFontText = currentSpec != null ?
                                  $"{currentFontSize:0.##}" :
                                  string.Empty;

        if (Math.Abs(currentScale - this.lastSyncedScale) > 0.0001f)
        {
            this.scaleInputText  = currentScaleText;
            this.lastSyncedScale = currentScale;
        }

        if (currentSpec != null && Math.Abs(currentFontSize - this.lastSyncedFontSizePt) > 0.001f)
        {
            this.fontSizeInputText    = currentFontText;
            this.lastSyncedFontSizePt = currentFontSize;
        }

        var padX      = 14f * scale;
        var padY      = 12f * scale;
        var cardStart = ImGui.GetCursorScreenPos();
        var cardW     = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var innerW    = MathF.Max(1f, cardW - (padX * 2f));
        var innerX    = cardStart.X + padX;
        var y         = cardStart.Y + padY;
        var drawList  = ImGui.GetWindowDrawList();

        var scaleTrimmed = this.scaleInputText.Trim();
        var scaleParsed  = int.TryParse(scaleTrimmed, out var parsedScalePct);
        var scaleValid   = scaleParsed && parsedScalePct is >= MIN_SCALE_PERCENT and <= MAX_SCALE_PERCENT;
        var scaleStep = ImGui.GetIO().KeyShift ?
                            SCALE_STEP_FINE :
                            SCALE_STEP_NORMAL;
        var scaleStepBase = scaleParsed ?
                                parsedScalePct :
                                currentScalePct;

        var fontTrimmed = this.fontSizeInputText.Trim();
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
            SCALE_TITLE,
            SCALE_DESC,
            stepInputW,
            () => DrawStepInput
            (
                "##scale_step",
                ref this.scaleInputText,
                currentScaleText,
                "%",
                "减少5%（按住 Shift 为1%）",
                "增加5%（按住 Shift 为1%）",
                scaleStepBase > MIN_SCALE_PERCENT,
                scaleStepBase < MAX_SCALE_PERCENT,
                scaleInvalid,
                () => this.scaleInputText = Math.Clamp(scaleStepBase - scaleStep, MIN_SCALE_PERCENT, MAX_SCALE_PERCENT).ToString(),
                () => this.scaleInputText = Math.Clamp(scaleStepBase + scaleStep, MIN_SCALE_PERCENT, MAX_SCALE_PERCENT).ToString()
            )
        );

        y += 8f * scale;

        var selectedScalePreset = -1;

        for (var i = 0; i < ScalePresets.Length; i++)
        {
            if (scaleValid && Math.Abs((parsedScalePct / 100f) - ScalePresets[i]) < 0.005f)
            {
                selectedScalePreset = i;
                break;
            }
        }

        ImGui.SetCursorScreenPos(new Vector2(innerX, y));

        if (UIWidgets.SegmentedControl("##scale_presets", selectedScalePreset, ScalePresetLabels, out var nextScalePreset, innerW))
            this.scaleInputText = ((int)MathF.Round(ScalePresets[nextScalePreset] * 100f)).ToString();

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
            FONT_TITLE,
            fontSummary,
            chooseWidth + resetWidth + gap,
            () =>
            {
                if (UIWidgets.Button("##choose_font", "选择字体"))
                    this.OpenFontChooser();

                ImGui.SameLine(0f, gap);

                if (UIWidgets.Button("##reset_font", "重置", tooltip: "恢复默认字体与字号。"))
                    this.ResetFont();
            }
        );

        if (currentSpec != null)
        {
            y += 10f * scale;

            y = DrawCardHeaderWithControl
            (
                new Vector2(innerX, y),
                innerW,
                FONT_SIZE_TITLE,
                FONT_SIZE_DESC,
                stepInputW,
                () => DrawStepInput
                (
                    "##font_size_step",
                    ref this.fontSizeInputText,
                    currentFontText,
                    "pt",
                    "减小1 pt（按住 Shift 为0.5 pt）",
                    "增大1 pt（按住 Shift 为0.5 pt）",
                    fontStepBase > MIN_FONT_SIZE_PT,
                    fontStepBase < MAX_FONT_SIZE_PT,
                    fontInvalid,
                    () => this.fontSizeInputText = FormatFontSize(Math.Clamp(fontStepBase - fontStep, MIN_FONT_SIZE_PT, MAX_FONT_SIZE_PT)),
                    () => this.fontSizeInputText = FormatFontSize(Math.Clamp(fontStepBase + fontStep, MIN_FONT_SIZE_PT, MAX_FONT_SIZE_PT))
                )
            );

            y += 8f * scale;

            var selectedFontPreset = -1;

            for (var i = 0; i < FontSizePresets.Length; i++)
            {
                if (fontParsed && Math.Abs(parsedFontSize - FontSizePresets[i]) < 0.01f)
                {
                    selectedFontPreset = i;
                    break;
                }
            }

            ImGui.SetCursorScreenPos(new Vector2(innerX, y));

            if (UIWidgets.SegmentedControl("##font_size_presets", selectedFontPreset, FontSizePresetLabels, out var nextFontPreset, innerW))
                this.fontSizeInputText = FormatFontSize(FontSizePresets[nextFontPreset]);

            y += UITheme.ControlHeight;
        }

        y += 12f * scale;
        DrawCardDivider(drawList, new Vector2(innerX, y), innerW);
        y += 10f * scale;

        scaleTrimmed = this.scaleInputText.Trim();
        scaleParsed  = int.TryParse(scaleTrimmed, out parsedScalePct);
        scaleValid   = scaleParsed && parsedScalePct is >= MIN_SCALE_PERCENT and <= MAX_SCALE_PERCENT;

        fontTrimmed = this.fontSizeInputText.Trim();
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
            statusText  = "界面缩放需在80%至300%之间。";
            statusColor = UITheme.Error;
        }
        else if (!fontValid)
        {
            statusText  = "字体大小需在1至127 pt之间。";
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
                this.scaleInputText    = currentScaleText;
                this.fontSizeInputText = currentFontText;
            }

            ImGui.SameLine(0f, gap);
        }

        var applyKind = canApply ?
                            ButtonKind.Primary :
                            ButtonKind.Secondary;

        if (UIWidgets.Button("##display_apply", "应用", applyKind, enabled: canApply, width: applyWidth))
        {
            this.ApplyDisplayChanges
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
                             this.showFontErrorDetails ?
                                 "收起详情" :
                                 "查看详情"
                         ) :
                         default;

        if (UIWidgets.Notice("##font_build_failed", NoticeTone.Error, "加载字体失败。", action) == 0 && hasException)
            this.showFontErrorDetails = !this.showFontErrorDetails;

        if (!this.showFontErrorDetails || fontBuildTask.Exception == null)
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

    private void ApplyDisplayChanges(float? newScale, float? newFontSizePt)
    {
        var interfaceManager = Service<InterfaceManager>.Get();
        var fontAtlasFactory = Service<FontAtlasFactory>.Get();
        var changed          = false;
        var scaleChanged     = false;
        var fontChanged      = false;

        if (newScale is { } targetScale && Math.Abs(this.configuration.GlobalUiScale - targetScale) > float.Epsilon)
        {
            this.configuration.GlobalUiScale = targetScale;
            this.lastSyncedScale             = targetScale;
            this.scaleInputText              = ((int)MathF.Round(targetScale * 100f)).ToString();
            ImGui.GetIO().FontGlobalScale    = targetScale;
            changed                          = true;
            scaleChanged                     = true;
        }

        if (newFontSizePt is { } targetFontSize && fontAtlasFactory.DefaultFontSpec is SingleFontSpec spec)
        {
            var updatedSpec = spec with
            {
                SizePt = targetFontSize
            };
            fontAtlasFactory.DefaultFontSpecOverride = updatedSpec;
            this.configuration.DefaultFontSpec       = updatedSpec;
            this.lastSyncedFontSizePt                = targetFontSize;
            this.fontSizeInputText                   = FormatFontSize(targetFontSize);
            changed                                  = true;
            fontChanged                              = true;
        }

        if (!changed)
            return;

        this.configuration.QueueSave();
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
        var dialog           = new SingleFontChooserDialog(fontAtlasFactory, $"{nameof(AppearanceSettingsPage)}:Default");
        var initialSpec      = (SingleFontSpec)fontAtlasFactory.DefaultFontSpec;

        if (float.TryParse(this.fontSizeInputText.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var pendingSize) &&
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
                 this.configuration.DefaultFontSpec       = result.Result;
                 this.lastSyncedFontSizePt                = result.Result.SizePt;
                 this.fontSizeInputText                   = FormatFontSize(result.Result.SizePt);
                 this.configuration.QueueSave();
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
        this.configuration.DefaultFontSpec       = FontAtlasFactory.FallbackDefaultFontSpec;
        this.lastSyncedFontSizePt                = -1f;
        this.configuration.QueueSave();
        UIText.ClearCache();
        interfaceManager.RebuildFonts();
        interfaceManager.InvokeFontChanged();
    }

    #region 常量

    public const string SCALE_TITLE     = "界面缩放";
    public const string SCALE_DESC      = "整体缩放窗口、按钮与文字倍率（80%–300%）。";
    public const string FONT_TITLE      = "默认字体";
    public const string FONT_DESC       = "选择或重置 Dalamud 使用的默认字体。";
    public const string FONT_SIZE_TITLE = "字体大小";
    public const string FONT_SIZE_DESC  = "仅调整文字渲染字号（1–127 pt），不改变控件布局比例。";

    private const int   MIN_SCALE_PERCENT = 80;
    private const int   MAX_SCALE_PERCENT = 300;
    private const int   SCALE_STEP_NORMAL = 5;
    private const int   SCALE_STEP_FINE   = 1;
    private const float MIN_FONT_SIZE_PT  = 1f;
    private const float MAX_FONT_SIZE_PT  = 127f;
    private const float FONT_STEP_NORMAL  = 1f;
    private const float FONT_STEP_FINE    = 0.5f;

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
