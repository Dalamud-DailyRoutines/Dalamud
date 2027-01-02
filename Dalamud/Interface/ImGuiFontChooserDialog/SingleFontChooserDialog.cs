using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.FontIdentifier;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.ManagedFontAtlas;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Utility;
using TerraFX.Interop.DirectX;

namespace Dalamud.Interface.ImGuiFontChooserDialog;

/// <summary>
/// A dialog for choosing a font and its size.
/// </summary>
public sealed class SingleFontChooserDialog : IDisposable
{
    private static readonly List<IFontId> EmptyIFontList = [];

    private static int CounterStatic;

    private readonly int                                  counter;
    private readonly byte[]                               fontPreviewText = new byte[2048];
    private readonly TaskCompletionSource<SingleFontSpec> tcs             = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly IFontAtlas                           atlas;

    private string popupImGuiName;
    private string title;

    private bool firstDraw = true;
    private bool pendingScrollToSelection;

    private bool                   useAdvancedOptions;
    private AdvancedOptionsUIState advUIState;

    private Task<List<IFontFamilyId>>? fontFamilies;
    private int                        selectedFamilyIndex = -1;
    private int                        selectedFontIndex   = -1;
    private int                        selectedFontWeight  = (int)DWRITE_FONT_WEIGHT.DWRITE_FONT_WEIGHT_NORMAL;
    private int                        selectedFontStretch = (int)DWRITE_FONT_STRETCH.DWRITE_FONT_STRETCH_NORMAL;
    private int                        selectedFontStyle   = (int)DWRITE_FONT_STYLE.DWRITE_FONT_STYLE_NORMAL;

    private string         familyFilter  = string.Empty;
    private string         fontFilter    = string.Empty;
    private string         fontSizeInput = "12";
    private IFontHandle?   fontHandle;
    private SingleFontSpec selectedFont;

    private bool    popupPositionChanged;
    private bool    popupSizeChanged;
    private Vector2 popupPosition = new(float.NaN);
    private Vector2 popupSize     = new(float.NaN);

    /// <summary>Initializes a new instance of the <see cref="SingleFontChooserDialog"/> class.</summary>
    /// <param name="uiBuilder">The relevant instance of UiBuilder.</param>
    /// <param name="isGlobalScaled">Whether the fonts in the atlas is global scaled.</param>
    /// <param name="debugAtlasName">Atlas name for debugging purposes.</param>
    /// <remarks>
    /// <para>The passed <see cref="UiBuilder"/> is only used for creating a temporary font atlas. It will not
    /// automatically register a hander for <see cref="UiBuilder.Draw"/>.</para>
    /// <para>Consider using <see cref="CreateAuto"/> for automatic registration and unregistration of
    /// <see cref="Draw"/> event handler in addition to automatic disposal of this class and the temporary font atlas
    /// for this font chooser dialog.</para>
    /// </remarks>
    public SingleFontChooserDialog(UiBuilder uiBuilder, bool isGlobalScaled = true, string? debugAtlasName = null)
        : this(uiBuilder.CreateFontAtlas(FontAtlasAutoRebuildMode.Async, isGlobalScaled, debugAtlasName))
    {
    }

    /// <summary>Initializes a new instance of the <see cref="SingleFontChooserDialog"/> class.</summary>
    /// <param name="factory">An instance of <see cref="FontAtlasFactory"/>.</param>
    /// <param name="debugAtlasName">The temporary atlas name.</param>
    internal SingleFontChooserDialog(FontAtlasFactory factory, string debugAtlasName)
        : this(factory.CreateFontAtlas(debugAtlasName, FontAtlasAutoRebuildMode.Async))
    {
    }

    private SingleFontChooserDialog(IFontAtlas newAsyncAtlas)
    {
        this.counter        = Interlocked.Increment(ref CounterStatic);
        this.title          = "选择字体";
        this.popupImGuiName = $"{this.title}##{nameof(SingleFontChooserDialog)}[{this.counter}]";
        this.atlas          = newAsyncAtlas;
        this.selectedFont = new SingleFontSpec
        {
            FontId = DalamudDefaultFontAndFamilyId.Instance
        };
        this.advUIState = new AdvancedOptionsUIState(this.selectedFont);
        Encoding.UTF8.GetBytes("字体预览 / Font preview.\n0123456789!\n遍角次亮采之门，门上插刀、直字拐弯、天上平板、船顶漏雨。", this.fontPreviewText);
    }

    /// <summary>Called when the selected font spec has changed.</summary>
    public event Action<SingleFontSpec>? SelectedFontSpecChanged;

    /// <summary>
    /// Gets or sets the title of this font chooser dialog popup.
    /// </summary>
    public string Title
    {
        get => this.title;
        set
        {
            this.title          = value;
            this.popupImGuiName = $"{this.title}##{nameof(SingleFontChooserDialog)}[{this.counter}]";
        }
    }

    /// <summary>
    /// Gets or sets the preview text. A text too long may be truncated on assignment.
    /// </summary>
    public string PreviewText
    {
        get
        {
            var n = this.fontPreviewText.AsSpan().IndexOf((byte)0);
            return n < 0 ?
                       Encoding.UTF8.GetString(this.fontPreviewText) :
                       Encoding.UTF8.GetString(this.fontPreviewText, 0, n);
        }
        set => Encoding.UTF8.GetBytes(value, this.fontPreviewText);
    }

    /// <summary>
    /// Gets the task that resolves upon choosing a font or cancellation.
    /// </summary>
    public Task<SingleFontSpec> ResultTask => this.tcs.Task;

    /// <summary>
    /// Gets or sets the selected family and font.
    /// </summary>
    public SingleFontSpec SelectedFont
    {
        get => this.selectedFont;
        set
        {
            this.selectedFont = value;

            var familyName = value.FontId.Family.ToString() ?? string.Empty;
            var fontName   = value.FontId.ToString()        ?? string.Empty;

            if (this.fontFamilies?.IsCompletedSuccessfully is true)
                this.UpdateSelectedFamilyAndFontIndices(this.fontFamilies.Result, familyName, fontName);

            this.fontSizeInput            =  FormatFontSize(value.SizePt);
            this.advUIState               =  new AdvancedOptionsUIState(value);
            this.useAdvancedOptions       |= Math.Abs(value.LineHeight - 1f) > 0.000001;
            this.useAdvancedOptions       |= value.GlyphOffset               != default;
            this.useAdvancedOptions       |= value.LetterSpacing             != 0f;
            this.pendingScrollToSelection =  true;

            this.SelectedFontSpecChanged?.Invoke(this.selectedFont);
        }
    }

    /// <summary>
    /// Gets or sets the font family exclusion filter predicate.
    /// </summary>
    public Predicate<IFontFamilyId>? FontFamilyExcludeFilter { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether to ignore the global scale on preview text input.
    /// </summary>
    public bool IgnorePreviewGlobalScale { get; set; }

    /// <summary>Gets or sets a value indicating whether this popup should be modal, blocking everything behind from
    /// being interacted.</summary>
    /// <remarks>If <c>true</c>, then <see cref="ImGui.BeginPopupModal(ImU8String, ref bool, ImGuiWindowFlags)"/> will be
    /// used. Otherwise, <see cref="ImGui.Begin(ImU8String, ref bool, ImGuiWindowFlags)"/> will be used.</remarks>
    public bool IsModal { get; set; } = true;

    /// <summary>Gets or sets the window flags.</summary>
    public ImGuiWindowFlags WindowFlags { get; set; }

    /// <summary>Gets or sets the popup window position.</summary>
    /// <remarks>
    /// <para>Setting the position only works before the first call to <see cref="Draw"/>.</para>
    /// <para>If any of the coordinates are <see cref="float.NaN"/>, default position will be used.</para>
    /// <para>The position will be clamped into the work area of the selected monitor.</para>
    /// </remarks>
    public Vector2 PopupPosition
    {
        get => this.popupPosition;
        set
        {
            this.popupPositionChanged = true;
            this.popupPosition        = value;
        }
    }

    /// <summary>Gets or sets the popup window size.</summary>
    /// <remarks>
    /// <para>Setting the size only works before the first call to <see cref="Draw"/>.</para>
    /// <para>If any of the coordinates are <see cref="float.NaN"/>, default size will be used.</para>
    /// <para>The size will be clamped into the work area of the selected monitor.</para>
    /// </remarks>
    public Vector2 PopupSize
    {
        get => this.popupSize;
        set
        {
            this.popupSizeChanged = true;
            this.popupSize        = value;
        }
    }

    /// <summary>Creates a new instance of <see cref="SingleFontChooserDialog"/> that will automatically draw and
    /// dispose itself as needed; calling <see cref="Draw"/> and <see cref="Dispose"/> are handled automatically.
    /// </summary>
    /// <param name="uiBuilder">An instance of <see cref="UiBuilder"/>.</param>
    /// <returns>The new instance of <see cref="SingleFontChooserDialog"/>.</returns>
    public static SingleFontChooserDialog CreateAuto(UiBuilder uiBuilder)
    {
        var fcd = new SingleFontChooserDialog(uiBuilder);
        uiBuilder.Draw += fcd.Draw;
        fcd.tcs.Task.ContinueWith
        (r =>
            {
                _              =  r.Exception;
                uiBuilder.Draw -= fcd.Draw;
                fcd.Dispose();
            }
        );

        return fcd;
    }

    /// <summary>Gets the default popup size before clamping to monitor work area.</summary>
    /// <returns>The default popup size.</returns>
    public static Vector2 GetDefaultPopupSizeNonClamped()
    {
        ThreadSafety.AssertMainThread();
        return new Vector2(740f, 580f) * ImGuiHelpers.GlobalScale;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        this.fontHandle?.Dispose();
        this.atlas.Dispose();
    }

    /// <summary>
    /// Cancels this dialog.
    /// </summary>
    public void Cancel()
    {
        this.tcs.TrySetCanceled();
        ImGui.GetIO().WantCaptureKeyboard = false;
        ImGui.GetIO().WantTextInput       = false;
    }

    /// <summary>Sets <see cref="PopupSize"/> and <see cref="PopupPosition"/> to be at the center of the current window
    /// being drawn.</summary>
    /// <param name="preferredPopupSize">The preferred popup size.</param>
    public void SetPopupPositionAndSizeToCurrentWindowCenter(Vector2 preferredPopupSize)
    {
        ThreadSafety.AssertMainThread();
        this.PopupSize     = preferredPopupSize;
        this.PopupPosition = ImGui.GetWindowPos() + ((ImGui.GetWindowSize() - preferredPopupSize) / 2);
    }

    /// <summary>Sets <see cref="PopupSize"/> and <see cref="PopupPosition"/> to be at the center of the current window
    /// being drawn.</summary>
    public void SetPopupPositionAndSizeToCurrentWindowCenter() =>
        this.SetPopupPositionAndSizeToCurrentWindowCenter(GetDefaultPopupSizeNonClamped());

    /// <summary>
    /// Draws this dialog.
    /// </summary>
    public void Draw()
    {
        var scale     = ImGuiHelpers.GlobalScale;
        var minWidth  = 540f * scale;
        var minHeight = 420f * scale;

        ImGui.GetIO().WantCaptureKeyboard = true;
        ImGui.GetIO().WantTextInput       = true;

        if (!ImGui.IsAnyItemActive() && ImGui.IsKeyPressed(ImGuiKey.Escape))
        {
            this.Cancel();
            return;
        }

        if (this.firstDraw && this.IsModal)
            ImGui.OpenPopup(this.popupImGuiName);

        if (this.fontFamilies is null)
            this.StartRefresh(isFirst: true);

        if (this.firstDraw || this.popupPositionChanged || this.popupSizeChanged)
        {
            var preferProvidedSize = !float.IsNaN(this.popupSize.X) && !float.IsNaN(this.popupSize.Y);
            var size = preferProvidedSize ?
                           this.popupSize :
                           GetDefaultPopupSizeNonClamped();
            size.X = MathF.Max(size.X, minWidth);
            size.Y = MathF.Max(size.Y, minHeight);

            var preferProvidedPos = !float.IsNaN(this.popupPosition.X) && !float.IsNaN(this.popupPosition.Y);
            var monitorLocatorPos = preferProvidedPos ?
                                        this.popupPosition + (size / 2f) :
                                        ImGui.GetMousePos();

            var monitors          = ImGui.GetPlatformIO().Monitors;
            var preferredMonitor  = 0;
            var preferredDistance = GetDistanceFromMonitor(monitorLocatorPos, monitors[0]);

            for (var i = 1; i < monitors.Size; i++)
            {
                var distance = GetDistanceFromMonitor(monitorLocatorPos, monitors[i]);

                if (distance < preferredDistance)
                {
                    preferredMonitor  = i;
                    preferredDistance = distance;
                }
            }

            var lt       = monitors[preferredMonitor].WorkPos;
            var workSize = monitors[preferredMonitor].WorkSize;
            size.X = MathF.Min(size.X, workSize.X);
            size.Y = MathF.Min(size.Y, workSize.Y);
            var rb = lt + workSize - size;

            var pos = preferProvidedPos ?
                          new Vector2(Math.Clamp(this.PopupPosition.X, lt.X, rb.X), Math.Clamp(this.PopupPosition.Y, lt.Y, rb.Y)) :
                          (lt + rb) / 2f;

            ImGui.SetNextWindowSize(size, ImGuiCond.Always);
            ImGui.SetNextWindowPos(pos, ImGuiCond.Always);
            this.popupPositionChanged = this.popupSizeChanged = false;
        }

        ImGui.SetNextWindowSizeConstraints
        (
            new Vector2(minWidth, minHeight),
            new Vector2(float.MaxValue)
        );

        UITheme.Refresh(Service<DalamudConfiguration>.Get().SettingsCompact);

        using var popupBg  = ImRaii.PushColor(ImGuiCol.PopupBg, UITheme.Popup);
        using var childBg  = ImRaii.PushColor(ImGuiCol.ChildBg, Vector4.Zero);
        using var winPad   = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding, new Vector2(14f * scale, 12f * scale));
        using var winSpace = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing,   new Vector2(8f  * scale, 8f  * scale));

        var windowFlags = this.WindowFlags | ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse;
        var open        = true;

        if (this.IsModal)
        {
            if (!ImGui.BeginPopupModal(this.popupImGuiName, ref open, windowFlags) || !open)
            {
                this.Cancel();
                return;
            }
        }
        else if (!ImGui.Begin(this.popupImGuiName, ref open, windowFlags) || !open)
        {
            ImGui.End();
            this.Cancel();
            return;
        }

        this.DrawDialogBody();

        this.popupPosition = ImGui.GetWindowPos();
        this.popupSize     = ImGui.GetWindowSize();

        if (this.IsModal)
            ImGui.EndPopup();
        else
            ImGui.End();

        this.firstDraw                = false;
        this.pendingScrollToSelection = false;
    }

    private static float GetDistanceFromMonitor(Vector2 point, ImGuiPlatformMonitor monitor)
    {
        var lt = monitor.MainPos;
        var rb = monitor.MainPos + monitor.MainSize;

        var xOff = 0f;
        if (point.X < lt.X)
            xOff = lt.X - point.X;
        else if (point.X > rb.X)
            xOff = point.X - rb.X;

        var yOff = 0f;
        if (point.Y < lt.Y)
            yOff = lt.Y - point.Y;
        else if (point.Y > rb.Y)
            yOff = point.Y - rb.Y;

        return MathF.Sqrt((xOff * xOff) + (yOff * yOff));
    }

    private static string FormatFontSize(float sizePt) =>
        sizePt.ToString("0.##", CultureInfo.InvariantCulture);

    private static string ExtractName(IObjectWithLocalizableName what) =>
        what.GetLocalizedName(Service<DalamudConfiguration>.Get().EffectiveLanguage);

    private static bool TestName(IObjectWithLocalizableName what, string search) =>
        string.IsNullOrEmpty(search) || ExtractName(what).Contains(search, StringComparison.CurrentCultureIgnoreCase);

    private static float? DrawAdvancedNumberInput
    (
        string     id,
        string     label,
        ref string buf,
        float      value,
        float      width,
        float      step = 1f,
        float      min  = -127f,
        float      max  = 127f
    )
    {
        using var scope = ImRaii.PushId(id);
        var       scale = UITheme.Scale;

        ImGui.BeginGroup();
        ImGui.TextColored(UITheme.TextMuted, label);
        ImGuiHelpers.ScaledDummy(2f);

        var isInvalid = value < min || value > max || !float.TryParse(buf, NumberStyles.Float, CultureInfo.InvariantCulture, out _);
        var start     = ImGui.GetCursorScreenPos();
        var height    = UITheme.ControlHeight;
        var drawList  = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(start, start + new Vector2(width, height), UITheme.U32(UITheme.Control), UITheme.Rounding);

        var  changedByKey = false;
        bool changedByInput;

        using (UIWidgets.PushInputStyle())
        using (ImRaii.PushColor(ImGuiCol.FrameBg, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgHovered, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgActive, Vector4.Zero))
        using (ImRaii.PushStyle(ImGuiStyleVar.FrameBorderSize, 0f))
        {
            ImGui.SetNextItemWidth(width);
            changedByInput = ImGui.InputText
            (
                "##num",
                ref buf,
                32,
                ImGuiInputTextFlags.AutoSelectAll   |
                ImGuiInputTextFlags.CallbackHistory |
                ImGuiInputTextFlags.CharsDecimal,
                (ref data) =>
                {
                    switch (data.EventKey)
                    {
                        case ImGuiKey.DownArrow:
                            changedByKey = true;
                            value        = Math.Min(max, (MathF.Round(value / step) * step) + step);
                            ImGuiHelpers.SetTextFromCallback(ref data, FormatFontSize(value));
                            break;
                        case ImGuiKey.UpArrow:
                            changedByKey = true;
                            value        = Math.Max(min, (MathF.Round(value / step) * step) - step);
                            ImGuiHelpers.SetTextFromCallback(ref data, FormatFontSize(value));
                            break;
                    }

                    return 0;
                }
            );
        }

        if (isInvalid)
        {
            drawList.AddRect
            (
                start,
                start + new Vector2(width, height),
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
        else if (ImGui.IsItemActive())
        {
            drawList.AddRect
            (
                start,
                start + new Vector2(width, height),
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

        ImGui.EndGroup();
        _ = scale;

        if (!changedByInput && !changedByKey)
            return null;

        if (!float.TryParse(buf, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
            return null;

        if (parsed < min || parsed > max)
            return null;

        return parsed;
    }

    private void DrawDialogBody()
    {
        var scale  = UITheme.Scale;
        var avail  = ImGui.GetContentRegionAvail();
        var colGap = 8f * scale;
        var rowGap = 8f * scale;

        var footerH = UITheme.ControlHeight;
        var advRowH = UITheme.ControlHeight;
        var advPanelH = this.useAdvancedOptions ?
                            ImGui.GetTextLineHeight() + (2f * scale) + UITheme.ControlHeight + (20f * scale) :
                            0f;
        var previewH = Math.Clamp(avail.Y * 0.27f, 108f * scale, 180f * scale);
        var reserved = footerH   +
                       advRowH   +
                       advPanelH +
                       previewH  +
                       (rowGap *
                        (this.useAdvancedOptions ?
                             4f :
                             3f));
        var browserH = MathF.Max(140f * scale, avail.Y - reserved);

        var col1W = MathF.Floor((avail.X - (colGap * 2f)) * 0.44f);
        var col2W = MathF.Floor((avail.X - (colGap * 2f)) * 0.34f);
        var col3W = MathF.Max(80f                         * scale, avail.X - col1W - col2W - (colGap * 2f));

        var familyChanged = DrawBrowserCard("##family_card", "字体", col1W, browserH, this.DrawFamilyColumnContent);
        ImGui.SameLine(0f, colGap);
        var styleChanged = DrawBrowserCard("##style_card", "样式", col2W, browserH, () => this.DrawFontColumnContent(familyChanged));
        ImGui.SameLine(0f, colGap);
        var sizeChanged = DrawBrowserCard("##size_card", "大小 (pt)", col3W, browserH, this.DrawSizeColumnContent);

        if (familyChanged || styleChanged || sizeChanged)
        {
            this.fontHandle?.Dispose();
            this.fontHandle = null;
        }

        if (UIWidgets.ToggleRow("##adv_toggle", "高级排版参数", this.useAdvancedOptions))
            this.useAdvancedOptions = !this.useAdvancedOptions;

        if (this.useAdvancedOptions && this.DrawAdvancedPanel(avail.X, advPanelH))
        {
            this.fontHandle?.Dispose();
            this.fontHandle = null;
        }

        this.EnsureFontHandle();
        this.DrawPreviewCard(avail.X, previewH);
        this.DrawFooter(avail.X);
    }

    private static bool DrawBrowserCard(string id, string title, float width, float height, Func<bool> drawContent)
    {
        var scale    = UITheme.Scale;
        var pad      = 10f * scale;
        var start    = ImGui.GetCursorScreenPos();
        var drawList = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(start, start + new Vector2(width, height), UITheme.U32(UITheme.Raised), UITheme.Rounding);

        var changed = false;
        ImGui.SetCursorScreenPos(start + new Vector2(pad, pad));

        using (var card = ImRaii.Child
               (
                   id,
                   new Vector2(MathF.Max(1f, width - (pad * 2f)), MathF.Max(1f, height - (pad * 2f))),
                   false,
                   ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground
               ))
        {
            if (card)
            {
                ImGui.TextColored(UITheme.TextSecondary, title);
                ImGuiHelpers.ScaledDummy(2f);
                changed = drawContent();
            }
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, height));
        return changed;
    }

    private bool DrawFamilyColumnContent()
    {
        if (this.fontFamilies?.IsCompleted is not true)
        {
            ImGui.TextColored(UITheme.TextMuted, "正在加载字体列表…");
            return false;
        }

        if (!this.fontFamilies.IsCompletedSuccessfully)
        {
            UIWidgets.Notice("##family_err", NoticeTone.Error, $"加载字体列表失败：{this.fontFamilies.Exception?.GetBaseException().Message}");
            return false;
        }

        var families = this.fontFamilies.Result;
        var innerW   = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        UIWidgets.SearchBox("##family_search", "筛选字体…", ref this.familyFilter, innerW);
        ImGuiHelpers.ScaledDummy(2f);

        var filteredIndices = new List<int>(families.Count);

        for (var i = 0; i < families.Count; i++)
        {
            if (TestName(families[i], this.familyFilter.Trim()))
                filteredIndices.Add(i);
        }

        var changed   = false;
        var rowHeight = UITheme.ControlHeight;
        var drawList  = ImGui.GetWindowDrawList();

        using var list = ImRaii.Child("##family_list"u8, new Vector2(-1f, -1f), false);

        if (list)
        {
            if (filteredIndices.Count == 0)
            {
                ImGui.TextColored(UITheme.TextMuted, "没有匹配的字体。");
                return false;
            }

            if (this.pendingScrollToSelection && this.selectedFamilyIndex >= 0)
            {
                var pos = filteredIndices.IndexOf(this.selectedFamilyIndex);
                if (pos >= 0)
                    ImGui.SetScrollY(MathF.Max(0f, (pos * rowHeight) - ((ImGui.GetContentRegionAvail().Y - rowHeight) * 0.5f)));
            }

            var clipper = ImGui.ImGuiListClipper();
            clipper.Begin(filteredIndices.Count, rowHeight);

            while (clipper.Step())
            {
                for (var row = clipper.DisplayStart; row < clipper.DisplayEnd; row++)
                {
                    var realIndex = filteredIndices[row];
                    var label     = ExtractName(families[realIndex]);
                    var selected  = realIndex == this.selectedFamilyIndex;

                    if (DrawSelectRow($"##fam_{realIndex}", label, selected, rowHeight, drawList))
                    {
                        this.selectedFamilyIndex = realIndex;
                        changed                  = true;
                    }
                }
            }

            clipper.Destroy();
        }

        if (changed && this.selectedFamilyIndex >= 0 && this.selectedFamilyIndex < families.Count)
        {
            var family = families[this.selectedFamilyIndex];
            this.selectedFontIndex = family.FindBestMatch
            (
                this.selectedFontWeight,
                this.selectedFontStretch,
                this.selectedFontStyle
            );
            this.selectedFont = this.selectedFont with
            {
                FontId = family.Fonts[this.selectedFontIndex]
            };
        }

        return changed;
    }

    private bool DrawFontColumnContent(bool familyChanged)
    {
        if (this.fontFamilies?.IsCompleted is not true)
        {
            ImGui.TextColored(UITheme.TextMuted, "正在加载…");
            return familyChanged;
        }

        if (!this.fontFamilies.IsCompletedSuccessfully)
            return familyChanged;

        var families = this.fontFamilies.Result;
        var family = this.selectedFamilyIndex >= 0 && this.selectedFamilyIndex < families.Count ?
                         families[this.selectedFamilyIndex] :
                         null;
        var fonts  = family?.Fonts ?? EmptyIFontList;
        var innerW = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        UIWidgets.SearchBox("##font_search", "筛选样式…", ref this.fontFilter, innerW);
        ImGuiHelpers.ScaledDummy(2f);

        var filteredIndices = new List<int>(fonts.Count);

        for (var i = 0; i < fonts.Count; i++)
        {
            if (TestName(fonts[i], this.fontFilter.Trim()))
                filteredIndices.Add(i);
        }

        var changed   = familyChanged;
        var rowHeight = UITheme.ControlHeight;
        var drawList  = ImGui.GetWindowDrawList();

        using var list = ImRaii.Child("##font_list"u8, new Vector2(-1f, -1f), false);

        if (list)
        {
            if (filteredIndices.Count == 0)
            {
                ImGui.TextColored(UITheme.TextMuted, "没有匹配的样式。");
                return changed;
            }

            if ((familyChanged || this.pendingScrollToSelection) && this.selectedFontIndex >= 0)
            {
                var pos = filteredIndices.IndexOf(this.selectedFontIndex);
                if (pos >= 0)
                    ImGui.SetScrollY(MathF.Max(0f, (pos * rowHeight) - ((ImGui.GetContentRegionAvail().Y - rowHeight) * 0.5f)));
            }

            var clipper = ImGui.ImGuiListClipper();
            clipper.Begin(filteredIndices.Count, rowHeight);

            while (clipper.Step())
            {
                for (var row = clipper.DisplayStart; row < clipper.DisplayEnd; row++)
                {
                    var realIndex = filteredIndices[row];
                    var label     = ExtractName(fonts[realIndex]);
                    var selected  = realIndex == this.selectedFontIndex;

                    if (DrawSelectRow($"##style_{realIndex}", label, selected, rowHeight, drawList))
                    {
                        this.selectedFontIndex = realIndex;
                        changed                = true;
                    }
                }
            }

            clipper.Destroy();
        }

        if (changed && family is not null && this.selectedFontIndex >= 0 && this.selectedFontIndex < family.Fonts.Count)
        {
            var font = family.Fonts[this.selectedFontIndex];
            this.selectedFontWeight  = font.Weight;
            this.selectedFontStretch = font.Stretch;
            this.selectedFontStyle   = font.Style;
            var fontNo = 0;

            if (family is DalamudAssetFontAndFamilyId { Asset: DalamudAsset.NotoSansCjkRegular or DalamudAsset.NotoSansCjkMedium })
            {
                var dalamudConfiguration = Service<DalamudConfiguration>.Get();
                fontNo = dalamudConfiguration.EffectiveLanguage switch
                {
                    "jp" => 0,
                    "ko" => 1,
                    "zh" => 2,
                    "tw" => 3,
                    _    => 0
                };
            }

            this.selectedFont = this.selectedFont with
            {
                FontId = font,
                FontNo = fontNo
            };
        }

        return changed;
    }

    private bool DrawSizeColumnContent()
    {
        var changed   = false;
        var scale     = UITheme.Scale;
        var innerW    = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var start     = ImGui.GetCursorScreenPos();
        var height    = UITheme.ControlHeight;
        var drawList  = ImGui.GetWindowDrawList();
        var isParsed  = float.TryParse(this.fontSizeInput.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsedSize);
        var isInvalid = !isParsed || parsedSize is < MIN_FONT_SIZE_PT or > MAX_FONT_SIZE_PT;

        drawList.AddRectFilled(start, start + new Vector2(innerW, height), UITheme.U32(UITheme.Control), UITheme.Rounding);

        bool inputChanged;

        using (UIWidgets.PushInputStyle())
        using (ImRaii.PushColor(ImGuiCol.FrameBg, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgHovered, Vector4.Zero))
        using (ImRaii.PushColor(ImGuiCol.FrameBgActive, Vector4.Zero))
        using (ImRaii.PushStyle(ImGuiStyleVar.FrameBorderSize, 0f))
        {
            ImGui.SetNextItemWidth(innerW);
            inputChanged = ImGui.InputText
            (
                "##font_size_input",
                ref this.fontSizeInput,
                16,
                ImGuiInputTextFlags.AutoSelectAll   |
                ImGuiInputTextFlags.CallbackHistory |
                ImGuiInputTextFlags.CharsDecimal,
                (ref data) =>
                {
                    switch (data.EventKey)
                    {
                        case ImGuiKey.DownArrow:
                            this.selectedFont = this.selectedFont with
                            {
                                SizePt = MathF.Min(MAX_FONT_SIZE_PT, MathF.Floor(this.selectedFont.SizePt) + 1f)
                            };
                            changed = true;
                            break;
                        case ImGuiKey.UpArrow:
                            this.selectedFont = this.selectedFont with
                            {
                                SizePt = MathF.Max(MIN_FONT_SIZE_PT, MathF.Ceiling(this.selectedFont.SizePt) - 1f)
                            };
                            changed = true;
                            break;
                    }

                    if (changed)
                        ImGuiHelpers.SetTextFromCallback(ref data, FormatFontSize(this.selectedFont.SizePt));

                    return 0;
                }
            );
        }

        if (isInvalid)
        {
            drawList.AddRect
            (
                start,
                start + new Vector2(innerW, height),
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
        else if (ImGui.IsItemActive())
        {
            drawList.AddRect
            (
                start,
                start + new Vector2(innerW, height),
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

        if (inputChanged &&
            float.TryParse(this.fontSizeInput.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var typedSize))
        {
            var clamped = Math.Clamp(typedSize, MIN_FONT_SIZE_PT, MAX_FONT_SIZE_PT);

            if (Math.Abs(clamped - this.selectedFont.SizePt) > 0.001f)
            {
                this.selectedFont = this.selectedFont with
                {
                    SizePt = clamped
                };
                changed = true;
            }
        }

        ImGuiHelpers.ScaledDummy(2f);

        var       rowHeight = UITheme.ControlHeight;
        using var list      = ImRaii.Child("##size_list"u8, new Vector2(-1f, -1f), false);

        if (list)
        {
            if (this.pendingScrollToSelection)
            {
                var selectedIdx = Array.FindIndex(FontSizeList, s => Math.Abs(s.Value - this.selectedFont.SizePt) < 0.01f);
                if (selectedIdx >= 0)
                    ImGui.SetScrollY(MathF.Max(0f, (selectedIdx * rowHeight) - ((ImGui.GetContentRegionAvail().Y - rowHeight) * 0.5f)));
            }

            var listDraw = ImGui.GetWindowDrawList();

            for (var i = 0; i < FontSizeList.Length; i++)
            {
                var selected = Math.Abs(FontSizeList[i].Value - this.selectedFont.SizePt) < 0.01f;

                if (DrawSelectRow($"##sz_{i}", FontSizeList[i].Name, selected, rowHeight, listDraw))
                {
                    this.selectedFont = this.selectedFont with
                    {
                        SizePt = FontSizeList[i].Value
                    };
                    this.fontSizeInput = FormatFontSize(FontSizeList[i].Value);
                    changed            = true;
                }
            }
        }

        _ = scale;
        return changed;
    }

    private static bool DrawSelectRow(string id, string label, bool selected, float height, ImDrawListPtr drawList)
    {
        var scale  = UITheme.Scale;
        var rowMin = ImGui.GetCursorScreenPos();
        var rowW   = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var rowMax = new Vector2(rowMin.X + rowW, rowMin.Y + height);

        var clicked = ImGui.InvisibleButton(id, new Vector2(rowW, height));
        var hovered = ImGui.IsItemHovered();

        if (hovered)
            ImGui.SetMouseCursor(ImGuiMouseCursor.Hand);

        if (selected)
            drawList.AddRectFilled(rowMin, rowMax, UITheme.U32(UITheme.Selected), UITheme.Rounding);
        else if (hovered)
            drawList.AddRectFilled(rowMin, rowMax, UITheme.U32(UITheme.RowHover), UITheme.Rounding);

        var textX  = rowMin.X + (8f                                   * scale);
        var textY  = rowMin.Y + ((height - ImGui.GetTextLineHeight()) * 0.5f);
        var fitted = UIText.Fit(label, MathF.Max(1f, rowW - (16f * scale)));
        var color = selected ?
                        UITheme.Text :
                        UITheme.TextSecondary;
        drawList.AddText(new Vector2(textX, textY), UITheme.U32(color), fitted.Text ?? string.Empty);

        if (fitted.IsTruncated && hovered)
            ImGui.SetTooltip(label);

        return clicked;
    }

    private bool DrawAdvancedPanel(float width, float height)
    {
        var scale    = UITheme.Scale;
        var padX     = 12f * scale;
        var padY     = 10f * scale;
        var gap      = 10f * scale;
        var start    = ImGui.GetCursorScreenPos();
        var drawList = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(start, start + new Vector2(width, height), UITheme.U32(UITheme.Raised), UITheme.Rounding);

        var resetW  = UIWidgets.GetButtonWidth("重置参数");
        var innerW  = MathF.Max(1f,           width  - (padX * 2f));
        var fieldsW = MathF.Max(160f * scale, innerW - resetW - gap);
        var fieldW  = MathF.Max(40f  * scale, (fieldsW - (gap * 3f)) / 4f);
        var changed = false;

        ImGui.SetCursorScreenPos(start + new Vector2(padX, padY));

        if (DrawAdvancedNumberInput("##off_x", "水平偏移", ref this.advUIState.OffsetXText, this.selectedFont.GlyphOffset.X, fieldW) is { } ox)
        {
            changed = true;
            this.selectedFont = this.selectedFont with
            {
                GlyphOffset = this.selectedFont.GlyphOffset with
                {
                    X = ox
                }
            };
        }

        ImGui.SameLine(0f, gap);

        if (DrawAdvancedNumberInput("##off_y", "垂直偏移", ref this.advUIState.OffsetYText, this.selectedFont.GlyphOffset.Y, fieldW) is { } oy)
        {
            changed = true;
            this.selectedFont = this.selectedFont with
            {
                GlyphOffset = this.selectedFont.GlyphOffset with
                {
                    Y = oy
                }
            };
        }

        ImGui.SameLine(0f, gap);

        if (DrawAdvancedNumberInput("##spacing", "字距", ref this.advUIState.LetterSpacingText, this.selectedFont.LetterSpacing, fieldW) is { } ls)
        {
            changed = true;
            this.selectedFont = this.selectedFont with
            {
                LetterSpacing = ls
            };
        }

        ImGui.SameLine(0f, gap);

        if (DrawAdvancedNumberInput("##line_h", "行高", ref this.advUIState.LineHeightText, this.selectedFont.LineHeight, fieldW, 0.05f, 0.1f, 3f) is { } lh)
        {
            changed = true;
            this.selectedFont = this.selectedFont with
            {
                LineHeight = lh
            };
        }

        ImGui.SetCursorScreenPos
        (
            new Vector2
            (
                start.X + width - padX - resetW,
                start.Y         + padY + ImGui.GetTextLineHeight() + (2f * scale)
            )
        );

        if (UIWidgets.Button("##reset_adv", "重置参数", ButtonKind.Ghost))
        {
            this.selectedFont = this.selectedFont with
            {
                LineHeight = 1f,
                GlyphOffset = default,
                LetterSpacing = 0f
            };
            this.advUIState = new AdvancedOptionsUIState(this.selectedFont);
            changed         = true;
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, height));
        return changed;
    }

    private void EnsureFontHandle()
    {
        if (this.fontHandle is not null)
            return;

        if (this.IgnorePreviewGlobalScale)
        {
            this.fontHandle = this.selectedFont.CreateFontHandle
            (
                this.atlas,
                tk => tk.OnPreBuild(e => e.SetFontScaleMode(e.Font, FontScaleMode.UndoGlobalScale))
            );
        }
        else
        {
            this.fontHandle = this.selectedFont.CreateFontHandle(this.atlas);
        }

        this.SelectedFontSpecChanged?.InvokeSafely(this.selectedFont);
    }

    private void DrawPreviewCard(float width, float height)
    {
        var scale    = UITheme.Scale;
        var padX     = 12f * scale;
        var padY     = 10f * scale;
        var start    = ImGui.GetCursorScreenPos();
        var drawList = ImGui.GetWindowDrawList();

        drawList.AddRectFilled(start, start + new Vector2(width, height), UITheme.U32(UITheme.Raised), UITheme.Rounding);

        var headerH = ImGui.GetTextLineHeight() + (6f * scale);
        drawList.AddText(start                  + new Vector2(padX, padY), UITheme.U32(UITheme.TextSecondary), "预览");

        var summary    = $"{ExtractName(this.selectedFont.FontId)} · {FormatFontSize(this.selectedFont.SizePt)} pt";
        var summaryMax = MathF.Max(1f, width - (padX * 2f) - ImGui.CalcTextSize("预览").X - (12f * scale));
        var fitted     = UIText.Fit(summary, summaryMax);
        drawList.AddText
        (
            new Vector2(start.X + width - padX - fitted.Width, start.Y + padY),
            UITheme.U32(UITheme.TextMuted),
            fitted.Text ?? string.Empty
        );

        var bodyPos  = start + new Vector2(padX, padY + headerH);
        var bodySize = new Vector2(MathF.Max(1f, width - (padX * 2f)), MathF.Max(1f, height - (padY * 2f) - headerH));
        ImGui.SetCursorScreenPos(bodyPos);

        if (this.fontHandle is null)
        {
            ImGui.TextColored(UITheme.TextMuted, "请选择字体。");
        }
        else if (this.fontHandle.LoadException is { } loadException)
        {
            UIWidgets.Notice("##preview_err", NoticeTone.Error, $"预览加载失败：{loadException.Message}");
        }
        else if (!this.fontHandle.Available)
        {
            ImGui.TextColored(UITheme.TextMuted, "正在加载字体预览…");
        }
        else
        {
            using (this.fontHandle.Push())
            using (ImRaii.PushColor(ImGuiCol.FrameBg, Vector4.Zero))
            using (ImRaii.PushColor(ImGuiCol.FrameBgHovered, Vector4.Zero))
            using (ImRaii.PushColor(ImGuiCol.FrameBgActive, Vector4.Zero))
            using (ImRaii.PushStyle(ImGuiStyleVar.FrameBorderSize, 0f))
            using (ImRaii.PushStyle(ImGuiStyleVar.FramePadding, Vector2.Zero))
            {
                ImGui.InputTextMultiline("##fontPreviewText"u8, this.fontPreviewText, bodySize);
            }
        }

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(width, height));
    }

    private void DrawFooter(float width)
    {
        var scale    = UITheme.Scale;
        var gap      = 8f * scale;
        var isLoaded = this.fontFamilies?.IsCompleted is true;
        var start    = ImGui.GetCursorScreenPos();

        if (UIWidgets.Button("##refresh_fonts", "刷新列表", ButtonKind.Secondary, FontAwesomeIcon.Sync, isLoaded))
            this.StartRefresh(isFirst: false);

        var cancelW  = MathF.Max(80f * scale, UIWidgets.GetButtonWidth("取消"));
        var confirmW = MathF.Max(80f * scale, UIWidgets.GetButtonWidth("确认"));
        var canConfirm = this.fontHandle?.Available is true &&
                         this.FontFamilyExcludeFilter?.Invoke(this.selectedFont.FontId.Family) is not true;

        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = start.X + width - cancelW - confirmW - gap
            }
        );

        if (UIWidgets.Button("##cancel", "取消", width: cancelW))
            this.Cancel();

        ImGui.SameLine(0f, gap);

        if (UIWidgets.Button("##confirm", "确认", ButtonKind.Primary, enabled: canConfirm, width: confirmW))
            this.tcs.TrySetResult(this.selectedFont);
    }

    private void StartRefresh(bool isFirst)
    {
        this.fontFamilies = this.fontFamilies?.ContinueWith(_ => RefreshBody()) ?? Task.Run(RefreshBody);
        this.fontFamilies.ContinueWith(_ => this.pendingScrollToSelection = true);
        return;

        List<IFontFamilyId> RefreshBody()
        {
            var familyName = this.selectedFont.FontId.Family.ToString() ?? string.Empty;
            var fontName   = this.selectedFont.FontId.ToString()        ?? string.Empty;

            List<IFontFamilyId> newFonts =
            [
                DalamudDefaultFontAndFamilyId.Instance,
                .. IFontFamilyId.ListDalamudFonts(),
                .. IFontFamilyId.ListGameFonts()
            ];

            var systemFonts = IFontFamilyId.ListSystemFonts(!isFirst);
            systemFonts.Sort
            ((a, b) => string.Compare
             (
                 ExtractName(a),
                 ExtractName(b),
                 StringComparison.CurrentCultureIgnoreCase
             )
            );
            newFonts.AddRange(systemFonts);

            if (this.FontFamilyExcludeFilter is not null)
                newFonts.RemoveAll(this.FontFamilyExcludeFilter);

            this.UpdateSelectedFamilyAndFontIndices(newFonts, familyName, fontName);
            return newFonts;
        }
    }

    private void UpdateSelectedFamilyAndFontIndices
    (
        List<IFontFamilyId> fonts,
        string              familyName,
        string              fontName
    )
    {
        this.selectedFamilyIndex = fonts.FindIndex(x => x.ToString() == familyName);

        if (this.selectedFamilyIndex == -1)
        {
            this.selectedFontIndex = -1;
            return;
        }

        this.selectedFontIndex = -1;
        var family = fonts[this.selectedFamilyIndex];

        for (var i = 0; i < family.Fonts.Count; i++)
        {
            if (family.Fonts[i].ToString() == fontName)
            {
                this.selectedFontIndex = i;
                break;
            }
        }

        if (this.selectedFontIndex == -1)
            this.selectedFontIndex = 0;

        this.selectedFont = this.selectedFont with
        {
            FontId = fonts[this.selectedFamilyIndex].Fonts[this.selectedFontIndex]
        };
    }

    private readonly record struct SizePreset
    (
        string Name,
        float  Value
    );

    private struct AdvancedOptionsUIState
    (
        SingleFontSpec spec
    )
    {
        public string OffsetXText       = FormatFontSize(spec.GlyphOffset.X);
        public string OffsetYText       = FormatFontSize(spec.GlyphOffset.Y);
        public string LetterSpacingText = FormatFontSize(spec.LetterSpacing);
        public string LineHeightText    = FormatFontSize(spec.LineHeight);
    }

    #region 常量

    private const float MIN_FONT_SIZE_PT = 1f;
    private const float MAX_FONT_SIZE_PT = 127f;

    private static readonly SizePreset[] FontSizeList =
    [
        new("9.6", 9.6f),
        new("10", 10f),
        new("12", 12f),
        new("14", 14f),
        new("16", 16f),
        new("18", 18f),
        new("18.4", 18.4f),
        new("20", 20f),
        new("23", 23f),
        new("34", 34f),
        new("36", 36f),
        new("40", 40f),
        new("45", 45f),
        new("46", 46f),
        new("68", 68f),
        new("90", 90f)
    ];

    #endregion
}
