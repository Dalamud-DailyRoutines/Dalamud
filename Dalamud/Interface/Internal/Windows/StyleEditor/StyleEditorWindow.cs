using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Internal.Windows.StyleEditor.Pages;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;
using Dalamud.Interface.Windowing;

namespace Dalamud.Interface.Internal.Windows.StyleEditor;

/// <summary>
///     Dalamud 样式编辑器窗口，采用与插件安装器和设置窗口一致的统一视觉风格与即时生效模式。
/// </summary>
internal sealed class StyleEditorWindow : Window
{
    private readonly DalamudConfiguration   configuration;
    private readonly StyleEditorState       state;
    private readonly StyleEditorPageBase[]  pages;
    private readonly StyleEditorSidebarView sidebarView;
    private readonly UITransition           pageFade = new(0.16f, 1f);

    private StyleEditorPageKind activeKind = StyleEditorPageKind.Styles;
    private StyleEditorPageKind shownKind  = StyleEditorPageKind.Styles;

    /// <summary>
    ///     Initializes a new instance of the <see cref="StyleEditorWindow" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public StyleEditorWindow(DalamudConfiguration configuration)
        : base("Dalamud 样式编辑器###XlStyleEditor", ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse)
    {
        this.configuration = configuration;
        state              = new StyleEditorState(configuration);

        Size = new Vector2(900f, 640f);
        SizeConstraints = new WindowSizeConstraints
        {
            MinimumSize = new Vector2(520f,  440f),
            MaximumSize = new Vector2(1920f, 1200f)
        };
        SizeCondition = ImGuiCond.FirstUseEver;

        pages =
        [
            new StylesPage(),
            new VariablesPage(),
            new ColorsPage(),
            new BlurPage(),
            new CharactersPage()
        ];

        sidebarView = new StyleEditorSidebarView(configuration, pages, Navigate);
    }

    private StyleEditorPageBase ActivePage => GetPage(activeKind);

    /// <inheritdoc />
    public override void OnOpen()
    {
        UIText.ClearCache();
        state.SyncFromConfiguration();
        shownKind = activeKind;
        ActivePage.OnOpen();
        base.OnOpen();
    }

    /// <inheritdoc />
    public override void OnClose()
    {
        ActivePage.OnClose();
        state.FlushPendingSave();
        base.OnClose();
    }

    /// <inheritdoc />
    public override void Draw()
    {
        UITheme.Refresh(configuration.StyleEditorCompact);

        using var popupBackground = ImRaii.PushColor(ImGuiCol.PopupBg, UITheme.Popup);

        var scale      = UITheme.Scale;
        var style      = ImGui.GetStyle();
        var drawList   = ImGui.GetWindowDrawList();
        var windowPos  = ImGui.GetWindowPos();
        var windowSize = ImGui.GetWindowSize();
        var border     = style.WindowBorderSize;

        var min = new Vector2(windowPos.X + border, ImGui.GetCursorScreenPos().Y - style.WindowPadding.Y);
        var max = windowPos + windowSize - new Vector2(border);

        var logicalWidth         = (max.X - min.X) / scale;
        var expandedSidebarWidth = sidebarView.MeasureExpandedWidth(state);
        var sidebarHasRoom       = logicalWidth - (expandedSidebarWidth / scale) >= MIN_CONTENT_WIDTH;
        var settledSidebarWidth  = sidebarView.GetSettledWidth(sidebarHasRoom);
        var visibleSidebarWidth  = sidebarView.UpdateVisibleWidth(sidebarHasRoom);

        var contentLeft  = min.X + visibleSidebarWidth;
        var contentWidth = max.X - min.X - settledSidebarWidth;

        drawList.PushClipRect(min, max, false);
        drawList.AddRectFilled
        (
            min,
            max with
            {
                X = contentLeft
            },
            UITheme.U32(UITheme.Sunken),
            style.WindowRounding,
            ImDrawFlags.RoundCornersBottomLeft
        );
        drawList.PopClipRect();

        const ImGuiWindowFlags PANE_FLAGS = ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoBackground;
        var                    inset      = 6f * scale;
        using var              background = ImRaii.PushColor(ImGuiCol.ChildBg, Vector4.Zero);

        var sidebarLayoutWidth = sidebarView.IsCollapsed ?
                                     visibleSidebarWidth :
                                     expandedSidebarWidth;
        ImGui.SetCursorScreenPos(min + new Vector2(inset, inset + scale));
        ImGui.PushClipRect
        (
            min,
            max with
            {
                X = contentLeft
            },
            true
        );

        using (var sidebar = ImRaii.Child
               (
                   "##XlStyleEditorNav"u8,
                   new Vector2(MathF.Max(1f, sidebarLayoutWidth - (inset * 2f)), MathF.Max(1f, max.Y - min.Y - (inset * 2f))),
                   false,
                   PANE_FLAGS
               ))
        {
            if (sidebar)
            {
                sidebarView.Draw
                (
                    new StyleEditorSidebarView.SidebarContext
                    (
                        state,
                        activeKind,
                        sidebarHasRoom,
                        min,
                        max - min
                    )
                );
            }
        }

        ImGui.PopClipRect();

        if (shownKind != activeKind)
            pageFade.Start(0f, 1f);
        shownKind = activeKind;

        var gutter   = 12f * scale;
        var pageMin  = new Vector2(contentLeft + gutter,                        min.Y + gutter);
        var pageSize = new Vector2(MathF.Max(1f, contentWidth - (gutter * 2f)), MathF.Max(1f, max.Y - (4f * scale) - pageMin.Y));

        ImGui.SetCursorScreenPos(pageMin);
        ImGui.PushClipRect
        (
            min with
            {
                X = contentLeft
            },
            max,
            true
        );

        using (UIWidgets.PushAlpha(pageFade.Advance()))
        using (var page = ImRaii.Child("##XlStyleEditorContent"u8, pageSize, false, PANE_FLAGS))
        {
            if (page)
                DrawContent();
        }

        ImGui.PopClipRect();

        foreach (var page in pages)
            page.DrawModals(state);
    }

    /// <inheritdoc />
    public override void PostDraw()
    {
        state.FlushPendingApply();
        base.PostDraw();
    }

    private StyleEditorPageBase GetPage(StyleEditorPageKind kind) =>
        pages.FirstOrDefault(p => p.Kind == kind) ?? pages[0];

    private void Navigate(StyleEditorPageKind target)
    {
        if (activeKind == target)
            return;

        ActivePage.OnClose();
        activeKind = target;
        ActivePage.OnOpen();
    }

    private void DrawContent()
    {
        var activePage = ActivePage;
        var start      = ImGui.GetCursorScreenPos();
        var availW     = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var titleRight = activePage.DrawHeaderActions(state, start, start.X + availW);

        if (activePage.ShowStyleSwitcher)
            titleRight = DrawHeaderStyleSwitcher(start, titleRight);

        ImGui.SetCursorScreenPos(start);
        UIWidgets.PageTitle(activePage.Title, activePage.GetTitleDetail(state), MathF.Max(1f, titleRight - start.X));
        ImGuiHelpers.ScaledDummy(8f);

        using var scroll = ImRaii.Child("##XlStyleEditorScroll"u8, new Vector2(-1f, -1f), false);
        if (!scroll)
            return;

        activePage.Draw(state);
    }

    private float DrawHeaderStyleSwitcher(Vector2 headerStart, float rightX)
    {
        var scale       = UITheme.Scale;
        var styleNames  = state.GetStyleNames();
        var availWidth  = rightX - headerStart.X;
        var maxSwitcher = MathF.Min(STYLE_SWITCHER_MAX_WIDTH * scale, MathF.Max(STYLE_SWITCHER_MIN_WIDTH * scale, availWidth * 0.42f));
        var switcherX   = rightX - maxSwitcher;

        if (switcherX - headerStart.X < 100f * scale)
            return rightX;

        ImGui.SetCursorScreenPos
        (
            headerStart with
            {
                X = switcherX
            }
        );

        var currentIndex = state.ActiveIndex;
        if (UIWidgets.Combo("##header_style_switcher", ref currentIndex, styleNames, maxSwitcher))
            state.SelectStyle(currentIndex);

        return switcherX - (10f * scale);
    }

    #region 常量

    private const float MIN_CONTENT_WIDTH        = 360f;
    private const float STYLE_SWITCHER_MIN_WIDTH = 130f;
    private const float STYLE_SWITCHER_MAX_WIDTH = 220f;

    #endregion
}
