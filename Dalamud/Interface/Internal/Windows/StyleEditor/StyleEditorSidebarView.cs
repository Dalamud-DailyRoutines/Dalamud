using System.Collections.Generic;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.StyleEditor;

/// <summary>
///     样式编辑器左侧导航栏，支持折叠为图标条与窄窗浮层导航。
/// </summary>
internal sealed class StyleEditorSidebarView
{
    private readonly DalamudConfiguration               configuration;
    private readonly IReadOnlyList<StyleEditorPageBase> pages;
    private readonly Action<StyleEditorPageKind>        onNavigate;
    private readonly UITransition                       expansion       = new(0.18f, 1f);
    private readonly UITransition                       flyoutExpansion = new(0.16f);

    private bool   hasInitializedExpansion;
    private bool   isFlyoutClosing;
    private double shieldUntil;
    private float  expandedWidth;

    /// <summary>
    ///     Initializes a new instance of the <see cref="StyleEditorSidebarView" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    /// <param name="pages">导航页面列表。</param>
    /// <param name="onNavigate">切换页面回调。</param>
    public StyleEditorSidebarView
    (
        DalamudConfiguration               configuration,
        IReadOnlyList<StyleEditorPageBase> pages,
        Action<StyleEditorPageKind>        onNavigate
    )
    {
        this.configuration = configuration;
        this.pages         = pages;
        this.onNavigate    = onNavigate;
    }

    /// <summary>
    ///     Gets a value indicating whether 侧栏当前已完全收起为图标条。
    /// </summary>
    public bool IsCollapsed => expansion.Value <= 0f;

    /// <summary>
    ///     按当前字体、条目名称与辅助计数计算展开宽度。
    /// </summary>
    /// <param name="state">共享状态。</param>
    /// <returns>展开宽度（像素）。</returns>
    public float MeasureExpandedWidth(StyleEditorState state)
    {
        var width = MathF.Max
        (
            UIWidgets.GetNavItemWidth(SETTINGS_LABEL,         null),
            UIWidgets.GetNavItemWidth(GetDensityLabel(false), null)
        );
        width = MathF.Max(width, UIWidgets.GetNavItemWidth("收起侧栏", null));

        foreach (var page in pages)
            width = MathF.Max(width, UIWidgets.GetNavItemWidth(page.Title, page.GetSidebarTrailing(state)));

        expandedWidth = MathF.Ceiling(MathF.Max(MIN_EXPANDED_WIDTH * UITheme.Scale, width + (INSET * 2f * UITheme.Scale)));
        return expandedWidth;
    }

    /// <summary>
    ///     侧栏本帧是否展开。
    /// </summary>
    /// <param name="hasRoom">窗口是否放得下展开的侧栏。</param>
    /// <returns>是否展开。</returns>
    public bool IsExpanded(bool hasRoom) => hasRoom && configuration.StyleEditorSidebarExpanded;

    /// <summary>
    ///     获取过渡结束后的侧栏宽度，用于内容区排版。
    /// </summary>
    /// <param name="hasRoom">窗口是否放得下展开的侧栏。</param>
    /// <returns>宽度（像素）。</returns>
    public float GetSettledWidth(bool hasRoom) =>
        GetVisibleWidth
        (
            IsExpanded(hasRoom) ?
                1f :
                0f
        );

    /// <summary>
    ///     推进侧栏展开/收起过渡动画。
    /// </summary>
    /// <param name="hasRoom">窗口是否放得下展开的侧栏。</param>
    /// <returns>本帧可见侧栏宽度（像素）。</returns>
    public float UpdateVisibleWidth(bool hasRoom)
    {
        var target = IsExpanded(hasRoom) ?
                         1f :
                         0f;

        if (!hasInitializedExpansion)
        {
            hasInitializedExpansion = true;
            expansion.Snap(target);
        }

        return GetVisibleWidth(expansion.MoveTo(target));
    }

    /// <summary>
    ///     在当前子窗口内绘制侧栏。
    /// </summary>
    /// <param name="context">侧栏上下文。</param>
    public void Draw(in SidebarContext context)
    {
        var       expanded = IsExpanded(context.HasRoom);
        using var spacing  = ImRaii.PushStyle(ImGuiStyleVar.ItemSpacing, new Vector2(0f, ITEM_GAP * UITheme.Scale));

        DrawExpandButton(in context, expanded);
        DrawFlyout(in context);
        DrawShield(in context);

        if (DrawItems(context.State, context.ActiveKind, expansion.Value))
            RaiseShield();

        DrawFooter(expansion.Value);
    }

    private static ImRaii.PopupDisposable BeginOverlay(string id, in SidebarContext context)
    {
        ImGui.SetNextWindowPos(context.BodyMin);
        ImGui.SetNextWindowSize(context.BodySize);
        using var background = ImRaii.PushColor(ImGuiCol.PopupBg, Vector4.Zero);
        using var padding    = ImRaii.PushStyle(ImGuiStyleVar.WindowPadding,   Vector2.Zero);
        using var border     = ImRaii.PushStyle(ImGuiStyleVar.PopupBorderSize, 0f);
        return ImRaii.Popup(id, ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse | ImGuiWindowFlags.NoMove);
    }

    private static string GetDensityLabel(bool isCompactLayout) =>
        isCompactLayout ?
            "切换至宽松视图" :
            "切换至紧凑视图";

    private float GetVisibleWidth(float amount) =>
        MathF.Round(float.Lerp(COLLAPSED_WIDTH * UITheme.Scale, expandedWidth, amount));

    private void DrawExpandButton(in SidebarContext context, bool expanded)
    {
        var label = expanded ?
                        "收起侧栏" :
                        "展开侧栏";

        if (!UIWidgets.NavItem("##expand", FontAwesomeIcon.Bars, label, null, false, expansion: expansion.Value))
            return;

        if (context.HasRoom)
        {
            configuration.StyleEditorSidebarExpanded = !expanded;
            configuration.QueueSave();
        }
        else
        {
            isFlyoutClosing = false;
            flyoutExpansion.Snap(0f);
            ImGui.OpenPopup(FLYOUT_POPUP_ID);
        }
    }

    private void DrawFlyout(in SidebarContext context)
    {
        using var flyout = BeginOverlay(FLYOUT_POPUP_ID, in context);
        if (!flyout)
            return;

        var amount = flyoutExpansion.MoveTo
        (
            isFlyoutClosing ?
                0f :
                1f
        );

        if (isFlyoutClosing && amount <= 0f)
        {
            ImGui.CloseCurrentPopup();
            RaiseShield();
            return;
        }

        var scale      = UITheme.Scale;
        var inset      = INSET * scale;
        var min        = context.BodyMin;
        var max        = context.BodyMin + context.BodySize;
        var panelRight = min.X           + GetVisibleWidth(amount);
        var drawList   = ImGui.GetWindowDrawList();

        drawList.AddRectFilled
        (
            min,
            max,
            UITheme.U32(new Vector4(0f, 0f, 0f, 0.4f * amount)),
            ImGui.GetStyle().WindowRounding,
            ImDrawFlags.RoundCornersBottom
        );
        drawList.AddRectFilled
        (
            min,
            max with
            {
                X = panelRight
            },
            UITheme.U32(UITheme.Popup),
            ImGui.GetStyle().WindowRounding,
            ImDrawFlags.RoundCornersBottomLeft
        );

        ImGui.SetCursorScreenPos
        (
            min with
            {
                X = panelRight
            }
        );
        var dismissed = ImGui.InvisibleButton
        (
            "##dismiss",
            Vector2.Max
            (
                Vector2.One,
                max -
                min with
                {
                    X = panelRight
                }
            ),
            ImGuiButtonFlags.MouseButtonLeft | ImGuiButtonFlags.MouseButtonRight
        );

        ImGui.SetCursorScreenPos(min + new Vector2(inset, inset + scale));
        ImGui.PushClipRect
        (
            min,
            max with
            {
                X = panelRight
            },
            true
        );

        using (var panel = ImRaii.Child
               (
                   "##panel"u8,
                   new Vector2(expandedWidth - (inset * 2f), context.BodySize.Y - (inset * 2f)),
                   false,
                   ImGuiWindowFlags.NoScrollbar | ImGuiWindowFlags.NoScrollWithMouse
               ))
        {
            if (panel)
            {
                dismissed |= UIWidgets.NavItem("##collapse", FontAwesomeIcon.Bars, "收起侧栏", null, false, expansion: amount);
                dismissed |= DrawItems(context.State, context.ActiveKind, amount);
                dismissed |= DrawFooter(amount);
            }
        }

        ImGui.PopClipRect();
        isFlyoutClosing |= dismissed;
    }

    private void RaiseShield() => shieldUntil = ImGui.GetTime() + SHIELD_SECONDS;

    private void DrawShield(in SidebarContext context)
    {
        var isActive = ImGui.GetTime() < shieldUntil;
        if (isActive && !ImGui.IsPopupOpen(SHIELD_POPUP_ID))
            ImGui.OpenPopup(SHIELD_POPUP_ID);

        using var shield = BeginOverlay(SHIELD_POPUP_ID, in context);
        if (!shield)
            return;

        if (!isActive)
            ImGui.CloseCurrentPopup();
    }

    private bool DrawItems(StyleEditorState state, StyleEditorPageKind activeKind, float amount)
    {
        var scale    = UITheme.Scale;
        var drawList = ImGui.GetWindowDrawList();
        var start    = ImGui.GetCursorScreenPos();
        var width    = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var lineY    = MathF.Round(start.Y + (4f * scale));
        drawList.AddRectFilled
        (
            new Vector2(start.X         + (6f * scale), lineY),
            new Vector2(start.X + width - (6f * scale), lineY + 1f),
            UITheme.U32(UITheme.Divider)
        );
        ImGui.Dummy(new Vector2(1f, 8f * scale));

        var navigated = false;

        foreach (var page in pages)
        {
            if (!UIWidgets.NavItem
                (
                    $"##nav_{page.Kind}",
                    page.Icon,
                    page.Title,
                    page.GetSidebarTrailing(state),
                    page.Kind == activeKind,
                    expansion: amount
                ))
                continue;

            onNavigate(page.Kind);
            navigated = true;
        }

        return navigated;
    }

    private bool DrawFooter(float amount)
    {
        var scale        = UITheme.Scale;
        var dividerH     = FOOTER_DIVIDER_HEIGHT * scale;
        var footerHeight = (UITheme.ControlHeight * 2f) + (ITEM_GAP * scale) + dividerH;
        ImGui.SetCursorPosY(MathF.Max(ImGui.GetCursorPosY(), ImGui.GetWindowHeight() - footerHeight));

        var drawList = ImGui.GetWindowDrawList();
        var start    = ImGui.GetCursorScreenPos();
        var width    = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var lineY    = MathF.Round(start.Y + (4f * scale));
        drawList.AddRectFilled
        (
            new Vector2(start.X         + (6f * scale), lineY),
            new Vector2(start.X + width - (6f * scale), lineY + 1f),
            UITheme.U32(UITheme.Divider)
        );
        ImGui.Dummy(new Vector2(1f, dividerH));

        var isCompactLayout = configuration.StyleEditorCompact;

        if (UIWidgets.NavItem
            (
                "##density",
                isCompactLayout ?
                    FontAwesomeIcon.ExpandAlt :
                    FontAwesomeIcon.CompressAlt,
                GetDensityLabel(isCompactLayout),
                null,
                false,
                expansion: amount
            ))
        {
            configuration.StyleEditorCompact = !isCompactLayout;
            configuration.QueueSave();
        }

        if (!UIWidgets.NavItem("##open_settings", FontAwesomeIcon.Cog, SETTINGS_LABEL, null, false, expansion: amount))
            return false;

        Service<DalamudInterface>.Get().OpenSettings();
        return true;
    }

    /// <summary>
    ///     绘制侧栏所需的上下文参数。
    /// </summary>
    /// <param name="State">共享状态。</param>
    /// <param name="ActiveKind">当前激活的页面。</param>
    /// <param name="HasRoom">窗口是否有空间展开侧栏。</param>
    /// <param name="BodyMin">窗口主体左上角屏幕坐标。</param>
    /// <param name="BodySize">窗口主体尺寸。</param>
    internal readonly record struct SidebarContext
    (
        StyleEditorState    State,
        StyleEditorPageKind ActiveKind,
        bool                HasRoom,
        Vector2             BodyMin,
        Vector2             BodySize
    );

    #region 常量

    public const float COLLAPSED_WIDTH = 44f;

    private const float  INSET                 = 6f;
    private const float  ITEM_GAP              = 2f;
    private const float  FOOTER_DIVIDER_HEIGHT = 10f;
    private const float  MIN_EXPANDED_WIDTH    = 170f;
    private const double SHIELD_SECONDS        = 0.12;
    private const string SETTINGS_LABEL        = "Dalamud 设置";
    private const string FLYOUT_POPUP_ID       = "##XlStyleEditorSidebarFlyout";
    private const string SHIELD_POPUP_ID       = "##XlStyleEditorSidebarShield";

    #endregion
}
