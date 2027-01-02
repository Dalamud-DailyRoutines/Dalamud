using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Style;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.StyleEditor.Pages;

/// <summary>
/// 配色编辑页面，支持分类浏览与搜索界面配色及 Dalamud 内置配色。
/// </summary>
internal sealed class ColorsPage : StyleEditorPageBase
{
    private SubTab activeTab;
    private int    alphaModeIndex = 2;
    private string searchText     = string.Empty;

    /// <inheritdoc/>
    public override StyleEditorPageKind Kind => StyleEditorPageKind.Colors;

    /// <inheritdoc/>
    public override string Title => "配色";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Palette;

    /// <inheritdoc/>
    public override bool ShowStyleSwitcher => true;

    /// <inheritdoc/>
    public override string? GetTitleDetail(StyleEditorState state) =>
        state.IsActiveBuiltIn ?
            "内置" :
            null;

    /// <inheritdoc/>
    public override void Draw(StyleEditorState state)
    {
        if (state.ActiveStyleV1 is not { } model)
        {
            UIWidgets.EmptyState(FontAwesomeIcon.InfoCircle, "不支持编辑当前样式模型", "请选择 V1 样式模型进行编辑。");
            return;
        }

        DrawBuiltInNotice(state, "##colors_builtin_notice");

        if (UIWidgets.UnderlineTabs("##colors_tabs", (int)this.activeTab, TabLabels, out var nextTab))
            this.activeTab = (SubTab)nextTab;

        ImGuiHelpers.ScaledDummy(8f);
        this.DrawToolbar();
        ImGuiHelpers.ScaledDummy(8f);

        var flags = ImGuiColorEditFlags.AlphaBar |
                    this.alphaModeIndex switch
                    {
                        0 => ImGuiColorEditFlags.None,
                        1 => ImGuiColorEditFlags.AlphaPreview,
                        _ => ImGuiColorEditFlags.AlphaPreviewHalf
                    };

        var defaultModel = (StyleModelV1)StyleModelV1.DalamudStandard;
        var query        = this.searchText.Trim();
        var isReadOnly   = state.IsActiveBuiltIn;

        switch (this.activeTab)
        {
            case SubTab.Interface:
                this.DrawInterfaceColors(state, model, defaultModel, flags, query, isReadOnly);
                break;
            case SubTab.BuiltIn:
                this.DrawBuiltInColors(state, model, defaultModel, flags, query, isReadOnly);
                break;
        }
    }

    private void DrawToolbar()
    {
        var scale   = UITheme.Scale;
        var gap     = 8f * scale;
        var availW  = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        var start   = ImGui.GetCursorScreenPos();
        var segW    = MathF.Min(190f * scale, MathF.Max(140f * scale, availW * 0.36f));
        var searchW = MathF.Max(100f * scale, availW - segW - gap);

        UIWidgets.SearchBox("##colors_search", "搜索中文名称或英文键名…", ref this.searchText, searchW);

        ImGui.SetCursorScreenPos
        (
            start with
            {
                X = start.X + searchW + gap
            }
        );

        if (UIWidgets.SegmentedControl("##colors_alpha_mode", this.alphaModeIndex, AlphaModeLabels, out var nextMode, segW))
            this.alphaModeIndex = nextMode;

        ImGui.SetCursorScreenPos(start);
        ImGui.Dummy(new Vector2(availW, UITheme.ControlHeight));
    }

    private void DrawInterfaceColors
    (
        StyleEditorState    state,
        StyleModelV1        model,
        StyleModelV1        defaultModel,
        ImGuiColorEditFlags flags,
        string              query,
        bool                isReadOnly
    )
    {
        var any = false;

        foreach (var group in ResolvedImGuiGroups)
        {
            var matches = string.IsNullOrEmpty(query) ?
                              group.Items :
                              [.. group.Items.Where(item => Matches(item.Label, item.Key, query))];

            if (matches.Length == 0)
                continue;

            if (any)
            {
                ImGuiHelpers.ScaledDummy(10f);
                UIWidgets.Divider();
                ImGuiHelpers.ScaledDummy(10f);
            }

            any = true;
            UIWidgets.SectionHeader(group.Title);

            using var disabled = ImRaii.Disabled(isReadOnly);

            foreach (var item in matches)
            {
                var current = model.Colors.TryGetValue(item.Key, out var value) ?
                                  value :
                                  Vector4.One;
                var defaultColor = defaultModel.Colors.TryGetValue(item.Key, out var fallback) ?
                                       fallback :
                                       Vector4.One;

                DrawColorRow
                (
                    state,
                    item.Key,
                    item.Label,
                    current,
                    defaultColor,
                    flags,
                    isReadOnly,
                    nextColor => model.Colors[item.Key] = nextColor
                );
            }
        }

        if (any)
        {
            ImGuiHelpers.ScaledDummy(6f);
            return;
        }

        if (UIWidgets.EmptyState(FontAwesomeIcon.Search, "未找到匹配的配色项", "请尝试更换关键词。", "清空搜索"))
            this.searchText = string.Empty;
    }

    private void DrawBuiltInColors
    (
        StyleEditorState    state,
        StyleModelV1        model,
        StyleModelV1        defaultModel,
        ImGuiColorEditFlags flags,
        string              query,
        bool                isReadOnly
    )
    {
        var builtIn        = model.BuiltInColors;
        var defaultBuiltIn = defaultModel.BuiltInColors;
        if (builtIn == null || defaultBuiltIn == null)
            return;

        var any = false;

        foreach (var group in BuiltInColorGroups)
        {
            var matches = string.IsNullOrEmpty(query) ?
                              group.Items :
                              [.. group.Items.Where(item => Matches(item.Label, item.Key, query))];

            if (matches.Length == 0)
                continue;

            if (any)
            {
                ImGuiHelpers.ScaledDummy(10f);
                UIWidgets.Divider();
                ImGuiHelpers.ScaledDummy(10f);
            }

            any = true;
            UIWidgets.SectionHeader(group.Title);

            using var disabled = ImRaii.Disabled(isReadOnly);

            foreach (var item in matches)
            {
                var defaultColor = item.Getter(defaultBuiltIn) ?? Vector4.One;
                var current      = item.Getter(builtIn)        ?? defaultColor;

                DrawColorRow
                (
                    state,
                    item.Key,
                    item.Label,
                    current,
                    defaultColor,
                    flags,
                    isReadOnly,
                    nextColor => item.Setter(builtIn, nextColor)
                );
            }
        }

        if (any)
        {
            ImGuiHelpers.ScaledDummy(6f);
            return;
        }

        if (UIWidgets.EmptyState(FontAwesomeIcon.Search, "未找到匹配的内置配色", "请尝试更换关键词。", "清空搜索"))
            this.searchText = string.Empty;
    }

    private static bool Matches(string label, string key, string query) =>
        label.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        key.Contains(query, StringComparison.OrdinalIgnoreCase);

    private static void DrawColorRow
    (
        StyleEditorState    state,
        string              key,
        string              label,
        Vector4             current,
        Vector4             defaultColor,
        ImGuiColorEditFlags flags,
        bool                isReadOnly,
        Action<Vector4>     applyValue
    )
    {
        var scale         = UITheme.Scale;
        var gap           = 6f * scale;
        var resetSize     = UIWidgets.IconButtonSize;
        var pickerWidth   = 230f * scale;
        var totalControlW = pickerWidth + gap + resetSize;
        var isModified    = Vector4.DistanceSquared(current, defaultColor) > 0.00001f;

        UIWidgets.SettingControlRow
        (
            $"##col_{key}",
            label,
            key,
            totalControlW,
            width =>
            {
                var editW  = MathF.Max(100f * scale, width - gap - resetSize);
                var rowPos = ImGui.GetCursorScreenPos();
                var value  = current;

                if (UIWidgets.ColorEdit4("##edit", ref value, flags, editW))
                {
                    applyValue(value);
                    state.MarkStyleEdited();
                }

                if (ImGui.IsItemDeactivatedAfterEdit())
                    state.MarkStyleEdited(true);

                ImGui.SetCursorScreenPos(rowPos + new Vector2(editW + gap, 0f));

                if (DrawResetButton($"##reset_{key}", isModified, !isReadOnly))
                {
                    applyValue(defaultColor);
                    state.MarkStyleEdited(true);
                }
            }
        );
    }

    private static ImGuiColorGroup[] BuildImGuiColorGroups()
    {
        var covered = new HashSet<ImGuiCol>();
        var groups  = new List<ImGuiColorGroup>(ImGuiColorGroups.Length + 1);

        foreach (var group in ImGuiColorGroups)
        {
            groups.Add(group);
            foreach (var item in group.Items)
                covered.Add(item.Color);
        }

        var extra = new List<ImGuiColorEntry>();

        foreach (var col in Enum.GetValues<ImGuiCol>())
        {
            if (col == ImGuiCol.Count || covered.Contains(col))
                continue;

            var name = col.ToString();
            extra.Add(new ImGuiColorEntry(col, name, name));
        }

        if (extra.Count > 0)
            groups.Add(new ImGuiColorGroup("其他", [.. extra]));

        return [.. groups];
    }

    private enum SubTab
    {
        Interface,
        BuiltIn
    }

    private readonly record struct ImGuiColorEntry
    (
        ImGuiCol Color,
        string   Key,
        string   Label
    );

    private readonly record struct ImGuiColorGroup
    (
        string            Title,
        ImGuiColorEntry[] Items
    );

    private readonly record struct BuiltInColorEntry
    (
        string                         Key,
        string                         Label,
        Func<DalamudColors, Vector4?>  Getter,
        Action<DalamudColors, Vector4> Setter
    );

    private readonly record struct BuiltInColorGroup
    (
        string              Title,
        BuiltInColorEntry[] Items
    );

    #region 常量

    private static readonly string[] TabLabels       = ["界面配色", "内置配色"];
    private static readonly string[] AlphaModeLabels = ["不透明", "透明", "双半"];

    private static readonly ImGuiColorGroup[] ImGuiColorGroups =
    [
        new
        (
            "文本",
            [
                new(ImGuiCol.Text, nameof(ImGuiCol.Text), "主要文本"),
                new(ImGuiCol.TextDisabled, nameof(ImGuiCol.TextDisabled), "禁用文本"),
                new(ImGuiCol.TextSelectedBg, nameof(ImGuiCol.TextSelectedBg), "文本选中背景")
            ]
        ),
        new
        (
            "背景",
            [
                new(ImGuiCol.WindowBg, nameof(ImGuiCol.WindowBg), "窗口背景"),
                new(ImGuiCol.ChildBg, nameof(ImGuiCol.ChildBg), "子窗口背景"),
                new(ImGuiCol.PopupBg, nameof(ImGuiCol.PopupBg), "弹窗与菜单背景")
            ]
        ),
        new
        (
            "边框与分隔",
            [
                new(ImGuiCol.Border, nameof(ImGuiCol.Border), "边框"),
                new(ImGuiCol.BorderShadow, nameof(ImGuiCol.BorderShadow), "边框阴影"),
                new(ImGuiCol.Separator, nameof(ImGuiCol.Separator), "分隔线"),
                new(ImGuiCol.SeparatorHovered, nameof(ImGuiCol.SeparatorHovered), "分隔线（悬停）"),
                new(ImGuiCol.SeparatorActive, nameof(ImGuiCol.SeparatorActive), "分隔线（拖动）")
            ]
        ),
        new
        (
            "输入与交互",
            [
                new(ImGuiCol.FrameBg, nameof(ImGuiCol.FrameBg), "控件背景"),
                new(ImGuiCol.FrameBgHovered, nameof(ImGuiCol.FrameBgHovered), "控件背景（悬停）"),
                new(ImGuiCol.FrameBgActive, nameof(ImGuiCol.FrameBgActive), "控件背景（激活）"),
                new(ImGuiCol.CheckMark, nameof(ImGuiCol.CheckMark), "勾选标记"),
                new(ImGuiCol.SliderGrab, nameof(ImGuiCol.SliderGrab), "滑块抓手"),
                new(ImGuiCol.SliderGrabActive, nameof(ImGuiCol.SliderGrabActive), "滑块抓手（拖动）"),
                new(ImGuiCol.Button, nameof(ImGuiCol.Button), "按钮"),
                new(ImGuiCol.ButtonHovered, nameof(ImGuiCol.ButtonHovered), "按钮（悬停）"),
                new(ImGuiCol.ButtonActive, nameof(ImGuiCol.ButtonActive), "按钮（按下）"),
                new(ImGuiCol.Header, nameof(ImGuiCol.Header), "列表项与折叠头"),
                new(ImGuiCol.HeaderHovered, nameof(ImGuiCol.HeaderHovered), "列表项与折叠头（悬停）"),
                new(ImGuiCol.HeaderActive, nameof(ImGuiCol.HeaderActive), "列表项与折叠头（激活）")
            ]
        ),
        new
        (
            "标题与菜单",
            [
                new(ImGuiCol.TitleBg, nameof(ImGuiCol.TitleBg), "标题栏（未聚焦）"),
                new(ImGuiCol.TitleBgActive, nameof(ImGuiCol.TitleBgActive), "标题栏（聚焦）"),
                new(ImGuiCol.TitleBgCollapsed, nameof(ImGuiCol.TitleBgCollapsed), "标题栏（折叠）"),
                new(ImGuiCol.MenuBarBg, nameof(ImGuiCol.MenuBarBg), "菜单栏背景")
            ]
        ),
        new
        (
            "滚动条与缩放",
            [
                new(ImGuiCol.ScrollbarBg, nameof(ImGuiCol.ScrollbarBg), "滚动条轨道"),
                new(ImGuiCol.ScrollbarGrab, nameof(ImGuiCol.ScrollbarGrab), "滚动条滑块"),
                new(ImGuiCol.ScrollbarGrabHovered, nameof(ImGuiCol.ScrollbarGrabHovered), "滚动条滑块（悬停）"),
                new(ImGuiCol.ScrollbarGrabActive, nameof(ImGuiCol.ScrollbarGrabActive), "滚动条滑块（拖动）"),
                new(ImGuiCol.ResizeGrip, nameof(ImGuiCol.ResizeGrip), "窗口缩放角标"),
                new(ImGuiCol.ResizeGripHovered, nameof(ImGuiCol.ResizeGripHovered), "窗口缩放角标（悬停）"),
                new(ImGuiCol.ResizeGripActive, nameof(ImGuiCol.ResizeGripActive), "窗口缩放角标（拖动）")
            ]
        ),
        new
        (
            "标签页与停靠",
            [
                new(ImGuiCol.Tab, nameof(ImGuiCol.Tab), "标签页"),
                new(ImGuiCol.TabHovered, nameof(ImGuiCol.TabHovered), "标签页（悬停）"),
                new(ImGuiCol.TabActive, nameof(ImGuiCol.TabActive), "标签页（当前）"),
                new(ImGuiCol.TabUnfocused, nameof(ImGuiCol.TabUnfocused), "标签页（未聚焦）"),
                new(ImGuiCol.TabUnfocusedActive, nameof(ImGuiCol.TabUnfocusedActive), "标签页（未聚焦但当前）"),
                new(ImGuiCol.DockingPreview, nameof(ImGuiCol.DockingPreview), "停靠预览"),
                new(ImGuiCol.DockingEmptyBg, nameof(ImGuiCol.DockingEmptyBg), "停靠空白背景")
            ]
        ),
        new
        (
            "表格与图表",
            [
                new(ImGuiCol.TableHeaderBg, nameof(ImGuiCol.TableHeaderBg), "表头背景"),
                new(ImGuiCol.TableBorderStrong, nameof(ImGuiCol.TableBorderStrong), "表格强边框"),
                new(ImGuiCol.TableBorderLight, nameof(ImGuiCol.TableBorderLight), "表格弱边框"),
                new(ImGuiCol.TableRowBg, nameof(ImGuiCol.TableRowBg), "表格奇数行背景"),
                new(ImGuiCol.TableRowBgAlt, nameof(ImGuiCol.TableRowBgAlt), "表格偶数行背景"),
                new(ImGuiCol.PlotLines, nameof(ImGuiCol.PlotLines), "折线图"),
                new(ImGuiCol.PlotLinesHovered, nameof(ImGuiCol.PlotLinesHovered), "折线图（悬停）"),
                new(ImGuiCol.PlotHistogram, nameof(ImGuiCol.PlotHistogram), "柱状图"),
                new(ImGuiCol.PlotHistogramHovered, nameof(ImGuiCol.PlotHistogramHovered), "柱状图（悬停）")
            ]
        ),
        new
        (
            "导航与浮层",
            [
                new(ImGuiCol.DragDropTarget, nameof(ImGuiCol.DragDropTarget), "拖放目标高亮"),
                new(ImGuiCol.NavHighlight, nameof(ImGuiCol.NavHighlight), "键盘/手柄导航高亮"),
                new(ImGuiCol.NavWindowingHighlight, nameof(ImGuiCol.NavWindowingHighlight), "窗口切换高亮"),
                new(ImGuiCol.NavWindowingDimBg, nameof(ImGuiCol.NavWindowingDimBg), "窗口切换遮罩"),
                new(ImGuiCol.ModalWindowDimBg, nameof(ImGuiCol.ModalWindowDimBg), "模态弹窗遮罩")
            ]
        )
    ];

    private static readonly ImGuiColorGroup[] ResolvedImGuiGroups = BuildImGuiColorGroups();

    private static readonly BuiltInColorGroup[] BuiltInColorGroups =
    [
        new
        (
            "基础色",
            [
                new(nameof(DalamudColors.DalamudRed), "红色", static c => c.DalamudRed, static (c,        v) => c.DalamudRed = v),
                new(nameof(DalamudColors.DalamudGrey), "浅灰", static c => c.DalamudGrey, static (c,      v) => c.DalamudGrey = v),
                new(nameof(DalamudColors.DalamudGrey2), "中灰", static c => c.DalamudGrey2, static (c,    v) => c.DalamudGrey2 = v),
                new(nameof(DalamudColors.DalamudGrey3), "深灰", static c => c.DalamudGrey3, static (c,    v) => c.DalamudGrey3 = v),
                new(nameof(DalamudColors.DalamudWhite), "纯白", static c => c.DalamudWhite, static (c,    v) => c.DalamudWhite = v),
                new(nameof(DalamudColors.DalamudWhite2), "柔白", static c => c.DalamudWhite2, static (c,  v) => c.DalamudWhite2 = v),
                new(nameof(DalamudColors.DalamudOrange), "橙色", static c => c.DalamudOrange, static (c,  v) => c.DalamudOrange = v),
                new(nameof(DalamudColors.DalamudYellow), "黄色", static c => c.DalamudYellow, static (c,  v) => c.DalamudYellow = v),
                new(nameof(DalamudColors.DalamudViolet), "紫罗兰", static c => c.DalamudViolet, static (c, v) => c.DalamudViolet = v)
            ]
        ),
        new
        (
            "职能色",
            [
                new(nameof(DalamudColors.TankBlue), "防护职业蓝", static c => c.TankBlue, static (c,       v) => c.TankBlue = v),
                new(nameof(DalamudColors.HealerGreen), "治疗职业绿", static c => c.HealerGreen, static (c, v) => c.HealerGreen = v),
                new(nameof(DalamudColors.DPSRed), "进攻职业红", static c => c.DPSRed, static (c,           v) => c.DPSRed = v)
            ]
        ),
        new
        (
            "评分色",
            [
                new(nameof(DalamudColors.ParsedGrey), "灰色", static c => c.ParsedGrey, static (c,     v) => c.ParsedGrey = v),
                new(nameof(DalamudColors.ParsedGreen), "绿色", static c => c.ParsedGreen, static (c,   v) => c.ParsedGreen = v),
                new(nameof(DalamudColors.ParsedBlue), "蓝色", static c => c.ParsedBlue, static (c,     v) => c.ParsedBlue = v),
                new(nameof(DalamudColors.ParsedPurple), "紫色", static c => c.ParsedPurple, static (c, v) => c.ParsedPurple = v),
                new(nameof(DalamudColors.ParsedOrange), "橙色", static c => c.ParsedOrange, static (c, v) => c.ParsedOrange = v),
                new(nameof(DalamudColors.ParsedPink), "粉色", static c => c.ParsedPink, static (c,     v) => c.ParsedPink = v),
                new(nameof(DalamudColors.ParsedGold), "金色", static c => c.ParsedGold, static (c,     v) => c.ParsedGold = v)
            ]
        ),
        new
        (
            "语义状态色",
            [
                new(nameof(DalamudColors.InfoForeground), "信息前景", static c => c.InfoForeground, static (c,           v) => c.InfoForeground = v),
                new(nameof(DalamudColors.InfoBackground), "信息背景", static c => c.InfoBackground, static (c,           v) => c.InfoBackground = v),
                new(nameof(DalamudColors.SuccessForeground), "成功前景", static c => c.SuccessForeground, static (c,     v) => c.SuccessForeground = v),
                new(nameof(DalamudColors.SuccessBackground), "成功背景", static c => c.SuccessBackground, static (c,     v) => c.SuccessBackground = v),
                new(nameof(DalamudColors.WarningForeground), "警告前景", static c => c.WarningForeground, static (c,     v) => c.WarningForeground = v),
                new(nameof(DalamudColors.WarningBackground), "警告背景", static c => c.WarningBackground, static (c,     v) => c.WarningBackground = v),
                new(nameof(DalamudColors.ErrorForeground), "错误前景", static c => c.ErrorForeground, static (c,         v) => c.ErrorForeground = v),
                new(nameof(DalamudColors.ErrorBackground), "错误背景", static c => c.ErrorBackground, static (c,         v) => c.ErrorBackground = v),
                new(nameof(DalamudColors.AttentionForeground), "提示前景", static c => c.AttentionForeground, static (c, v) => c.AttentionForeground = v),
                new(nameof(DalamudColors.AttentionBackground), "提示背景", static c => c.AttentionBackground, static (c, v) => c.AttentionBackground = v)
            ]
        )
    ];

    #endregion
}
