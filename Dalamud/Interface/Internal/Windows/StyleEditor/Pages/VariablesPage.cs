using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Style;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.StyleEditor.Pages;

/// <summary>
/// 布局变量编辑页面，涵盖透明度、间距、边框、圆角与对齐设置。
/// </summary>
internal sealed class VariablesPage : StyleEditorPageBase
{
    private string searchText = string.Empty;

    /// <inheritdoc/>
    public override StyleEditorPageKind Kind => StyleEditorPageKind.Variables;

    /// <inheritdoc/>
    public override string Title => "布局变量";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.SlidersH;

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

        DrawBuiltInNotice(state, "##vars_builtin_notice");

        var availW = MathF.Max(1f, ImGui.GetContentRegionAvail().X);
        UIWidgets.SearchBox("##vars_search", "搜索变量名或说明…", ref this.searchText, availW);
        ImGuiHelpers.ScaledDummy(8f);

        var defaultModel = (StyleModelV1)StyleModelV1.DalamudStandard;
        var isReadOnly   = state.IsActiveBuiltIn;
        var query        = this.searchText.Trim();
        var anySection   = false;

        foreach (var section in Sections)
        {
            var matches = string.IsNullOrEmpty(query) ?
                              section.Items :
                              [.. section.Items.Where(item => Matches(item, query))];

            if (matches.Length == 0)
                continue;

            if (anySection)
            {
                ImGuiHelpers.ScaledDummy(10f);
                UIWidgets.Divider();
                ImGuiHelpers.ScaledDummy(10f);
            }

            anySection = true;
            UIWidgets.SectionHeader(section.Title);

            using var disabled = ImRaii.Disabled(isReadOnly);

            foreach (var item in matches)
                DrawVariableRow(state, model, defaultModel, item, isReadOnly);
        }

        if (anySection)
        {
            ImGuiHelpers.ScaledDummy(6f);
            return;
        }

        if (UIWidgets.EmptyState(FontAwesomeIcon.Search, "未找到匹配的变量", "请尝试更换关键词。", "清空搜索"))
            this.searchText = string.Empty;
    }

    private static bool Matches(VariableEntry entry, string query) =>
        entry.Label.Contains(query, StringComparison.OrdinalIgnoreCase) ||
        entry.Key.Contains(query, StringComparison.OrdinalIgnoreCase)   ||
        (entry.Description != null && entry.Description.Contains(query, StringComparison.OrdinalIgnoreCase));

    private static void DrawVariableRow
    (
        StyleEditorState state,
        StyleModelV1     model,
        StyleModelV1     defaultModel,
        VariableEntry    entry,
        bool             isReadOnly
    )
    {
        var scale     = UITheme.Scale;
        var gap       = 6f * scale;
        var resetSize = UIWidgets.IconButtonSize;
        var controlWidth = entry.Kind == VariableKind.MenuButtonDir ?
                               180f * scale :
                               210f * scale;
        var totalControlW = controlWidth + gap + resetSize;
        var description = string.IsNullOrEmpty(entry.Description) ?
                              entry.Key :
                              $"{entry.Key} · {entry.Description}";

        UIWidgets.SettingControlRow
        (
            $"##var_{entry.Key}",
            entry.Label,
            description,
            totalControlW,
            width =>
            {
                var sliderW = MathF.Max(80f * scale, width - gap - resetSize);
                var rowPos  = ImGui.GetCursorScreenPos();

                switch (entry.Kind)
                {
                    case VariableKind.Float:
                        DrawFloatControl(state, model, entry, sliderW);
                        break;
                    case VariableKind.Vector2:
                        DrawVector2Control(state, model, entry, sliderW);
                        break;
                    case VariableKind.MenuButtonDir:
                        DrawMenuButtonDirControl(state, model, sliderW);
                        break;
                }

                ImGui.SetCursorScreenPos(rowPos + new Vector2(sliderW + gap, 0f));

                if (DrawResetButton($"##reset_{entry.Key}", entry.IsModified(model, defaultModel), !isReadOnly))
                {
                    entry.Reset(model, defaultModel);
                    state.MarkStyleEdited(true);
                }
            }
        );
    }

    private static void DrawFloatControl
    (
        StyleEditorState state,
        StyleModelV1     model,
        VariableEntry    entry,
        float            width
    )
    {
        var value = entry.GetFloat!(model);

        if (UIWidgets.SliderFloat("##slider", ref value, entry.Min, entry.Max, entry.Format, width))
        {
            entry.SetFloat!(model, value);
            state.MarkStyleEdited();
        }

        if (ImGui.IsItemDeactivatedAfterEdit())
            state.MarkStyleEdited(true);
    }

    private static void DrawVector2Control
    (
        StyleEditorState state,
        StyleModelV1     model,
        VariableEntry    entry,
        float            width
    )
    {
        var value = entry.GetVec2!(model);

        if (UIWidgets.SliderFloat2("##slider2", ref value, entry.Min, entry.Max, entry.Format, width))
        {
            entry.SetVec2!(model, value);
            state.MarkStyleEdited();
        }

        if (ImGui.IsItemDeactivatedAfterEdit())
            state.MarkStyleEdited(true);
    }

    private static void DrawMenuButtonDirControl
    (
        StyleEditorState state,
        StyleModelV1     model,
        float            width
    )
    {
        var index = (int)model.WindowMenuButtonPosition + 1;
        index = Math.Clamp(index, 0, 2);

        if (!UIWidgets.SegmentedControl("##dir_seg", index, MenuButtonDirLabels, out var nextIndex, width))
            return;

        model.WindowMenuButtonPosition = (ImGuiDir)(nextIndex - 1);
        state.MarkStyleEdited(true);
    }

    private enum VariableKind
    {
        Float,
        Vector2,
        MenuButtonDir
    }

    private sealed class VariableEntry
    {
        public required string Key { get; init; }

        public required string Label { get; init; }

        public string? Description { get; init; }

        public required VariableKind Kind { get; init; }

        public float Min { get; init; }

        public float Max { get; init; }

        public string Format { get; init; } = "%.0f";

        public Func<StyleModelV1, float>? GetFloat { get; init; }

        public Action<StyleModelV1, float>? SetFloat { get; init; }

        public Func<StyleModelV1, Vector2>? GetVec2 { get; init; }

        public Action<StyleModelV1, Vector2>? SetVec2 { get; init; }

        public bool IsModified(StyleModelV1 model, StyleModelV1 defaultModel) => this.Kind switch
        {
            VariableKind.Float         => MathF.Abs(this.GetFloat!(model) - this.GetFloat!(defaultModel))            > 0.001f,
            VariableKind.Vector2       => Vector2.DistanceSquared(this.GetVec2!(model), this.GetVec2!(defaultModel)) > 0.0001f,
            VariableKind.MenuButtonDir => model.WindowMenuButtonPosition                                             != defaultModel.WindowMenuButtonPosition,
            _                          => false
        };

        public void Reset(StyleModelV1 model, StyleModelV1 defaultModel)
        {
            switch (this.Kind)
            {
                case VariableKind.Float:
                    this.SetFloat!(model, this.GetFloat!(defaultModel));
                    break;
                case VariableKind.Vector2:
                    this.SetVec2!(model, this.GetVec2!(defaultModel));
                    break;
                case VariableKind.MenuButtonDir:
                    model.WindowMenuButtonPosition = defaultModel.WindowMenuButtonPosition;
                    break;
            }
        }
    }

    private sealed class VariableSection
    (
        string          title,
        VariableEntry[] items
    )
    {
        public string Title { get; } = title;

        public VariableEntry[] Items { get; } = items;
    }

    #region 常量

    private static readonly string[] MenuButtonDirLabels = ["无", "左", "右"];

    private static readonly VariableSection[] Sections =
    [
        new
        (
            "全局外观",
            [
                new VariableEntry
                {
                    Key         = nameof(StyleModelV1.Alpha),
                    Label       = "全局不透明度",
                    Description = "控制窗口与控件整体透明度。",
                    Kind        = VariableKind.Float,
                    Min         = 0.20f,
                    Max         = 1.00f,
                    Format      = "%.2f",
                    GetFloat    = static m => m.Alpha,
                    SetFloat    = static (m, v) => m.Alpha = v
                }
            ]
        ),
        new
        (
            "内边距与间距",
            [
                new VariableEntry
                {
                    Key     = nameof(StyleModelV1.WindowPadding),
                    Label   = "窗口内边距",
                    Kind    = VariableKind.Vector2,
                    Min     = 0f,
                    Max     = 20f,
                    GetVec2 = static m => m.WindowPadding,
                    SetVec2 = static (m, v) => m.WindowPadding = v
                },
                new VariableEntry
                {
                    Key     = nameof(StyleModelV1.FramePadding),
                    Label   = "控件内边距",
                    Kind    = VariableKind.Vector2,
                    Min     = 0f,
                    Max     = 20f,
                    GetVec2 = static m => m.FramePadding,
                    SetVec2 = static (m, v) => m.FramePadding = v
                },
                new VariableEntry
                {
                    Key     = nameof(StyleModelV1.CellPadding),
                    Label   = "单元格内边距",
                    Kind    = VariableKind.Vector2,
                    Min     = 0f,
                    Max     = 20f,
                    GetVec2 = static m => m.CellPadding,
                    SetVec2 = static (m, v) => m.CellPadding = v
                },
                new VariableEntry
                {
                    Key     = nameof(StyleModelV1.ItemSpacing),
                    Label   = "元素间距",
                    Kind    = VariableKind.Vector2,
                    Min     = 0f,
                    Max     = 20f,
                    GetVec2 = static m => m.ItemSpacing,
                    SetVec2 = static (m, v) => m.ItemSpacing = v
                },
                new VariableEntry
                {
                    Key     = nameof(StyleModelV1.ItemInnerSpacing),
                    Label   = "元素内部间距",
                    Kind    = VariableKind.Vector2,
                    Min     = 0f,
                    Max     = 20f,
                    GetVec2 = static m => m.ItemInnerSpacing,
                    SetVec2 = static (m, v) => m.ItemInnerSpacing = v
                },
                new VariableEntry
                {
                    Key     = nameof(StyleModelV1.TouchExtraPadding),
                    Label   = "额外触控边距",
                    Kind    = VariableKind.Vector2,
                    Min     = 0f,
                    Max     = 10f,
                    GetVec2 = static m => m.TouchExtraPadding,
                    SetVec2 = static (m, v) => m.TouchExtraPadding = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.IndentSpacing),
                    Label    = "缩进间距",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 30f,
                    GetFloat = static m => m.IndentSpacing,
                    SetFloat = static (m, v) => m.IndentSpacing = v
                }
            ]
        ),
        new
        (
            "边框宽度",
            [
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.WindowBorderSize),
                    Label    = "窗口边框",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 1f,
                    GetFloat = static m => m.WindowBorderSize,
                    SetFloat = static (m, v) => m.WindowBorderSize = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.ChildBorderSize),
                    Label    = "子窗口边框",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 1f,
                    GetFloat = static m => m.ChildBorderSize,
                    SetFloat = static (m, v) => m.ChildBorderSize = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.PopupBorderSize),
                    Label    = "弹窗边框",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 1f,
                    GetFloat = static m => m.PopupBorderSize,
                    SetFloat = static (m, v) => m.PopupBorderSize = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.FrameBorderSize),
                    Label    = "控件边框",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 1f,
                    GetFloat = static m => m.FrameBorderSize,
                    SetFloat = static (m, v) => m.FrameBorderSize = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.TabBorderSize),
                    Label    = "标签页边框",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 1f,
                    GetFloat = static m => m.TabBorderSize,
                    SetFloat = static (m, v) => m.TabBorderSize = v
                }
            ]
        ),
        new
        (
            "圆角半径",
            [
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.WindowRounding),
                    Label    = "窗口圆角",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.WindowRounding,
                    SetFloat = static (m, v) => m.WindowRounding = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.ChildRounding),
                    Label    = "子窗口圆角",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.ChildRounding,
                    SetFloat = static (m, v) => m.ChildRounding = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.FrameRounding),
                    Label    = "控件圆角",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.FrameRounding,
                    SetFloat = static (m, v) => m.FrameRounding = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.PopupRounding),
                    Label    = "弹窗圆角",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.PopupRounding,
                    SetFloat = static (m, v) => m.PopupRounding = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.ScrollbarRounding),
                    Label    = "滚动条圆角",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.ScrollbarRounding,
                    SetFloat = static (m, v) => m.ScrollbarRounding = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.GrabRounding),
                    Label    = "滑块抓手圆角",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.GrabRounding,
                    SetFloat = static (m, v) => m.GrabRounding = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.TabRounding),
                    Label    = "标签页圆角",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.TabRounding,
                    SetFloat = static (m, v) => m.TabRounding = v
                }
            ]
        ),
        new
        (
            "控件尺寸与对齐",
            [
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.ScrollbarSize),
                    Label    = "滚动条宽度",
                    Kind     = VariableKind.Float,
                    Min      = 1f,
                    Max      = 20f,
                    GetFloat = static m => m.ScrollbarSize,
                    SetFloat = static (m, v) => m.ScrollbarSize = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.GrabMinSize),
                    Label    = "滑块抓手最小尺寸",
                    Kind     = VariableKind.Float,
                    Min      = 1f,
                    Max      = 20f,
                    GetFloat = static m => m.GrabMinSize,
                    SetFloat = static (m, v) => m.GrabMinSize = v
                },
                new VariableEntry
                {
                    Key      = nameof(StyleModelV1.LogSliderDeadzone),
                    Label    = "对数滑块死区",
                    Kind     = VariableKind.Float,
                    Min      = 0f,
                    Max      = 12f,
                    GetFloat = static m => m.LogSliderDeadzone,
                    SetFloat = static (m, v) => m.LogSliderDeadzone = v
                },
                new VariableEntry
                {
                    Key     = nameof(StyleModelV1.WindowTitleAlign),
                    Label   = "窗口标题对齐",
                    Kind    = VariableKind.Vector2,
                    Min     = 0f,
                    Max     = 1f,
                    Format  = "%.2f",
                    GetVec2 = static m => m.WindowTitleAlign,
                    SetVec2 = static (m, v) => m.WindowTitleAlign = v
                },
                new VariableEntry
                {
                    Key         = nameof(StyleModelV1.WindowMenuButtonPosition),
                    Label       = "窗口菜单按钮位置",
                    Description = "控制标题栏折叠/菜单按钮显示在左侧、右侧或隐藏。",
                    Kind        = VariableKind.MenuButtonDir
                },
                new VariableEntry
                {
                    Key         = nameof(StyleModelV1.ButtonTextAlign),
                    Label       = "按钮文本对齐",
                    Description = "按钮大于其文本内容时生效。",
                    Kind        = VariableKind.Vector2,
                    Min         = 0f,
                    Max         = 1f,
                    Format      = "%.2f",
                    GetVec2     = static m => m.ButtonTextAlign,
                    SetVec2     = static (m, v) => m.ButtonTextAlign = v
                },
                new VariableEntry
                {
                    Key         = nameof(StyleModelV1.SelectableTextAlign),
                    Label       = "选择项文本对齐",
                    Description = "选择项大于其文本内容时生效。",
                    Kind        = VariableKind.Vector2,
                    Min         = 0f,
                    Max         = 1f,
                    Format      = "%.2f",
                    GetVec2     = static m => m.SelectableTextAlign,
                    SetVec2     = static (m, v) => m.SelectableTextAlign = v
                },
                new VariableEntry
                {
                    Key         = nameof(StyleModelV1.DisplaySafeAreaPadding),
                    Label       = "屏幕安全区域边距",
                    Description = "如果看不到屏幕边缘（如缩放未配置的显示设备），可调整此项。",
                    Kind        = VariableKind.Vector2,
                    Min         = 0f,
                    Max         = 30f,
                    GetVec2     = static m => m.DisplaySafeAreaPadding,
                    SetVec2     = static (m, v) => m.DisplaySafeAreaPadding = v
                }
            ]
        )
    ];

    #endregion
}
