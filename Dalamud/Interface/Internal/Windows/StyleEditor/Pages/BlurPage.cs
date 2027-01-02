using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Style;
using Dalamud.Interface.Utility;
using Dalamud.Interface.Utility.Raii;

namespace Dalamud.Interface.Internal.Windows.StyleEditor.Pages;

/// <summary>
/// 背景毛玻璃效果编辑页面。
/// </summary>
internal sealed class BlurPage : StyleEditorPageBase
{
    /// <inheritdoc/>
    public override StyleEditorPageKind Kind => StyleEditorPageKind.Blur;

    /// <inheritdoc/>
    public override string Title => "毛玻璃";

    /// <inheritdoc/>
    public override FontAwesomeIcon Icon => FontAwesomeIcon.Tint;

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

        if (state.Configuration.PluginUiBackgroundBlurStrength <= 0f)
        {
            if (UIWidgets.Notice
                (
                    "##blur_global_disabled",
                    NoticeTone.Warning,
                    "全局窗口毛玻璃效果强度系数当前为0，以下设置暂时不会生效。",
                    new NoticeAction("前往外观设置")
                ) ==
                0)
            {
                Service<DalamudInterface>.Get().OpenSettingsTo(SettingsOpenKind.LookAndFeel);
            }

            ImGuiHelpers.ScaledDummy(8f);
        }

        DrawBuiltInNotice(state, "##blur_builtin_notice");

        var       defaultModel = (StyleModelV1)StyleModelV1.DalamudStandard;
        var       isReadOnly   = state.IsActiveBuiltIn;
        using var disabled     = ImRaii.Disabled(isReadOnly);

        UIWidgets.SectionHeader("强度");
        DrawStrengthRow(state, model, defaultModel, isReadOnly);

        ImGuiHelpers.ScaledDummy(10f);
        UIWidgets.Divider();
        ImGuiHelpers.ScaledDummy(10f);

        UIWidgets.SectionHeader("色调与明度");

        DrawColorOptionRow
        (
            state,
            "blur_tint",
            "未聚焦窗口色调",
            "为未聚焦状态下的窗口叠加背景毛玻璃色调。",
            model.WindowBlurTint,
            defaultModel.WindowBlurTint,
            isReadOnly,
            color => model.WindowBlurTint = color
        );

        DrawColorOptionRow
        (
            state,
            "blur_tint_active",
            "聚焦窗口色调",
            "为聚焦状态下的窗口叠加背景毛玻璃色调。",
            model.WindowBlurTintActive,
            defaultModel.WindowBlurTintActive,
            isReadOnly,
            color => model.WindowBlurTintActive = color
        );

        DrawColorOptionRow
        (
            state,
            "blur_luminosity",
            "背景明度混合",
            "目标颜色（RGB）与混合强度（Alpha）。替换背景明度以降低对比度，同时保留色相与饱和度。",
            model.WindowBlurLuminosity,
            defaultModel.WindowBlurLuminosity,
            isReadOnly,
            color => model.WindowBlurLuminosity = color
        );

        ImGuiHelpers.ScaledDummy(6f);
    }

    private static void DrawStrengthRow
    (
        StyleEditorState state,
        StyleModelV1     model,
        StyleModelV1     defaultModel,
        bool             isReadOnly
    )
    {
        var scale         = UITheme.Scale;
        var gap           = 6f * scale;
        var resetSize     = UIWidgets.IconButtonSize;
        var totalControlW = (210f * scale) + gap + resetSize;
        var isModified    = MathF.Abs(model.WindowBlurStrength - defaultModel.WindowBlurStrength) > 0.001f;

        UIWidgets.SettingControlRow
        (
            "##blur_strength",
            "背景毛玻璃强度",
            "设为0%可关闭本样式的毛玻璃效果。并非所有插件都支持该效果。",
            totalControlW,
            width =>
            {
                var sliderW = MathF.Max(80f * scale, width - gap - resetSize);
                var rowPos  = ImGui.GetCursorScreenPos();
                var percent = model.WindowBlurStrength * 100f;

                if (UIWidgets.SliderFloat("##strength_slider", ref percent, 0f, 100f, "%.1f%%", sliderW))
                {
                    model.WindowBlurStrength = percent / 100f;
                    state.MarkStyleEdited();
                }

                if (ImGui.IsItemDeactivatedAfterEdit())
                    state.MarkStyleEdited(true);

                ImGui.SetCursorScreenPos(rowPos + new Vector2(sliderW + gap, 0f));

                if (DrawResetButton("##reset_blur_strength", isModified, !isReadOnly))
                {
                    model.WindowBlurStrength = defaultModel.WindowBlurStrength;
                    state.MarkStyleEdited(true);
                }
            }
        );
    }

    private static void DrawColorOptionRow
    (
        StyleEditorState state,
        string           id,
        string           title,
        string           description,
        Vector4          current,
        Vector4          defaultColor,
        bool             isReadOnly,
        Action<Vector4>  applyValue
    )
    {
        var scale         = UITheme.Scale;
        var gap           = 6f * scale;
        var resetSize     = UIWidgets.IconButtonSize;
        var totalControlW = (230f * scale) + gap + resetSize;
        var isModified    = Vector4.DistanceSquared(current, defaultColor) > 0.00001f;

        UIWidgets.SettingControlRow
        (
            $"##{id}",
            title,
            description,
            totalControlW,
            width =>
            {
                var editW  = MathF.Max(100f * scale, width - gap - resetSize);
                var rowPos = ImGui.GetCursorScreenPos();
                var value  = current;

                if (UIWidgets.ColorEdit4("##color", ref value, width: editW))
                {
                    applyValue(value);
                    state.MarkStyleEdited();
                }

                if (ImGui.IsItemDeactivatedAfterEdit())
                    state.MarkStyleEdited(true);

                ImGui.SetCursorScreenPos(rowPos + new Vector2(editW + gap, 0f));

                if (DrawResetButton($"##reset_{id}", isModified, !isReadOnly))
                {
                    applyValue(defaultColor);
                    state.MarkStyleEdited(true);
                }
            }
        );
    }
}
