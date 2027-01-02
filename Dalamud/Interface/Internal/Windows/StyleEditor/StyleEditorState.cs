using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Style;

namespace Dalamud.Interface.Internal.Windows.StyleEditor;

/// <summary>
///     样式编辑器共享状态与样式持久化操作入口。
/// </summary>
internal sealed class StyleEditorState
{
    private string[]? cachedStyleNames;
    private int       cachedStyleCount = -1;
    private bool      pendingApply;
    private bool      pendingSave;

    /// <summary>
    ///     Initializes a new instance of the <see cref="StyleEditorState" /> class.
    /// </summary>
    /// <param name="configuration">Dalamud 配置实例。</param>
    public StyleEditorState(DalamudConfiguration configuration) => Configuration = configuration;

    /// <summary>
    ///     Gets Dalamud 配置实例。
    /// </summary>
    public DalamudConfiguration Configuration { get; }

    /// <summary>
    ///     Gets 已保存样式列表（保证至少包含内置样式）。
    /// </summary>
    public List<StyleModel> Styles
    {
        get
        {
            if (Configuration.SavedStyles == null || Configuration.SavedStyles.Count == 0)
            {
                Configuration.SavedStyles =
                [
                    StyleModelV1.DalamudStandard,
                    StyleModelV1.DalamudClassic,
                    StyleModelV1.DalamudHazy
                ];
                InvalidateStyleNames();
            }

            return Configuration.SavedStyles;
        }
    }

    /// <summary>
    ///     Gets 当前选中的样式索引。
    /// </summary>
    public int ActiveIndex
    {
        get;
        private set;
    }

    /// <summary>
    ///     Gets 当前选中的样式模型。
    /// </summary>
    public StyleModel ActiveStyle
    {
        get
        {
            var styles = Styles;
            if ((uint)ActiveIndex >= (uint)styles.Count)
                ActiveIndex = 0;

            var style = styles[ActiveIndex];
            EnsureStyleComplete(style);
            return style;
        }
    }

    /// <summary>
    ///     Gets 当前选中的 V1 样式模型。
    /// </summary>
    public StyleModelV1? ActiveStyleV1 => ActiveStyle as StyleModelV1;

    /// <summary>
    ///     Gets a value indicating whether 当前选中的样式为内置只读样式。
    /// </summary>
    public bool IsActiveBuiltIn => IsBuiltInIndex(ActiveIndex);

    /// <summary>
    ///     判断指定索引是否为内置样式。
    /// </summary>
    /// <param name="index">样式索引。</param>
    /// <returns>是否为内置样式。</returns>
    public static bool IsBuiltInIndex(int index) => index is >= 0 and < BUILT_IN_STYLE_COUNT;

    /// <summary>
    ///     补全样式模型缺失的配色键与内置配色字段，避免应用时抛异常。
    /// </summary>
    /// <param name="style">待检查的样式模型。</param>
    public static void EnsureStyleComplete(StyleModel style)
    {
        if (StyleModelV1.DalamudStandard is not StyleModelV1 fallback)
            return;

        if (style is StyleModelV1 styleV1)
        {
            styleV1.Colors ??= [];

            foreach (var col in Enum.GetValues<ImGuiCol>())
            {
                if (col == ImGuiCol.Count)
                    continue;

                var key = col.ToString();
                if (!styleV1.Colors.ContainsKey(key) && fallback.Colors.TryGetValue(key, out var defaultColor))
                    styleV1.Colors[key] = defaultColor;
            }
        }

        if (fallback.BuiltInColors == null)
            return;

        if (style.BuiltInColors == null)
        {
            style.BuiltInColors = fallback.BuiltInColors.Clone();
            return;
        }

        EnsureBuiltInColorsComplete(style.BuiltInColors, fallback.BuiltInColors);
    }

    /// <summary>
    ///     填充用于色卡预览的代表色（5 色）。
    /// </summary>
    /// <param name="style">目标样式。</param>
    /// <param name="target">长度至少为 5 的输出缓冲区。</param>
    public static void FillPreviewSwatches(StyleModel style, Span<Vector4> target)
    {
        var fallback = StyleModelV1.DalamudStandard as StyleModelV1;
        var model    = style as StyleModelV1;

        target[0] = GetSwatchColor(model, fallback, nameof(ImGuiCol.WindowBg));
        target[1] = GetSwatchColor(model, fallback, nameof(ImGuiCol.FrameBg));
        target[2] = GetSwatchColor(model, fallback, nameof(ImGuiCol.Button));
        target[3] = GetSwatchColor(model, fallback, nameof(ImGuiCol.SliderGrab));
        target[4] = style.BuiltInColors?.TankBlue ?? fallback?.BuiltInColors?.TankBlue ?? Vector4.One;
    }

    /// <summary>
    ///     绘制圆角 5 色样式预览条。
    /// </summary>
    /// <param name="drawList">绘制列表。</param>
    /// <param name="min">左上角屏幕坐标。</param>
    /// <param name="height">预览条高度（像素）。</param>
    /// <param name="style">目标样式。</param>
    /// <returns>预览条总宽度（像素）。</returns>
    public static float DrawStyleSwatches(ImDrawListPtr drawList, Vector2 min, float height, StyleModel style)
    {
        var           scale    = UITheme.Scale;
        var           segW     = MathF.Round(10f * scale);
        var           totalW   = segW * PREVIEW_SWATCH_COUNT;
        var           radius   = MathF.Min(UITheme.Rounding, height * 0.35f);
        var           max      = new Vector2(min.X + totalW, min.Y + height);
        Span<Vector4> swatches = stackalloc Vector4[PREVIEW_SWATCH_COUNT];
        FillPreviewSwatches(style, swatches);

        for (var i = 0; i < PREVIEW_SWATCH_COUNT; i++)
        {
            var color = swatches[i] with
            {
                W = 1f
            };
            var segMin = min with
            {
                X = min.X + (i * segW)
            };
            var segMax = max with
            {
                X = segMin.X + segW
            };
            var flags = i switch
            {
                0                        => ImDrawFlags.RoundCornersLeft,
                PREVIEW_SWATCH_COUNT - 1 => ImDrawFlags.RoundCornersRight,
                _                        => ImDrawFlags.RoundCornersNone
            };

            drawList.AddRectFilled(segMin, segMax, ImGui.ColorConvertFloat4ToU32(color), radius, flags);
        }

        drawList.AddRect(min, max, UITheme.U32(UITheme.Divider), radius);
        return totalW;
    }

    /// <summary>
    ///     从配置同步当前活动样式索引。
    /// </summary>
    public void SyncFromConfiguration()
    {
        var styles = Styles;
        var index  = styles.FindIndex(x => string.Equals(x.Name, Configuration.ChosenStyle, StringComparison.Ordinal));
        ActiveIndex = index >= 0 ?
                          index :
                          0;
        EnsureStyleComplete(styles[ActiveIndex]);
        InvalidateStyleNames();
    }

    /// <summary>
    ///     获取所有样式名称数组（带轻量缓存）。
    /// </summary>
    /// <returns>样式名称数组。</returns>
    public string[] GetStyleNames()
    {
        var styles = Styles;

        if (cachedStyleNames != null && cachedStyleCount == styles.Count)
        {
            var matched = true;

            for (var i = 0; i < styles.Count; i++)
                if (!string.Equals(cachedStyleNames[i], styles[i].Name, StringComparison.Ordinal))
                {
                    matched = false;
                    break;
                }

            if (matched)
                return cachedStyleNames;
        }

        cachedStyleNames = [.. styles.Select(x => x.Name)];
        cachedStyleCount = styles.Count;
        return cachedStyleNames;
    }

    /// <summary>
    ///     切换当前生效样式并排队应用与保存。
    /// </summary>
    /// <param name="index">目标样式索引。</param>
    public void SelectStyle(int index)
    {
        var styles = Styles;
        if ((uint)index >= (uint)styles.Count)
            return;

        ActiveIndex = index;
        var target = styles[index];
        EnsureStyleComplete(target);
        Configuration.ChosenStyle = target.Name;
        MarkStyleEdited(true);
    }

    /// <summary>
    ///     新建自定义样式。
    /// </summary>
    /// <param name="name">样式名称。</param>
    /// <param name="source">复制来源；为空时使用默认内置样式。</param>
    /// <param name="switchToNew">创建后是否立即切换。</param>
    /// <returns>操作结果与错误信息。</returns>
    public (bool Success, string? Error) CreateStyle(string name, StyleModel? source, bool switchToNew = true)
    {
        var trimmed = name.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return (false, "请输入样式名称。");

        var styles = Styles;
        if (styles.Any(x => string.Equals(x.Name, trimmed, StringComparison.OrdinalIgnoreCase)))
            return (false, $"已存在名为“{trimmed}”的样式。");

        var template = source ?? StyleModelV1.DalamudStandard;
        var newStyle = template.Clone();
        newStyle.Name = trimmed;
        EnsureStyleComplete(newStyle);
        styles.Add(newStyle);
        InvalidateStyleNames();

        if (switchToNew)
        {
            ActiveIndex               = styles.Count - 1;
            Configuration.ChosenStyle = newStyle.Name;
            MarkStyleEdited(true);
        }
        else
            Configuration.QueueSave();

        return (true, null);
    }

    /// <summary>
    ///     将指定样式复制为可编辑自定义样式并立即切换。
    /// </summary>
    /// <param name="source">来源样式。</param>
    /// <returns>新样式名称。</returns>
    public string DuplicateAsEditable(StyleModel source)
    {
        var newName = MakeUniqueName($"{source.Name} 副本");
        CreateStyle(newName, source);
        return newName;
    }

    /// <summary>
    ///     重命名自定义样式并同步更新全局选中项与角色分配。
    /// </summary>
    /// <param name="index">目标样式索引。</param>
    /// <param name="newName">新名称。</param>
    /// <returns>操作结果与错误信息。</returns>
    public (bool Success, string? Error) RenameStyle(int index, string newName)
    {
        if (IsBuiltInIndex(index))
            return (false, "无法重命名内置样式。");

        var styles = Styles;
        if ((uint)index >= (uint)styles.Count)
            return (false, "目标样式不存在。");

        var trimmed = newName.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return (false, "样式名称不能为空。");

        var style   = styles[index];
        var oldName = style.Name;
        if (string.Equals(oldName, trimmed, StringComparison.Ordinal))
            return (true, null);

        for (var i = 0; i < styles.Count; i++)
            if (i != index && string.Equals(styles[i].Name, trimmed, StringComparison.OrdinalIgnoreCase))
                return (false, $"已存在名为“{trimmed}”的样式。");

        style.Name = trimmed;
        InvalidateStyleNames();

        if (string.Equals(Configuration.ChosenStyle, oldName, StringComparison.Ordinal))
            Configuration.ChosenStyle = trimmed;

        foreach (var assignment in Configuration.CharacterStyleAssignments)
        {
            if (string.Equals(assignment.StyleName, oldName, StringComparison.Ordinal))
                assignment.StyleName = trimmed;
        }

        Configuration.QueueSave();
        return (true, null);
    }

    /// <summary>
    ///     删除指定自定义样式并清理相关角色分配。
    /// </summary>
    /// <param name="index">目标样式索引。</param>
    /// <returns>是否删除成功。</returns>
    public bool DeleteStyle(int index)
    {
        if (IsBuiltInIndex(index))
            return false;

        var styles = Styles;
        if ((uint)index >= (uint)styles.Count)
            return false;

        var deleting       = styles[index];
        var deletingChosen = string.Equals(Configuration.ChosenStyle, deleting.Name, StringComparison.Ordinal);
        var deletingActive = index == ActiveIndex;

        foreach (var assignment in Configuration.CharacterStyleAssignments)
        {
            if (string.Equals(assignment.StyleName, deleting.Name, StringComparison.Ordinal))
                assignment.StyleName = null;
        }

        styles.RemoveAt(index);
        InvalidateStyleNames();

        if (deletingActive)
        {
            ActiveIndex = Math.Clamp(index - 1, 0, styles.Count - 1);
            var fallback = styles[ActiveIndex];
            EnsureStyleComplete(fallback);

            if (deletingChosen)
                Configuration.ChosenStyle = fallback.Name;

            MarkStyleEdited(true);
        }
        else
        {
            if (index < ActiveIndex)
                ActiveIndex--;

            if (deletingChosen)
                Configuration.ChosenStyle = styles[ActiveIndex].Name;

            Configuration.QueueSave();
        }

        return true;
    }

    /// <summary>
    ///     将自定义样式重置为指定的内置预设（保留原名称）。
    /// </summary>
    /// <param name="index">目标样式索引。</param>
    /// <param name="preset">内置预设模型。</param>
    public void ResetStyleToPreset(int index, StyleModel preset)
    {
        if (IsBuiltInIndex(index))
            return;

        var styles = Styles;
        if ((uint)index >= (uint)styles.Count)
            return;

        var currentName = styles[index].Name;
        var cloned      = preset.Clone();
        cloned.Name = currentName;
        EnsureStyleComplete(cloned);
        styles[index] = cloned;

        if (index == ActiveIndex)
            MarkStyleEdited(true);
        else
            Configuration.QueueSave();
    }

    /// <summary>
    ///     解析并预览剪贴板样式分享码。
    /// </summary>
    /// <param name="serialized">序列化字符串。</param>
    /// <returns>预览模型与错误信息。</returns>
    public static (StyleModel? Model, string? Error) PreviewImport(string serialized)
    {
        var trimmed = serialized.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return (null, null);

        try
        {
            var model = StyleModel.Deserialize(trimmed);
            if (model == null)
                return (null, "无法解析样式数据，请确认分享码完整有效。");

            EnsureStyleComplete(model);
            return (model, null);
        }
        catch (Exception ex)
        {
            return (null, $"样式数据无效：{ex.Message}");
        }
    }

    /// <summary>
    ///     从序列化分享码导入样式并立即切换。
    /// </summary>
    /// <param name="serialized">序列化字符串。</param>
    /// <param name="overrideName">用户编辑的名称；为空时使用模型内名称。</param>
    /// <returns>操作结果与错误信息。</returns>
    public (bool Success, string? Error) ImportStyle(string serialized, string? overrideName)
    {
        var (model, error) = PreviewImport(serialized);
        if (model == null)
            return (false, error ?? "无法解析样式数据。");

        var baseName = string.IsNullOrWhiteSpace(overrideName) ?
                           string.IsNullOrWhiteSpace(model.Name) ?
                               "导入样式" :
                               model.Name.Trim() :
                           overrideName.Trim();

        model.Name = MakeUniqueName(baseName);
        Styles.Add(model);
        InvalidateStyleNames();
        ActiveIndex               = Styles.Count - 1;
        Configuration.ChosenStyle = model.Name;
        MarkStyleEdited(true);
        return (true, null);
    }

    /// <summary>
    ///     导出指定样式分享码到剪贴板并发送通知。
    /// </summary>
    /// <param name="style">要导出的样式。</param>
    public static void ExportStyle(StyleModel style)
    {
        EnsureStyleComplete(style);
        UIClipboard.Copy(style.Serialize(), $"样式“{style.Name}”");
    }

    /// <summary>
    ///     标记当前样式在本帧被修改，将在 <c>PostDraw()</c> 干净样式栈中统一应用。
    /// </summary>
    /// <param name="commitNow">是否同时排队保存配置。</param>
    public void MarkStyleEdited(bool commitNow = false)
    {
        pendingApply = true;
        if (commitNow)
            pendingSave = true;
    }

    /// <summary>
    ///     在 ImGui 样式栈完全干净时应用挂起的样式变更并按需排队保存。
    /// </summary>
    public void FlushPendingApply()
    {
        if (pendingApply)
        {
            pendingApply = false;
            ActiveStyle.Apply();
            Service<InterfaceManager>.GetNullable()?.InvokeStyleChanged();
        }

        if (!pendingSave)
            return;

        pendingSave = false;
        Configuration.QueueSave();
    }

    /// <summary>
    ///     窗口关闭时刷盘所有挂起的样式变更。
    /// </summary>
    public void FlushPendingSave()
    {
        FlushPendingApply();
        Configuration.QueueSave();
    }

    /// <summary>
    ///     生成不与现有样式重名的唯一名称。
    /// </summary>
    /// <param name="baseName">基础名称。</param>
    /// <returns>唯一名称。</returns>
    public string MakeUniqueName(string baseName)
    {
        var styles = Styles;
        if (!styles.Any(x => string.Equals(x.Name, baseName, StringComparison.OrdinalIgnoreCase)))
            return baseName;

        for (var i = 2; i < 1000; i++)
        {
            var candidate = $"{baseName}{i}";
            if (!styles.Any(x => string.Equals(x.Name, candidate, StringComparison.OrdinalIgnoreCase)))
                return candidate;
        }

        return $"{baseName}-{Guid.NewGuid().ToString("N")[..6]}";
    }

    private static Vector4 GetSwatchColor(StyleModelV1? model, StyleModelV1? fallback, string key)
    {
        if (model != null && model.Colors.TryGetValue(key, out var color))
            return color;

        if (fallback != null && fallback.Colors.TryGetValue(key, out var fallbackColor))
            return fallbackColor;

        return Vector4.One;
    }

    private static void EnsureBuiltInColorsComplete(DalamudColors target, DalamudColors fallback)
    {
        target.DalamudRed          ??= fallback.DalamudRed;
        target.DalamudGrey         ??= fallback.DalamudGrey;
        target.DalamudGrey2        ??= fallback.DalamudGrey2;
        target.DalamudGrey3        ??= fallback.DalamudGrey3;
        target.DalamudWhite        ??= fallback.DalamudWhite;
        target.DalamudWhite2       ??= fallback.DalamudWhite2;
        target.DalamudOrange       ??= fallback.DalamudOrange;
        target.TankBlue            ??= fallback.TankBlue;
        target.HealerGreen         ??= fallback.HealerGreen;
        target.DPSRed              ??= fallback.DPSRed;
        target.DalamudYellow       ??= fallback.DalamudYellow;
        target.DalamudViolet       ??= fallback.DalamudViolet;
        target.ParsedGrey          ??= fallback.ParsedGrey;
        target.ParsedGreen         ??= fallback.ParsedGreen;
        target.ParsedBlue          ??= fallback.ParsedBlue;
        target.ParsedPurple        ??= fallback.ParsedPurple;
        target.ParsedOrange        ??= fallback.ParsedOrange;
        target.ParsedPink          ??= fallback.ParsedPink;
        target.ParsedGold          ??= fallback.ParsedGold;
        target.InfoForeground      ??= fallback.InfoForeground;
        target.InfoBackground      ??= fallback.InfoBackground;
        target.SuccessForeground   ??= fallback.SuccessForeground;
        target.SuccessBackground   ??= fallback.SuccessBackground;
        target.WarningForeground   ??= fallback.WarningForeground;
        target.WarningBackground   ??= fallback.WarningBackground;
        target.ErrorForeground     ??= fallback.ErrorForeground;
        target.ErrorBackground     ??= fallback.ErrorBackground;
        target.AttentionForeground ??= fallback.AttentionForeground;
        target.AttentionBackground ??= fallback.AttentionBackground;
    }

    private void InvalidateStyleNames()
    {
        cachedStyleNames = null;
        cachedStyleCount = -1;
    }

    #region 常量

    public const int BUILT_IN_STYLE_COUNT = 3;

    private const int PREVIEW_SWATCH_COUNT = 5;

    #endregion
}
