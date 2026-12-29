using System.Numerics;
using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Colors;
using Dalamud.Interface.Utility;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Design;

/// <summary>
/// 插件安装器的设计令牌。所有颜色均由用户当前的 ImGui 主题与 <see cref="ImGuiColors"/> 推导，
/// 因此自定义主题与浅色主题无需额外适配。
/// </summary>
internal static class InstallerTheme
{
    /// <summary>
    /// Gets 主要文本颜色：名称、标题。
    /// </summary>
    public static Vector4 Text { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 次级文本颜色：作者、图标按钮。
    /// </summary>
    public static Vector4 TextSecondary { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 弱化文本颜色：版本、简介、计数。
    /// </summary>
    public static Vector4 TextMuted { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 强调填充色：主操作按钮。
    /// </summary>
    public static Vector4 AccentFill { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 强调文本色：可更新、选中、链接。
    /// </summary>
    public static Vector4 AccentText { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 开关开启时的轨道颜色。
    /// </summary>
    public static Vector4 ToggleOn { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 强调填充色之上的文本颜色。
    /// </summary>
    public static Vector4 OnAccent { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 成功状态颜色。
    /// </summary>
    public static Vector4 Success { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 警告状态颜色。
    /// </summary>
    public static Vector4 Warning { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 错误状态颜色。
    /// </summary>
    public static Vector4 Error { get; private set; } = Vector4.One;

    /// <summary>
    /// Gets 侧栏底色：相对窗口背景下沉一层。
    /// </summary>
    public static Vector4 Sunken { get; private set; }

    /// <summary>
    /// Gets 菜单与弹窗底色：沿用主题浮层颜色，仅提高不透明度。
    /// </summary>
    public static Vector4 Popup { get; private set; } = new(0f, 0f, 0f, 1f);

    /// <summary>
    /// Gets 面板底色：相对窗口背景抬升一层。
    /// </summary>
    public static Vector4 Raised => Text with
    {
        W = 0.045f
    };

    /// <summary>
    /// Gets 输入框与次要按钮底色。
    /// </summary>
    public static Vector4 Control => Text with
    {
        W = 0.085f
    };

    /// <summary>
    /// Gets 悬停底色。
    /// </summary>
    public static Vector4 Hover => Text with
    {
        W = 0.10f
    };

    /// <summary>
    /// Gets 按下底色。
    /// </summary>
    public static Vector4 Pressed => Text with
    {
        W = 0.16f
    };

    /// <summary>
    /// Gets 列表行悬停底色。
    /// </summary>
    public static Vector4 RowHover => Text with
    {
        W = 0.05f
    };

    /// <summary>
    /// Gets 选中项底色。
    /// </summary>
    public static Vector4 Selected => AccentText with
    {
        W = 0.16f
    };

    /// <summary>
    /// Gets 分隔线颜色。
    /// </summary>
    public static Vector4 Divider => Text with
    {
        W = 0.09f
    };

    /// <summary>
    /// Gets a value indicating whether 使用紧凑布局。
    /// </summary>
    public static bool IsCompact { get; private set; }

    /// <summary>
    /// Gets 当前全局缩放。
    /// </summary>
    public static float Scale => ImGuiHelpers.GlobalScale;

    /// <summary>
    /// Gets 图标及其占位的缩放。图标随字号变化，用户字体大于基准字号时占位须同步放大，否则会与文字重叠。
    /// </summary>
    public static float GlyphScale => MathF.Max(Scale, ImGui.GetFontSize() / BASE_FONT_SIZE);

    /// <summary>
    /// Gets 控件高度（像素），随布局密度与用户字号变化。
    /// </summary>
    public static float ControlHeight => MathF.Max(ImGui.GetFontSize() + (ByDensity(10f, 4f) * Scale), ByDensity(28f, 24f) * Scale);

    /// <summary>
    /// Gets 双行列表项的高度（像素）。用户字体可能大于基准字号，因此须容得下两行文本。
    /// </summary>
    public static float RowHeight =>
        MathF.Round(MathF.Max(ByDensity(62f, 46f) * Scale, (ImGui.GetTextLineHeight() * 2f) + (ByDensity(18f, 8f) * Scale)));

    /// <summary>
    /// Gets 控件圆角（像素），沿用用户主题。
    /// </summary>
    public static float Rounding => ImGui.GetStyle().FrameRounding;

    /// <summary>
    /// 依据当前 ImGui 主题重新计算颜色令牌；每帧绘制窗口内容前调用一次。
    /// </summary>
    /// <param name="isCompact">是否使用紧凑布局。</param>
    public static void Refresh(bool isCompact)
    {
        IsCompact = isCompact;

        var text = GetStyleColor(ImGuiCol.Text) with
        {
            W = 1f
        };
        var isDark = Luminance(text) >= 0.5f;
        var accent = ImGuiColors.TankBlue with
        {
            W = 1f
        };

        Text = text;
        TextSecondary = text with
        {
            W = 0.76f
        };
        TextMuted = text with
        {
            W = 0.58f
        };

        AccentText = Mix(accent, text,                        0.35f);
        AccentFill = Mix(accent, new Vector4(0f, 0f, 0f, 1f), 0.30f);
        ToggleOn   = Mix(accent, new Vector4(0f, 0f, 0f, 1f), 0.15f);
        OnAccent = Luminance(AccentFill) > 0.6f ?
                       new Vector4(0f, 0f, 0f, 1f) :
                       Vector4.One;

        Success = Mix(ImGuiColors.SuccessForeground, text, 0.35f);
        Warning = Mix(ImGuiColors.WarningForeground, text, 0.25f);
        Error   = Mix(ImGuiColors.ErrorForeground,   text, 0.45f);

        Popup = GetStyleColor(ImGuiCol.PopupBg) with
        {
            W = 0.98f
        };
        Sunken = new Vector4
        (
            0f,
            0f,
            0f,
            isDark ?
                0.22f :
                0.05f
        );
    }

    /// <summary>
    /// 按当前布局密度选取尺寸。
    /// </summary>
    /// <param name="comfortable">宽松布局的取值。</param>
    /// <param name="compact">紧凑布局的取值。</param>
    /// <returns>当前布局的取值。</returns>
    public static float ByDensity(float comfortable, float compact) => IsCompact ?
                                                                           compact :
                                                                           comfortable;

    /// <summary>
    /// 将颜色转换为绘制列表使用的整数色，并叠加当前样式透明度（使禁用态自动变淡）。
    /// </summary>
    /// <param name="color">颜色。</param>
    /// <returns>整数色。</returns>
    public static uint U32(Vector4 color) => ImGui.GetColorU32(color);

    /// <summary>
    /// 线性混合两种颜色。
    /// </summary>
    /// <param name="from">起始颜色。</param>
    /// <param name="to">目标颜色。</param>
    /// <param name="amount">混合比例。</param>
    /// <returns>不透明的混合结果。</returns>
    public static Vector4 Mix(Vector4 from, Vector4 to, float amount) => Vector4.Lerp(from, to, amount) with
    {
        W = 1f
    };

    private static float Luminance(Vector4 color) => (0.2126f * color.X) + (0.7152f * color.Y) + (0.0722f * color.Z);

    private static unsafe Vector4 GetStyleColor(ImGuiCol col)
    {
        var ptr = ImGui.GetStyleColorVec4(col);
        return ptr == null ?
                   Vector4.One :
                   *ptr;
    }

    #region 常量

    private const float BASE_FONT_SIZE = 16f;

    #endregion
}
