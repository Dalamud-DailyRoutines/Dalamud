using System.Collections.Generic;
using System.Text;
using Dalamud.Bindings.ImGui;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Design;

/// <summary>
/// 单行文本测量与省略工具。结果按文本、宽度与字号缓存，避免列表每帧重复二分测量。
/// </summary>
internal static class InstallerText
{
    private static readonly Dictionary<CacheKey, FittedText> Cache = [];

    /// <summary>
    /// 将文本折叠为单行，并在超出宽度时以省略号截断。
    /// </summary>
    /// <param name="text">原始文本，可包含换行。</param>
    /// <param name="maxWidth">最大宽度（像素）。</param>
    /// <returns>可直接绘制的文本及其宽度。</returns>
    public static FittedText Fit(string? text, float maxWidth)
    {
        if (string.IsNullOrEmpty(text) || maxWidth <= 0f)
            return default;

        var key = new CacheKey(text, (int)maxWidth, ImGui.GetFontSize());
        if (Cache.TryGetValue(key, out var cached))
            return cached;

        if (Cache.Count >= MAX_CACHE_ENTRIES)
            Cache.Clear();

        var fitted = Measure(CollapseWhitespace(text), maxWidth);
        Cache[key] = fitted;
        return fitted;
    }

    /// <summary>
    /// 清空缓存；字体可能已变化时调用。
    /// </summary>
    public static void ClearCache() => Cache.Clear();

    private static FittedText Measure(string text, float maxWidth)
    {
        var fullWidth = ImGui.CalcTextSize(text).X;
        if (fullWidth <= maxWidth)
            return new FittedText(text, fullWidth, false);

        var available = maxWidth - ImGui.CalcTextSize(ELLIPSIS).X;
        var low       = 0;
        var high = available > 0f ?
                       text.Length :
                       0;

        while (low < high)
        {
            var mid = (low + high + 1) / 2;
            if (ImGui.CalcTextSize(text[..mid]).X <= available)
                low = mid;
            else
                high = mid - 1;
        }

        if (low > 0 && low < text.Length && char.IsLowSurrogate(text[low]))
            low--;

        var result = low == 0 ?
                         ELLIPSIS :
                         $"{text[..low].TrimEnd()}{ELLIPSIS}";
        return new FittedText(result, ImGui.CalcTextSize(result).X, true);
    }

    private static string CollapseWhitespace(string text)
    {
        if (text.AsSpan().IndexOfAny('\r', '\n', '\t') < 0)
            return text;

        var sb = new StringBuilder(text.Length);

        foreach (var c in text)
        {
            if (!char.IsWhiteSpace(c))
                sb.Append(c);
            else if (sb.Length > 0 && sb[^1] != ' ')
                sb.Append(' ');
        }

        return sb.ToString().TrimEnd();
    }

    /// <summary>
    /// 适配后的单行文本。
    /// </summary>
    /// <param name="Text">可绘制文本。</param>
    /// <param name="Width">文本宽度（像素）。</param>
    /// <param name="IsTruncated">是否发生了截断。</param>
    internal readonly record struct FittedText
    (
        string? Text,
        float   Width,
        bool    IsTruncated
    );

    private readonly struct CacheKey
    (
        string text,
        int    width,
        float  fontSize
    ) : IEquatable<CacheKey>
    {
        private readonly string text     = text;
        private readonly int    width    = width;
        private readonly float  fontSize = fontSize;

        public bool Equals(CacheKey other) =>
            string.Equals(this.text, other.text, StringComparison.Ordinal) &&
            this.width == other.width                                      &&
            this.fontSize.Equals(other.fontSize);

        public override bool Equals(object? obj) => obj is CacheKey other && this.Equals(other);

        public override int GetHashCode() => HashCode.Combine(this.text, this.width, this.fontSize);
    }

    #region 常量

    private const string ELLIPSIS          = "…";
    private const int    MAX_CACHE_ENTRIES = 2048;

    #endregion
}
