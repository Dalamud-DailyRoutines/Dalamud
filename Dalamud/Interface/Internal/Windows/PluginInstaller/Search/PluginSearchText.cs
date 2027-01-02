using System.Globalization;
using System.Text;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Search;

/// <summary>
/// 插件搜索的无状态文本归一化、语种判断与词边界匹配工具。
/// </summary>
internal static class PluginSearchText
{
    /// <summary>
    /// 保留词边界的归一化：FormKD 去变音符、字母数字转小写，其余连续非字母数字字符折叠为单个空格并去除首尾空格。
    /// </summary>
    public static string NormalizeLiteral(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        var source = raw.IsNormalized(NormalizationForm.FormKD) ?
                         raw :
                         raw.Normalize(NormalizationForm.FormKD);
        var        builder    = new StringBuilder(source.Length);
        Span<char> lowerChars = stackalloc char[2];

        foreach (var rune in source.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) == UnicodeCategory.NonSpacingMark)
                continue;

            if (Rune.IsLetterOrDigit(rune))
            {
                var written = Rune.ToLowerInvariant(rune).EncodeToUtf16(lowerChars);
                builder.Append(lowerChars[..written]);
            }
            else if (builder.Length > 0 && builder[^1] != ' ')
            {
                builder.Append(' ');
            }
        }

        if (builder.Length > 0 && builder[^1] == ' ')
            builder.Length--;

        return builder.ToString();
    }

    /// <summary>
    /// 紧凑归一化：FormKD 去变音符、字母数字转小写，剔除所有空格与标点。
    /// </summary>
    public static string NormalizeCompact(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        var source = raw.IsNormalized(NormalizationForm.FormKD) ?
                         raw :
                         raw.Normalize(NormalizationForm.FormKD);
        var        builder    = new StringBuilder(source.Length);
        Span<char> lowerChars = stackalloc char[2];

        foreach (var rune in source.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) == UnicodeCategory.NonSpacingMark)
                continue;

            if (Rune.IsLetterOrDigit(rune))
            {
                var written = Rune.ToLowerInvariant(rune).EncodeToUtf16(lowerChars);
                builder.Append(lowerChars[..written]);
            }
        }

        return builder.ToString();
    }

    /// <summary>
    /// 用于短词边界检查的归一化：在 FormKC 文本的驼峰边界处插入空格后再执行 <see cref="NormalizeLiteral"/>。
    /// 不改变用于引号精确短语匹配的 <see cref="NormalizeLiteral"/> 结果。
    /// </summary>
    public static string NormalizeWordBoundaryText(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        var text = raw.IsNormalized(NormalizationForm.FormKC) ?
                       raw :
                       raw.Normalize(NormalizationForm.FormKC);
        var builder = new StringBuilder(text.Length + 4);

        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (i > 0                  &&
                char.IsAsciiLetter(ch) &&
                char.IsUpper(ch)       &&
                (char.IsLower(text[i - 1]) || (i + 1 < text.Length && char.IsLower(text[i + 1]))))
                builder.Append(' ');

            builder.Append(ch);
        }

        return NormalizeLiteral(builder.ToString());
    }

    /// <summary>
    /// 基于 FormKC 规范化文本提取 ASCII 词首与驼峰边界缩写。
    /// </summary>
    public static string ExtractAcronym(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        var text = raw.IsNormalized(NormalizationForm.FormKC) ?
                       raw :
                       raw.Normalize(NormalizationForm.FormKC);
        var builder = new StringBuilder();

        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (!char.IsAsciiLetter(ch))
                continue;

            var isBoundary = i == 0                             ||
                             !char.IsLetterOrDigit(text[i - 1]) ||
                             (char.IsUpper(ch) &&
                              (char.IsLower(text[i - 1]) ||
                               (i + 1 < text.Length && char.IsLower(text[i + 1]))));

            if (isBoundary)
                builder.Append(char.ToLowerInvariant(ch));
        }

        return builder.ToString();
    }

    public static bool IsPureChinese(string text)
    {
        if (text.Length == 0)
            return false;

        foreach (var rune in text.EnumerateRunes())
        {
            var value = (uint)rune.Value;
            if (value - 0x4E00u  > 0x9FFFu  - 0x4E00u  &&
                value - 0x3400u  > 0x4DBFu  - 0x3400u  &&
                value - 0x20000u > 0x2FA1Fu - 0x20000u &&
                value - 0x30000u > 0x323AFu - 0x30000u &&
                value - 0xF900u  > 0xFAFFu  - 0xF900u)
                return false;
        }

        return true;
    }

    public static bool IsAsciiAlphanumeric(string text)
    {
        if (text.Length == 0)
            return false;

        foreach (var ch in text)
        {
            if (!char.IsAsciiLetterOrDigit(ch))
                return false;
        }

        return true;
    }

    /// <summary>
    /// 判断索引前一位是否为 ASCII 词边界（中文、空格、标点及开头均视为词边界）。
    /// </summary>
    public static bool IsAsciiWordBoundaryBefore(ReadOnlySpan<char> text, int index)
        => index <= 0 || !char.IsAsciiLetterOrDigit(text[index - 1]);

    /// <summary>
    /// 判断结束位置（开区间）是否为 ASCII 词边界（中文、空格、标点及结尾均视为词边界）。
    /// </summary>
    public static bool IsAsciiWordBoundaryAfter(ReadOnlySpan<char> text, int endExclusive)
        => endExclusive >= text.Length || !char.IsAsciiLetterOrDigit(text[endExclusive]);

    /// <summary>
    /// 循环查找首个同时满足前后 ASCII 词边界的完整单词位置。
    /// </summary>
    public static int IndexOfWholeAsciiWord(ReadOnlySpan<char> text, ReadOnlySpan<char> needle)
    {
        if (needle.IsEmpty || needle.Length > text.Length)
            return -1;

        var offset = 0;

        while (offset <= text.Length - needle.Length)
        {
            var found = text[offset..].IndexOf(needle, StringComparison.Ordinal);
            if (found < 0)
                return -1;

            var start = offset + found;
            var end   = start  + needle.Length;
            if (IsAsciiWordBoundaryBefore(text, start) && IsAsciiWordBoundaryAfter(text, end))
                return start;

            offset = start + 1;
        }

        return -1;
    }

    /// <summary>
    /// 循环查找首个满足前 ASCII 词边界的单词前缀位置。
    /// </summary>
    public static int IndexOfAsciiWordPrefix(ReadOnlySpan<char> text, ReadOnlySpan<char> needle)
    {
        if (needle.IsEmpty || needle.Length > text.Length)
            return -1;

        var offset = 0;

        while (offset <= text.Length - needle.Length)
        {
            var found = text[offset..].IndexOf(needle, StringComparison.Ordinal);
            if (found < 0)
                return -1;

            var start = offset + found;
            if (IsAsciiWordBoundaryBefore(text, start))
                return start;

            offset = start + 1;
        }

        return -1;
    }

    /// <summary>
    /// 循环查找引号精确短语：若首/尾字符为 ASCII 字母数字，则要求对应侧满足 ASCII 词边界。
    /// </summary>
    public static int IndexOfExactPhrase(ReadOnlySpan<char> text, ReadOnlySpan<char> needle)
    {
        if (needle.IsEmpty || needle.Length > text.Length)
            return -1;

        var requireBefore = char.IsAsciiLetterOrDigit(needle[0]);
        var requireAfter  = char.IsAsciiLetterOrDigit(needle[^1]);

        var offset = 0;

        while (offset <= text.Length - needle.Length)
        {
            var found = text[offset..].IndexOf(needle, StringComparison.Ordinal);
            if (found < 0)
                return -1;

            var start = offset + found;
            var end   = start  + needle.Length;

            var okBefore = !requireBefore || IsAsciiWordBoundaryBefore(text, start);
            var okAfter  = !requireAfter  || IsAsciiWordBoundaryAfter(text, end);
            if (okBefore && okAfter)
                return start;

            offset = start + 1;
        }

        return -1;
    }

    /// <summary>
    /// 纯中文二段跳字匹配：枚举切分点（每段至少 2 字），并对左段每一次出现检查前后窗口是否包含右段（支持倒序）。
    /// </summary>
    public static bool MatchesChineseSplit(ReadOnlySpan<char> text, ReadOnlySpan<char> term, int maxGap = DEFAULT_CHINESE_SPLIT_MAX_GAP)
    {
        if (term.Length < 4 || text.Length < 4)
            return false;

        for (var split = 2; split <= term.Length - 2; split++)
        {
            var left  = term[..split];
            var right = term[split..];

            var offset = 0;

            while (offset <= text.Length - left.Length)
            {
                var found = text[offset..].IndexOf(left, StringComparison.Ordinal);
                if (found < 0)
                    break;

                var start = offset + found;
                var end   = start  + left.Length;

                var rightWindowLen = Math.Min(text.Length - end, right.Length + maxGap);
                if (rightWindowLen >= right.Length &&
                    text.Slice(end, rightWindowLen).Contains(right, StringComparison.Ordinal))
                    return true;

                var leftWindowStart = Math.Max(0, start - right.Length - maxGap);
                var leftWindowLen   = start - leftWindowStart;
                if (leftWindowLen >= right.Length &&
                    text.Slice(leftWindowStart, leftWindowLen).Contains(right, StringComparison.Ordinal))
                    return true;

                offset = start + 1;
            }
        }

        return false;
    }

    #region 常量

    public const int DEFAULT_CHINESE_SPLIT_MAX_GAP = 8;

    #endregion
}
