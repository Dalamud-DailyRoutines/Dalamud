using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Search;

/// <summary>
/// 插件搜索的相关度得分。
/// 排序优先级：ExactNameMatch 优先 → Weakest 降序 → Phrase 降序 → Total 降序 → NameLength 升序；全部相同返回 0 以保留稳定排序。
/// </summary>
internal readonly record struct PluginSearchScore
(
    bool ExactNameMatch,
    int  Weakest,
    int  Phrase,
    int  Total,
    int  NameLength
) : IComparable<PluginSearchScore>
{
    public static readonly PluginSearchScore Neutral = default;

    public int CompareTo(PluginSearchScore other)
    {
        var cmp = other.ExactNameMatch.CompareTo(this.ExactNameMatch);
        if (cmp != 0)
            return cmp;

        cmp = other.Weakest.CompareTo(this.Weakest);
        if (cmp != 0)
            return cmp;

        cmp = other.Phrase.CompareTo(this.Phrase);
        if (cmp != 0)
            return cmp;

        cmp = other.Total.CompareTo(this.Total);
        return cmp != 0 ?
                   cmp :
                   this.NameLength.CompareTo(other.NameLength);
    }
}

/// <summary>
/// 预处理后的单个可搜索字段。
/// </summary>
internal sealed class IndexedSearchField
{
    public IndexedSearchField
    (
        string text,
        string literalText,
        string wordText,
        string acronym,
        int    weight,
        bool   allowAcronym,
        bool   allowChineseSplit,
        bool   allowAsciiSingleCharPrefix,
        bool   enforceShortAsciiWordBoundary,
        int    shortMatchPenalty
    )
    {
        this.Text                          = text;
        this.LiteralText                   = literalText;
        this.WordText                      = wordText;
        this.Acronym                       = acronym;
        this.Weight                        = weight;
        this.AllowAcronym                  = allowAcronym;
        this.AllowChineseSplit             = allowChineseSplit;
        this.AllowAsciiSingleCharPrefix    = allowAsciiSingleCharPrefix;
        this.EnforceShortAsciiWordBoundary = enforceShortAsciiWordBoundary;
        this.ShortMatchPenalty             = shortMatchPenalty;
    }

    public string Text { get; }

    public string LiteralText { get; }

    public string WordText { get; }

    public string Acronym { get; }

    public int Weight { get; }

    public bool AllowAcronym { get; }

    public bool AllowChineseSplit { get; }

    public bool AllowAsciiSingleCharPrefix { get; }

    public bool EnforceShortAsciiWordBoundary { get; }

    public int ShortMatchPenalty { get; }
}

/// <summary>
/// 预处理后的插件清单索引项。
/// </summary>
internal sealed class IndexedPluginManifest
{
    public IndexedPluginManifest
    (
        IPluginManifest      manifest,
        IndexedSearchField?  nameField,
        int                  nameLength,
        IndexedSearchField[] fields
    )
    {
        this.Manifest   = manifest;
        this.NameField  = nameField;
        this.NameLength = nameLength;
        this.Fields     = fields;
    }

    public IPluginManifest Manifest { get; }

    public IndexedSearchField? NameField { get; }

    public int NameLength { get; }

    public IndexedSearchField[] Fields { get; }
}

/// <summary>
/// 分级匹配与多词聚合打分器。
/// </summary>
internal static class PluginSearchMatcher
{
    public static PluginSearchScore? Evaluate(IndexedPluginManifest entry, ParsedPluginSearchQuery query)
    {
        if (!query.HasTerms)
            return PluginSearchScore.Neutral;

        foreach (var excluded in query.ExcludedTerms)
        {
            foreach (var field in entry.Fields)
            {
                if (ScoreField(field, excluded) > 0)
                    return null;
            }
        }

        if (query.IsPureExclusion)
            return PluginSearchScore.Neutral;

        var weakest = int.MaxValue;
        var total   = 0;

        foreach (var term in query.PositiveTerms)
        {
            var best = 0;

            foreach (var field in entry.Fields)
            {
                var score = ScoreField(field, term);
                if (score > best)
                    best = score;
            }

            if (best <= 0)
                return null;

            if (best < weakest)
                weakest = best;

            total += best;
        }

        var (phrase, exactNameMatch) = query.PositiveTerms.Length switch
        {
            >= 2 when entry.NameField != null => ScorePhraseOnName(entry.NameField, query.PhraseLiteral, query.PhraseCompact),
            1 when entry.NameField != null =>
                (0, string.Equals(entry.NameField.LiteralText, query.PositiveTerms[0].Literal, StringComparison.Ordinal) ||
                    (!query.PositiveTerms[0].Exact && string.Equals(entry.NameField.Text, query.PositiveTerms[0].Compact, StringComparison.Ordinal))),
            _ => (0, false)
        };

        return new PluginSearchScore(exactNameMatch, weakest, phrase, total, entry.NameLength);
    }

    private static int ScoreField(IndexedSearchField field, PluginSearchTerm term)
    {
        // 1. 引号精确匹配：仅在保留词边界的 LiteralText 上匹配，禁用去空格回退、缩写与跳字。
        if (term.Exact)
            return ScoreExactPhrase(field, term.Literal);

        // 2. 普通单字符匹配：区分 ASCII（仅允许词首前缀）与非 ASCII（如单汉字，允许任意位置）。
        if (term.Compact.Length == 1)
            return ScoreSingleChar(field, term);

        // 3. 普通字面匹配：ASCII 双轨回退 + 短词边界过滤；非 ASCII 查紧凑 Text。
        var literalScore = ScoreLiteral(field, term);
        if (literalScore > 0)
            return literalScore;

        // 4. 模糊回退：仅对非排除词启用。
        if (term.Excluded)
            return 0;

        if (field.AllowChineseSplit  &&
            term.IsPureChinese       &&
            term.Compact.Length >= 4 &&
            PluginSearchText.MatchesChineseSplit(field.Text, term.Compact))
            return Math.Max(1, field.Weight - 100);

        if (field.AllowAcronym && term.IsAsciiAlphanumeric && field.Acronym.Length >= 2)
        {
            if (string.Equals(field.Acronym, term.Compact, StringComparison.Ordinal))
                return Math.Max(1, field.Weight - 150);

            if (field.Acronym.Contains(term.Compact, StringComparison.Ordinal))
                return Math.Max(1, field.Weight - 200);
        }

        return 0;
    }

    private static int ScoreExactPhrase(IndexedSearchField field, string phraseLiteral)
    {
        if (phraseLiteral.Length == 0 || field.LiteralText.Length == 0)
            return 0;

        var pos = PluginSearchText.IndexOfExactPhrase(field.LiteralText, phraseLiteral);
        if (pos < 0)
            return 0;

        if (field.LiteralText.Length == phraseLiteral.Length)
            return field.Weight + 90;

        if (pos == 0)
            return field.Weight + 60;

        return field.Weight + 30;
    }

    private static int ScoreSingleChar(IndexedSearchField field, PluginSearchTerm term)
    {
        if (term.IsAsciiAlphanumeric)
        {
            if (term.Excluded)
                return PluginSearchText.IndexOfWholeAsciiWord(field.LiteralText, term.Compact) >= 0 ?
                           1 :
                           0;

            if (!field.AllowAsciiSingleCharPrefix)
                return 0;

            var pos = PluginSearchText.IndexOfAsciiWordPrefix(field.LiteralText, term.Compact);
            if (pos < 0)
                return 0;

            if (field.LiteralText.Length == 1)
                return field.Weight + 90;

            return pos == 0 ?
                       field.Weight + 60 :
                       field.Weight + 40;
        }

        var idx = field.Text.IndexOf(term.Compact, StringComparison.Ordinal);
        if (idx < 0)
            return 0;

        if (field.Text.Length == 1)
            return field.Weight + 90;

        return idx == 0 ?
                   field.Weight + 60 :
                   field.Weight + 30;
    }

    private static int ScoreLiteral(IndexedSearchField field, PluginSearchTerm term)
    {
        if (term.IsAsciiAlphanumeric)
        {
            if (field.EnforceShortAsciiWordBoundary && term.Compact.Length <= 3)
            {
                var pos = term.Compact.Length == 2 ?
                              PluginSearchText.IndexOfWholeAsciiWord(field.LiteralText, term.Compact) :
                              PluginSearchText.IndexOfAsciiWordPrefix(field.LiteralText, term.Compact);

                return pos >= 0 ?
                           Math.Max(1, field.Weight - field.ShortMatchPenalty) :
                           0;
            }

            if (field.AllowAcronym && term.Compact.Length <= 3)
            {
                if (string.Equals(field.LiteralText, term.Literal, StringComparison.Ordinal))
                    return field.Weight + 90;

                var wholeWordPos = PluginSearchText.IndexOfWholeAsciiWord(field.WordText, term.Compact);

                if (wholeWordPos >= 0)
                {
                    if (field.ShortMatchPenalty > 0)
                        return Math.Max(1, field.Weight - field.ShortMatchPenalty);

                    return wholeWordPos == 0 ?
                               field.Weight + 60 :
                               field.Weight + 45;
                }

                var prefixPos = PluginSearchText.IndexOfAsciiWordPrefix(field.WordText, term.Compact);

                if (prefixPos >= 0)
                {
                    if (field.ShortMatchPenalty > 0)
                        return Math.Max(1, field.Weight - field.ShortMatchPenalty);

                    return prefixPos == 0 ?
                               field.Weight + 55 :
                               field.Weight + 40;
                }

                // Fallback to literal ASCII word prefix so camel-cased acronyms like "PvPStats" match "pvp"
                // and "TPie" matches "tp"/"tpi" without triggering false hits like "dr" -> "BossModReborn".
                var literalPrefixPos = PluginSearchText.IndexOfAsciiWordPrefix(field.LiteralText, term.Compact);
                if (literalPrefixPos < 0)
                    return 0;

                if (field.ShortMatchPenalty > 0)
                    return Math.Max(1, field.Weight - field.ShortMatchPenalty);

                return literalPrefixPos == 0 ?
                           field.Weight + 50 :
                           field.Weight + 35;
            }

            var literalPos = field.LiteralText.IndexOf(term.Literal, StringComparison.Ordinal);

            if (literalPos >= 0)
            {
                if (field.LiteralText.Length == term.Literal.Length)
                    return field.Weight + 90;

                if (field.ShortMatchPenalty > 0 && term.Compact.Length <= 3)
                    return Math.Max(1, field.Weight - field.ShortMatchPenalty);

                if (literalPos == 0)
                    return field.Weight + 60;

                if (PluginSearchText.IsAsciiWordBoundaryBefore(field.LiteralText, literalPos) ||
                    (field.AllowAcronym && PluginSearchText.IndexOfAsciiWordPrefix(field.WordText, term.Literal) >= 0))
                    return field.Weight + 45;

                return field.Weight + 30;
            }

            var compactPos = field.Text.IndexOf(term.Compact, StringComparison.Ordinal);

            if (compactPos >= 0)
            {
                if (field.Text.Length == term.Compact.Length)
                    return field.Weight + 70;

                if (field.ShortMatchPenalty > 0 && term.Compact.Length <= 3)
                    return Math.Max(1, field.Weight - field.ShortMatchPenalty);

                return compactPos == 0 ?
                           field.Weight + 45 :
                           field.Weight + 20;
            }

            return 0;
        }

        var posNonAscii = field.Text.IndexOf(term.Compact, StringComparison.Ordinal);
        if (posNonAscii < 0)
            return 0;

        if (field.Text.Length == term.Compact.Length)
            return field.Weight + 90;

        return posNonAscii == 0 ?
                   field.Weight + 60 :
                   field.Weight + 30;
    }

    private static (int Score, bool ExactMatch) ScorePhraseOnName(IndexedSearchField nameField, string phraseLiteral, string phraseCompact)
    {
        if (phraseLiteral.Length > 0)
        {
            var literalPos = nameField.LiteralText.IndexOf(phraseLiteral, StringComparison.Ordinal);

            if (literalPos >= 0)
            {
                if (nameField.LiteralText.Length == phraseLiteral.Length)
                    return (nameField.Weight + 90, true);

                var score = literalPos == 0 ?
                                nameField.Weight + 60 :
                                nameField.Weight + 30;
                return (score, false);
            }
        }

        if (phraseCompact.Length > 0)
        {
            var compactPos = nameField.Text.IndexOf(phraseCompact, StringComparison.Ordinal);

            if (compactPos >= 0)
            {
                if (nameField.Text.Length == phraseCompact.Length)
                    return (nameField.Weight + 70, true);

                var score = compactPos == 0 ?
                                nameField.Weight + 45 :
                                nameField.Weight + 20;
                return (score, false);
            }
        }

        return (0, false);
    }
}
