using System.Collections.Generic;
using System.Text;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Search;

/// <summary>
/// 单个搜索词及其语义标记。
/// </summary>
internal readonly record struct PluginSearchTerm
(
    string Literal,
    string Compact,
    bool   Excluded,
    bool   Exact,
    bool   IsAsciiAlphanumeric,
    bool   IsPureChinese
);

/// <summary>
/// 已解析的查询对象。
/// </summary>
internal sealed class ParsedPluginSearchQuery
{
    public static readonly ParsedPluginSearchQuery Empty = new(string.Empty, [], [], [], string.Empty, string.Empty);

    public ParsedPluginSearchQuery
    (
        string             rawText,
        PluginSearchTerm[] terms,
        PluginSearchTerm[] positiveTerms,
        PluginSearchTerm[] excludedTerms,
        string             phraseLiteral,
        string             phraseCompact
    )
    {
        this.RawText       = rawText;
        this.Terms         = terms;
        this.PositiveTerms = positiveTerms;
        this.ExcludedTerms = excludedTerms;
        this.PhraseLiteral = phraseLiteral;
        this.PhraseCompact = phraseCompact;
    }

    public string RawText { get; }

    public PluginSearchTerm[] Terms { get; }

    public PluginSearchTerm[] PositiveTerms { get; }

    public PluginSearchTerm[] ExcludedTerms { get; }

    public string PhraseLiteral { get; }

    public string PhraseCompact { get; }

    public bool HasTerms => this.Terms.Length > 0;

    public bool IsPureExclusion => this.PositiveTerms.Length == 0 && this.ExcludedTerms.Length > 0;
}

/// <summary>
/// 插件搜索查询词法解析器：支持 FormKC 规范化、空白分词、-排除词及中英文引号精确短语。
/// </summary>
internal static class PluginSearchQueryParser
{
    public static ParsedPluginSearchQuery Parse(string? queryText)
    {
        var raw = queryText ?? string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
            return raw.Length == 0 ? ParsedPluginSearchQuery.Empty : new ParsedPluginSearchQuery(raw, [], [], [], string.Empty, string.Empty);

        var normalizedInput = raw.IsNormalized(NormalizationForm.FormKC) ? raw : raw.Normalize(NormalizationForm.FormKC);
        var terms           = new List<PluginSearchTerm>(4);
        var seen            = new HashSet<(string Literal, bool Excluded, bool Exact)>();
        var positiveTerms   = new List<PluginSearchTerm>(4);
        var excludedTerms   = new List<PluginSearchTerm>(2);

        var index = 0;
        while (index < normalizedInput.Length)
        {
            while (index < normalizedInput.Length && char.IsWhiteSpace(normalizedInput[index]))
                index++;

            if (index >= normalizedInput.Length)
                break;

            var excluded = false;
            if (normalizedInput[index] == '-')
            {
                excluded = true;
                index++;
            }

            if (index >= normalizedInput.Length)
                break;

            string tokenRaw;
            bool   exact;

            if (TryGetClosingQuote(normalizedInput[index], out var closingQuote))
            {
                exact = true;
                index++;

                var start = index;
                while (index < normalizedInput.Length && !IsQuoteMatch(normalizedInput[index], closingQuote))
                    index++;

                tokenRaw = normalizedInput[start..index];

                if (index < normalizedInput.Length && IsQuoteMatch(normalizedInput[index], closingQuote))
                    index++;
            }
            else
            {
                exact = false;
                var start = index;
                while (index < normalizedInput.Length && !char.IsWhiteSpace(normalizedInput[index]))
                    index++;

                tokenRaw = normalizedInput[start..index];
            }

            var compact = PluginSearchText.NormalizeCompact(tokenRaw);
            if (compact.Length == 0)
                continue;

            var literal = PluginSearchText.NormalizeLiteral(tokenRaw);
            if (!seen.Add((literal, excluded, exact)))
                continue;

            var term = new PluginSearchTerm
            (
                literal,
                compact,
                excluded,
                exact,
                PluginSearchText.IsAsciiAlphanumeric(compact),
                PluginSearchText.IsPureChinese(compact)
            );

            terms.Add(term);

            if (excluded)
                excludedTerms.Add(term);
            else
                positiveTerms.Add(term);
        }

        if (terms.Count == 0)
            return new ParsedPluginSearchQuery(raw, [], [], [], string.Empty, string.Empty);

        var phraseLiteral = string.Empty;
        var phraseCompact = string.Empty;

        if (positiveTerms.Count >= 2)
        {
            var literalBuilder = new StringBuilder();
            var compactBuilder = new StringBuilder();

            for (var i = 0; i < positiveTerms.Count; i++)
            {
                var term = positiveTerms[i];
                if (i > 0 && term.Literal.Length > 0 && literalBuilder.Length > 0)
                    literalBuilder.Append(' ');

                literalBuilder.Append(term.Literal);
                compactBuilder.Append(term.Compact);
            }

            phraseLiteral = literalBuilder.ToString();
            phraseCompact = compactBuilder.ToString();
        }

        return new ParsedPluginSearchQuery
        (
            raw,
            [.. terms],
            [.. positiveTerms],
            [.. excludedTerms],
            phraseLiteral,
            phraseCompact
        );
    }

    private static bool TryGetClosingQuote(char ch, out char closingQuote)
    {
        switch (ch)
        {
            case '"':
                closingQuote = '"';
                return true;
            case '“':
                closingQuote = '”';
                return true;
            case '「':
                closingQuote = '」';
                return true;
            default:
                closingQuote = '\0';
                return false;
        }
    }

    private static bool IsQuoteMatch(char ch, char expectedClosing)
        => ch == expectedClosing || (expectedClosing == '”' && ch == '“');
}
