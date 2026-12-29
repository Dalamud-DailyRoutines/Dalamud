using System.Collections.Generic;
using System.Linq;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Search;

/// <summary>
/// 插件安装器搜索引擎：统一管理预建索引、当前查询缓存（含未命中）及稳定排序入口。
/// </summary>
internal sealed class PluginSearchEngine
{
    private static readonly ModuleLog Log = ModuleLog.Create<PluginSearchEngine>();

    private readonly Dictionary<IPluginManifest, IndexedPluginManifest?> index      = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<IPluginManifest, PluginSearchScore?>     scoreCache = new(ReferenceEqualityComparer.Instance);

    private ParsedPluginSearchQuery currentQuery = ParsedPluginSearchQuery.Empty;

    public bool HasActiveSearch => this.currentQuery.HasTerms;

    public void RebuildIndex(IEnumerable<IPluginManifest> manifests)
    {
        this.index.Clear();
        this.scoreCache.Clear();

        foreach (var manifest in manifests)
        {
            if (this.index.ContainsKey(manifest))
                continue;

            this.index.Add(manifest, TryBuildEntry(manifest));
        }
    }

    public void SetQuery(string? queryText)
    {
        var normalized = queryText ?? string.Empty;
        if (normalized == this.currentQuery.RawText)
            return;

        this.currentQuery = PluginSearchQueryParser.Parse(normalized);
        this.scoreCache.Clear();
    }

    public bool IsMatch(IPluginManifest manifest) =>
        !this.HasActiveSearch || this.GetOrEvaluateScore(manifest).HasValue;

    public List<T> FilterAndSort<T>(IEnumerable<T> items, Func<T, IPluginManifest> manifestSelector)
    {
        if (!this.HasActiveSearch)
            return items as List<T> ?? [.. items];

        if (this.currentQuery.IsPureExclusion)
        {
            var filtered = new List<T>();

            foreach (var item in items)
            {
                if (this.GetOrEvaluateScore(manifestSelector(item)).HasValue)
                    filtered.Add(item);
            }

            return filtered;
        }

        var scored = new List<(T Item, PluginSearchScore Score)>();

        foreach (var item in items)
        {
            var score = this.GetOrEvaluateScore(manifestSelector(item));
            if (score.HasValue)
                scored.Add((item, score.Value));
        }

        return [.. scored.OrderBy(pair => pair.Score).Select(pair => pair.Item)];
    }

    public List<T> SortMatched<T>(List<T> matchedItems, Func<T, IPluginManifest> manifestSelector)
    {
        if (!this.HasActiveSearch || this.currentQuery.IsPureExclusion || matchedItems.Count <= 1)
            return matchedItems;

        var scored = new List<(T Item, PluginSearchScore Score)>(matchedItems.Count);

        foreach (var item in matchedItems)
        {
            var score = this.GetOrEvaluateScore(manifestSelector(item));
            if (score.HasValue)
                scored.Add((item, score.Value));
        }

        return [.. scored.OrderBy(pair => pair.Score).Select(pair => pair.Item)];
    }

    private static IndexedPluginManifest BuildEntry(IPluginManifest manifest)
    {
        var fields = new List<IndexedSearchField>(8);
        var nameField = CreateField
        (
            manifest.Name,
            weight: 1000,
            allowAcronym: true,
            allowChineseSplit: true,
            allowAsciiSingleCharPrefix: true,
            enforceShortAsciiWordBoundary: false,
            shortMatchPenalty: 0
        );

        if (nameField != null)
            fields.Add(nameField);

        AddField
        (
            fields,
            manifest.InternalName,
            weight: 850,
            allowAcronym: true,
            allowChineseSplit: false,
            allowAsciiSingleCharPrefix: true,
            enforceShortAsciiWordBoundary: false,
            shortMatchPenalty: 150
        );

        var tagSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddTags(fields, tagSeen, manifest.Tags);

        if (manifest is PluginManifest pluginManifest)
            AddTags(fields, tagSeen, pluginManifest.CategoryTags);

        AddField
        (
            fields,
            manifest.Punchline,
            weight: 650,
            allowAcronym: false,
            allowChineseSplit: true,
            allowAsciiSingleCharPrefix: false,
            enforceShortAsciiWordBoundary: true,
            shortMatchPenalty: 150
        );

        AddField
        (
            fields,
            manifest.Description,
            weight: 450,
            allowAcronym: false,
            allowChineseSplit: true,
            allowAsciiSingleCharPrefix: false,
            enforceShortAsciiWordBoundary: true,
            shortMatchPenalty: 200
        );

        AddField
        (
            fields,
            manifest.Author,
            weight: 400,
            allowAcronym: false,
            allowChineseSplit: false,
            allowAsciiSingleCharPrefix: false,
            enforceShortAsciiWordBoundary: true,
            shortMatchPenalty: 150
        );

        return new IndexedPluginManifest(manifest, nameField, nameField?.Text.Length ?? 0, [.. fields]);
    }

    private static void AddTags(List<IndexedSearchField> fields, HashSet<string> seen, List<string>? tags)
    {
        if (tags == null)
            return;

        foreach (var tag in tags)
        {
            if (string.IsNullOrWhiteSpace(tag) || !seen.Add(tag))
                continue;

            AddField
            (
                fields,
                tag,
                weight: 750,
                allowAcronym: false,
                allowChineseSplit: false,
                allowAsciiSingleCharPrefix: false,
                enforceShortAsciiWordBoundary: false,
                shortMatchPenalty: 100
            );
        }
    }

    private static void AddField
    (
        List<IndexedSearchField> fields,
        string?                  rawText,
        int                      weight,
        bool                     allowAcronym,
        bool                     allowChineseSplit,
        bool                     allowAsciiSingleCharPrefix,
        bool                     enforceShortAsciiWordBoundary,
        int                      shortMatchPenalty
    )
    {
        var field = CreateField
        (
            rawText,
            weight,
            allowAcronym,
            allowChineseSplit,
            allowAsciiSingleCharPrefix,
            enforceShortAsciiWordBoundary,
            shortMatchPenalty
        );

        if (field != null)
            fields.Add(field);
    }

    private static IndexedSearchField? CreateField
    (
        string? rawText,
        int     weight,
        bool    allowAcronym,
        bool    allowChineseSplit,
        bool    allowAsciiSingleCharPrefix,
        bool    enforceShortAsciiWordBoundary,
        int     shortMatchPenalty
    )
    {
        if (string.IsNullOrWhiteSpace(rawText))
            return null;

        var compact = PluginSearchText.NormalizeCompact(rawText);
        if (compact.Length == 0)
            return null;

        var literal = PluginSearchText.NormalizeLiteral(rawText);
        var wordText = allowAcronym ?
                           PluginSearchText.NormalizeWordBoundaryText(rawText) :
                           literal;
        var acronym = allowAcronym ?
                          PluginSearchText.ExtractAcronym(rawText) :
                          string.Empty;

        return new IndexedSearchField
        (
            compact,
            literal,
            wordText,
            acronym,
            weight,
            allowAcronym,
            allowChineseSplit,
            allowAsciiSingleCharPrefix,
            enforceShortAsciiWordBoundary,
            shortMatchPenalty
        );
    }

    private static IndexedPluginManifest? TryBuildEntry(IPluginManifest manifest)
    {
        try
        {
            return BuildEntry(manifest);
        }
        catch (ArgumentException ex)
        {
            Log.Warning(ex, "Skipped search index entry for plugin {InternalName} due to invalid Unicode text", manifest.InternalName);
            return null;
        }
    }

    private PluginSearchScore? GetOrEvaluateScore(IPluginManifest manifest)
    {
        if (this.scoreCache.TryGetValue(manifest, out var cached))
            return cached;

        if (!this.index.TryGetValue(manifest, out var entry))
        {
            entry = TryBuildEntry(manifest);
            this.index.Add(manifest, entry);
        }

        if (entry == null)
        {
            this.scoreCache[manifest] = null;
            return null;
        }

        var result = PluginSearchMatcher.Evaluate(entry, this.currentQuery);
        this.scoreCache[manifest] = result;
        return result;
    }
}
