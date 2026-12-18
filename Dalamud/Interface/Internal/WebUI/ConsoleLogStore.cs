using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;

using Dalamud.Console;
using Dalamud.Utility;

using Serilog.Events;

namespace Dalamud.Interface.Internal.WebUI;

/// <summary>
/// Thread-safe, virtualizable log buffer and filter engine powering Dalamud's WebView console.
/// </summary>
internal sealed class ConsoleLogStore
{
    internal const int MinLinesLimit = 100;
    internal const int MaxLinesLimit = 1_000_000;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private readonly Lock                         sync             = new();
    private readonly RollingList<RawLogEntry>     rawEntries;
    private readonly RollingList<RawLogEntry>     filteredEntries;
    private readonly List<CompiledPluginFilter>   pluginFilters    = [];
    private readonly SortedSet<string> knownSources =
        new(StringComparer.OrdinalIgnoreCase) { "DalamudInternal" };
    private readonly long                         rateWindowTicks  = Stopwatch.Frequency;

    private Regex? compiledFilter;
    private long   rateWindowStartTs = Stopwatch.GetTimestamp();
    private int    rateCounter;
    private int    linesPerSec;

    // IDs stay stable across appends and eviction. A new filter starts a fresh
    // range so selection and delayed clipboard requests cannot target other rows.
    private long firstRowId;

    /// <summary>
    /// Initializes a new instance of the <see cref="ConsoleLogStore"/> class.
    /// </summary>
    /// <param name="linesLimit">Initial maximum retained lines.</param>
    /// <param name="minLevel">Initial minimum log level.</param>
    public ConsoleLogStore(int linesLimit = 10_000, LogEventLevel minLevel = LogEventLevel.Debug)
    {
        var clamped = Math.Clamp(linesLimit, MinLinesLimit, MaxLinesLimit);
        this.LinesLimit      = clamped;
        this.MinLevel        = minLevel;
        this.rawEntries      = new RollingList<RawLogEntry>(clamped);
        this.filteredEntries = new RollingList<RawLogEntry>(clamped);
    }

    /// <summary>Gets the monotonic mutation version incremented on every change.</summary>
    public long Version { get; private set; }

    /// <summary>Gets the configured maximum retained line count.</summary>
    public int LinesLimit { get; private set; }

    /// <summary>Gets the active minimum log level.</summary>
    public LogEventLevel MinLevel { get; private set; }

    /// <summary>Gets the active global filter pattern.</summary>
    public string TextFilter { get; private set; } = string.Empty;

    /// <summary>Gets the active regex highlight pattern.</summary>
    public string TextHighlight { get; private set; } = string.Empty;

    /// <summary>Gets the global filter regex compilation error, if any.</summary>
    public string? FilterError { get; private set; }

    /// <summary>Gets the highlight regex compilation error, if any.</summary>
    public string? HighlightError { get; private set; }

    /// <summary>Gets a value indicating whether uncaught exceptions bypass source/text filters.</summary>
    public bool ShowUncaughtExceptions { get; private set; }

    /// <summary>Gets the current filtered entry count.</summary>
    public int FilteredCount
    {
        get
        {
            lock (this.sync)
                return this.filteredEntries.Count;
        }
    }

    /// <summary>Gets the current raw entry count.</summary>
    public int RawCount
    {
        get
        {
            lock (this.sync)
                return this.rawEntries.Count;
        }
    }

    /// <summary>
    /// Drains unseen log entries from <see cref="SharedConsoleLogBuffer"/> into the store.
    /// </summary>
    /// <param name="buffer">Shared bounded log ring buffer.</param>
    /// <param name="cursorSequenceId">Consumer's last observed sequence identifier.</param>
    /// <param name="cursorClearEpoch">Consumer's last observed buffer clear epoch.</param>
    /// <param name="scratch">Reusable scratch list for lock-free batch reading.</param>
    /// <param name="maxPerDrain">Optional cap per drain pass to avoid starving callers under extreme bursts.</param>
    /// <returns>Number of newly ingested entries.</returns>
    public int DrainFrom(
        SharedConsoleLogBuffer buffer,
        ref long               cursorSequenceId,
        ref long               cursorClearEpoch,
        List<SharedLogEntry>   scratch,
        int                    maxPerDrain = 2048)
    {
        var wasCleared = buffer.ReadSince(ref cursorSequenceId, ref cursorClearEpoch, scratch, maxPerDrain);
        if (!wasCleared && scratch.Count == 0)
            return 0;

        lock (this.sync)
        {
            if (wasCleared)
            {
                this.rawEntries.Clear();
                this.ClearFilteredLocked();
            }

            for (var i = 0; i < scratch.Count; i++)
                this.IngestLocked(scratch[i].Line, scratch[i].LogEvent);

            if (wasCleared || scratch.Count > 0)
                this.Version++;

            this.UpdateRateLocked(scratch.Count);
        }

        return scratch.Count;
    }

    /// <summary>
    /// Appends a single log event directly into the store.
    /// </summary>
    /// <param name="line">Formatted message line.</param>
    /// <param name="logEvent">Serilog event metadata.</param>
    public void Add(string line, LogEvent logEvent)
    {
        lock (this.sync)
        {
            var added = this.IngestLocked(line, logEvent);
            this.Version++;
            this.UpdateRateLocked(added > 0 ? 1 : 0);
        }
    }

    /// <summary>
    /// Registers known plugin internal names so the source picker lists them even before they log.
    /// </summary>
    /// <param name="sources">Known source names.</param>
    public void MergeKnownSources(IEnumerable<string> sources)
    {
        lock (this.sync)
        {
            var changed = false;
            foreach (var src in sources)
            {
                if (!string.IsNullOrWhiteSpace(src) && this.knownSources.Add(src))
                    changed = true;
            }

            if (changed)
                this.Version++;
        }
    }

    /// <summary>
    /// Updates active filter settings and refilters retained entries.
    /// </summary>
    public void SetFilters
    (
        string?                            textFilter,
        string?                            textHighlight,
        LogEventLevel?                     minLevel,
        bool?                              showUncaughtExceptions,
        IReadOnlyList<PluginFilterSpec>?   pluginFilterSpecs
    )
    {
        lock (this.sync)
        {
            var needRefilter = false;

            if (textFilter is not null && !string.Equals(this.TextFilter, textFilter, StringComparison.Ordinal))
            {
                this.TextFilter = textFilter;
                this.RecompileGlobalFilterLocked();
                needRefilter = true;
            }

            if (textHighlight is not null &&
                !string.Equals(this.TextHighlight, textHighlight, StringComparison.Ordinal))
            {
                this.TextHighlight = textHighlight;
                this.RecompileHighlightLocked();
            }

            if (minLevel is { } nextLevel && nextLevel != this.MinLevel)
            {
                this.MinLevel = nextLevel;
                needRefilter  = true;
            }

            if (showUncaughtExceptions is { } nextUncaught && nextUncaught != this.ShowUncaughtExceptions)
            {
                this.ShowUncaughtExceptions = nextUncaught;
                needRefilter                = true;
            }

            if (pluginFilterSpecs is not null)
            {
                this.pluginFilters.Clear();
                foreach (var spec in pluginFilterSpecs)
                {
                    if (string.IsNullOrWhiteSpace(spec.Source))
                        continue;

                    var compiled = CompilePluginFilter(spec);
                    this.pluginFilters.Add(compiled);
                    this.knownSources.Add(compiled.Source);
                }

                needRefilter = true;
            }

            if (needRefilter)
                this.RefilterLocked();

            this.Version++;
        }
    }

    /// <summary>Updates retained line capacity, trimming oldest lines if smaller.</summary>
    /// <param name="newLimit">Requested capacity.</param>
    public void ResizeLimit(int newLimit)
    {
        var clamped = Math.Clamp(newLimit, MinLinesLimit, MaxLinesLimit);
        lock (this.sync)
        {
            if (clamped == this.LinesLimit)
                return;

            this.LinesLimit           = clamped;
            this.rawEntries.Size      = clamped;
            this.firstRowId += Math.Max(0, this.filteredEntries.Count - clamped);
            this.filteredEntries.Size = clamped;
            this.Version++;
        }
    }

    /// <summary>Clears all raw and filtered log entries.</summary>
    public void Clear()
    {
        lock (this.sync)
        {
            this.rawEntries.Clear();
            this.ClearFilteredLocked();
            this.Version++;
        }
    }

    /// <summary>
    /// Captures a bounded snapshot including up to <paramref name="tailCount"/> newest filtered entries.
    /// </summary>
    public ConsoleSnapshotPayload BuildSnapshot
    (
        bool                      autoScroll,
        bool                      autoOpen,
        IReadOnlyList<string>     commandHistory,
        int                       tailCount = 160
    )
    {
        lock (this.sync)
        {
            var total     = this.filteredEntries.Count;
            var take      = Math.Clamp(tailCount, 0, total);
            var tailStart = total - take;
            var tail      = new LogEntryDto[take];

            for (var i = 0; i < take; i++)
                tail[i] = ToDto(tailStart + i, this.filteredEntries[tailStart + i]);

            var pfDtos = new PluginFilterDto[this.pluginFilters.Count];
            for (var i = 0; i < this.pluginFilters.Count; i++)
            {
                var pf = this.pluginFilters[i];
                pfDtos[i] = new PluginFilterDto(pf.Source, pf.Level.ToString(), pf.Filter, pf.FilterError);
            }

            var sources = new string[this.knownSources.Count];
            this.knownSources.CopyTo(sources);

            return new ConsoleSnapshotPayload
            (
                Version: this.Version,
                TotalCount: total,
                FirstRowId: this.firstRowId,
                RawCount: this.rawEntries.Count,
                MinLevel: this.MinLevel.ToString(),
                AutoScroll: autoScroll,
                AutoOpen: autoOpen,
                LogLinesLimit: this.LinesLimit,
                LinesPerSec: this.linesPerSec,
                TextFilter: this.TextFilter,
                TextHighlight: this.TextHighlight,
                FilterError: this.FilterError,
                HighlightError: this.HighlightError,
                ShowUncaughtExceptions: this.ShowUncaughtExceptions,
                PluginFilters: pfDtos,
                KnownSources: sources,
                CommandHistory: commandHistory,
                TailStart: tailStart,
                TailEntries: tail
            );
        }
    }

    /// <summary>
    /// Reads a contiguous slice of filtered log entries for virtual scrolling.
    /// </summary>
    public ConsoleRangePayload GetRange(int start, int count)
    {
        lock (this.sync)
        {
            var total      = this.filteredEntries.Count;
            var safeStart  = Math.Clamp(start, 0, total);
            var maxAvail   = total - safeStart;
            var safeCount  = Math.Clamp(count, 0, Math.Min(maxAvail, 500));
            var entries    = new LogEntryDto[safeCount];

            for (var i = 0; i < safeCount; i++)
                entries[i] = ToDto(safeStart + i, this.filteredEntries[safeStart + i]);

            return new ConsoleRangePayload(this.Version, total, safeStart, entries);
        }
    }

    /// <summary>
    /// Formats a contiguous slice of filtered entries into clipboard text matching <c>ConsoleWindow</c>.
    /// </summary>
    public string FormatRange(int start, int count, out int formattedCount)
    {
        lock (this.sync)
        {
            var total     = this.filteredEntries.Count;
            var safeStart = Math.Clamp(start, 0, total);
            var safeCount = Math.Clamp(count, 0, Math.Min(total - safeStart, 20_000));
            formattedCount = safeCount;

            if (safeCount == 0)
                return string.Empty;

            var sb = new StringBuilder(safeCount * 96);
            for (var i = 0; i < safeCount; i++)
                sb.AppendLine(this.filteredEntries[safeStart + i].FormatClipboardLine());

            return sb.ToString();
        }
    }

    /// <summary>Formats disjoint logical row ranges in display order under one snapshot lock.</summary>
    public string FormatSelection(IReadOnlyList<(long Start, long End)> ranges, out int formattedCount)
    {
        lock (this.sync)
        {
            var text = new StringBuilder();
            var next = this.firstRowId;
            var limit = this.firstRowId + this.filteredEntries.Count;
            formattedCount = 0;
            foreach (var (start, end) in ranges)
            {
                next = Math.Max(start, next);
                while (next < end && next < limit && formattedCount < 20_000)
                {
                    text.AppendLine(this.filteredEntries[(int)(next - this.firstRowId)].FormatClipboardLine());
                    next++;
                    formattedCount++;
                }
            }

            return text.ToString();
        }
    }

    private int IngestLocked(string line, LogEvent logEvent)
    {
        if (line.StartsWith("TROUBLESHOOTING:", StringComparison.Ordinal) ||
            line.StartsWith("LASTEXCEPTION:", StringComparison.Ordinal))
        {
            return 0;
        }

        string? source = null;
        if (logEvent.Properties.ContainsKey("Dalamud.ModuleName"))
        {
            source = "DalamudInternal";
        }
        else if (logEvent.Properties.TryGetValue("Dalamud.PluginName", out var sourceProp) &&
                 sourceProp is ScalarValue { Value: string sourceValue } &&
                 !string.IsNullOrWhiteSpace(sourceValue))
        {
            source = sourceValue;
            this.knownSources.Add(sourceValue);
        }

        var hasException = logEvent.Exception is not null;
        var span         = line.AsSpan();
        var numLines     = 0;
        var isMultiline  = false;

        while (true)
        {
            var next = span.IndexOfAny('\r', '\n');
            if (next == -1)
            {
                var entry = new RawLogEntry(
                    span.ToString(),
                    logEvent.Level,
                    logEvent.Timestamp,
                    isMultiline,
                    source,
                    hasException);
                this.AppendEntryLocked(entry);
                numLines++;
                break;
            }

            var piece = new RawLogEntry(
                span[..next].ToString(),
                logEvent.Level,
                logEvent.Timestamp,
                isMultiline,
                source,
                hasException);
            this.AppendEntryLocked(piece);
            numLines++;
            isMultiline = true;

            span = span[next..];
            span = span.StartsWith("\r\n", StringComparison.Ordinal) ? span[2..] : span[1..];
        }

        return numLines;
    }

    private void AppendEntryLocked(RawLogEntry entry)
    {
        this.rawEntries.Add(entry);
        if (this.IsFilterApplicableLocked(entry))
        {
            if (this.filteredEntries.Count == this.filteredEntries.Size)
                this.firstRowId++;
            this.filteredEntries.Add(entry);
        }
    }

    private void ClearFilteredLocked()
    {
        this.firstRowId += this.filteredEntries.Count;
        this.filteredEntries.Clear();
    }

    private void RefilterLocked()
    {
        this.ClearFilteredLocked();
        for (var i = 0; i < this.rawEntries.Count; i++)
        {
            var entry = this.rawEntries[i];
            if (this.IsFilterApplicableLocked(entry))
                this.filteredEntries.Add(entry);
        }
    }

    private bool IsFilterApplicableLocked(RawLogEntry entry)
    {
        if (this.FilterError is not null || this.MinLevel > entry.Level)
            return false;

        if (this.ShowUncaughtExceptions && entry.HasException && entry.Source is null)
            return true;

        if (!this.MatchesGlobalFilterLocked(entry))
            return false;

        return this.MatchesPluginFiltersLocked(entry);
    }

    private bool MatchesGlobalFilterLocked(RawLogEntry entry)
    {
        if (this.compiledFilter is not { } regex)
            return true;

        try
        {
            var matchesSource = entry.Source is not null && regex.IsMatch(entry.Source);
            return matchesSource || regex.IsMatch(entry.Line);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private bool MatchesPluginFiltersLocked(RawLogEntry entry)
    {
        if (this.pluginFilters.Count == 0)
            return true;

        for (var i = 0; i < this.pluginFilters.Count; i++)
        {
            var pf = this.pluginFilters[i];
            if (!string.Equals(pf.Source, entry.Source, StringComparison.OrdinalIgnoreCase))
                continue;

            if (pf.Level > entry.Level)
                continue;

            if (MatchesPluginFilterRegex(pf.FilterRegex, entry.Line))
                return true;
        }

        return false;
    }

    private static bool MatchesPluginFilterRegex(Regex? regex, string line)
    {
        if (regex is null)
            return true;

        try
        {
            return regex.IsMatch(line);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private void RecompileGlobalFilterLocked()
    {
        this.compiledFilter = null;
        this.FilterError    = null;

        if (string.IsNullOrEmpty(this.TextFilter))
            return;

        try
        {
            this.compiledFilter = new Regex(this.TextFilter, RegexOptions.IgnoreCase, RegexTimeout);
        }
        catch (ArgumentException ex)
        {
            this.FilterError = ex.Message;
        }
    }

    private void RecompileHighlightLocked()
    {
        this.HighlightError = null;

        if (string.IsNullOrEmpty(this.TextHighlight))
            return;

        try
        {
            _ = new Regex(this.TextHighlight, RegexOptions.IgnoreCase, RegexTimeout);
        }
        catch (ArgumentException ex)
        {
            this.HighlightError = ex.Message;
        }
    }

    private void UpdateRateLocked(int eventsAdded)
    {
        this.rateCounter += eventsAdded;
        var now     = Stopwatch.GetTimestamp();
        var elapsed = now - this.rateWindowStartTs;
        if (elapsed >= this.rateWindowTicks)
        {
            var seconds = (double)elapsed / Stopwatch.Frequency;
            this.linesPerSec       = seconds > 0 ? (int)Math.Round(this.rateCounter / seconds) : 0;
            this.rateCounter       = 0;
            this.rateWindowStartTs = now;
        }
    }

    private static CompiledPluginFilter CompilePluginFilter(PluginFilterSpec spec)
    {
        Regex?  regex = null;
        string? error = null;

        if (!string.IsNullOrEmpty(spec.Filter))
        {
            try
            {
                regex = new Regex(spec.Filter, RegexOptions.IgnoreCase, RegexTimeout);
            }
            catch (ArgumentException ex)
            {
                error = ex.Message;
            }
        }

        return new CompiledPluginFilter(spec.Source.Trim(), spec.Level, spec.Filter ?? string.Empty, regex, error);
    }

    private static LogEntryDto ToDto(int index, RawLogEntry entry) =>
        new
        (
            Index: index,
            Timestamp: entry.TimeStamp.ToString("HH:mm:ss.fff"),
            Level: entry.Level.ToString(),
            Source: entry.Source,
            Line: entry.Line,
            IsMultiline: entry.IsMultiline,
            HasException: entry.HasException
        );

    internal sealed record RawLogEntry
    (
        string         Line,
        LogEventLevel  Level,
        DateTimeOffset TimeStamp,
        bool           IsMultiline,
        string?        Source,
        bool           HasException
    )
    {
        public string FormatClipboardLine() =>
            this.IsMultiline
                ? $"\t{this.Line}"
                : $"{this.TimeStamp:HH:mm:ss.fff} | {FormatLevel(this.Level)} | {this.Line}";

        private static string FormatLevel(LogEventLevel level) => level switch
        {
            LogEventLevel.Verbose     => "VRB",
            LogEventLevel.Debug       => "DBG",
            LogEventLevel.Information => "INF",
            LogEventLevel.Warning     => "WRN",
            LogEventLevel.Error       => "ERR",
            LogEventLevel.Fatal       => "FTL",
            _                         => "UNK",
        };
    }

    internal sealed record PluginFilterSpec(string Source, LogEventLevel Level, string? Filter);

    private sealed record CompiledPluginFilter(
        string        Source,
        LogEventLevel Level,
        string        Filter,
        Regex?        FilterRegex,
        string?       FilterError);

    internal sealed record LogEntryDto
    (
        [property: JsonPropertyName("index")]        int     Index,
        [property: JsonPropertyName("timestamp")]    string  Timestamp,
        [property: JsonPropertyName("level")]        string  Level,
        [property: JsonPropertyName("source")]       string? Source,
        [property: JsonPropertyName("line")]         string  Line,
        [property: JsonPropertyName("isMultiline")]  bool    IsMultiline,
        [property: JsonPropertyName("hasException")] bool    HasException
    );

    internal sealed record PluginFilterDto
    (
        [property: JsonPropertyName("source")]      string  Source,
        [property: JsonPropertyName("level")]       string  Level,
        [property: JsonPropertyName("filter")]      string  Filter,
        [property: JsonPropertyName("filterError")] string? FilterError
    );

    internal sealed record ConsoleSnapshotPayload
    (
        [property: JsonPropertyName("version")]                long                            Version,
        [property: JsonPropertyName("totalCount")]             int                             TotalCount,
        [property: JsonPropertyName("firstRowId")]             long                            FirstRowId,
        [property: JsonPropertyName("rawCount")]               int                             RawCount,
        [property: JsonPropertyName("minLevel")]               string                          MinLevel,
        [property: JsonPropertyName("autoScroll")]             bool                            AutoScroll,
        [property: JsonPropertyName("autoOpen")]               bool                            AutoOpen,
        [property: JsonPropertyName("logLinesLimit")]          int                             LogLinesLimit,
        [property: JsonPropertyName("linesPerSec")]            int                             LinesPerSec,
        [property: JsonPropertyName("textFilter")]             string                          TextFilter,
        [property: JsonPropertyName("textHighlight")]          string                          TextHighlight,
        [property: JsonPropertyName("filterError")]            string?                         FilterError,
        [property: JsonPropertyName("highlightError")]         string?                         HighlightError,
        [property: JsonPropertyName("showUncaughtExceptions")] bool                            ShowUncaughtExceptions,
        [property: JsonPropertyName("pluginFilters")]          IReadOnlyList<PluginFilterDto>  PluginFilters,
        [property: JsonPropertyName("knownSources")]           IReadOnlyList<string>           KnownSources,
        [property: JsonPropertyName("commandHistory")]         IReadOnlyList<string>           CommandHistory,
        [property: JsonPropertyName("tailStart")]              int                             TailStart,
        [property: JsonPropertyName("tailEntries")]            IReadOnlyList<LogEntryDto>      TailEntries
    );

    internal sealed record ConsoleRangePayload
    (
        [property: JsonPropertyName("version")]    long                       Version,
        [property: JsonPropertyName("totalCount")] int                        TotalCount,
        [property: JsonPropertyName("start")]      int                        Start,
        [property: JsonPropertyName("entries")]    IReadOnlyList<LogEntryDto> Entries
    );
}
