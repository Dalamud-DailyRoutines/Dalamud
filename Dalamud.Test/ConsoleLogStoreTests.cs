using System;
using System.Collections.Generic;
using System.Diagnostics;

using Dalamud.Console;
using Dalamud.Interface.Internal.WebUI;

using Serilog.Events;
using Serilog.Parsing;

using Xunit;

namespace Dalamud.Test;

public class ConsoleLogStoreTests
{
    private static LogEvent MakeEvent(
        LogEventLevel level = LogEventLevel.Information,
        string?       pluginName = null,
        bool          internalModule = false,
        Exception?    ex = null)
    {
        LogEventProperty[] props = internalModule
            ? [new LogEventProperty("Dalamud.ModuleName", new ScalarValue("Core"))]
            : pluginName is not null
                ? [new LogEventProperty("Dalamud.PluginName", new ScalarValue(pluginName))]
                : [];

        return new LogEvent(
            DateTimeOffset.UtcNow,
            level,
            ex,
            new MessageTemplate(string.Empty, Array.Empty<MessageTemplateToken>()),
            props);
    }

    [Fact]
    public void RollingLimit_EvictsOldestEntriesAndPreservesLatestOrder()
    {
        var store   = new ConsoleLogStore(linesLimit: 100, minLevel: LogEventLevel.Verbose);
        var buffer  = new SharedConsoleLogBuffer(capacity: 300);
        var scratch = new List<SharedLogEntry>();
        long cursor = 0;
        long epoch  = 0;

        for (var i = 0; i < 250; i++)
            buffer.Append($"line-{i}", MakeEvent());

        var drained = store.DrainFrom(buffer, ref cursor, ref epoch, scratch);
        Assert.Equal(250, drained);
        Assert.Equal(100, store.RawCount);
        Assert.Equal(100, store.FilteredCount);

        var slice = store.GetRange(0, 5);
        Assert.Equal("line-150", slice.Entries[0].Line);
        Assert.Equal("line-154", slice.Entries[4].Line);

        var snap = store.BuildSnapshot(true, false, Array.Empty<string>(), tailCount: 10);
        Assert.Equal(90, snap.TailStart);
        Assert.Equal(10, snap.TailEntries.Count);
        Assert.Equal("line-249", snap.TailEntries[^1].Line);
    }

    [Fact]
    public void MultilineAndSkips_AreNormalizedCorrectly()
    {
        var store = new ConsoleLogStore(linesLimit: 100, minLevel: LogEventLevel.Verbose);
        store.Add("TROUBLESHOOTING: large blob", MakeEvent());
        store.Add("LASTEXCEPTION: ignored", MakeEvent());
        store.Add("first line\r\nsecond line\nthird line", MakeEvent(pluginName: "SamplePlugin"));

        Assert.Equal(3, store.FilteredCount);
        var range = store.GetRange(0, 10);
        Assert.False(range.Entries[0].IsMultiline);
        Assert.True(range.Entries[1].IsMultiline);
        Assert.True(range.Entries[2].IsMultiline);
        Assert.Equal("SamplePlugin", range.Entries[0].Source);
        Assert.Contains("SamplePlugin", store.BuildSnapshot(true, false, Array.Empty<string>()).KnownSources);
    }

    [Fact]
    public void Filters_RegexLevelPluginAndUncaughtWorkAsExpected()
    {
        var store = new ConsoleLogStore(linesLimit: 100, minLevel: LogEventLevel.Debug);
        store.Add("verbose msg", MakeEvent(LogEventLevel.Verbose, pluginName: "Alpha"));
        store.Add("alpha warn", MakeEvent(LogEventLevel.Warning, pluginName: "Alpha"));
        store.Add("beta err", MakeEvent(LogEventLevel.Error, pluginName: "Beta"));
        store.Add("boom uncaught", MakeEvent(LogEventLevel.Error, ex: new InvalidOperationException("boom")));

        Assert.Equal(3, store.FilteredCount);

        store.SetFilters("[invalid(", null, null, null, null);
        var invalidSnap = store.BuildSnapshot(true, false, Array.Empty<string>());
        Assert.NotNull(invalidSnap.FilterError);
        Assert.Equal(0, invalidSnap.TotalCount);

        store.SetFilters("alpha", null, null, showUncaughtExceptions: true, null);
        Assert.Null(store.FilterError);
        Assert.Equal(2, store.FilteredCount);

        store.SetFilters(string.Empty, null, LogEventLevel.Debug, showUncaughtExceptions: false, [
            new ConsoleLogStore.PluginFilterSpec("Beta", LogEventLevel.Warning, "err"),
        ]);
        Assert.Equal(1, store.FilteredCount);
        Assert.Equal("beta err", store.GetRange(0, 5).Entries[0].Line);
    }

    [Fact]
    public void HighVolumeIngestAndRefilter_StaysFastUnderLoad()
    {
        var store   = new ConsoleLogStore(linesLimit: 50_000, minLevel: LogEventLevel.Debug);
        var buffer  = new SharedConsoleLogBuffer(capacity: 50_000);
        var scratch = new List<SharedLogEntry>();
        long cursor = 0;
        long epoch  = 0;

        for (var i = 0; i < 50_000; i++)
        {
            buffer.Append(
                $"Frame sample #{i} territory=641 delta={(i % 17)}",
                MakeEvent(LogEventLevel.Information, internalModule: true));
        }

        var sw = Stopwatch.StartNew();
        while (store.DrainFrom(buffer, ref cursor, ref epoch, scratch, maxPerDrain: 10_000) > 0)
        {
        }

        store.SetFilters("territory=641.*delta=10", null, null, null, null);
        sw.Stop();

        Assert.True(store.FilteredCount > 2_500);
        Assert.True(sw.ElapsedMilliseconds < 1500, $"50k ingest+refilter took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void SharedBuffer_SupportsIndependentCursorsAndClearEpochSync()
    {
        var buffer = new SharedConsoleLogBuffer(capacity: 100);
        buffer.Append("boot-1", MakeEvent());
        buffer.Append("boot-2", MakeEvent());

        var webStore     = new ConsoleLogStore(linesLimit: 100, minLevel: LogEventLevel.Verbose);
        var webScratch   = new List<SharedLogEntry>();
        long webCursor   = 0;
        long webEpoch    = 0;

        var legacyScratch = new List<SharedLogEntry>();
        long legacyCursor = 0;
        long legacyEpoch  = 0;

        // Web console drains initial lines; legacy console has not opened yet
        Assert.Equal(2, webStore.DrainFrom(buffer, ref webCursor, ref webEpoch, webScratch));

        buffer.Append("runtime-3", MakeEvent());
        // Late-opening legacy cursor receives full buffered history (1..3)
        Assert.False(buffer.ReadSince(ref legacyCursor, ref legacyEpoch, legacyScratch));
        Assert.Equal(3, legacyScratch.Count);
        Assert.Equal("boot-1", legacyScratch[0].Line);
        Assert.Equal("runtime-3", legacyScratch[2].Line);

        // Clearing shared buffer resets both stores cleanly on their next read
        buffer.Clear();
        buffer.Append("after-clear", MakeEvent());

        Assert.Equal(1, webStore.DrainFrom(buffer, ref webCursor, ref webEpoch, webScratch));
        Assert.Equal(1, webStore.FilteredCount);
        Assert.Equal("after-clear", webStore.GetRange(0, 5).Entries[0].Line);

        Assert.True(buffer.ReadSince(ref legacyCursor, ref legacyEpoch, legacyScratch));
        Assert.Single(legacyScratch);
        Assert.Equal("after-clear", legacyScratch[0].Line);
    }
}
