using System;
using System.Collections.Concurrent;
using System.Diagnostics;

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
        var store = new ConsoleLogStore(linesLimit: 100, minLevel: LogEventLevel.Verbose);
        var queue = new ConcurrentQueue<(string Line, LogEvent LogEvent)>();

        for (var i = 0; i < 250; i++)
            queue.Enqueue(($"line-{i}", MakeEvent()));

        var drained = store.DrainFrom(queue);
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
        var store = new ConsoleLogStore(linesLimit: 50_000, minLevel: LogEventLevel.Debug);
        var queue = new ConcurrentQueue<(string Line, LogEvent LogEvent)>();

        for (var i = 0; i < 50_000; i++)
            queue.Enqueue(($"Frame sample #{i} territory=641 delta={(i % 17)}", MakeEvent(LogEventLevel.Information, internalModule: true)));

        var sw = Stopwatch.StartNew();
        while (!queue.IsEmpty)
            store.DrainFrom(queue, maxPerDrain: 10_000);

        store.SetFilters("territory=641.*delta=10", null, null, null, null);
        sw.Stop();

        Assert.True(store.FilteredCount > 2_500);
        Assert.True(sw.ElapsedMilliseconds < 1500, $"50k ingest+refilter took {sw.ElapsedMilliseconds}ms");
    }
}
