using System;
using System.Collections.Generic;
using System.Linq;
using Dalamud.Interface.Internal.Windows.PluginInstaller.Search;
using Dalamud.Plugin.Internal.Types;
using Dalamud.Plugin.Internal.Types.Manifest;
using Xunit;

namespace Dalamud.Test.Interface;

public class PluginSearchTests
{
    private static PluginManifest CreateManifest
    (
        string        name,
        string?       internalName = null,
        string?       punchline    = null,
        string?       description  = null,
        string?       author       = null,
        List<string>? tags         = null,
        List<string>? categoryTags = null
    )
        => new()
        {
            Name            = name,
            InternalName    = internalName ?? name.Replace(" ", string.Empty, StringComparison.Ordinal),
            AssemblyVersion = new Version(1, 0, 0, 0),
            Punchline       = punchline,
            Description     = description,
            Author          = author,
            Tags            = tags,
            CategoryTags    = categoryTags
        };

    private static PluginSearchEngine BuildEngine(IEnumerable<IPluginManifest> manifests, string query)
    {
        var engine = new PluginSearchEngine();
        engine.RebuildIndex(manifests);
        engine.SetQuery(query);
        return engine;
    }

    private static string[] SearchNames(IEnumerable<PluginManifest> manifests, string query)
    {
        var list   = manifests.ToList();
        var engine = BuildEngine(list, query);
        return [.. engine.FilterAndSort(list, static m => m).Select(static m => m.Name)];
    }

    [Fact]
    public void MultiTerm_UsesStrictAndAcrossFields()
    {
        var plugins = new[]
        {
            CreateManifest("AutoDuty", punchline: "Automatic duty runner"),
            CreateManifest("AutoRetainer", punchline: "Automatic retainer management"),
            CreateManifest("DutyHelper", punchline: "Shows duty notes")
        };

        var results = SearchNames(plugins, "auto duty");
        Assert.Equal(["AutoDuty"], results);
    }

    [Fact]
    public void Ranking_OrdersExactNameBeforePrefixAcronymAndDescription()
    {
        var plugins = new[]
        {
            CreateManifest("Alpha", description: "Works great with DR plugins"),
            CreateManifest("DailyRoutines", internalName: "DailyRoutines"),
            CreateManifest("DR Helper", internalName: "DrHelper"),
            CreateManifest("DR", internalName: "DR")
        };

        var results = SearchNames(plugins, "dr");
        Assert.Equal(["DR", "DR Helper", "DailyRoutines", "Alpha"], results);
    }

    [Fact]
    public void Ranking_UsesWeakestPhraseTotalAndNameLength()
    {
        var plugins = new[]
        {
            CreateManifest("Alpha", punchline: "auto tool", description: "supports duty"),
            CreateManifest("Duty Auto Extra", internalName: "DutyAutoExtra"),
            CreateManifest("Auto Duty Extra", internalName: "AutoDutyExtra"),
            CreateManifest("AutoDuty", internalName: "AutoDuty")
        };

        var results = SearchNames(plugins, "auto duty");
        Assert.Equal(["AutoDuty", "Auto Duty Extra", "Duty Auto Extra", "Alpha"], results);
    }

    [Fact]
    public void Ranking_PreservesInputOrderOnTieAndPureExclusion()
    {
        var first  = CreateManifest("ZuluPlugin", punchline: "beta helper");
        var second = CreateManifest("BetaPlugin", punchline: "beta helper");
        var third  = CreateManifest("MiddleTool", punchline: "stable helper");
        var fourth = CreateManifest("AlphaTools", punchline: "stable helper");

        Assert.Equal(["ZuluPlugin", "BetaPlugin"], SearchNames([first, second], "helper"));
        Assert.Equal(["BetaPlugin", "ZuluPlugin"], SearchNames([second, first], "helper"));

        var excludeResults = SearchNames([first, third, second, fourth], "-beta");
        Assert.Equal(["MiddleTool", "AlphaTools"], excludeResults);
    }

    [Fact]
    public void Ascii_SupportsLiteralAndCompactDualTrackMatching()
    {
        var plugins = new[]
        {
            CreateManifest("Anti-Afk", internalName: "AntiAfkPlugin"),
            CreateManifest("Something Need Doing", internalName: "SomethingNeedDoing")
        };

        Assert.Equal(["Anti-Afk"], SearchNames(plugins, "anti-afk"));
        Assert.Equal(["Anti-Afk"], SearchNames(plugins, "anti afk"));
        Assert.Equal(["Anti-Afk"], SearchNames(plugins, "antiafk"));
        Assert.Equal(["Something Need Doing"], SearchNames(plugins, "somethingneeddoing"));
    }

    [Fact]
    public void Acronym_MatchesCamelCaseBoundaries()
    {
        Assert.Equal("gr", PluginSearchText.ExtractAcronym("GatherbuddyReborn"));
        Assert.Equal("bmr", PluginSearchText.ExtractAcronym("BossModReborn"));
        Assert.Equal("snd", PluginSearchText.ExtractAcronym("SomethingNeedDoing"));
        Assert.Equal("flv", PluginSearchText.ExtractAcronym("FFLogsViewer"));
        Assert.Equal("dr", PluginSearchText.ExtractAcronym("DailyRoutines"));

        var plugins = new[]
        {
            CreateManifest("DailyRoutines"),
            CreateManifest("BossModReborn"),
            CreateManifest("SomethingNeedDoing"),
            CreateManifest("FFLogsViewer"),
            CreateManifest("GatherbuddyReborn")
        };

        Assert.Equal(["DailyRoutines"], SearchNames(plugins, "dr"));
        Assert.Equal(["BossModReborn"], SearchNames(plugins, "bmr"));
        Assert.Equal(["SomethingNeedDoing"], SearchNames(plugins, "snd"));
        Assert.Equal(["FFLogsViewer"], SearchNames(plugins, "flv"));
        Assert.Equal(["GatherbuddyReborn"], SearchNames(plugins, "gr"));
    }

    [Fact]
    public void ShortAscii_FiltersDescriptionNoiseAndScansMultipleOccurrences()
    {
        var plugins = new[]
        {
            CreateManifest("NoisyPlugin", description: "Draw address hundred"),
            CreateManifest("LaterWordMatch", description: "Draw settings for DR"),
            CreateManifest("MixedCjkMatch", description: "改善DR体验")
        };

        var results = SearchNames(plugins, "dr");
        Assert.DoesNotContain("NoisyPlugin", results);
        Assert.Contains("LaterWordMatch", results);
        Assert.Contains("MixedCjkMatch", results);
    }

    [Fact]
    public void MixedCjkAndAscii_TreatsScriptTransitionAsWordBoundary()
    {
        var plugins = new[]
        {
            CreateManifest("A", description: "改善 UI 布局"),
            CreateManifest("B", description: "改善UI布局"),
            CreateManifest("C", description: "UI优化工具"),
            CreateManifest("D", description: "build tool")
        };

        var results = SearchNames(plugins, "ui");
        Assert.Contains("A", results);
        Assert.Contains("B", results);
        Assert.Contains("C", results);
        Assert.DoesNotContain("D", results);
    }

    [Fact]
    public void SingleChar_AndExactQuotePriority()
    {
        var plugins = new[]
        {
            CreateManifest("AutoRetainer"),
            CreateManifest("A"),
            CreateManifest("Type A"),
            CreateManifest("自动钓鱼")
        };

        var quotedA = SearchNames(plugins, "\"a\"");
        Assert.Equal(["A", "Type A"], quotedA);

        var plainA = SearchNames(plugins, "a");
        Assert.Contains("AutoRetainer", plainA);
        Assert.Contains("A", plainA);
        Assert.Contains("Type A", plainA);

        var cjkSingle = SearchNames(plugins, "钓");
        Assert.Equal(["自动钓鱼"], cjkSingle);
    }

    [Fact]
    public void ExactPhrase_AndExclusion_DisableFuzzyFallbacks()
    {
        var plugins = new[]
        {
            CreateManifest("Anti-Afk"),
            CreateManifest("AntiAfk"),
            CreateManifest("Afk Anti"),
            CreateManifest("AutoRetainer", punchline: "Manage retainers")
        };

        Assert.Equal(["Anti-Afk"], SearchNames(plugins, "\"anti afk\""));
        Assert.Equal(["Anti-Afk"], SearchNames(plugins, "“anti afk”"));
        Assert.Equal(["Anti-Afk"], SearchNames(plugins, "「anti afk」"));

        // -ar 不应因为 AutoRetainer 缩写为 ar 而误杀 AutoRetainer
        Assert.Equal(["AutoRetainer"], SearchNames(plugins, "auto -ar"));
    }

    [Fact]
    public void ChineseSplit_SupportsReverseOrderAndMultipleLeftOccurrences()
    {
        var plugins = new[]
        {
            CreateManifest("Plugin1", punchline: "自动确认副本进入"),
            CreateManifest("Plugin2", punchline: "自动开启很多无关的设置功能并且非常长的一段话之后自动进入副本"),
            CreateManifest("Plugin3", punchline: "手动调整界面")
        };

        // Plugin2 含有连续子串“自动进入”，应排在仅靠跳字拆分的 Plugin1 前面。
        Assert.Equal(["Plugin2", "Plugin1"], SearchNames(plugins, "自动进入"));
        Assert.Equal(["Plugin1", "Plugin2"], SearchNames(plugins, "进入自动"));
    }

    [Fact]
    public void IncompleteSyntax_IsIgnoredWithoutClearingResults()
    {
        var plugins = new[]
        {
            CreateManifest("Alpha"),
            CreateManifest("Beta")
        };

        var dashEngine = BuildEngine(plugins, "-");
        Assert.False(dashEngine.HasActiveSearch);
        Assert.Equal(["Alpha", "Beta"], dashEngine.FilterAndSort(plugins, static m => m).Select(static m => m.Name));

        var quoteEngine = BuildEngine(plugins, "\"");
        Assert.False(quoteEngine.HasActiveSearch);
        Assert.Equal(["Alpha", "Beta"], quoteEngine.FilterAndSort(plugins, static m => m).Select(static m => m.Name));
    }

    [Fact]
    public void CacheAndRebuildIndex_StayConsistentForHitsAndMisses()
    {
        var manifest = CreateManifest("OldName", internalName: "OldInternal", description: "old text");
        var engine   = BuildEngine([manifest], "newname");

        Assert.False(engine.IsMatch(manifest));
        Assert.False(engine.IsMatch(manifest));

        manifest.Name = "NewName";
        engine.RebuildIndex([manifest]);
        Assert.True(engine.IsMatch(manifest));

        engine.SetQuery("oldname");
        Assert.False(engine.IsMatch(manifest));
    }

    [Fact]
    public void FullWidthQuery_NormalizesViaFormKC()
    {
        var plugins = new[]
        {
            CreateManifest("AutoDuty"),
            CreateManifest("Other")
        };

        Assert.Equal(["AutoDuty"], SearchNames(plugins, "Ａｕｔｏ　Ｄｕｔｙ"));
    }

    [Fact]
    public void CategoryTags_AreSearchableOnPluginManifest()
    {
        var plugins = new[]
        {
            CreateManifest("TaggedPlugin", categoryTags: ["utility"]),
            CreateManifest("OtherPlugin", categoryTags: ["sound"])
        };

        Assert.Equal(["TaggedPlugin"], SearchNames(plugins, "utility"));
    }

    [Fact]
    public void ShortAscii_PrefixMatchesTitleWithoutFalseCamelBoundary()
    {
        var plugins = new[]
        {
            CreateManifest("AutoRetainer"),
            CreateManifest("Penumbra"),
            CreateManifest("BossModReborn")
        };

        Assert.Equal(["AutoRetainer"], SearchNames(plugins, "au"));
        Assert.Equal(["Penumbra"], SearchNames(plugins, "pe"));
        Assert.Empty(SearchNames(plugins, "dr"));
    }

    [Fact]
    public void UnicodeSupplementaryPlane_IsPreservedInNormalizationAndSearch()
    {
        Assert.Equal("𠮷野插件", PluginSearchText.NormalizeLiteral("𠮷野 插件").Replace(" ", string.Empty, StringComparison.Ordinal));
        Assert.Equal("𠮷野插件", PluginSearchText.NormalizeCompact("𠮷野 插件"));

        var plugins = new[]
        {
            CreateManifest("𠮷野插件"),
            CreateManifest("普通插件")
        };

        Assert.Equal(["𠮷野插件"], SearchNames(plugins, "𠮷"));
        Assert.Equal(["𠮷野插件"], SearchNames(plugins, "𠮷野"));
    }
}
