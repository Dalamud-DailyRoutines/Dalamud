using System;
using System.Text.Json;

using Dalamud.Interface;
using Dalamud.Interface.Internal;
using Dalamud.Interface.Internal.WebUI;

using Xunit;

namespace Dalamud.Test;

public class HubContractsTests
{
    [Theory]
    [InlineData(PluginInstallerOpenKind.AllPlugins, HubContracts.SectionDiscover, "all")]
    [InlineData(PluginInstallerOpenKind.InstalledPlugins, HubContracts.SectionInstalled, "all")]
    [InlineData(PluginInstallerOpenKind.UpdateablePlugins, HubContracts.SectionInstalled, "updatable")]
    [InlineData(PluginInstallerOpenKind.Changelogs, HubContracts.SectionChangelogs, "plugins")]
    [InlineData(PluginInstallerOpenKind.DalamudChangelogs, HubContracts.SectionChangelogs, "dalamud")]
    public void MapInstallerOpenKind_MapsEveryVariant(PluginInstallerOpenKind kind, string expectedSection, string expectedSubTab)
    {
        var nav = HubContracts.MapInstallerOpenKind(kind, "query");
        Assert.Equal(expectedSection, nav.Section);
        Assert.Equal(expectedSubTab, nav.SubTab);
        Assert.Equal("query", nav.SearchText);
    }

    [Theory]
    [InlineData(SettingsOpenKind.General, HubContracts.SectionSettings, "general")]
    [InlineData(SettingsOpenKind.LookAndFeel, HubContracts.SectionSettings, "look")]
    [InlineData(SettingsOpenKind.Plugin, HubContracts.SectionSettings, "plugins")]
    [InlineData(SettingsOpenKind.ServerInfoBar, HubContracts.SectionSettings, "dtr")]
    [InlineData(SettingsOpenKind.Experimental, HubContracts.SectionSettings, "experimental")]
    [InlineData(SettingsOpenKind.About, HubContracts.SectionAbout, "")]
    public void MapSettingsOpenKind_MapsEveryVariant(SettingsOpenKind kind, string expectedSection, string expectedSubTab)
    {
        var nav = HubContracts.MapSettingsOpenKind(kind, "blur");
        Assert.Equal(expectedSection, nav.Section);
        Assert.Equal(expectedSubTab, nav.SubTab);
        Assert.Equal("blur", nav.SearchText);
    }

    [Fact]
    public void HubSnapshots_SerializeWithCamelCasePropertyNames()
    {
        var navJson = JsonSerializer.Serialize(new HubContracts.HubNavState("settings", "look", "ime"));
        using var navDoc = JsonDocument.Parse(navJson);
        Assert.True(navDoc.RootElement.TryGetProperty("section", out _));
        Assert.True(navDoc.RootElement.TryGetProperty("subTab", out _));
        Assert.True(navDoc.RootElement.TryGetProperty("searchText", out _));

        var about = new HubContracts.HubAboutSnapshot(
            "15.0.4.3",
            "feat/builtin-webui",
            15,
            "abc123",
            "7.0",
            ".NET 10",
            "120 MB",
            true,
            true,
            10,
            8,
            ["HaKu"]);
        var aboutJson = JsonSerializer.Serialize(about);
        using var aboutDoc = JsonDocument.Parse(aboutJson);
        Assert.True(aboutDoc.RootElement.TryGetProperty("dalamudVersion", out _));
        Assert.True(aboutDoc.RootElement.TryGetProperty("dx11ZeroCopy", out _));
        Assert.True(aboutDoc.RootElement.TryGetProperty("loadedPluginCount", out _));
        Assert.True(aboutDoc.RootElement.TryGetProperty("installedPluginAuthors", out _));
    }

    [Theory]
    [InlineData("imgui", true)]
    [InlineData("  IMGUI ", true)]
    [InlineData("webui", false)]
    [InlineData("WebUI", false)]
    [InlineData("legacy", null)]
    [InlineData("", null)]
    [InlineData("other", null)]
    public void ParseUIModeOverride_ParsesModesAccurately(string input, bool? expected)
    {
        Assert.Equal(expected, DalamudCommands.ParseUIModeOverride(input));
    }

    [Theory]
    [InlineData(false, false, null, true)]
    [InlineData(false, false, false, true)]
    [InlineData(true, false, null, false)]
    [InlineData(true, true, null, true)]
    [InlineData(true, true, false, false)]
    [InlineData(true, false, true, true)]
    public void ResolveUseLegacyUI_RespectsAvailabilityAndOverrides(
        bool  webUIAvailable,
        bool  configUseLegacyUI,
        bool? commandOverride,
        bool  expected)
    {
        Assert.Equal(expected, BuiltInUIRouter.ResolveUseLegacyUI(webUIAvailable, configUseLegacyUI, commandOverride));
    }

    [Theory]
    [InlineData("https://dalamud.core/", true)]
    [InlineData("http://localhost:5173/index.html", true)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("file:///C:/Windows/System32/cmd.exe", false)]
    [InlineData("cmd://calc", false)]
    [InlineData("", false)]
    public void IsSafeHttpUrl_AllowsOnlyHttpAndHttps(string url, bool expected)
    {
        Assert.Equal(expected, WebUIBridgeJson.IsSafeHttpUrl(url));
    }
}
