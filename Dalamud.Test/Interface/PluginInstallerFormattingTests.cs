using Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;
using Dalamud.Plugin.Internal;
using Xunit;

namespace Dalamud.Test.Interface;

public class PluginInstallerFormattingTests
{
    [Theory]
    [InlineData(-10, "0 B")]
    [InlineData(0, "0 B")]
    [InlineData(512, "512 B")]
    [InlineData(1024, "1.0 KB")]
    [InlineData(1536, "1.5 KB")]
    [InlineData(1024 * 1024, "1.0 MB")]
    [InlineData(1024L * 1024 * 1024, "1.00 GB")]
    public void FormatBytes_FormatsExpectedUnits(long bytes, string expected)
    {
        Assert.Equal(expected, PluginInstallerFormatting.FormatBytes(bytes));
    }

    [Theory]
    [InlineData(0, "")]
    [InlineData(-50, "")]
    [InlineData(double.NaN, "")]
    [InlineData(double.PositiveInfinity, "")]
    [InlineData(2048, "2.0 KB/s")]
    [InlineData(1024 * 1024 * 3.5, "3.5 MB/s")]
    public void FormatTransferRate_FormatsExpectedRates(double bytesPerSecond, string expected)
    {
        Assert.Equal(expected, PluginInstallerFormatting.FormatTransferRate(bytesPerSecond));
    }

    [Fact]
    public void FormatOperationProgressText_HandlesAllStagesAndDownloadVariants()
    {
        Assert.Equal("等待下载", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Queued, null));
        Assert.Equal("下载中……", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Downloading, null));

        var knownProgress = new DownloadProgress(512 * 1024, 2 * 1024 * 1024, 1024 * 1024);
        Assert.Equal("下载中  512.0 KB / 2.0 MB    1.0 MB/s", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Downloading, knownProgress));

        var knownNoRate = new DownloadProgress(512 * 1024, 2 * 1024 * 1024, 0);
        Assert.Equal("下载中  512.0 KB / 2.0 MB", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Downloading, knownNoRate));

        var unknownProgress = new DownloadProgress(256 * 1024, null, 128 * 1024);
        Assert.Equal("下载中  256.0 KB    128.0 KB/s", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Downloading, unknownProgress));

        var unknownNoRate = new DownloadProgress(256 * 1024, null, 0);
        Assert.Equal("下载中  256.0 KB", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Downloading, unknownNoRate));

        Assert.Equal("正在解压", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Extracting, null));
        Assert.Equal("正在卸载旧版本", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Unloading, null));
        Assert.Equal("正在安装", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Installing, null));
        Assert.Equal("正在加载", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Loading, null));
        Assert.Equal("已完成", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Completed, null));
        Assert.Equal("操作失败", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Failed, null));
        Assert.Equal("已取消", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Canceled, null));
    }

    [Fact]
    public void FormatOperationKindLabel_ReturnsLocalizedLabel()
    {
        Assert.Equal("安装", PluginInstallerFormatting.FormatOperationKindLabel(PluginOperationKind.Install));
        Assert.Equal("更新", PluginInstallerFormatting.FormatOperationKindLabel(PluginOperationKind.Update));
        Assert.Equal("启用", PluginInstallerFormatting.FormatOperationKindLabel(PluginOperationKind.Enable));
        Assert.Equal("禁用", PluginInstallerFormatting.FormatOperationKindLabel(PluginOperationKind.Disable));
        Assert.Equal("重载", PluginInstallerFormatting.FormatOperationKindLabel(PluginOperationKind.Reload));
        Assert.Equal("卸载", PluginInstallerFormatting.FormatOperationKindLabel(PluginOperationKind.Uninstall));
        Assert.Equal("重置数据", PluginInstallerFormatting.FormatOperationKindLabel(PluginOperationKind.ResetConfig));
    }

    [Theory]
    [InlineData(null, 200, "")]
    [InlineData("", 200, "")]
    [InlineData("单行说明", 0, "")]
    [InlineData("单行说明", 200, "单行说明")]
    [InlineData("第一行\n第二行", 200, "第一行")]
    [InlineData("第一行\r\n第二行", 200, "第一行")]
    [InlineData("1234567890\nsecond", 5, "12345")]
    public void ExtractFirstLine_TrimsNewlinesAndRespectsMaxLength(string? input, int maxLength, string expected)
    {
        Assert.Equal(expected, PluginInstallerFormatting.ExtractFirstLine(input, maxLength));
    }

    [Theory]
    [InlineData(null, "未知仓库")]
    [InlineData("", "未知仓库")]
    [InlineData("   ", "未知仓库")]
    [InlineData("DEVPLUGIN", "本地插件")]
    [InlineData("https://raw.githubusercontent.com/Dalamud-DailyRoutines/PluginDistD17/main/pluginmaster.json", "Daily Routines")]
    [InlineData("https://plugins.atmoomen.top/pluginmaster.json", "AtmoOmen")]
    [InlineData("https://gp.xuolu.com/love.json", "Nyy")]
    [InlineData("https://raw.githubusercontent.com/extrant/DalamudPlugins/main/pluginmaster.json", "Siren")]
    [InlineData("https://plogon.meowrs.com/cn", "MeowZWR (CN)")]
    [InlineData("https://plogon.meowrs.com/pants", "MeowZWR (Pants)")]
    [InlineData("https://raw.githubusercontent.com/RedAsteroid/DalamudPlugins/main/pluginmaster.json", "大刺猬")]
    [InlineData("https://raw.githubusercontent.com/NiGuangOwO/DalamudPlugins/main/pluginmaster.json", "逆光喵")]
    [InlineData("https://raw.githubusercontent.com/Karlin-Z/DalamudPlugins/refs/heads/main/pluginmaster.json", "Karlin")]
    [InlineData("https://raw.githubusercontent.com/BlackCleaverLoli/MissFisher/refs/heads/main/MissFisher.json", "小戴 (MissFisher)")]
    [InlineData("https://github.com/Nukoooo/DalamudPlugins/raw/dev/pluginmaster.json", "Nukoooo")]
    [InlineData("https://raw.githubusercontent.com/SomeUser/SomeRepo/main/pluginmaster.json", "SomeUser/SomeRepo")]
    [InlineData("https://github.com/AnotherUser/AnotherRepo/raw/master/pluginmaster.json", "AnotherUser/AnotherRepo")]
    [InlineData("https://example.com/pluginmaster.json", "example.com")]
    [InlineData("https://example.com/custom/feed/pluginmaster.json", "example.com/custom/feed")]
    [InlineData("not-a-valid-url", "not-a-valid-url")]
    public void FormatRepoDisplayName_ReturnsFriendlyNameWithoutInventedTrustLabels(string? url, string expected)
    {
        var result = PluginInstallerFormatting.FormatRepoDisplayName(url);
        Assert.Equal(expected, result);
        Assert.DoesNotContain("官方", result);
        Assert.DoesNotContain("可信", result);
    }

    [Fact]
    public void FormatRelativeTime_FormatsExpectedBuckets()
    {
        var now = new System.DateTimeOffset(2026, 12, 20, 12, 0, 0, System.TimeSpan.Zero);

        Assert.Equal("从未刷新", PluginInstallerFormatting.FormatRelativeTime(null, now));
        Assert.Equal("刚刚", PluginInstallerFormatting.FormatRelativeTime(now.AddSeconds(-30), now));
        Assert.Equal("刚刚", PluginInstallerFormatting.FormatRelativeTime(now.AddSeconds(10), now));
        Assert.Equal("5 分钟前", PluginInstallerFormatting.FormatRelativeTime(now.AddMinutes(-5), now));
        Assert.Equal("2 小时前", PluginInstallerFormatting.FormatRelativeTime(now.AddHours(-2), now));
        Assert.Equal("3 天前", PluginInstallerFormatting.FormatRelativeTime(now.AddDays(-3), now));
    }

    [Fact]
    public void FormatPluginCopyInfo_FormatsInstalledDevAndAvailableVariants()
    {
        var installedWithUpdate = PluginInstallerFormatting.FormatPluginCopyInfo(
            displayName: "示例插件",
            internalName: "SamplePlugin",
            versionText: "1.2.0",
            availableUpdateVersion: "1.3.0",
            channelLabel: "正式版",
            sourceDisplay: "Daily Routines",
            sourceUrlOrPath: "https://example.com/pluginmaster.json",
            apiLevel: 12);
        Assert.Equal(
            "名称：示例插件\n内部名：SamplePlugin\n版本：v1.2.0（可更新至 v1.3.0）\n渠道：正式版\nAPI 等级：12\n来源：Daily Routines (https://example.com/pluginmaster.json)",
            installedWithUpdate);

        var installedNoUpdate = PluginInstallerFormatting.FormatPluginCopyInfo(
            displayName: "测试插件",
            internalName: "TestPlugin",
            versionText: "v2.0.0",
            availableUpdateVersion: null,
            channelLabel: "测试版",
            sourceDisplay: "AtmoOmen",
            sourceUrlOrPath: "AtmoOmen",
            apiLevel: 0);
        Assert.Equal(
            "名称：测试插件\n内部名：TestPlugin\n版本：v2.0.0\n渠道：测试版\n来源：AtmoOmen",
            installedNoUpdate);

        var devPlugin = PluginInstallerFormatting.FormatPluginCopyInfo(
            displayName: "本地开发插件",
            internalName: "LocalDev",
            versionText: "0.1.0",
            availableUpdateVersion: null,
            channelLabel: "本地插件",
            sourceDisplay: "本地插件",
            sourceUrlOrPath: @"G:\Dev\LocalDev.dll",
            apiLevel: 12);
        Assert.Equal(
            "名称：本地开发插件\n内部名：LocalDev\n版本：v0.1.0\n渠道：本地插件\nAPI 等级：12\n来源：本地插件 (G:\\Dev\\LocalDev.dll)",
            devPlugin);
    }
}
