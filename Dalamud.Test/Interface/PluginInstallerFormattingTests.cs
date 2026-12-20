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
        Assert.Equal("安装完成", PluginInstallerFormatting.FormatOperationProgressText(PluginOperationStage.Completed, null));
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
}
