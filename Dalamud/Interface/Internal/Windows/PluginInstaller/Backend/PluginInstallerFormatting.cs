using System.Globalization;

using Dalamud.Plugin.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
/// 插件安装器纯文本与进度格式化工具（无 UI/ImGui 依赖）。
/// </summary>
internal static class PluginInstallerFormatting
{
    private const long BytesPerKilobyte = 1024;
    private const long BytesPerMegabyte = BytesPerKilobyte * 1024;
    private const long BytesPerGigabyte = BytesPerMegabyte * 1024;

    /// <summary>
    /// 将字节数格式化为人类可读的容量字符串。
    /// </summary>
    /// <param name="bytes">字节数。</param>
    /// <returns>格式化后的容量文本。</returns>
    public static string FormatBytes(long bytes)
    {
        if (bytes < 0)
            bytes = 0;

        if (bytes < BytesPerKilobyte)
            return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");

        if (bytes < BytesPerMegabyte)
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)BytesPerKilobyte:0.0} KB");

        if (bytes < BytesPerGigabyte)
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)BytesPerMegabyte:0.0} MB");

        return string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)BytesPerGigabyte:0.00} GB");
    }

    /// <summary>
    /// 将传输速率（字节/秒）格式化为速率字符串。
    /// </summary>
    /// <param name="bytesPerSecond">每秒字节数。</param>
    /// <returns>速率文本；非正数或非法浮点值返回空字符串。</returns>
    public static string FormatTransferRate(double bytesPerSecond)
    {
        if (bytesPerSecond <= 0 || double.IsNaN(bytesPerSecond) || double.IsInfinity(bytesPerSecond))
            return string.Empty;

        return $"{FormatBytes((long)bytesPerSecond)}/s";
    }

    /// <summary>
    /// 格式化插件操作阶段与下载进度文本。
    /// </summary>
    /// <param name="stage">当前操作阶段。</param>
    /// <param name="download">可选的下载进度快照。</param>
    /// <returns>供界面或日志显示的进度文本。</returns>
    public static string FormatOperationProgressText(PluginOperationStage stage, DownloadProgress? download)
    {
        return stage switch
        {
            PluginOperationStage.Queued      => "等待下载",
            PluginOperationStage.Downloading => FormatDownloadingProgressText(download),
            PluginOperationStage.Extracting  => "正在解压",
            PluginOperationStage.Unloading   => "正在卸载旧版本",
            PluginOperationStage.Installing  => "正在安装",
            PluginOperationStage.Loading     => "正在加载",
            PluginOperationStage.Completed   => "安装完成",
            PluginOperationStage.Failed      => "操作失败",
            PluginOperationStage.Canceled    => "已取消",
            _                                => string.Empty,
        };
    }

    /// <summary>
    /// 获取插件操作类型的中文显示名称。
    /// </summary>
    /// <param name="kind">操作类型。</param>
    /// <returns>中文操作名。</returns>
    public static string FormatOperationKindLabel(PluginOperationKind kind)
    {
        return kind switch
        {
            PluginOperationKind.Install   => "安装",
            PluginOperationKind.Update    => "更新",
            PluginOperationKind.Enable    => "启用",
            PluginOperationKind.Disable   => "禁用",
            PluginOperationKind.Reload    => "重载",
            PluginOperationKind.Uninstall => "卸载",
            PluginOperationKind.ResetConfig => "重置数据",
            _                               => string.Empty,
        };
    }

    /// <summary>
    /// 提取文本首个换行符（<c>\r</c> 或 <c>\n</c>）之前的内容，并在超过指定长度时截断。
    /// </summary>
    /// <param name="text">原始文本。</param>
    /// <param name="maxLength">最大返回字符数。</param>
    /// <returns>截断后的首行文本；输入为空或最大长度非正时返回空字符串。</returns>
    public static string ExtractFirstLine(string? text, int maxLength = 200)
    {
        if (string.IsNullOrEmpty(text) || maxLength <= 0)
            return string.Empty;

        var newlineIndex = text.AsSpan().IndexOfAny('\r', '\n');
        var line = newlineIndex >= 0
            ? text.AsSpan(0, newlineIndex)
            : text.AsSpan();

        if (line.Length > maxLength)
            return line[..maxLength].ToString();

        return newlineIndex < 0 ? text : line.ToString();
    }

    private static string FormatDownloadingProgressText(DownloadProgress? download)
    {
        if (download is not { } progress)
            return "下载中……";

        var received = FormatBytes(progress.BytesReceived);
        var rate = FormatTransferRate(progress.BytesPerSecond);

        if (progress.TotalBytes is > 0)
        {
            var total = FormatBytes(progress.TotalBytes.Value);
            return rate.Length > 0
                ? $"下载中  {received} / {total}    {rate}"
                : $"下载中  {received} / {total}";
        }

        return rate.Length > 0
            ? $"下载中  {received}    {rate}"
            : $"下载中  {received}";
    }
}
