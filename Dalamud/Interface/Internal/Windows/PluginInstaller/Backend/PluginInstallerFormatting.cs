using System.Collections.Generic;
using System.Globalization;
using Dalamud.Plugin.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
/// 插件安装器纯文本与进度格式化工具（无 UI/ImGui 依赖）。
/// </summary>
internal static class PluginInstallerFormatting
{
    /// <summary>
    /// 将 UTC 时间戳格式化为简短的中文相对时间文本。
    /// </summary>
    /// <param name="utcTime">目标 UTC 时间；为空时表示从未刷新。</param>
    /// <param name="nowUTC">可选参考当前时间，为空时使用 <see cref="DateTimeOffset.UtcNow"/>。</param>
    /// <returns>相对时间描述。</returns>
    public static string FormatRelativeTime(DateTimeOffset? utcTime, DateTimeOffset? nowUTC = null)
    {
        if (utcTime == null)
            return "从未刷新";

        var elapsed = (nowUTC ?? DateTimeOffset.UtcNow) - utcTime.Value;
        if (elapsed < TimeSpan.FromMinutes(1))
            return "刚刚";

        if (elapsed < TimeSpan.FromHours(1))
            return $"{(int)elapsed.TotalMinutes} 分钟前";

        return elapsed < TimeSpan.FromDays(1) ?
                   $"{(int)elapsed.TotalHours} 小时前" :
                   $"{(int)elapsed.TotalDays} 天前";
    }

    /// <summary>
    /// 将字节数格式化为人类可读的容量字符串。
    /// </summary>
    /// <param name="bytes">字节数。</param>
    /// <returns>格式化后的容量文本。</returns>
    public static string FormatBytes(long bytes)
    {
        if (bytes < 0)
            bytes = 0;

        return bytes switch
        {
            < BYTES_PER_KILOBYTE => string.Create(CultureInfo.InvariantCulture, $"{bytes} B"),
            < BYTES_PER_MEGABYTE => string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)BYTES_PER_KILOBYTE:0.0} KB"),
            < BYTES_PER_GIGABYTE => string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)BYTES_PER_MEGABYTE:0.0} MB"),
            _                    => string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)BYTES_PER_GIGABYTE:0.00} GB")
        };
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
    public static string FormatOperationProgressText(PluginOperationStage stage, DownloadProgress? download) => stage switch
    {
        PluginOperationStage.Queued      => "等待执行",
        PluginOperationStage.Downloading => FormatDownloadingProgressText(download),
        PluginOperationStage.Extracting  => "正在解压",
        PluginOperationStage.Unloading   => "正在卸载",
        PluginOperationStage.Installing  => "正在安装",
        PluginOperationStage.Loading     => "正在加载",
        PluginOperationStage.Completed   => "已完成",
        PluginOperationStage.Failed      => "操作失败",
        PluginOperationStage.Canceled    => "已取消",
        _                                => string.Empty
    };

    /// <summary>
    /// 获取插件操作类型的中文显示名称。
    /// </summary>
    /// <param name="kind">操作类型。</param>
    /// <returns>中文操作名。</returns>
    public static string FormatOperationKindLabel(PluginOperationKind kind) => kind switch
    {
        PluginOperationKind.Install     => "安装",
        PluginOperationKind.Update      => "更新",
        PluginOperationKind.Enable      => "启用",
        PluginOperationKind.Disable     => "禁用",
        PluginOperationKind.Reload      => "重载",
        PluginOperationKind.Uninstall   => "卸载",
        PluginOperationKind.ResetConfig => "重置数据",
        _                               => string.Empty
    };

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
        var line = newlineIndex >= 0 ?
                       text.AsSpan(0, newlineIndex) :
                       text.AsSpan();

        if (line.Length > maxLength)
            return line[..maxLength].ToString();

        return newlineIndex < 0 ?
                   text :
                   line.ToString();
    }

    /// <summary>
    /// 将插件基础信息格式化为适合剪贴板复制的多行中文文本。
    /// </summary>
    /// <param name="displayName">插件显示名称。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="versionText">当前版本文本。</param>
    /// <param name="availableUpdateVersion">可用更新版本文本（无更新时为空）。</param>
    /// <param name="channelLabel">渠道显示名称。</param>
    /// <param name="sourceDisplay">来源显示名称。</param>
    /// <param name="sourceURLOrPath">来源仓库地址或本地路径（可选）。</param>
    /// <param name="apiLevel">Dalamud API 等级（非正数时不输出该行）。</param>
    /// <returns>以换行符分隔的插件信息文本。</returns>
    public static string FormatPluginCopyInfo
    (
        string  displayName,
        string  internalName,
        string  versionText,
        string? availableUpdateVersion,
        string  channelLabel,
        string  sourceDisplay,
        string? sourceURLOrPath,
        int     apiLevel
    )
    {
        var versionValue = FormatVersionWithPrefix(versionText);
        if (!string.IsNullOrWhiteSpace(availableUpdateVersion))
            versionValue = $"{versionValue}（可更新至 {FormatVersionWithPrefix(availableUpdateVersion)}）";

        var lines = new List<string>(6)
        {
            $"名称：{displayName}",
            $"内部名：{internalName}",
            $"版本：{versionValue}",
            $"渠道：{channelLabel}"
        };

        if (apiLevel > 0)
            lines.Add($"API 等级：{apiLevel}");

        var trimmedSourceDisplay   = sourceDisplay?.Trim() ?? string.Empty;
        var trimmedSourceURLOrPath = sourceURLOrPath?.Trim();
        var sourceLine = !string.IsNullOrWhiteSpace(trimmedSourceURLOrPath) &&
                         !string.Equals(trimmedSourceURLOrPath, trimmedSourceDisplay, StringComparison.OrdinalIgnoreCase) ?
                             $"来源：{trimmedSourceDisplay} ({trimmedSourceURLOrPath})" :
                             $"来源：{trimmedSourceDisplay}";
        lines.Add(sourceLine);

        return string.Join('\n', lines);
    }

    private static string FormatVersionWithPrefix(string? version)
    {
        if (string.IsNullOrWhiteSpace(version))
            return "未知";

        var trimmed = version.Trim();
        return trimmed.StartsWith('v') || trimmed.StartsWith('V') ?
                   trimmed :
                   $"v{trimmed}";
    }

    private static string FormatDownloadingProgressText(DownloadProgress? download)
    {
        if (download is not { } progress)
            return "下载中……";

        var received = FormatBytes(progress.BytesReceived);
        var rate     = FormatTransferRate(progress.BytesPerSecond);

        if (progress.TotalBytes is > 0)
        {
            var total = FormatBytes(progress.TotalBytes.Value);
            return rate.Length > 0 ?
                       $"下载中  {received} / {total}    {rate}" :
                       $"下载中  {received} / {total}";
        }

        return rate.Length > 0 ?
                   $"下载中  {received}    {rate}" :
                   $"下载中  {received}";
    }

    #region 常量

    private const long BYTES_PER_KILOBYTE = 1024;
    private const long BYTES_PER_MEGABYTE = BYTES_PER_KILOBYTE * 1024;
    private const long BYTES_PER_GIGABYTE = BYTES_PER_MEGABYTE * 1024;

    #endregion
}
