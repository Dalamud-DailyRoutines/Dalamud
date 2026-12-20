using System.Collections.Generic;
using System.Globalization;

using Dalamud.Plugin.Internal;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
/// 插件安装器纯文本与进度格式化工具（无 UI/ImGui 依赖）。
/// </summary>
internal static class PluginInstallerFormatting
{
    private const long BytesPerKilobyte = 1024;
    private const long BytesPerMegabyte = BytesPerKilobyte * 1024;
    private const long BytesPerGigabyte = BytesPerMegabyte * 1024;

    private static readonly string[] StripSuffixes =
    [
        "/pluginmaster.json",
        "/master.json",
        "/index.json",
    ];

    private static readonly Dictionary<string, string> KnownRepoDisplayNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["https://raw.githubusercontent.com/Dalamud-DailyRoutines/PluginDistD17/main/pluginmaster.json"] = "Daily Routines",
        ["https://plugins.atmoomen.top/pluginmaster.json"] = "AtmoOmen",
        ["https://gp.xuolu.com/love.json"] = "Nyy",
        ["https://raw.githubusercontent.com/extrant/DalamudPlugins/main/pluginmaster.json"] = "Siren",
        ["https://plogon.meowrs.com/cn"] = "MeowZWR (CN)",
        ["https://plogon.meowrs.com/pants"] = "MeowZWR (Pants)",
        ["https://raw.githubusercontent.com/RedAsteroid/DalamudPlugins/main/pluginmaster.json"] = "大刺猬",
        ["https://raw.githubusercontent.com/NiGuangOwO/DalamudPlugins/main/pluginmaster.json"] = "逆光喵",
        ["https://raw.githubusercontent.com/Karlin-Z/DalamudPlugins/refs/heads/main/pluginmaster.json"] = "Karlin",
        ["https://raw.githubusercontent.com/BlackCleaverLoli/MissFisher/refs/heads/main/MissFisher.json"] = "小戴 (MissFisher)",
        ["https://github.com/Nukoooo/DalamudPlugins/raw/dev/pluginmaster.json"] = "Nukoooo",
    };

    /// <summary>
    /// 将仓库地址格式化为适合界面展示的友好名称。
    /// </summary>
    /// <param name="repoUrl">仓库地址或特殊来源键。</param>
    /// <returns>友好仓库显示名称。</returns>
    public static string FormatRepoDisplayName(string? repoUrl)
    {
        if (string.IsNullOrWhiteSpace(repoUrl))
            return "未知仓库";

        var trimmed = repoUrl.Trim();
        if (string.Equals(trimmed, SpecialPluginSource.DevPlugin, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(trimmed, PluginInstallerBackend.DevPluginRepoKey, StringComparison.OrdinalIgnoreCase))
        {
            return "本地插件";
        }

        if (KnownRepoDisplayNames.TryGetValue(trimmed, out var knownName))
            return knownName;

        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
            (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            if (string.Equals(uri.Host, "raw.githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
            {
                var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
                if (segments.Length >= 2)
                    return $"{segments[0]}/{segments[1]}";
            }

            var path = uri.AbsolutePath;
            foreach (var suffix in StripSuffixes)
            {
                if (path.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    path = path[..^suffix.Length];
                    break;
                }
            }

            path = path.TrimEnd('/');
            return path.Length == 0 ? uri.Host : $"{uri.Host}{path}";
        }

        return trimmed;
    }

    /// <summary>
    /// 将 UTC 时间戳格式化为简短的中文相对时间文本。
    /// </summary>
    /// <param name="utcTime">目标 UTC 时间；为空时表示从未刷新。</param>
    /// <param name="nowUtc">可选参考当前时间，为空时使用 <see cref="DateTimeOffset.UtcNow"/>。</param>
    /// <returns>相对时间描述。</returns>
    public static string FormatRelativeTime(DateTimeOffset? utcTime, DateTimeOffset? nowUtc = null)
    {
        if (utcTime == null)
            return "从未刷新";

        var elapsed = (nowUtc ?? DateTimeOffset.UtcNow) - utcTime.Value;
        if (elapsed < TimeSpan.FromMinutes(1))
            return "刚刚";

        if (elapsed < TimeSpan.FromHours(1))
            return $"{(int)elapsed.TotalMinutes} 分钟前";

        if (elapsed < TimeSpan.FromDays(1))
            return $"{(int)elapsed.TotalHours} 小时前";

        return $"{(int)elapsed.TotalDays} 天前";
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
            PluginOperationStage.Completed   => "已完成",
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

    /// <summary>
    /// 将插件基础信息格式化为适合剪贴板复制的多行中文文本。
    /// </summary>
    /// <param name="displayName">插件显示名称。</param>
    /// <param name="internalName">插件内部名称。</param>
    /// <param name="versionText">当前版本文本。</param>
    /// <param name="availableUpdateVersion">可用更新版本文本（无更新时为空）。</param>
    /// <param name="channelLabel">渠道显示名称。</param>
    /// <param name="sourceDisplay">来源显示名称。</param>
    /// <param name="sourceUrlOrPath">来源仓库地址或本地路径（可选）。</param>
    /// <param name="apiLevel">Dalamud API 等级（非正数时不输出该行）。</param>
    /// <returns>以换行符分隔的插件信息文本。</returns>
    public static string FormatPluginCopyInfo(
        string displayName,
        string internalName,
        string versionText,
        string? availableUpdateVersion,
        string channelLabel,
        string sourceDisplay,
        string? sourceUrlOrPath,
        int apiLevel)
    {
        var versionValue = FormatVersionWithPrefix(versionText);
        if (!string.IsNullOrWhiteSpace(availableUpdateVersion))
            versionValue = $"{versionValue}（可更新至 {FormatVersionWithPrefix(availableUpdateVersion)}）";

        var lines = new List<string>(6)
        {
            $"名称：{displayName}",
            $"内部名：{internalName}",
            $"版本：{versionValue}",
            $"渠道：{channelLabel}",
        };

        if (apiLevel > 0)
            lines.Add($"API 等级：{apiLevel}");

        var trimmedSourceDisplay = sourceDisplay?.Trim() ?? string.Empty;
        var trimmedSourceUrlOrPath = sourceUrlOrPath?.Trim();
        var sourceLine = !string.IsNullOrWhiteSpace(trimmedSourceUrlOrPath) &&
                         !string.Equals(trimmedSourceUrlOrPath, trimmedSourceDisplay, StringComparison.OrdinalIgnoreCase)
            ? $"来源：{trimmedSourceDisplay} ({trimmedSourceUrlOrPath})"
            : $"来源：{trimmedSourceDisplay}";
        lines.Add(sourceLine);

        return string.Join('\n', lines);
    }

    private static string FormatVersionWithPrefix(string? version)
    {
        if (string.IsNullOrWhiteSpace(version))
            return "未知";

        var trimmed = version.Trim();
        return trimmed.StartsWith('v') || trimmed.StartsWith('V')
            ? trimmed
            : $"v{trimmed}";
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
