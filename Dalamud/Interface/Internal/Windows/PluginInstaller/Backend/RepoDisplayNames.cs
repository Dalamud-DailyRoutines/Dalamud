using System.Collections.Frozen;
using System.Collections.Generic;
using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
///     仓库显示名称查找表：优先使用用户设置的名称，未设置时将仓库地址精简为易读的来源标识。
/// </summary>
internal sealed class RepoDisplayNames
{
    private readonly Dictionary<string, string> customNames = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    ///     Initializes a new instance of the <see cref="RepoDisplayNames" /> class.
    /// </summary>
    /// <param name="config">Dalamud 配置。</param>
    public RepoDisplayNames(DalamudConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);

        foreach (var repo in config.RepoList)
        {
            if (!string.IsNullOrWhiteSpace(repo.Url) && !string.IsNullOrWhiteSpace(repo.Name))
                customNames.TryAdd(repo.Url.Trim(), repo.Name.Trim());
        }
    }

    /// <summary>
    ///     获取用户为仓库设置的名称。
    /// </summary>
    /// <param name="repoURL">仓库地址。</param>
    /// <returns>自定义名称；未设置时返回 <see langword="null" />。</returns>
    public string? FindCustomName(string repoURL) => customNames.GetValueOrDefault(repoURL.Trim());

    /// <summary>
    ///     获取适合界面展示的仓库名称。
    /// </summary>
    /// <param name="repoURL">仓库地址或特殊来源键。</param>
    /// <returns>自定义名称；未设置时为精简后的来源标识。</returns>
    public string Resolve(string? repoURL)
    {
        if (string.IsNullOrWhiteSpace(repoURL))
            return "未知仓库";

        var trimmed = repoURL.Trim();

        if (string.Equals(trimmed, SpecialPluginSource.DevPlugin,     StringComparison.OrdinalIgnoreCase) ||
            string.Equals(trimmed, PluginCatalog.DEV_PLUGIN_REPO_KEY, StringComparison.OrdinalIgnoreCase))
            return "本地插件";

        return FindCustomName(trimmed) ?? FormatShortURL(trimmed);
    }

    private static string FormatShortURL(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            return url;

        var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);

        if (CodeHosts.Contains(uri.Host))
        {
            return segments.Length switch
            {
                >= 2 => $"{segments[0]}/{segments[1]}",
                1    => segments[0],
                _    => uri.Host
            };
        }

        if (segments.Length    == 1    &&
            segments[0].Length <= 16   &&
            !segments[0].Contains('.') &&
            !ManifestSegments.Contains(segments[0]))
            return $"{uri.Host}/{segments[0]}";

        return uri.Host;
    }

    #region 常量

    private static readonly FrozenSet<string> CodeHosts = FrozenSet.ToFrozenSet
    (
        [
            "github.com",
            "raw.githubusercontent.com",
            "gist.githubusercontent.com",
            "gitlab.com",
            "gitee.com",
            "codeberg.org"
        ],
        StringComparer.OrdinalIgnoreCase
    );

    private static readonly FrozenSet<string> ManifestSegments = FrozenSet.ToFrozenSet
    (
        [
            "pluginmaster",
            "repo",
            "master",
            "plugins",
            "manifest"
        ],
        StringComparer.OrdinalIgnoreCase
    );

    #endregion
}
