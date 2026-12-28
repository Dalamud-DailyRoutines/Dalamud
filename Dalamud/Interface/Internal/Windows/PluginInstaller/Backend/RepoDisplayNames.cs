using System.Collections.Generic;

using Dalamud.Configuration.Internal;
using Dalamud.Plugin.Internal.Types.Manifest;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend;

/// <summary>
/// 仓库显示名称查找表：优先使用用户设置的名称，未设置时直接显示仓库地址。
/// </summary>
internal sealed class RepoDisplayNames
{
    private readonly Dictionary<string, string> customNames = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Initializes a new instance of the <see cref="RepoDisplayNames"/> class.
    /// </summary>
    /// <param name="config">Dalamud 配置。</param>
    public RepoDisplayNames(DalamudConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);

        foreach (var repo in config.RepoList)
        {
            if (!string.IsNullOrWhiteSpace(repo.Url) && !string.IsNullOrWhiteSpace(repo.Name))
                this.customNames.TryAdd(repo.Url.Trim(), repo.Name.Trim());
        }
    }

    /// <summary>
    /// 获取用户为仓库设置的名称。
    /// </summary>
    /// <param name="repoUrl">仓库地址。</param>
    /// <returns>自定义名称；未设置时返回 <see langword="null"/>。</returns>
    public string? FindCustomName(string repoUrl) => this.customNames.GetValueOrDefault(repoUrl.Trim());

    /// <summary>
    /// 获取适合界面展示的仓库名称。
    /// </summary>
    /// <param name="repoUrl">仓库地址或特殊来源键。</param>
    /// <returns>自定义名称；未设置时为仓库地址。</returns>
    public string Resolve(string? repoUrl)
    {
        if (string.IsNullOrWhiteSpace(repoUrl))
            return "未知仓库";

        var trimmed = repoUrl.Trim();
        if (string.Equals(trimmed, SpecialPluginSource.DevPlugin, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(trimmed, PluginInstallerBackend.DEV_PLUGIN_REPO_KEY, StringComparison.OrdinalIgnoreCase))
        {
            return "本地插件";
        }

        return this.FindCustomName(trimmed) ?? trimmed;
    }
}
