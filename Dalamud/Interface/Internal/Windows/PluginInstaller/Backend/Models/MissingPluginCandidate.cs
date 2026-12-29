namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 合集缺失插件的可安装候选来源。
/// </summary>
internal sealed record MissingPluginCandidate
(
    string PluginKey,
    string RepoURL,
    string RepoDisplayName,
    string Version,
    string DisplayName
);
