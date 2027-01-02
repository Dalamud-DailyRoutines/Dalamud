using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 分享包或文件夹中尚未安装的缺失插件条目及其可用仓库候选列表。
/// </summary>
internal sealed record MissingFolderPlugin
(
    string                                InternalName,
    string?                               PreferredRepoURL,
    IReadOnlyList<MissingPluginCandidate> Candidates
);
