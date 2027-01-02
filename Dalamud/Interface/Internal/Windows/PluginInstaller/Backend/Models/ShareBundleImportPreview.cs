using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 解析 DP2/DP1 分享码后的导入预览快照。
/// </summary>
internal sealed record ShareBundleImportPreview
(
    string                             SuggestedFolderName,
    int                                TotalCount,
    int                                InstalledCount,
    IReadOnlyList<MissingFolderPlugin> MissingPlugins
);
