using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 合集中未安装的缺失插件。
/// </summary>
internal sealed record MissingPresetPlugin
(
    Guid                                  WorkingPluginID,
    string                                InternalName,
    bool                                  TargetEnabled,
    IReadOnlyList<MissingPluginCandidate> Candidates
);
