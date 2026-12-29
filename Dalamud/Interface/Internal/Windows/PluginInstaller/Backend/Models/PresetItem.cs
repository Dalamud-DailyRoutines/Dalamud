using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 单个自定义合集数据模型。
/// </summary>
internal sealed record PresetItem
(
    Guid                                          GUID,
    string                                        Name,
    bool                                          AutoApplyForCharacters,
    IReadOnlyList<(ulong ContentID, string Name)> EnabledCharacters,
    int                                           DeclaredCount,
    int                                           DeclaredEnabledCount,
    int                                           InstalledCount,
    int                                           InstalledEnabledCount,
    int                                           MatchingCount,
    int                                           MatchingRunningCount,
    int                                           PendingRunningCount,
    int                                           MissingCount,
    IReadOnlyList<PresetPluginItem>               Plugins,
    IReadOnlyList<MissingPresetPlugin>            MissingPlugins
);
