using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 合集管理视图整体概览。
/// </summary>
internal sealed record PresetOverview
(
    IReadOnlyList<PresetItem> Presets,
    bool                      IsBusy,
    ulong                     CurrentCharacterContentID,
    string?                   CurrentCharacterName,
    string?                   CurrentCharacterServerName
);
