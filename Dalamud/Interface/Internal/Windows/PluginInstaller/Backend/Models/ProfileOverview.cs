using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件方案与角色绑定的整体只读快照。
/// </summary>
internal sealed record ProfileOverview
(
    Guid                                       ActiveProfileGUID,
    string                                     ActiveProfileName,
    IReadOnlyList<ProfileItem>                 Profiles,
    IReadOnlyList<CharacterProfileBindingItem> Bindings,
    ulong                                      CurrentCharacterContentID,
    string?                                    CurrentCharacterName,
    string?                                    CurrentCharacterServerName,
    bool                                       IsBusy
);
