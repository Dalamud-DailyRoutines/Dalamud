using System.Collections.Generic;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件详情视图数据模型。
/// </summary>
internal sealed record PluginDetail
(
    PluginRow                              Summary,
    string?                                Description,
    IReadOnlyList<string>                  ImageURLs,
    IReadOnlyList<PluginCommand>           Commands,
    string?                                InstalledChangelog,
    string?                                AvailableUpdateChangelog,
    string?                                RepoHomeURL,
    string?                                DLLPath,
    string?                                WorkingPluginIDText,
    string?                                SanitizedNamespace,
    bool                                   HasConfigFile,
    bool                                   HasConfigDir,
    bool                                   SupportsProfiles,
    bool                                   AcceptsFeedback,
    bool                                   TestingOptIn,
    bool                                   ShouldWarnOnDisableTesting,
    bool                                   DevStartOnBoot,
    bool                                   DevAutoReload,
    bool                                   DevNotifyErrors,
    IReadOnlyList<string>                  MemberPresetNames,
    IReadOnlyList<PluginProfileMembership> Profiles,
    bool                                   HasLoadedCommands,
    string                                 RepoDisplayName            = "",
    string                                 ChannelLabel               = "",
    string?                                InstalledFromOtherRepoName = null,
    string?                                FeedbackMessage            = null,
    IReadOnlyList<string>?                 Tags                       = null
);
