using Dalamud.Plugin.Internal.Types;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件仓库状态摘要。
/// </summary>
internal sealed record RepoStatus
(
    string                RepoURL,
    string                DisplayName,
    PluginRepositoryState State,
    DateTimeOffset?       LastSuccessUTC,
    string?               LastError,
    int                   PluginCount,
    RepoPinMode           PinMode
);
