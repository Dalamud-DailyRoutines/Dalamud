namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 插件命令摘要。
/// </summary>
internal sealed record PluginCommand
(
    string Command,
    string HelpMessage
);
