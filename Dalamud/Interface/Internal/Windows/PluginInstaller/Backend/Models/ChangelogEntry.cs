namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 更新日志条目数据模型。
/// </summary>
internal sealed record ChangelogEntry
(
    bool      IsDalamud,
    string?   PluginKey,
    string    Title,
    string    Version,
    string?   Author,
    string    Text,
    DateTime? DateUTC,
    string?   InternalName       = null,
    string?   IconURL            = null,
    string?   Dip17Channel       = null,
    string?   DevPluginDirectory = null
);
