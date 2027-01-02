namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 设置插件测试版订阅状态的结果。
/// </summary>
internal sealed record SetTestingOptInResult
(
    bool    Success,
    bool    ShouldWarnDowngrade,
    string? ErrorMessage = null
);
