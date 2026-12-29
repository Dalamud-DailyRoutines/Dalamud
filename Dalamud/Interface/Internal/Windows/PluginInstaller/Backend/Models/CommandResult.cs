using Dalamud.Plugin.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 安装器命令执行结果。
/// </summary>
internal sealed record CommandResult
(
    bool                Success,
    Guid?               OperationID          = null,
    PluginErrorCategory ErrorCategory        = PluginErrorCategory.None,
    string?             ErrorMessage         = null,
    bool                WarnTestingDowngrade = false
)
{
    /// <summary>
    /// 创建成功结果。
    /// </summary>
    /// <param name="operationID">可选操作 ID。</param>
    /// <returns>成功的命令结果。</returns>
    public static CommandResult Ok(Guid? operationID = null) =>
        new(true, operationID);

    /// <summary>
    /// 创建前置条件或执行失败结果。
    /// </summary>
    /// <param name="message">失败提示消息。</param>
    /// <param name="category">错误分类。</param>
    /// <param name="operationID">可选操作 ID。</param>
    /// <returns>失败的命令结果。</returns>
    public static CommandResult Fail
    (
        string              message,
        PluginErrorCategory category    = PluginErrorCategory.PreconditionFailed,
        Guid?               operationID = null
    ) => new(false, operationID, category, message);
}
