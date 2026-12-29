using Dalamud.Plugin.Internal;

namespace Dalamud.Interface.Internal.Windows.PluginInstaller.Backend.Models;

/// <summary>
/// 携带返回值的安装器命令执行结果。
/// </summary>
/// <typeparam name="T">成功时携带的值类型。</typeparam>
internal sealed record CommandResult<T>
(
    bool                Success,
    T?                  Value         = default,
    PluginErrorCategory ErrorCategory = PluginErrorCategory.None,
    string?             ErrorMessage  = null
)
{
    /// <summary>
    /// 创建带返回值的成功结果。
    /// </summary>
    /// <param name="value">返回值。</param>
    /// <returns>成功的命令结果。</returns>
    public static CommandResult<T> Ok(T value) =>
        new(true, value);

    /// <summary>
    /// 创建失败结果。
    /// </summary>
    /// <param name="message">失败提示消息。</param>
    /// <param name="category">错误分类。</param>
    /// <returns>失败的命令结果。</returns>
    public static CommandResult<T> Fail
    (
        string              message,
        PluginErrorCategory category = PluginErrorCategory.PreconditionFailed
    ) => new(false, default, category, message);
}
