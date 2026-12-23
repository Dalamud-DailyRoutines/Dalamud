using System.Reflection;
using System.Runtime.Loader;
using Dalamud.Logging.Internal;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// 清理插件卸载或加载失败后遗留的进程级解析事件处理程序。
/// </summary>
/// <remarks>
/// 这些事件由所有插件共用，残留的委托可能阻止加载上下文被回收。
/// 如果处理程序所在的模块初始化失败，其他插件解析资源或程序集时也可能收到异常。
/// </remarks>
internal static class ResolveHandlerCleaner
{
    private static readonly ModuleLog Log = new(nameof(ResolveHandlerCleaner));

    /// <summary>
    /// 移除方法或目标实例属于指定插件加载上下文的解析处理程序。
    /// </summary>
    /// <param name="context">即将停用的插件加载上下文。</param>
    public static void RemoveFrom(AssemblyLoadContext? context)
    {
        if (context == null || context == AssemblyLoadContext.Default)
            return;

        Remove(context, nameof(AppDomain.ResourceResolve), static handler => AppDomain.CurrentDomain.ResourceResolve -= handler);
        Remove(context, nameof(AppDomain.AssemblyResolve), static handler => AppDomain.CurrentDomain.AssemblyResolve -= handler);
        Remove(context, nameof(AppDomain.TypeResolve), static handler => AppDomain.CurrentDomain.TypeResolve -= handler);
    }

    // 共享基类的方法可能在默认上下文中，而实际接收调用的派生类实例属于插件。
    private static bool BelongsTo(ResolveEventHandler handler, AssemblyLoadContext context)
        => (handler.Target is { } target && AssemblyLoadContext.GetLoadContext(target.GetType().Assembly) == context) ||
           AssemblyLoadContext.GetLoadContext(handler.Method.Module.Assembly) == context;

    private static void Remove(AssemblyLoadContext context, string eventName, Action<ResolveEventHandler> remove)
    {
        try
        {
            // AppDomain 上的这些事件由 AssemblyLoadContext 的静态事件实现，运行时没有提供公开的枚举方法。
            var field = typeof(AssemblyLoadContext).GetField(eventName, BindingFlags.Static | BindingFlags.NonPublic);
            if (field == null)
            {
                Log.Warning("找不到事件 {EventName}，无法检查残留的处理程序", eventName);
                return;
            }

            if (field.GetValue(null) is not ResolveEventHandler handlers)
                return;

            foreach (var handler in Delegate.EnumerateInvocationList(handlers))
            {
                try
                {
                    if (!BelongsTo(handler, context))
                        continue;

                    remove(handler);
                    Log.Information("已移除 {ContextName} 残留的 {EventName} 处理程序", context.Name ?? "???", eventName);
                }
                catch (Exception ex)
                {
                    Log.Warning(ex, "无法移除 {EventName} 的一个处理程序，继续检查其他处理程序", eventName);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "清理 {EventName} 的残留处理程序时出错", eventName);
        }
    }
}
