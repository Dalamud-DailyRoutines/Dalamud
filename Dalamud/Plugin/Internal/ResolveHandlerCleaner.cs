using System.Reflection;
using System.Runtime.Loader;
using Dalamud.Logging.Internal;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// 移除加载失败的插件留在进程级解析事件上的处理程序。
/// </summary>
/// <remarks>
/// 这些事件由所有插件共用。处理程序所在的模块如果初始化失败，每次调用都会抛出异常，
/// 其他插件只要查询一个不存在的资源或程序集就会受到影响。
/// </remarks>
internal static class ResolveHandlerCleaner
{
    private static readonly ModuleLog Log = new(nameof(ResolveHandlerCleaner));

    /// <summary>
    /// 移除指定插件注册的全部解析处理程序。
    /// </summary>
    /// <param name="pluginAssembly">插件的主程序集。</param>
    public static void RemoveFrom(Assembly pluginAssembly)
    {
        var context = AssemblyLoadContext.GetLoadContext(pluginAssembly);
        if (context == null || context == AssemblyLoadContext.Default)
            return;

        var domain = AppDomain.CurrentDomain;
        Remove(context, "ResourceResolve", handler => domain.ResourceResolve -= handler);
        Remove(context, "AssemblyResolve", handler => domain.AssemblyResolve -= handler);
        Remove(context, "TypeResolve", handler => domain.TypeResolve         -= handler);
    }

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

            foreach (var handler in handlers.GetInvocationList())
            {
                if (AssemblyLoadContext.GetLoadContext(handler.Method.Module.Assembly) != context)
                    continue;

                remove((ResolveEventHandler)handler);
                Log.Information("已移除 {ContextName} 残留的 {EventName} 处理程序", context.Name ?? "???", eventName);
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "清理 {EventName} 的残留处理程序时出错", eventName);
        }
    }
}
