using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using Dalamud.Logging.Internal;
using Dalamud.Plugin.Internal.Loader;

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

    // 每个子上下文只订阅一次。弱键不会阻止普通模块被回收。
    private static readonly ConditionalWeakTable<AssemblyLoadContext, AssemblyLoadContext> ChildOwners = new();
    private static readonly ConcurrentQueue<WeakReference<AssemblyLoadContext>> UnloadedChildren = new();

    internal static bool TryTrackChild(AssemblyLoadContext child)
    {
        if (ChildOwners.TryGetValue(child, out _))
            return true;

        // 自定义上下文由插件或其子模块定义。通用上下文仅在明确的插件反射作用域中跟踪。
        var owner = child.GetType() == typeof(AssemblyLoadContext)
                        ? AssemblyLoadContext.CurrentContextualReflectionContext
                        : AssemblyLoadContext.GetLoadContext(child.GetType().Assembly);
        if (owner == null || (owner is not ManagedLoadContext && !ChildOwners.TryGetValue(owner, out _)))
            return false;

        if (!ChildOwners.TryAdd(child, owner))
            return true;

        child.Unloading += static context =>
        {
            RemoveFrom(context);
            // 子模块自行调用 Unload，后面的 Unloading 处理程序仍可能重新订阅。
            UnloadedChildren.Enqueue(new(context));
        };

        RemoveUnloadedChildren();
        return true;
    }

    /// <summary>在下一次加载插件或子模块前补查上次卸载的子上下文。</summary>
    internal static void RemoveUnloadedChildren()
    {
        // Unloading 返回后运行时才从 All 中移除上下文。并发加载不能提前消耗这次补查。
        for (var remaining = UnloadedChildren.Count; remaining > 0 && UnloadedChildren.TryDequeue(out var reference); remaining--)
        {
            if (!reference.TryGetTarget(out var context))
                continue;

            if (AssemblyLoadContext.All.Contains(context, ReferenceEqualityComparer.Instance))
                UnloadedChildren.Enqueue(reference);
            else
                RemoveFrom(context);
        }
    }

    /// <summary>
    /// 移除方法或目标实例属于指定插件加载上下文的解析处理程序。
    /// </summary>
    /// <param name="context">即将停用的插件加载上下文。</param>
    public static void RemoveFrom(AssemblyLoadContext? context)
    {
        if (context == null || context == AssemblyLoadContext.Default)
            return;

        Remove<ResolveEventHandler>(context, nameof(AppDomain.ResourceResolve), static handler => AppDomain.CurrentDomain.ResourceResolve -= handler);
        Remove<ResolveEventHandler>(context, nameof(AppDomain.AssemblyResolve), static handler => AppDomain.CurrentDomain.AssemblyResolve -= handler);
        Remove<ResolveEventHandler>(context, nameof(AppDomain.TypeResolve), static handler => AppDomain.CurrentDomain.TypeResolve -= handler);
        Remove<Func<AssemblyLoadContext, AssemblyName, Assembly?>>(
            context, "_resolving", static handler => AssemblyLoadContext.Default.Resolving -= handler, AssemblyLoadContext.Default);
        Remove<Func<Assembly, string, nint>>(
            context, "_resolvingUnmanagedDll", static handler => AssemblyLoadContext.Default.ResolvingUnmanagedDll -= handler, AssemblyLoadContext.Default);
    }

    private static bool BelongsTo(Delegate handler, AssemblyLoadContext context)
    {
        // 共享基类和泛型的定义可能在默认上下文中，实际接收者或类型实参才属于插件。
        var method = handler.Method;
        return (handler.Target is { } target && MatchesType(target.GetType())) ||
               MatchesAssembly(method.Module.Assembly) ||
               (method.DeclaringType is { IsConstructedGenericType: true } type && MatchesType(type)) ||
               (method.IsGenericMethod && method.GetGenericArguments().Any(MatchesType));

        bool MatchesType(Type type)
        {
            while (type.HasElementType)
                type = type.GetElementType()!;

            return MatchesAssembly(type.Assembly) ||
                   (type.IsConstructedGenericType && type.GetGenericArguments().Any(MatchesType));
        }

        bool MatchesAssembly(Assembly assembly)
        {
            if (!assembly.IsCollectible)
                return false;

            // 卸载父插件时也补查嵌套子模块在 Unloading 期间留下的回调。
            var owner = AssemblyLoadContext.GetLoadContext(assembly);
            while (owner != null)
            {
                if (owner == context)
                    return true;

                if (!ChildOwners.TryGetValue(owner, out owner))
                    break;
            }

            return false;
        }
    }

    private static void Remove<T>(AssemblyLoadContext context, string eventName, Action<T> remove, AssemblyLoadContext? source = null)
        where T : Delegate
    {
        try
        {
            // AppDomain 的事件由静态字段实现，默认上下文的事件使用实例字段。退订仍走公开 API。
            var flags = source == null ? BindingFlags.Static : BindingFlags.Instance;
            var field = typeof(AssemblyLoadContext).GetField(eventName, flags | BindingFlags.NonPublic);
            if (field == null)
            {
                Log.Warning("找不到事件 {EventName}，无法检查残留的处理程序", eventName);
                return;
            }

            if (field.GetValue(source) is not T handlers)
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
