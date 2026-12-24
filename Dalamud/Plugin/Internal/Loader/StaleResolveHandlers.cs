using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Threading;
using Dalamud.Logging.Internal;

namespace Dalamud.Plugin.Internal.Loader;

/// <summary>
/// 隔离已停用的插件遗留在进程级解析事件上的处理程序。
/// </summary>
/// <remarks>
/// 这些事件由所有插件共用。插件卸载或加载失败后若没有退订，其他插件查找资源或程序集时仍会调用它，
/// 可能得到旧版本的结果；如果它所在的模块初始化失败，每次调用都会抛出异常。
/// <para>
/// <see cref="AppDomain"/> 的处理程序会在原位置换成包装，只处理针对该插件程序集的请求，因为插件残留的线程和终结器可能仍需要它。
/// 默认加载上下文的事件无法可靠判断请求来自哪个插件，因此直接移除处理程序。
/// </para>
/// <para>
/// 原处理程序会一直保留引用，避免旧程序集被提前回收。否则加固插件的新版本可能分配到旧模块的地址，导致进程崩溃。
/// </para>
/// </remarks>
internal static class StaleResolveHandlers
{
    private static readonly ModuleLog Log = new(nameof(StaleResolveHandlers));

    // 只用于让原处理程序及其程序集保持存活。
    private static readonly ConcurrentQueue<List<Delegate>> Retired = new();

    /// <summary>
    /// 让属于指定插件的处理程序不再响应其他插件的请求。
    /// </summary>
    /// <param name="context">已停用的插件加载上下文。</param>
    public static void Isolate(AssemblyLoadContext context)
    {
        try
        {
            Replace(context, nameof(AppDomain.ResourceResolve), ref ResourceResolve(null), Wrap);
            Replace(context, nameof(AppDomain.AssemblyResolve), ref AssemblyResolve(null), Wrap);
            Replace(context, nameof(AppDomain.TypeResolve), ref TypeResolve(null), Wrap);
            Replace(context, nameof(AssemblyLoadContext.Resolving), ref Resolving(AssemblyLoadContext.Default));
            Replace(context, nameof(AssemblyLoadContext.ResolvingUnmanagedDll), ref ResolvingUnmanagedDll(AssemblyLoadContext.Default));
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "隔离 {ContextName} 遗留的解析事件处理程序时出错", context.Name ?? "???");
        }

        ResolveEventHandler Wrap(ResolveEventHandler old) => (sender, args) =>
        {
            // 来源为空的请求无法确认归属，按其他插件处理，避免把旧程序集交给它们。
            if (!BelongsTo(context, args.RequestingAssembly))
                return null;

            try
            {
                return old(sender, args);
            }
            catch
            {
                // 其他插件遍历程序集时也会查询旧程序集，而处理程序此时可能已经失效，按找不到处理。
                return null;
            }
        };
    }

    private static void Replace<T>(AssemblyLoadContext context, string eventName, ref T? handlers, Func<T, T>? wrap = null)
        where T : Delegate
    {
        while (Volatile.Read(ref handlers) is { } current)
        {
            var list = current.GetInvocationList();
            var stale = new List<Delegate>();

            for (var i = 0; i < list.Length; i++)
            {
                if (!BelongsTo(context, list[i]))
                    continue;

                stale.Add(list[i]);
                list[i] = wrap?.Invoke((T)list[i])!;
            }

            if (stale.Count == 0)
                return;

            // 期间若有其他线程增减订阅，则按最新的列表重来。
            if (!ReferenceEquals(Interlocked.CompareExchange(ref handlers, (T?)Delegate.Combine(list), current), current))
                continue;

            Retired.Enqueue(stale);
            Log.Warning("{ContextName} 遗留了 {Count} 个 {EventName} 处理程序，已隔离", context.Name ?? "???", stale.Count, eventName);
            return;
        }
    }

    private static bool BelongsTo(AssemblyLoadContext context, Delegate handler, bool forwarded = false)
    {
        // 实例方法可能继承自共享程序集，还要看对象的类型。静态方法绑定的首个参数可能来自其他插件，不能作为依据。
        var method = handler.Method.Module.Assembly;
        var target = handler.Method.IsStatic ? method : handler.Target?.GetType().Assembly ?? method;

        // 方法和目标都来自共享程序集（例如动态方法）时，沿用外层转发委托的归属。
        var owned = BelongsTo(context, method) || BelongsTo(context, target) || (forwarded && IsShared(method) && IsShared(target));

        // 用委托创建的委托只负责转发，归属取决于内层的全部目标。
        return handler.Target is Delegate inner && typeof(Delegate).IsAssignableFrom(handler.Method.DeclaringType)
                   ? Array.TrueForAll(inner.GetInvocationList(), item => BelongsTo(context, item, owned))
                   : owned;
    }

    // 插件自行定义的子加载上下文（例如用来加载子模块）也算作该插件的一部分。上下文已被回收时无法确认归属，不作处理。
    private static bool BelongsTo(AssemblyLoadContext context, Assembly? assembly)
    {
        var owner = assembly == null ? null : AssemblyLoadContext.GetLoadContext(assembly);
        return owner == context ||
               (owner != null && owner != AssemblyLoadContext.Default && BelongsTo(context, owner.GetType().Assembly));
    }

    // 位于默认加载上下文，或与 Dalamud 位于同一上下文。
    private static bool IsShared(Assembly assembly)
    {
        var owner = AssemblyLoadContext.GetLoadContext(assembly);
        return owner == AssemblyLoadContext.Default || owner == AssemblyLoadContext.GetLoadContext(typeof(StaleResolveHandlers).Assembly);
    }

    // 公开的事件无法读取订阅列表，也无法在原位置替换，因此直接访问运行时的事件字段。
    [UnsafeAccessor(UnsafeAccessorKind.StaticField, Name = "ResourceResolve")]
    private static extern ref ResolveEventHandler? ResourceResolve(AssemblyLoadContext? context);

    [UnsafeAccessor(UnsafeAccessorKind.StaticField, Name = "AssemblyResolve")]
    private static extern ref ResolveEventHandler? AssemblyResolve(AssemblyLoadContext? context);

    [UnsafeAccessor(UnsafeAccessorKind.StaticField, Name = "TypeResolve")]
    private static extern ref ResolveEventHandler? TypeResolve(AssemblyLoadContext? context);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_resolving")]
    private static extern ref Func<AssemblyLoadContext, AssemblyName, Assembly?>? Resolving(AssemblyLoadContext context);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_resolvingUnmanagedDll")]
    private static extern ref Func<Assembly, string, nint>? ResolvingUnmanagedDll(AssemblyLoadContext context);
}
