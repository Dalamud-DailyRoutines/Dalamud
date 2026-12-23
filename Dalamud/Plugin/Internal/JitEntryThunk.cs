using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;
using Dalamud.Logging.Internal;
using Windows.Win32;
using Windows.Win32.System.Memory;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// 在 Harmony 接管的 JIT 入口前插入原生跳转，使加固插件仍能完成模块初始化。
/// </summary>
/// <remarks>
/// .NET Reactor 的 NecroBit 会把 compileMethod 的入口转换成自己的委托类型。如果入口来自 Harmony（MonoMod）的托管委托，
/// CLR 会忽略请求的类型，原样返回 MonoMod 的委托，模块初始化随即抛出 <see cref="NullReferenceException"/>。
/// 换成原生跳转的地址后，CLR 会按请求的类型新建委托，而调用仍会到达 MonoMod。
/// </remarks>
internal static unsafe class JitEntryThunk
{
    private const int ThunkSize = 12;

    private static readonly ModuleLog Log = new(nameof(JitEntryThunk));

    // ICorJitCompiler 虚表的第一项，即 compileMethod。
    private static readonly nint* Slot = FindSlot();

    // 之后安装的钩子会保存跳转的地址，无从得知何时不再使用，因此生效过的跳转和它指向的委托都要保留到进程退出。
    // 同一个委托只分配一次。
    private static readonly Dictionary<nint, (nint Thunk, Delegate Callback)> Thunks = [];

    /// <summary>
    /// 获取当前的 JIT 入口。找不到入口时为 0。
    /// </summary>
    public static nint Entry => Slot == null ? 0 : Volatile.Read(ref *Slot);

    /// <summary>
    /// 如果 JIT 入口是托管委托，就在前面插入原生跳转，否则不做改动。
    /// </summary>
    /// <remarks>失败时只记录警告。并非所有加固插件都受影响，不应因此阻止加载。</remarks>
    public static void Isolate()
    {
        if (Slot == null)
        {
            Log.Warning("找不到 JIT 入口，跳过隔离");
            return;
        }

        try
        {
            Delegate? isolated = null;
            lock (Thunks)
            {
                // 其他组件可能同时改写入口。此时需要重新检查新的入口，不能覆盖它。
                for (var attempt = 0; attempt < 3 && isolated == null; attempt++)
                {
                    var target = Entry;

                    // 只有托管委托的指针会忽略请求的类型，原生入口和已有的跳转都会得到 Action。这里只检查类型，不会调用。
                    var callback = Marshal.GetDelegateForFunctionPointer(target, typeof(Action));
                    if (callback is null or Action)
                        return;

                    if (TryReplace(target, callback))
                        isolated = callback;
                }
            }

            if (isolated == null)
                Log.Warning("JIT 入口正被其他组件反复改写，跳过隔离");
            else
                Log.Information("JIT 入口已被 {Callback} 接管，已插入原生跳转", isolated.GetType().FullName ?? "???");
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "无法隔离 JIT 入口，部分加固插件可能加载失败");
        }
    }

    private static nint* FindSlot()
    {
        // 静态初始化失败后不会重试，异常会让所有加固插件都无法加载，因此不能抛出。
        try
        {
            // 只查找已加载的模块，避免意外加载另一份 clrjit。
            var module = PInvoke.GetModuleHandle("clrjit.dll");
            if (module.IsNull)
                return null;

            if (!NativeLibrary.TryGetExport((nint)module.Value, "getJit", out var getJit))
                return null;

            var compiler = ((delegate* unmanaged<nint**>)getJit)();
            return compiler == null ? null : *compiler;
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "查找 JIT 入口时出错");
            return null;
        }
    }

    private static bool TryReplace(nint target, Delegate callback)
    {
        // 委托由字典持有，其地址不会被回收后复用。
        if (Thunks.TryGetValue(target, out var existing))
            return TryExchange(target, existing.Thunk);

        // 先登记再替换，确保跳转生效时委托已有引用。提前预留空间，避免创建跳转后登记失败。
        Thunks.EnsureCapacity(Thunks.Count + 1);
        var thunk = CreateThunk(target);
        Thunks.Add(target, (thunk, callback));

        var replaced = false;
        try
        {
            return replaced = TryExchange(target, thunk);
        }
        finally
        {
            // 从未生效的跳转不会被其他组件引用，可以立即释放。
            if (!replaced)
            {
                Thunks.Remove(target);
                PInvoke.VirtualFree((void*)thunk, 0, VIRTUAL_FREE_TYPE.MEM_RELEASE);
            }
        }
    }

    // 替换成功后不能再抛出异常，否则调用方会释放已生效的跳转。
    private static bool TryExchange(nint target, nint thunk)
    {
        // 不恢复只读。其他组件可能正要写入同一页，此时撤销写权限会让进程崩溃。MonoMod 也会让该页保持可写。
        if (!PInvoke.VirtualProtect(Slot, (nuint)sizeof(nint), PAGE_PROTECTION_FLAGS.PAGE_READWRITE, out _))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        return Interlocked.CompareExchange(ref *Slot, thunk, target) == target;
    }

    private static nint CreateThunk(nint target)
    {
        var thunk = (byte*)PInvoke.VirtualAlloc
        (
            null,
            ThunkSize,
            VIRTUAL_ALLOCATION_TYPE.MEM_RESERVE | VIRTUAL_ALLOCATION_TYPE.MEM_COMMIT,
            PAGE_PROTECTION_FLAGS.PAGE_READWRITE
        );
        if (thunk == null)
            throw new Win32Exception(Marshal.GetLastWin32Error());

        // mov rax, target
        thunk[0] = 0x48;
        thunk[1] = 0xB8;
        *(nint*)(thunk + 2) = target;

        // jmp rax
        thunk[10] = 0xFF;
        thunk[11] = 0xE0;

        if (!PInvoke.VirtualProtect(thunk, ThunkSize, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ, out _) ||
            !PInvoke.FlushInstructionCache(PInvoke.GetCurrentProcess(), thunk, ThunkSize))
        {
            var error = Marshal.GetLastWin32Error();
            PInvoke.VirtualFree(thunk, 0, VIRTUAL_FREE_TYPE.MEM_RELEASE);
            throw new Win32Exception(error);
        }

        return (nint)thunk;
    }
}
