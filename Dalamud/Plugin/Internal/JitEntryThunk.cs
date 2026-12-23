using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;
using Dalamud.Logging.Internal;
using Windows.Win32.System.Memory;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// 在 JIT 入口前垫一段跳转代码，使加固插件不会直接接触到其他组件安装的 JIT 钩子。
/// </summary>
/// <remarks>
/// JIT 入口由整个进程共用，任何插件使用 Harmony 或 MonoMod 都会改写它。部分加固工具在模块初始化时读到的入口如果正好是
/// MonoMod 的钩子，就会初始化失败。跳转代码只转发调用，原有的钩子仍然生效。
/// </remarks>
internal static unsafe class JitEntryThunk
{
    private const int ThunkSize = 12;

    private static readonly ModuleLog Log = new(nameof(JitEntryThunk));

    /// <summary>
    /// 在 JIT 入口已被改写时插入跳转代码，否则不做任何事。失败时只记录日志，不影响插件继续加载。
    /// </summary>
    public static void Insert()
    {
        try
        {
            var jitModule = (nint)Windows.Win32.PInvoke.GetModuleHandle("clrjit.dll").Value;
            if (jitModule == 0 || !NativeLibrary.TryGetExport(jitModule, "getJit", out var getJit))
            {
                Log.Warning("找不到 JIT 模块，跳过隔离");
                return;
            }

            // getJit 返回 ICorJitCompiler*，虚表的第一项就是 compileMethod。
            var entry   = *(nint**)((delegate* unmanaged<nint>)getJit)();
            var current = Volatile.Read(ref *entry);

            if (IsInModule(current, jitModule))
                return;

            Replace(entry, current);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "无法隔离 JIT 入口");
        }
    }

    private static bool IsInModule(nint address, nint module)
    {
        MEMORY_BASIC_INFORMATION info;
        return Windows.Win32.PInvoke.VirtualQuery((void*)address, &info, (nuint)sizeof(MEMORY_BASIC_INFORMATION)) != 0 &&
               (nint)info.AllocationBase == module;
    }

    private static void Replace(nint* entry, nint target)
    {
        // 其他钩子会一直保存这个地址，因此这块内存不能释放。
        var thunk = (byte*)Windows.Win32.PInvoke.VirtualAlloc
        (
            null,
            ThunkSize,
            VIRTUAL_ALLOCATION_TYPE.MEM_RESERVE | VIRTUAL_ALLOCATION_TYPE.MEM_COMMIT,
            PAGE_PROTECTION_FLAGS.PAGE_READWRITE
        );
        if (thunk == null)
            throw new Win32Exception(Marshal.GetLastWin32Error());

        // mov rax, target
        thunk[0]            = 0x48;
        thunk[1]            = 0xB8;
        *(nint*)(thunk + 2) = target;

        // jmp rax
        thunk[10] = 0xFF;
        thunk[11] = 0xE0;

        if (!Windows.Win32.PInvoke.VirtualProtect(thunk, ThunkSize, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ, out _) ||
            !Windows.Win32.PInvoke.VirtualProtect(entry, (nuint)sizeof(nint), PAGE_PROTECTION_FLAGS.PAGE_READWRITE, out var oldProtect))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        // 期间入口又被改写时保留对方的结果，避免丢掉刚安装的钩子。
        var replaced = Interlocked.CompareExchange(ref *entry, (nint)thunk, target) == target;
        Windows.Win32.PInvoke.VirtualProtect(entry, (nuint)sizeof(nint), oldProtect, out _);

        if (replaced)
            Log.Verbose("已隔离 JIT 入口: {Target:X} -> {Thunk:X}", target, (nint)thunk);
        else
            Log.Warning("JIT 入口正在被其他组件改写，跳过隔离");
    }
}
