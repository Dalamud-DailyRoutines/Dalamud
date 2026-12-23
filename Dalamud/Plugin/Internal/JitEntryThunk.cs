using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Threading;
using Dalamud.Logging.Internal;
using Iced.Intel;
using Windows.Win32;
using Windows.Win32.System.Memory;
using static Iced.Intel.AssemblerRegisters;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// 仅在 JIT 入口会被 CLR 还原为其他组件的托管委托时，插入原生跳转。
/// </summary>
/// <remarks>
/// 部分加固插件按自己的委托类型取得 compileMethod，遇到 MonoMod 原来的委托会初始化失败。
/// 跳转保留原有调用链，且不需要识别具体插件或 MonoMod 版本。
/// </remarks>
internal static unsafe class JitEntryThunk
{
    private const int ThunkSize = 12; // x64 的 mov rax, imm64 和 jmp rax 最多占 12 字节。

    // .NET 10 的 src/coreclr/inc/jiteeversionguid.h 和 corjit.h。
    private static readonly Guid JitVersion = new("7a8cbc56-9e19-4321-80b9-a0d2c578c945");
    private static readonly ModuleLog Log = new(nameof(JitEntryThunk));

    // 只探测转换结果，不调用此委托。
    private delegate int CompileMethod(nint self, nint compiler, nint methodInfo, uint flags, byte** nativeEntry, uint* nativeSize);

    /// <summary>
    /// 在插件模块初始化前按需插入跳转。
    /// </summary>
    /// <returns>已验证的 compileMethod 槽位，可用于观察后续的入口变化。无法识别时返回空指针。</returns>
    public static nint* Prepare()
    {
        nint* entry = null;
        try
        {
            entry = GetCompileMethodSlot();
            var current = Volatile.Read(ref *entry);

            // CoreCLR 可能直接返回原托管委托。使用非泛型重载，在强制类型转换前检查结果。
            // 原生 JIT、其他原生钩子和已安装的跳转都能按请求的类型转换，无需再加一层。
            if (current == 0)
                return null;

            var callback = Marshal.GetDelegateForFunctionPointer(current, typeof(CompileMethod));
            if (callback is CompileMethod)
                return entry;

            Replace(entry, current);

            // 只记录字符串，避免日志队列持有插件的委托或程序集。
            var method = callback.Method;
            var owner = method.Module.Assembly;
            Log.Verbose(
                "JIT 入口原委托: {Type}.{Method}, 程序集 {Assembly}, 加载上下文 {Context}",
                method.DeclaringType?.FullName, method.Name, owner.GetName().Name, AssemblyLoadContext.GetLoadContext(owner)?.Name);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "无法隔离 JIT 入口");
        }

        return entry;
    }

    private static nint* GetCompileMethodSlot()
    {
        // getVersionIdentifier 自身也需要已知的虚表布局，不能在未知运行时上试调。
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            Environment.Version is not { Major: 10, Minor: 0 } || !RuntimeFeature.IsDynamicCodeSupported ||
            PInvoke.GetModuleHandle("coreclr.dll").Value == null)
            throw new PlatformNotSupportedException($"不支持的 JIT 环境: {RuntimeInformation.FrameworkDescription} {RuntimeInformation.ProcessArchitecture}");

        var module = (nint)PInvoke.GetModuleHandle("clrjit.dll").Value;
        if (module == 0 || !NativeLibrary.TryGetExport(module, "getJit", out var getJit) || getJit == 0)
            throw new InvalidOperationException("找不到 clrjit.dll 的 getJit");

        // ICorJitCompiler 依次为 compileMethod、ProcessShutdownWork、getVersionIdentifier。
        var jit = ((delegate* unmanaged<nint**>)getJit)();
        if (jit == null || *jit == null)
            throw new InvalidOperationException("JIT 编译器或虚表为空");

        var table = *jit;
        var getVersion = table[2];
        MEMORY_BASIC_INFORMATION info;
        const PAGE_PROTECTION_FLAGS executable = PAGE_PROTECTION_FLAGS.PAGE_EXECUTE | PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ |
                                                 PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READWRITE | PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_WRITECOPY;
        if (getVersion == 0 || PInvoke.VirtualQuery((void*)getVersion, &info, (nuint)sizeof(MEMORY_BASIC_INFORMATION)) == 0 ||
            (nint)info.AllocationBase != module || (info.Protect & executable) == 0 || (info.Protect & PAGE_PROTECTION_FLAGS.PAGE_GUARD) != 0)
            throw new InvalidOperationException("JIT 版本查询函数不在 clrjit.dll 的可执行区域内");

        Guid version = default;
        ((delegate* unmanaged[Thiscall]<nint**, Guid*, void>)getVersion)(jit, &version);
        if (version != JitVersion || Volatile.Read(ref table[0]) == 0)
            throw new InvalidOperationException($"JIT 接口版本不匹配或 compileMethod 为空: {version}");

        return table;
    }

    private static void WriteJump(byte* thunk, nint target)
    {
        var asm = new Assembler(64);
        asm.mov(rax, (ulong)target);
        asm.jmp(rax);

        using var stream = new UnmanagedMemoryStream(thunk, 0, ThunkSize, FileAccess.Write);
        asm.Assemble(new StreamCodeWriter(stream), (ulong)thunk);

        if (!PInvoke.VirtualProtect(thunk, ThunkSize, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ, out _) ||
            !PInvoke.FlushInstructionCache(PInvoke.GetCurrentProcess(), thunk, ThunkSize))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    private static void Replace(nint* entry, nint target)
    {
        const VIRTUAL_ALLOCATION_TYPE allocation = VIRTUAL_ALLOCATION_TYPE.MEM_RESERVE | VIRTUAL_ALLOCATION_TYPE.MEM_COMMIT;
        var thunk = (byte*)PInvoke.VirtualAlloc(null, ThunkSize, allocation, PAGE_PROTECTION_FLAGS.PAGE_READWRITE);
        if (thunk == null)
            throw new Win32Exception(Marshal.GetLastWin32Error());

        var installed = false;
        try
        {
            WriteJump(thunk, target);

            if (!PInvoke.VirtualProtect(entry, (nuint)sizeof(nint), PAGE_PROTECTION_FLAGS.PAGE_READWRITE, out var oldProtect))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            try
            {
                // 若入口已变，保留其他组件刚安装的钩子。
                installed = Interlocked.CompareExchange(ref *entry, (nint)thunk, target) == target;
            }
            finally
            {
                if (!PInvoke.VirtualProtect(entry, (nuint)sizeof(nint), oldProtect, out _))
                    Log.Warning("恢复 JIT 入口页权限失败，错误码 {Error}", Marshal.GetLastWin32Error());
            }
        }
        finally
        {
            // 只有发布过的地址可能被其他钩子保存，必须留到进程结束。
            if (!installed)
                PInvoke.VirtualFree(thunk, 0, VIRTUAL_FREE_TYPE.MEM_RELEASE);
        }

        if (installed)
            Log.Verbose("已隔离 JIT 入口: {Target:X} -> {Thunk:X}", target, (nint)thunk);
        else
            Log.Warning("JIT 入口正在被其他组件改写，跳过隔离");
    }
}
