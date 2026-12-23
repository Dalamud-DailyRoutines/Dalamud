using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Logging.Internal;

namespace Dalamud.Plugin.Internal;

/// <summary>
/// 让会改写 JIT 入口的插件依次执行模块初始化。
/// </summary>
/// <remarks>
/// 部分加固工具会在模块初始化时读取并替换 clrjit 的 compileMethod。插件是并行加载的，两个这样的插件同时替换时，
/// 其中一个会初始化失败，导致该插件无法加载。其他插件不进入等待，仍然并行加载。
/// </remarks>
/// <param name="waitTimeout">等待其他插件完成初始化的最长时间，超时后不再等待。</param>
internal sealed class JitHookInitGate(TimeSpan waitTimeout)
{
    private static readonly ModuleLog Log = ModuleLog.Create<JitHookInitGate>();

    // 后续钩子可能保存着旧入口，原生指针本身不会阻止 CLR 回收对应的托管代码。
    // 没有安全的断链协议。即便插件已卸载，仍需让这些程序集存活到进程退出。
    private static readonly HashSet<Assembly> HookOwners = [];

    private readonly SemaphoreSlim semaphore = new(1, 1);

    /// <summary>
    /// 获取所有插件共用的实例。
    /// </summary>
    public static JitHookInitGate Shared { get; } = new(TimeSpan.FromSeconds(15));

    /// <summary>
    /// 检查程序集是否会在模块初始化时接触 JIT。只读取已加载的元数据，不会触发模块初始化。
    /// </summary>
    /// <param name="assembly">要检查的程序集。</param>
    /// <returns>程序集带有模块初始化方法并引用了 clrjit 时返回 true。</returns>
    public static unsafe bool IsRequiredFor(Assembly assembly)
    {
        try
        {
            if (!assembly.TryGetRawMetadata(out var blob, out var length))
                return false;

            var reader = new MetadataReader(blob, length);

            // 绝大多数插件没有原生模块引用，或只有寥寥几个，因此先检查这一项。
            var referencesJit = Enumerable.Range(1, reader.GetTableRowCount(TableIndex.ModuleRef))
                                          .Select(row => reader.GetModuleReference(MetadataTokens.ModuleReferenceHandle(row)))
                                          .Any(module => reader.GetString(module.Name).Contains("clrjit", StringComparison.OrdinalIgnoreCase));

            // 第一个类型定义固定是 <Module>。
            return referencesJit &&
                   reader.GetTypeDefinition(MetadataTokens.TypeDefinitionHandle(1))
                         .GetMethods()
                         .Any(method => reader.StringComparer.Equals(reader.GetMethodDefinition(method).Name, ".cctor"));
        }
        catch (BadImageFormatException ex)
        {
            Log.Verbose(ex, "无法读取 {AssemblyName} 的元数据，按普通插件加载", assembly.GetName().Name ?? "???");
            return false;
        }
        finally
        {
            // 可回收程序集的元数据只在程序集存活期间有效。
            GC.KeepAlive(assembly);
        }
    }

    /// <summary>
    /// 在需要时依次执行程序集的模块初始化，其他程序集立即返回。
    /// </summary>
    /// <param name="assembly">插件的主程序集。</param>
    /// <param name="cancellationToken">用于取消等待的令牌。</param>
    /// <returns>表示此操作的任务。</returns>
    public Task InitializeAsync(Assembly assembly, CancellationToken cancellationToken) =>
        IsRequiredFor(assembly) ?
            this.RunAsync
            (
                assembly.GetName().Name ?? "???",
                () => RunModuleConstructor(assembly),
                cancellationToken
            ) :
            Task.CompletedTask;

    /// <summary>
    /// 在插件自行卸载动态模块前，保留可能已接入同一 JIT 调用链的子程序集。
    /// </summary>
    /// <param name="plugin">正在卸载的插件主程序集。</param>
    internal static void PreserveChildHooks(Assembly? plugin)
    {
        if (plugin == null)
            return;

        lock (HookOwners)
        {
            if (!HookOwners.Contains(plugin))
                return;
        }

        try
        {
            // 子模块的初始化不经过闸门，只检查由该插件定义的加载上下文。
            foreach (var context in AssemblyLoadContext.All)
            {
                if (!context.IsCollectible || context.GetType().Assembly != plugin)
                    continue;

                foreach (var module in context.Assemblies)
                {
                    if (!module.IsDynamic && IsRequiredFor(module))
                        PreserveHookOwner(module);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "检查插件的子模块时出错，继续卸载");
        }
    }

    /// <summary>
    /// 依次执行初始化操作。
    /// </summary>
    /// <param name="name">用于日志的名称。</param>
    /// <param name="initialize">初始化操作。</param>
    /// <param name="cancellationToken">用于取消等待的令牌。</param>
    /// <returns>表示此操作的任务。</returns>
    internal async Task RunAsync(string name, Action initialize, CancellationToken cancellationToken)
    {
        var entered = await this.semaphore.WaitAsync(waitTimeout, cancellationToken).ConfigureAwait(false);
        if (!entered)
            Log.Warning("{Name} 等待其他插件初始化超过 {Timeout} 秒，不再等待", name, waitTimeout.TotalSeconds);

        try
        {
            // 初始化可能耗时数秒，使用独立线程以免占用线程池。
            await Task.Factory.StartNew
            (
                initialize,
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default
            ).ConfigureAwait(false);
        }
        finally
        {
            if (entered)
                this.semaphore.Release();
        }
    }

    private static unsafe void RunModuleConstructor(Assembly assembly)
    {
        var slot = JitEntryThunk.Prepare();

        // 在框架自身安装跳转后再取基线，避免将框架的改动误判为插件安装了钩子。
        var before = slot == null ? 0 : Volatile.Read(ref *slot);
        try
        {
            RuntimeHelpers.RunModuleConstructor(assembly.ManifestModule.ModuleHandle);
        }
        finally
        {
            // 模块也可能在替换入口后才抛出异常。入口未知时，保守处理命中元数据检查的程序集。
            if (assembly.IsCollectible && (slot == null || Volatile.Read(ref *slot) != before))
                PreserveHookOwner(assembly);
        }
    }

    private static void PreserveHookOwner(Assembly assembly)
    {
        lock (HookOwners)
        {
            if (!HookOwners.Add(assembly))
                return;
        }

        Log.Verbose("JIT 调用链可能仍引用 {Assembly}，保留该程序集至进程退出", assembly.GetName().Name);
    }
}
