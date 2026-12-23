using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Threading;
using System.Threading.Tasks;

using Dalamud.Plugin.Internal;

using Xunit;

namespace Dalamud.Test.Plugin;

public class JitHookInitGateTests
{
    [Theory]
    [InlineData("clrjit.dll", true, true)]
    [InlineData("libclrjit", true, true)]
    [InlineData("libclrjit", false, false)]
    [InlineData("kernel32.dll", true, false)]
    [InlineData(null, true, false)]
    public void OnlyModuleInitializersThatReferenceTheJitAreGated(string? nativeModule, bool hasInitializer, bool expected)
    {
        var context = new AssemblyLoadContext(null, true);
        try
        {
            Assert.Equal(expected, JitHookInitGate.IsRequiredFor(context.LoadFromStream(BuildAssembly(nativeModule, hasInitializer))));
        }
        finally
        {
            context.Unload();
        }
    }

    [Fact]
    public async Task OrdinaryAssembliesDoNotWaitForARunningInitializer()
    {
        var gate = new JitHookInitGate(TimeSpan.FromMinutes(1));
        using var release = new ManualResetEventSlim();
        var running = gate.RunAsync("running", release.Wait, CancellationToken.None);

        Assert.True(gate.InitializeAsync(typeof(JitHookInitGateTests).Assembly, CancellationToken.None).IsCompletedSuccessfully);

        release.Set();
        await running;
    }

    [Fact]
    public async Task InitializersNeverOverlap()
    {
        var gate = new JitHookInitGate(TimeSpan.FromMinutes(1));
        var active = 0;
        var overlaps = 0;
        var completed = 0;

        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => gate.RunAsync(i.ToString(), Initialize, CancellationToken.None)));

        Assert.Equal(0, overlaps);
        Assert.Equal(8, completed);

        void Initialize()
        {
            if (Interlocked.Increment(ref active) != 1)
                Interlocked.Increment(ref overlaps);
            Thread.Sleep(10);
            Interlocked.Decrement(ref active);
            Interlocked.Increment(ref completed);
        }
    }

    [Fact]
    public async Task FailedInitializerReleasesTheGate()
    {
        var gate = new JitHookInitGate(TimeSpan.FromMinutes(1));
        await Assert.ThrowsAsync<InvalidOperationException>(() => gate.RunAsync("failing", () => throw new InvalidOperationException(), CancellationToken.None));

        var ran = false;
        await gate.RunAsync("next", () => ran = true, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.True(ran);
    }

    [Fact]
    public async Task TimedOutWaitersDoNotRunOrReleaseTheGate()
    {
        var gate = new JitHookInitGate(TimeSpan.FromMilliseconds(50));
        using var release = new ManualResetEventSlim();
        var stuck = gate.RunAsync("stuck", release.Wait, CancellationToken.None);

        var ran = false;
        try
        {
            for (var i = 0; i < 2; i++)
            {
                await Assert.ThrowsAsync<TimeoutException>(() => gate.RunAsync("next", () => ran = true, CancellationToken.None));
                Assert.False(ran);
                Assert.False(stuck.IsCompleted);
            }
        }
        finally
        {
            release.Set();
            await stuck;
        }

        await gate.RunAsync("retry", () => ran = true, CancellationToken.None);
        Assert.True(ran);
    }

    [Fact]
    public async Task CancelledWaitDoesNotRunTheInitializer()
    {
        var gate = new JitHookInitGate(TimeSpan.FromMinutes(1));
        using var release = new ManualResetEventSlim();
        var running = gate.RunAsync("running", release.Wait, CancellationToken.None);

        var ran = false;
        using var cancellation = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => gate.RunAsync("cancelled", () => ran = true, cancellation.Token));
        Assert.False(ran);

        release.Set();
        await running;
    }

    private static MemoryStream BuildAssembly(string? nativeModule, bool hasInitializer)
    {
        var builder = new PersistedAssemblyBuilder(new AssemblyName("GateTest"), typeof(object).Assembly);
        var module = builder.DefineDynamicModule("GateTest");

        if (nativeModule != null)
        {
            var type = module.DefineType("Native", TypeAttributes.Public);
            type.DefinePInvokeMethod(
                "getJit",
                nativeModule,
                MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
                CallingConventions.Standard,
                typeof(nint),
                Type.EmptyTypes,
                CallingConvention.StdCall,
                CharSet.Auto);
            type.CreateType();
        }

        if (hasInitializer)
        {
            // The initializer throws, so the check would fail if it ever ran the code it inspects.
            var initializer = module.DefineGlobalMethod(
                ".cctor",
                MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName,
                typeof(void),
                Type.EmptyTypes);
            var il = initializer.GetILGenerator();
            il.Emit(OpCodes.Ldnull);
            il.Emit(OpCodes.Throw);
        }

        module.CreateGlobalFunctions();

        var stream = new MemoryStream();
        builder.Save(stream);
        stream.Position = 0;
        return stream;
    }
}
