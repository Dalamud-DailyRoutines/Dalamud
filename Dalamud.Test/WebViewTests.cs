using System;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Threading;
using System.Threading.Tasks;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Interface.WebView.Protocol;
using Xunit;

namespace Dalamud.Test;

public class WebViewTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void Pointer_OnlyReleasesOwnedButtonsEvenOutsideTheCanvas(int button)
    {
        var state = new WebViewPointerState();
        Assert.False(state.Press(button, false));
        Assert.False(state.Release(button));
        Assert.True(state.Press(button, true));
        Assert.False(state.Press(button, true));
        Assert.True(state.HasCapture);
        Assert.True(state.Release(button));
        Assert.False(state.Release(button));
        Assert.False(state.HasCapture);
    }

    [Fact]
    public void Pointer_MixedButtonsKeepCaptureUntilTheLastRelease()
    {
        var state = new WebViewPointerState();
        Assert.True(state.Press(0, true));
        Assert.True(state.Press(2, true));
        Assert.True(state.Release(0));
        Assert.True(state.HasCapture);
        Assert.False(state.Release(1));
        Assert.True(state.Release(2));
        Assert.False(state.HasCapture);
    }

    [Theory]
    [InlineData(0x00200001,                 0x0020)] // D down
    [InlineData(unchecked((int)0xC0200001), 0x0020)] // D up
    [InlineData(0x40200001,                 0x0020)] // D auto-repeat
    [InlineData(0x014B0001,                 0xE04B)] // ArrowLeft (extended)
    [InlineData(0x004B0001,                 0x004B)] // Numpad4 shares the scan code, not extended
    [InlineData(0x011D0001,                 0xE01D)] // right Ctrl (extended)
    [InlineData(0x00360001,                 0x0036)] // right Shift
    public void KeyTranslation_NativeKeyCodeIsScanCodeWithExtendedPrefix(int lParam, int expected) =>
        Assert.Equal(expected, WebViewKeyTranslation.ToNativeKeyCode(lParam));

    [Theory]
    [InlineData(0x00200001, false)]
    [InlineData(0x40200001, true)]
    public void KeyTranslation_AutoRepeatComesFromPreviousKeyState(int lParam, bool expected) =>
        Assert.Equal(expected, WebViewKeyTranslation.IsAutoRepeat(lParam));

    [Fact]
    public void StreamStore_ResizeEmitsRetiredKeysAndPreservesLatestPayload()
    {
        using var    store      = new WebViewStreamStore();
        const string logicalKey = "wtest_chan";

        var payload32 = CreatePattern(32 * 1024, 0x11);
        Assert.True(store.Publish(logicalKey, payload32, out var seq1, out var key1, out var retired1));
        Assert.Equal(1, seq1);
        Assert.EndsWith("_g0", key1, StringComparison.Ordinal);
        Assert.Null(retired1);
        Assert.Equal(payload32, ReadStreamFromMmf(key1));

        var payload96 = CreatePattern(96 * 1024, 0x22);
        Assert.True(store.Publish(logicalKey, payload96, out var seq2, out var key2, out var retired2));
        Assert.Equal(2, seq2);
        Assert.EndsWith("_g1", key2, StringComparison.Ordinal);
        Assert.Equal(key1,      retired2);
        Assert.Equal(payload96, ReadStreamFromMmf(key2));

        var payload160 = CreatePattern(160 * 1024, 0x33);
        Assert.True(store.Publish(logicalKey, payload160, out var seq3, out var key3, out var retired3));
        Assert.Equal(3, seq3);
        Assert.EndsWith("_g2", key3, StringComparison.Ordinal);
        Assert.Equal(key2,       retired3);
        Assert.Equal(payload160, ReadStreamFromMmf(key3));

        var released = store.ReleasePrefix("wtest_");
        Assert.Single(released);
        Assert.Equal(key3, released[0]);
    }

    [Fact]
    public async Task StreamStore_ConcurrentWriteAndReadAcrossResizesStaysConsistent()
    {
        using var    store      = new WebViewStreamStore();
        const string logicalKey = "wconcurrent_chan";

        await RunConcurrentWriteReadAsync(store, logicalKey);
        _ = store.ReleasePrefix("wconcurrent_");
    }

    private static async Task RunConcurrentWriteReadAsync(WebViewStreamStore store, string logicalKey)
    {
        var sizes = new[] { 32 * 1024, 96 * 1024, 160 * 1024 };

        using var cts     = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var       token   = cts.Token;
        var       initial = CreatePattern(sizes[0], 0x42);
        Assert.True(store.Publish(logicalKey, initial, out _, out var initialKey, out _));
        var latestKeyBox = new[] { initialKey };

        var writer = Task.Run
        (
            () =>
            {
                for (var i = 0; i < 60 && !token.IsCancellationRequested; i++)
                {
                    var size = sizes[i % sizes.Length];
                    var tag  = (byte)((i & 0x7F) + 1);
                    var data = CreatePattern(size, tag);
                    Assert.True(store.Publish(logicalKey, data, out _, out var key, out _));
                    Volatile.Write(ref latestKeyBox[0], key);
                    Thread.Yield();
                }
            },
            TestContext.Current.CancellationToken
        );

        while (!writer.IsCompleted && !token.IsCancellationRequested)
        {
            var key = Volatile.Read(ref latestKeyBox[0]);
            if (string.IsNullOrEmpty(key))
                continue;

            try
            {
                var bytes = ReadStreamFromMmf(key);
                if (bytes.Length > 0)
                    Assert.Equal(bytes[0], bytes[^1]);
            }
            catch (FileNotFoundException)
            {
                // writer replaced generation concurrently
            }
        }

        await writer;
    }

    [Fact]
    public void ScopeWindowTitle_DisambiguatesAcrossPlugins()
    {
        var a = WebViewManager.ScopeWindowTitle("Settings",        "PluginA");
        var b = WebViewManager.ScopeWindowTitle("Settings",        "PluginB");
        var c = WebViewManager.ScopeWindowTitle("Settings###Main", "PluginA");
        var d = WebViewManager.ScopeWindowTitle("Settings###Main", "PluginB");

        Assert.NotEqual(a, b);
        Assert.NotEqual(c, d);
        Assert.Equal("Settings###wv:PluginA:Main", c);
    }

    [Fact]
    public void VirtualHostRegistry_SharesSameFolderUntilLastOwnerReleases()
    {
        var registry = new WebViewVirtualHostRegistry();
        var folder   = Path.Combine(Path.GetTempPath(), "dalamud_wv_host_shared");

        Assert.True(registry.Register("win1",  "shared.dalamud.local", folder));
        Assert.False(registry.Register("win2", "SHARED.DALAMUD.LOCAL", folder + Path.DirectorySeparatorChar));

        Assert.Empty(registry.ReleaseOwner("win1"));
        var released = registry.ReleaseOwner("win2");
        Assert.Single(released);
        Assert.Equal("shared.dalamud.local", released[0], StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void VirtualHostRegistry_RejectsConflictingFolderUntilOwnersRelease()
    {
        var registry = new WebViewVirtualHostRegistry();
        var folderA  = Path.Combine(Path.GetTempPath(), "dalamud_wv_host_a");
        var folderB  = Path.Combine(Path.GetTempPath(), "dalamud_wv_host_b");

        Assert.True(registry.Register("win1", "app.dalamud.local", folderA));
        Assert.Throws<InvalidOperationException>(() => registry.Register("win2", "app.dalamud.local", folderB));

        Assert.Single(registry.ReleaseOwner("win1"));
        Assert.True(registry.Register("win2", "app.dalamud.local", folderB));
    }

    [Fact]
    public void CEFClient_ResolveRuntimePaths_SupportsEnvOverrideVersionedAndLocalFallback()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"dalamud_wv_paths_{Guid.NewGuid():N}");

        try
        {
            var loaderDir       = Path.Combine(tempRoot,  "hooks");
            var hostDir         = Path.Combine(loaderDir, "cefhost");
            var configDir       = Path.Combine(tempRoot,  "config");
            var cefRoot         = Path.Combine(configDir, "webRuntimes", "cef");
            var versionedCefDir = Path.Combine(cefRoot,   "158.0.7");
            var explicitCefDir  = Path.Combine(tempRoot,  "explicit-cef");

            Directory.CreateDirectory(hostDir);
            Directory.CreateDirectory(versionedCefDir);
            Directory.CreateDirectory(explicitCefDir);

            var wrapperExe = Path.Combine(hostDir, "Dalamud.CEFHost.exe");
            File.WriteAllText(wrapperExe,                                   string.Empty);
            File.WriteAllText(Path.Combine(hostDir, "cef-runtime.version"), "158.0.7\n");

            // missing libcef.dll yields null runtime dir even when wrapper exists
            var (h0, c0) = WebViewCEFClient.ResolveRuntimePaths(configDir, loaderDir, explicitCEFDir: string.Empty);
            Assert.Equal(wrapperExe, h0);
            Assert.Null(c0);

            // unversioned cefRoot must not match when cef-runtime.version is declared
            File.WriteAllText(Path.Combine(cefRoot, "libcef.dll"), string.Empty);
            var (h1, c1) = WebViewCEFClient.ResolveRuntimePaths(configDir, loaderDir, explicitCEFDir: string.Empty);
            Assert.Equal(wrapperExe, h1);
            Assert.Null(c1);

            File.WriteAllText(Path.Combine(versionedCefDir, "libcef.dll"), string.Empty);
            Assert.Null(WebViewCEFClient.ResolveRuntimePaths(configDir, loaderDir, string.Empty).CEFRuntimeDir);
            File.WriteAllText(Path.Combine(versionedCefDir, "icudtl.dat"), string.Empty);
            Assert.Null(WebViewCEFClient.ResolveRuntimePaths(configDir, loaderDir, string.Empty).CEFRuntimeDir);
            foreach (var directory in new[] { versionedCefDir, explicitCefDir, hostDir, cefRoot })
            {
                File.WriteAllText(Path.Combine(directory, "icudtl.dat"), string.Empty);
                File.WriteAllText(Path.Combine(directory, "resources.pak"), string.Empty);
            }

            // exact versioned directory from cefhost/cef-runtime.version resolves
            File.WriteAllText(Path.Combine(versionedCefDir, "libcef.dll"), string.Empty);
            var (h2, c2) = WebViewCEFClient.ResolveRuntimePaths(configDir, loaderDir, explicitCEFDir: string.Empty);
            Assert.Equal(wrapperExe,      h2);
            Assert.Equal(versionedCefDir, c2);

            // explicit DALAMUD_CEF_DIR overrides default webRuntimes directory
            File.WriteAllText(Path.Combine(explicitCefDir, "libcef.dll"), string.Empty);
            var (h3, c3) = WebViewCEFClient.ResolveRuntimePaths(configDir, loaderDir, explicitCefDir);
            Assert.Equal(wrapperExe,     h3);
            Assert.Equal(explicitCefDir, c3);

            // fallback: libcef.dll next to Dalamud.CEFHost.exe works without versioned dir
            File.Delete(Path.Combine(versionedCefDir, "libcef.dll"));
            File.WriteAllText(Path.Combine(hostDir,   "libcef.dll"), string.Empty);
            var (h4, c4) = WebViewCEFClient.ResolveRuntimePaths(configDir, loaderDir, explicitCEFDir: string.Empty);
            Assert.Equal(wrapperExe, h4);
            Assert.Equal(hostDir,    c4);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void LifecycleTracker_EmitsExactTransitionsWithoutDuplicates()
    {
        var tracker = new WebViewLifecycleTracker(isOpen: false, isVisible: false, isFocused: false);

        var openDelta = tracker.Update(isOpen: true, isVisible: true, isFocused: false);
        Assert.Equal(new WebViewLifecycleDelta(true, true, false), openDelta);
        Assert.False(tracker.Update(isOpen: true, isVisible: true, isFocused: false).HasAnyChange);

        var focusDelta = tracker.Update(isOpen: true, isVisible: true, isFocused: true);
        Assert.Equal(new WebViewLifecycleDelta(false, false, true), focusDelta);

        // ui hide (scroll lock or cutscene): keeps window open, clears visibility and focus
        var hideDelta = tracker.Update(isOpen: true, isVisible: false, isFocused: false);
        Assert.Equal(new WebViewLifecycleDelta(false, true, true), hideDelta);

        var restoreDelta = tracker.Update(isOpen: true, isVisible: true, isFocused: false);
        Assert.Equal(new WebViewLifecycleDelta(false, true, false), restoreDelta);

        var closeDelta = tracker.Update(isOpen: false, isVisible: false, isFocused: false);
        Assert.Equal(new WebViewLifecycleDelta(true, true, false), closeDelta);
    }

    [Fact]
    public void GCPolicy_ReclaimsOnlyClosedNonDormantSurfacesAfterGrace()
    {
        Assert.Equal
        (
            WebViewLifecycleStateKind.Visible,
            WebViewGCPolicy.ClassifyWindowState(isOpen: true, isHidden: false, isDormant: false)
        );
        Assert.Equal
        (
            WebViewLifecycleStateKind.Hidden,
            WebViewGCPolicy.ClassifyWindowState(isOpen: true, isHidden: true, isDormant: false)
        );
        Assert.Equal
        (
            WebViewLifecycleStateKind.Closing,
            WebViewGCPolicy.ClassifyWindowState(isOpen: false, isHidden: false, isDormant: false)
        );
        Assert.Equal
        (
            WebViewLifecycleStateKind.Dormant,
            WebViewGCPolicy.ClassifyWindowState(isOpen: false, isHidden: false, isDormant: true)
        );

        // open window (even hidden warm standby) is never reclaimed
        Assert.False(WebViewGCPolicy.ShouldReclaimSurface(true,  false, closedSinceMs: 1_000, nowMs: 100_000));
        // already dormant window does not trigger duplicate reclaim
        Assert.False(WebViewGCPolicy.ShouldReclaimSurface(false, true,  closedSinceMs: 1_000, nowMs: 100_000));
        // unset closed stamp waits
        Assert.False(WebViewGCPolicy.ShouldReclaimSurface(false, false, closedSinceMs: 0,     nowMs: 100_000));

        // closed 10s ago stays within 30s grace period with 20s remaining
        Assert.False(WebViewGCPolicy.ShouldReclaimSurface(false, false, closedSinceMs: 10_000, nowMs: 20_000));
        Assert.Equal(20_000, WebViewGCPolicy.RemainingSurfaceGraceMs(false, false, 10_000, 20_000));

        // closed >= 30s triggers reclamation
        Assert.True(WebViewGCPolicy.ShouldReclaimSurface(false, false, closedSinceMs: 10_000, nowMs: 40_000));
        Assert.Equal(0, WebViewGCPolicy.RemainingSurfaceGraceMs(false, false, 10_000, 40_000));
    }

    [Fact]
    public void GCPolicy_StopsIdleHostAfterZeroSurfacesGrace()
    {
        // active surfaces keep host alive
        Assert.False
        (
            WebViewGCPolicy.ShouldStopIdleHost
            (
                isHostRunning: true,
                activeSurfaceCount: 1,
                zeroSurfacesSinceMs: 1_000,
                nowMs: 100_000
            )
        );
        Assert.Equal(0, WebViewGCPolicy.RemainingHostGraceMs(true, 1, 1_000, 100_000));

        // zero surfaces waits 30s before stopping host
        Assert.False(WebViewGCPolicy.ShouldStopIdleHost(true, 0, zeroSurfacesSinceMs: 5_000, nowMs: 20_000));
        Assert.Equal(15_000, WebViewGCPolicy.RemainingHostGraceMs(true, 0, 5_000, 20_000));

        Assert.True(WebViewGCPolicy.ShouldStopIdleHost(true, 0, zeroSurfacesSinceMs: 5_000, nowMs: 35_000));
        Assert.Equal(0, WebViewGCPolicy.RemainingHostGraceMs(true, 0, 5_000, 35_000));

        // stopped host returns false and 0ms remaining
        Assert.False(WebViewGCPolicy.ShouldStopIdleHost(false, 0, zeroSurfacesSinceMs: 5_000, nowMs: 50_000));
        Assert.Equal(0, WebViewGCPolicy.RemainingHostGraceMs(false, 0, 5_000, 50_000));
    }

    private static byte[] CreatePattern(int length, byte marker)
    {
        var data = new byte[length];
        data.AsSpan().Fill(marker);
        return data;
    }

    private static byte[] ReadStreamFromMmf(string effectiveKey)
    {
        using var mmf = MemoryMappedFile.OpenExisting
        (
            WebViewStreamStore.BuildMmfName(Environment.ProcessId, effectiveKey),
            MemoryMappedFileRights.Read
        );
        using var accessor = mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);

        for (var attempt = 0; attempt < 32; attempt++)
        {
            var g1 = accessor.ReadInt32(0);

            if ((g1 & 1) != 0)
            {
                Thread.SpinWait(16);
                continue;
            }

            Thread.MemoryBarrier();
            var len  = accessor.ReadInt32(4);
            var copy = new byte[len];
            if (len > 0)
                accessor.ReadArray(WebViewStreamStore.HeaderSize, copy, 0, len);
            Thread.MemoryBarrier();
            if (accessor.ReadInt32(0) == g1)
                return copy;
        }

        return [];
    }
}
