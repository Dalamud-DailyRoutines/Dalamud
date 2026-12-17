using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Windows.Win32;
using CheapLoc;
using Dalamud.Bindings.ImGui;
using Dalamud.Configuration.Internal;
using Dalamud.Game;
using Dalamud.Game.ClientState;
using Dalamud.Game.ClientState.GamePad;
using Dalamud.Game.ClientState.Keys;
using Dalamud.Game.Player;
using Dalamud.Hooking;
using Dalamud.Hooking.Internal;
using Dalamud.Hooking.WndProcHook;
using Dalamud.Interface.ImGuiBackend;
using Dalamud.Interface.ImGuiBackend.Delegates;
using Dalamud.Interface.ImGuiNotification;
using Dalamud.Interface.ImGuiNotification.Internal;
using Dalamud.Interface.Internal.Asserts;
using Dalamud.Interface.Internal.DesignSystem;
using Dalamud.Interface.Internal.ReShadeHandling;
using Dalamud.Interface.ManagedFontAtlas;
using Dalamud.Interface.ManagedFontAtlas.Internals;
using Dalamud.Interface.Style;
using Dalamud.Interface.Utility;
using Dalamud.Interface.WebView.Internal;
using Dalamud.Interface.Windowing;
using Dalamud.Interface.Windowing.Persistence;
using Dalamud.IoC.Internal;
using Dalamud.Logging.Internal;
using Dalamud.Memory;
using Dalamud.Plugin.Services;
using Dalamud.Utility;
using Dalamud.Utility.Timing;
using JetBrains.Annotations;
using Microsoft.Win32;
using TerraFX.Interop.DirectX;
using TerraFX.Interop.Windows;
using static TerraFX.Interop.Windows.Windows;
using CSFramework = FFXIVClientStructs.FFXIV.Client.System.Framework.Framework;
using DWMWINDOWATTRIBUTE = Windows.Win32.Graphics.Dwm.DWMWINDOWATTRIBUTE;

// general dev notes, here because it's easiest

/*
 * - Hooking ResizeBuffers seemed to be unnecessary, though I'm not sure why.  Left out for now since it seems to work without it.
 * - We may want to build our ImGui command list in a thread to keep it divorced from present.  We'd still have to block in present to
 *   synchronize on the list and render it, but ideally the overall delay we add to present would then be shorter.  This may cause minor
 *   timing issues with anything animated inside ImGui, but that is probably rare and may not even be noticeable.
 * - Our hook is too low level to really work well with debugging, as we only have access to the 'real' dx objects and not any
 *   that have been hooked/wrapped by tools.
 * - Might eventually want to render to a separate target and composite, especially with reshade etc in the mix.
 */

namespace Dalamud.Interface.Internal;

/// <summary>
///     This class manages interaction with the ImGui interface.
/// </summary>
/// REGION TODO: 国服特供一大堆性能与安全性优化。
[ServiceManager.EarlyLoadedService]
[InherentDependency<WindowSystemPersistence>] // Used by window system windows to restore state from the configuration
internal partial class InterfaceManager : IInternalDisposableService
{
    /// <summary>
    ///     The default font size, in points.
    /// </summary>
    public const float DefaultFontSizePt = 12.0f;

    /// <summary>
    ///     The default font size, in pixels.
    /// </summary>
    public const float DefaultFontSizePx = DefaultFontSizePt * 4.0f / 3.0f;

    private static readonly ModuleLog Log = ModuleLog.Create<InterfaceManager>();

    private readonly ConcurrentBag<IDeferredDisposable> deferredDisposeTextures    = [];
    private readonly ConcurrentBag<IDisposable>         deferredDisposeDisposables = [];

    [ServiceManager.ServiceDependency]
    private readonly DalamudConfiguration dalamudConfiguration = Service<DalamudConfiguration>.Get();

    [ServiceManager.ServiceDependency]
    private readonly Framework framework = Service<Framework>.Get();

    [ServiceManager.ServiceDependency]
    private readonly ClientState clientState = Service<ClientState>.Get();

    // ReShadeAddonInterface requires hooks to be alive to unregister itself.
    [ServiceManager.ServiceDependency]
    [UsedImplicitly]
    private readonly HookManager hookManager = Service<HookManager>.Get();

    [ServiceManager.ServiceDependency]
    private readonly WndProcHookManager wndProcHookManager = Service<WndProcHookManager>.Get();

    private readonly ConcurrentQueue<Action> runBeforeImGuiRender = new();
    private readonly ConcurrentQueue<Action> runAfterImGuiRender  = new();

    private readonly AssertHandler   assertHandler   = new();
    private readonly GamepadAutoExit gamepadAutoExit = new();

    private IWin32Backend? backend;

    private Hook<SetCursorDelegate>?                                 setCursorHook;
    private Hook<ReShadeDxgiSwapChainPresentDelegate>?               reShadeDxgiSwapChainPresentHook;
    private Hook<DxgiSwapChainPresentDelegate>?                      dxgiSwapChainPresentHook;
    private Hook<ResizeBuffersDelegate>?                             dxgiSwapChainResizeBuffersHook;
    private ObjectVTableHook<IDXGISwapChain4.Vtbl<IDXGISwapChain4>>? dxgiSwapChainHook;
    private ReShadeAddonInterface?                                   reShadeAddonInterface;

    private IFontAtlas?    dalamudAtlas;
    private ILockedImFont? defaultFontResourceLock;

    // can't access imgui IO before first present call
    private HWND gameWindowHandle;
    private bool lastWantCapture;
    private bool isOverrideGameCursor = true;

    [ServiceManager.ServiceConstructor]
    private InterfaceManager()
    {
        framework.Update  += FrameworkOnUpdate;
        clientState.Login += OnLogin;
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate nint SetCursorDelegate(nint hCursor);

    /// <summary>
    ///     This event gets called each frame to facilitate ImGui drawing.
    /// </summary>
    public event ImGuiBuildUiDelegate? Draw;

    /// <summary>
    ///     This event gets called when ResizeBuffers is called.
    /// </summary>
    public event Action? ResizeBuffers;

    /// <summary>
    ///     Gets or sets an action that is executed right after fonts are rebuilt.
    /// </summary>
    public event Action? AfterBuildFonts;

    /// <summary>
    ///     Invoked when the default global scale used by ImGui has been changed through Dalamud.
    /// </summary>
    /// <remarks>
    ///     Fonts will generally not have finished rebuilding when this is invoked, so if you need to access the font you
    ///     should subscribe to <seealso cref="DefaultFontHandle" />.ImFontChanged instead.
    /// </remarks>
    public event Action? DefaultGlobalScaleChanged;

    /// <summary>
    ///     Invoked when the default font used by ImGui has been changed through Dalamud.
    /// </summary>
    /// <remarks>
    ///     Fonts will generally not have finished rebuilding when this is invoked, so if you need to access the font you
    ///     should subscribe to <seealso cref="DefaultFontHandle" />.ImFontChanged instead.
    /// </remarks>
    public event Action? DefaultFontChanged;

    /// <summary>
    ///     Invoked when either the currently chosen style in Dalamud or a style or color variable within the currently chosen
    ///     style has been changed through Dalamud.
    /// </summary>
    public event Action? DefaultStyleChanged;

    /// <summary>
    ///     Gets the default ImGui font.<br />
    ///     <strong>Accessing this static property outside of the main thread is dangerous and not supported.</strong>
    /// </summary>
    public static ImFontPtr DefaultFont =>
        WhenFontsReady().DefaultFontHandle!.LockUntilPostFrame().OrElse(ImGui.GetIO().FontDefault);

    /// <summary>
    ///     Gets an included FontAwesome icon font.<br />
    ///     <strong>Accessing this static property outside of the main thread is dangerous and not supported.</strong>
    /// </summary>
    public static ImFontPtr IconFont =>
        WhenFontsReady().IconFontHandle!.LockUntilPostFrame().OrElse(ImGui.GetIO().FontDefault);

    /// <summary>
    ///     Gets an included FontAwesome icon font with fixed width.
    ///     <strong>Accessing this static property outside of the main thread is dangerous and not supported.</strong>
    /// </summary>
    public static ImFontPtr IconFontFixedWidth =>
        WhenFontsReady().IconFontFixedWidthHandle!.LockUntilPostFrame().OrElse(ImGui.GetIO().FontDefault);

    /// <summary>
    ///     Gets an included monospaced font.<br />
    ///     <strong>Accessing this static property outside of the main thread is dangerous and not supported.</strong>
    /// </summary>
    public static ImFontPtr MonoFont =>
        WhenFontsReady().MonoFontHandle!.LockUntilPostFrame().OrElse(ImGui.GetIO().FontDefault);

    /// <summary>
    ///     Gets the default font handle.
    /// </summary>
    public FontHandle? DefaultFontHandle { get; private set; }

    /// <summary>
    ///     Gets the icon font handle.
    /// </summary>
    public FontHandle? IconFontHandle { get; private set; }

    /// <summary>
    ///     Gets the icon font handle with fixed width.
    /// </summary>
    public FontHandle? IconFontFixedWidthHandle { get; private set; }

    /// <summary>
    ///     Gets the mono font handle.
    /// </summary>
    public FontHandle? MonoFontHandle { get; private set; }

    /// <summary>
    ///     Gets or sets the pointer to ImGui.IO(), when it was last used.
    /// </summary>
    public ImGuiIOPtr LastImGuiIoPtr { get; set; }

    /// <summary>
    ///     Gets the DX11 scene.
    /// </summary>
    public IImGuiBackend? Backend => backend;

    /// <summary>
    ///     Gets or sets a value indicating whether the game's cursor should be overridden with the ImGui cursor.
    /// </summary>
    public bool OverrideGameCursor
    {
        get => backend?.UpdateCursor ?? isOverrideGameCursor;
        set
        {
            isOverrideGameCursor = value;
            if (backend != null)
                backend.UpdateCursor = value;
        }
    }

    /// <summary>
    ///     Gets a value indicating whether the Dalamud interface ready to use.
    /// </summary>
    public bool IsReady => backend != null;

    /// <summary>
    ///     Gets or sets a value indicating whether Draw events should be dispatched.
    /// </summary>
    public bool IsDispatchingEvents { get; set; } = true;

    /// <summary>Gets a value indicating whether the main thread is executing <see cref="DxgiSwapChainPresentDetour" />.</summary>
    /// <remarks>This still will be <c>true</c> even when queried off the main thread.</remarks>
    public bool IsMainThreadInPresent { get; private set; }

    /// <summary>
    ///     Gets a value indicating the native handle of the game main window.
    /// </summary>
    public unsafe HWND GameWindowHandle
    {
        get
        {
            if (gameWindowHandle == 0)
            {
                var gwh = default(HWND);

                fixed (char* pClass = "FFXIVGAME")
                {
                    while ((gwh = FindWindowExW(default, gwh, pClass, null)) != default)
                    {
                        uint pid;
                        _ = GetWindowThreadProcessId(gwh, &pid);

                        if (pid == Environment.ProcessId && IsWindowVisible(gwh))
                        {
                            gameWindowHandle = gwh;
                            break;
                        }
                    }
                }
            }

            return gameWindowHandle;
        }
    }

    /// <summary>
    ///     Gets the font build task.
    /// </summary>
    public Task FontBuildTask => WhenFontsReady().dalamudAtlas!.BuildTask;

    /// <summary>Gets the number of calls to <see cref="DxgiSwapChainPresentDetour" /> so far.</summary>
    /// <remarks>
    ///     The value increases even when Dalamud is hidden via &quot;/xlui hide&quot;.
    ///     <see cref="DalamudInterface.FrameCount" /> does not.
    /// </remarks>
    public long CumulativePresentCalls { get; private set; }

    /// <inheritdoc cref="AssertHandler.EnableVerboseLogging" />
    public bool EnableVerboseAssertLogging
    {
        get => assertHandler.EnableVerboseLogging;
        set => assertHandler.EnableVerboseLogging = value;
    }

    /// <summary>
    ///     Dispose of managed and unmanaged resources.
    /// </summary>
    void IInternalDisposableService.DisposeService()
    {
        clientState.Login -= OnLogin;
        assertHandler.Dispose();

        // Unload hooks from the framework thread if possible.
        // We're currently off the framework thread, as this function can only be called from
        // ServiceManager.UnloadAllServices, which is called from EntryPoint.RunThread.
        // The functions being unhooked are mostly called from the main thread, so unhooking from the main thread when
        // possible would avoid any chance of unhooking a function that currently is being called.
        // If unloading is initiated from "Unload Dalamud" /xldev menu, then the framework would still be running, as
        // Framework.Destroy has never been called and thus Framework.IsFrameworkUnloading cannot be true, and this
        // function will actually run the destroy from the framework thread.
        // Otherwise, as Framework.IsFrameworkUnloading should have been set, this code should run immediately.
        framework.RunOnFrameworkThread(ClearHooks).Wait();

        // Below this point, hooks are guaranteed to be no longer called.

        // A font resource lock outlives the parent handle and the owner atlas. It should be disposed.
        Interlocked.Exchange(ref defaultFontResourceLock, null)?.Dispose();

        // Font handles become invalid after disposing the atlas, but just to be safe.
        DefaultFontHandle?.Dispose();
        DefaultFontHandle = null;

        MonoFontHandle?.Dispose();
        MonoFontHandle = null;

        IconFontHandle?.Dispose();
        IconFontHandle = null;

        IconFontFixedWidthHandle?.Dispose();
        IconFontFixedWidthHandle = null;

        Interlocked.Exchange(ref dalamudAtlas, null)?.Dispose();
        Interlocked.Exchange(ref backend,      null)?.Dispose();
    }

    /// <summary>
    ///     Sets up a deferred invocation of font rebuilding, before the next render frame.
    /// </summary>
    public void RebuildFonts()
    {
        Log.Verbose("[FONT] RebuildFonts() called");
        dalamudAtlas?.BuildFontsAsync();
    }

    /// <summary>
    ///     Enqueue a texture to be disposed at the end of the frame.
    /// </summary>
    /// <param name="wrap">The texture.</param>
    public void EnqueueDeferredDispose(IDeferredDisposable wrap) =>
        deferredDisposeTextures.Add(wrap);

    /// <summary>
    ///     Enqueue an <see cref="ILockedImFont" /> to be disposed at the end of the frame.
    /// </summary>
    /// <param name="locked">The disposable.</param>
    public void EnqueueDeferredDispose(IDisposable locked) =>
        deferredDisposeDisposables.Add(locked);

    /// <summary>Queues an action to be run before <see cref="ImGui.Render" /> call.</summary>
    /// <param name="action">The action.</param>
    /// <returns>A <see cref="Task" /> that resolves once <paramref name="action" /> is run.</returns>
    public Task RunBeforeImGuiRender(Action action)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        runBeforeImGuiRender.Enqueue
        (() =>
            {
                try
                {
                    action();
                    tcs.SetResult();
                }
                catch (Exception e)
                {
                    tcs.SetException(e);
                }
            }
        );
        return tcs.Task;
    }

    /// <summary>Queues a function to be run before <see cref="ImGui.Render" /> call.</summary>
    /// <typeparam name="T">The type of the return value.</typeparam>
    /// <param name="func">The function.</param>
    /// <returns>A <see cref="Task" /> that resolves once <paramref name="func" /> is run.</returns>
    public Task<T> RunBeforeImGuiRender<T>(Func<T> func)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        runBeforeImGuiRender.Enqueue
        (() =>
            {
                try
                {
                    tcs.SetResult(func());
                }
                catch (Exception e)
                {
                    tcs.SetException(e);
                }
            }
        );
        return tcs.Task;
    }

    /// <summary>Queues an action to be run after <see cref="ImGui.Render" /> call.</summary>
    /// <param name="action">The action.</param>
    /// <returns>A <see cref="Task" /> that resolves once <paramref name="action" /> is run.</returns>
    public Task RunAfterImGuiRender(Action action)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        runAfterImGuiRender.Enqueue
        (() =>
            {
                try
                {
                    action();
                    tcs.SetResult();
                }
                catch (Exception e)
                {
                    tcs.SetException(e);
                }
            }
        );
        return tcs.Task;
    }

    /// <summary>Queues a function to be run after <see cref="ImGui.Render" /> call.</summary>
    /// <typeparam name="T">The type of the return value.</typeparam>
    /// <param name="func">The function.</param>
    /// <returns>A <see cref="Task" /> that resolves once <paramref name="func" /> is run.</returns>
    public Task<T> RunAfterImGuiRender<T>(Func<T> func)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        runAfterImGuiRender.Enqueue
        (() =>
            {
                try
                {
                    tcs.SetResult(func());
                }
                catch (Exception e)
                {
                    tcs.SetException(e);
                }
            }
        );
        return tcs.Task;
    }

    /// <summary>
    ///     Get video memory information.
    /// </summary>
    /// <returns>The currently used video memory, or null if not available.</returns>
    public unsafe (long Used, long Available)? GetD3dMemoryInfo()
    {
        if (backend?.DeviceHandle is 0 or null)
            return null;

        using var device   = default(ComPtr<IDXGIDevice>);
        using var adapter  = default(ComPtr<IDXGIAdapter>);
        using var adapter4 = default(ComPtr<IDXGIAdapter4>);

        if (new ComPtr<IUnknown>((IUnknown*)backend.DeviceHandle).As(&device).FAILED)
            return null;

        if (device.Get()->GetAdapter(adapter.GetAddressOf()).FAILED)
            return null;

        if (adapter.As(&adapter4).FAILED)
            return null;

        var vmi = default(DXGI_QUERY_VIDEO_MEMORY_INFO);
        adapter4.Get()->QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP.DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &vmi);
        return ((long)vmi.CurrentUsage, (long)vmi.CurrentReservation);
    }

    /// <summary>
    ///     Applies immersive dark mode to the game window based on the current system theme setting.
    /// </summary>
    internal void SetImmersiveModeFromSystemTheme()
    {
        var useDark = IsSystemInDarkMode();
        SetImmersiveMode(useDark);
    }

    /// <summary>
    ///     Checks whether the system use dark mode.
    /// </summary>
    /// <returns>Returns true if dark mode is preferred.</returns>
    internal bool IsSystemInDarkMode()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey
            (
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            );
            var value = key?.GetValue("AppsUseLightTheme") as int?;
            return value != 1;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    ///     Toggle Windows 11 immersive mode on the game window.
    /// </summary>
    /// <param name="enabled">Value.</param>
    internal unsafe void SetImmersiveMode(bool enabled)
    {
        if (GameWindowHandle == 0)
            throw new InvalidOperationException("Game window is not yet ready.");

        var value = enabled ?
                        1u :
                        0u;
        PInvoke.DwmSetWindowAttribute
        (
            new(new IntPtr(GameWindowHandle.Value)),
            DWMWINDOWATTRIBUTE.DWMWA_USE_IMMERSIVE_DARK_MODE,
            &value,
            sizeof(uint)
        ).ThrowOnFailure();
    }

    /// <summary> Safely invoke <seealso cref="DefaultGlobalScaleChanged" />. </summary>
    internal void InvokeGlobalScaleChanged()
        => DefaultGlobalScaleChanged.InvokeSafely();

    /// <summary> Safely invoke <seealso cref="DefaultFontChanged" />. </summary>
    internal void InvokeFontChanged()
        => DefaultFontChanged.InvokeSafely();

    /// <summary> Safely invoke <seealso cref="DefaultStyleChanged" />. </summary>
    internal void InvokeStyleChanged()
        => DefaultStyleChanged.InvokeSafely();

    private static InterfaceManager WhenFontsReady()
    {
        var im = Service<InterfaceManager>.GetNullable();
        if (im?.dalamudAtlas is not { } atlas)
            throw new InvalidOperationException($"Tried to access fonts before {nameof(SetupHooks)} call.");

        if (!atlas.HasBuiltAtlas)
            atlas.BuildTask.GetAwaiter().GetResult();
        return im;
    }

    private void OnLogin()
    {
        var player = Service<PlayerState>.GetNullable();
        if (player == null)
            return;

        var contentId = player.ContentId;
        if (contentId == 0)
            return;

        var assignment = dalamudConfiguration.CharacterStyleAssignments
                                             .FirstOrDefault(x => x.ContentId == contentId);
        if (assignment?.StyleName is not { Length: > 0 } styleName)
            return;

        var style = dalamudConfiguration.SavedStyles?.FirstOrDefault(x => x.Name == styleName);

        if (style == null)
        {
            Log.Warning("Character style assignment references unknown style {StyleName}, ignoring", styleName);
            return;
        }

        Log.Verbose("Applying character style assignment: {StyleName} for ContentId {ContentId}", styleName, contentId);
        style.Apply();
        dalamudConfiguration.ChosenStyle = styleName;
        InvokeStyleChanged();
        dalamudConfiguration.QueueSave();
    }

    private unsafe void FrameworkOnUpdate(IFramework framework1)
    {
        // We now delay hooking until Framework is set up and has fired its first update.
        // Some graphics drivers seem to consider the game's shader cache as invalid if we hook too early.
        // The game loads shader packages on the file thread and then compiles them. It will show the logo once it is done.
        // This is a workaround, but it fixes an issue where the game would take a very long time to get to the title screen.
        // NetworkModuleProxy is set up after lua scripts are loaded (EventFramework.LoadState >= 5), which can only happen
        // after the shaders are compiled (if necessary) and loaded. AgentLobby.Update doesn't do much until this condition is met.
        if (CSFramework.Instance()->GetNetworkModuleProxy() == null)
            return;

        framework.Update -= FrameworkOnUpdate;

        try
        {
            SetupHooks(Service<FontAtlasFactory>.Get());
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not set up interface hooks");

            // Fail init immediately and let service init deal with it
            Service<InterfaceManagerWithScene>.ProvideException(ex);

            // Make sure we don't get any calls from hooks, since we might have been setup half way
            ClearHooks();
        }
    }

    private void ClearHooks()
    {
        wndProcHookManager.PreWndProc -= WndProcHookManagerOnPreWndProc;
        Interlocked.Exchange(ref setCursorHook,                   null)?.Dispose();
        Interlocked.Exchange(ref dxgiSwapChainPresentHook,        null)?.Dispose();
        Interlocked.Exchange(ref reShadeDxgiSwapChainPresentHook, null)?.Dispose();
        Interlocked.Exchange(ref dxgiSwapChainResizeBuffersHook,  null)?.Dispose();
        Interlocked.Exchange(ref dxgiSwapChainHook,               null)?.Dispose();
        Interlocked.Exchange(ref reShadeAddonInterface,           null)?.Dispose();
    }

    /// <summary>
    ///     Checks if the provided swap chain is the target that Dalamud should draw its interface onto,
    ///     and initializes ImGui for drawing.
    /// </summary>
    /// <param name="swapChain">The swap chain to test and initialize ImGui with if conditions are met.</param>
    /// <param name="flags">Flags passed to <see cref="IDXGISwapChain.Present" />.</param>
    /// <returns>
    ///     An initialized instance of <see cref="IDXGISwapChain" />, or <c>null</c> if <paramref name="swapChain" />
    ///     is not the main swap chain.
    /// </returns>
    private unsafe IImGuiBackend? RenderDalamudCheckAndInitialize(IDXGISwapChain* swapChain, uint flags)
    {
        // Quoting ReShade dxgi_swapchain.cpp DXGISwapChain::on_present:
        // > Some D3D11 games test presentation for timing and composition purposes
        // > These calls are not rendering related, but rather a status request for the D3D runtime and as such should be ignored
        if ((flags & DXGI.DXGI_PRESENT_TEST) != 0)
            return null;

        if (!SwapChainHelper.IsGameDeviceSwapChain(swapChain))
            return null;

        Debug.Assert(dalamudAtlas is not null, "dalamudAtlas should have been set already");

        var activeBackend = backend ?? InitBackend(swapChain);

        if (!dalamudAtlas!.HasBuiltAtlas)
        {
            if (dalamudAtlas.BuildTask.Exception != null)
            {
                // TODO: Can we do something more user-friendly here? Unload instead?
                Log.Error(dalamudAtlas.BuildTask.Exception, "Failed to initialize Dalamud base fonts");
                Util.Fatal("Failed to initialize Dalamud base fonts.\nPlease report this error.", "Dalamud");
            }

            return null;
        }

        return activeBackend;
    }

    /// <summary>Draws Dalamud to the given scene representing the ImGui context.</summary>
    /// <param name="activeBackend">The scene to draw to.</param>
    private void RenderDalamudDraw(IImGuiBackend activeBackend)
    {
        CumulativePresentCalls++;
        IsMainThreadInPresent = true;

        while (runBeforeImGuiRender.TryDequeue(out var action))
            action.InvokeSafely();

        // Enable viewports if there are no issues.
        var viewportsDisable = dalamudConfiguration.IsDisableViewport || ImGui.GetPlatformIO().Monitors.Size == 1 || activeBackend.IsMainViewportFullScreen();
        if (viewportsDisable)
            ImGui.GetIO().ConfigFlags &= ~ImGuiConfigFlags.ViewportsEnable;
        else
            ImGui.GetIO().ConfigFlags |= ImGuiConfigFlags.ViewportsEnable;

        // Call drawing functions, which in turn will call Draw event.
        activeBackend.Render();

        PostImGuiRender();
        IsMainThreadInPresent = false;
    }

    private unsafe IImGuiBackend InitBackend(IDXGISwapChain* swapChain)
    {
        IWin32Backend newBackend;

        using (Timings.Start("IM Scene Init"))
        {
            try
            {
                newBackend = new Dx11Win32Backend(swapChain);
                assertHandler.Setup();
            }
            catch (DllNotFoundException ex)
            {
                Service<InterfaceManagerWithScene>.ProvideException(ex);
                Log.Error(ex, "Could not load ImGui dependencies.");

                Environment.Exit(-1);

                // Doesn't reach here, but to make the compiler not complain
                throw new InvalidOperationException();
            }

            var startInfo     = Service<Dalamud>.Get().StartInfo;
            var configuration = Service<DalamudConfiguration>.Get();

            var iniFileInfo = new FileInfo
            (
                Path.Combine(Path.GetDirectoryName(startInfo.ConfigurationPath)!, "dalamudUI.ini")
            );

            try
            {
                if (iniFileInfo.Length > 1200000)
                {
                    Log.Warning("dalamudUI.ini was over 1mb, deleting");
                    iniFileInfo.CopyTo
                    (
                        Path.Combine
                        (
                            iniFileInfo.DirectoryName!,
                            $"dalamudUI-{DateTimeOffset.Now.ToUnixTimeSeconds()}.ini"
                        )
                    );
                    iniFileInfo.Delete();
                }
            }
            catch (FileNotFoundException)
            {
                Log.Warning("dalamudUI.ini did not exist, ImGUI will create a new one.");
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Could not delete dalamudUI.ini");
            }

            newBackend.UpdateCursor  =  isOverrideGameCursor;
            newBackend.IniPath       =  iniFileInfo.FullName;
            newBackend.BuildUi       += Display;
            newBackend.NewInputFrame += OnNewInputFrame;

            StyleModel.TransferOldModels();

            List<StyleModel> builtInStyles = [StyleModelV1.DalamudStandard, StyleModelV1.DalamudClassic, StyleModelV1.DalamudHazy];

            if (configuration.SavedStyles == null)
            {
                configuration.SavedStyles = [StyleModelV1.DalamudStandard, StyleModelV1.DalamudClassic, StyleModelV1.DalamudHazy];
                configuration.ChosenStyle = StyleModelV1.DalamudStandard.Name;
            }

            // Ensure built-in styles are pinned to the start of the list
            for (var i = 0; i < builtInStyles.Count; i++)
                if (configuration.SavedStyles.Count <= i || configuration.SavedStyles[i].Name != builtInStyles[i].Name)
                    configuration.SavedStyles.Insert(i, builtInStyles[i]);
                else
                    configuration.SavedStyles[i] = builtInStyles[i];

            // Use standard if the chosen style isn't there anymore
            var style = configuration.SavedStyles.FirstOrDefault(x => x.Name == configuration.ChosenStyle);

            if (style == null)
            {
                style                     = StyleModelV1.DalamudStandard;
                configuration.ChosenStyle = style.Name;
                configuration.QueueSave();
            }

            style.Apply();

            if (this.dalamudConfiguration.WebUiTheme is { SyncToImGui: true } configuredWebUiTheme)
                configuredWebUiTheme.ApplyToImGuiStyle(invokeStyleChanged: false);

            ImGui.GetIO().FontGlobalScale = configuration.GlobalUiScale;

            if (!configuration.IsDocking)
                ImGui.GetIO().ConfigFlags &= ~ImGuiConfigFlags.DockingEnable;
            else
                ImGui.GetIO().ConfigFlags |= ImGuiConfigFlags.DockingEnable;

            // NOTE (Chiv) Toggle gamepad navigation via setting
            if (!configuration.IsGamepadNavigationEnabled)
            {
                ImGui.GetIO().BackendFlags &= ~ImGuiBackendFlags.HasGamepad;
                ImGui.GetIO().ConfigFlags  &= ~ImGuiConfigFlags.NavEnableSetMousePos;
            }
            else
            {
                ImGui.GetIO().BackendFlags |= ImGuiBackendFlags.HasGamepad;
                ImGui.GetIO().ConfigFlags  |= ImGuiConfigFlags.NavEnableSetMousePos;
            }

            // NOTE (Chiv) Explicitly deactivate on dalamud boot
            ImGui.GetIO().ConfigFlags &= ~ImGuiConfigFlags.NavEnableGamepad;

            ImGuiHelpers.MainViewport = ImGui.GetMainViewport();

            Log.Information("[IM] Scene & ImGui setup OK!");
        }

        backend = newBackend;
        Service<InterfaceManagerWithScene>.Provide(new(this));

        wndProcHookManager.PreWndProc += WndProcHookManagerOnPreWndProc;
        return newBackend;
    }

    private void WndProcHookManagerOnPreWndProc(WndProcEventArgs args)
    {
        if (args.Message == WM.WM_SETTINGCHANGE)
        {
            if (dalamudConfiguration.WindowIsImmersive)
            {
                if (MemoryHelper.EqualsZeroTerminatedWideString("ImmersiveColorSet",  args.LParam) ||
                    MemoryHelper.EqualsZeroTerminatedWideString("VisualStyleChanged", args.LParam))
                    SetImmersiveModeFromSystemTheme();
            }
        }

        var r = backend?.ProcessWndProcW(args.Hwnd, args.Message, args.WParam, args.LParam);
        if (r is not null)
            args.SuppressWithValue(r.Value);
    }

    private void PostImGuiRender()
    {
        while (runAfterImGuiRender.TryDequeue(out var action))
            action.InvokeSafely();

        if (!deferredDisposeTextures.IsEmpty)
        {
            var count = 0;

            while (deferredDisposeTextures.TryTake(out var d))
            {
                count++;
                d.RealDispose();
            }

            Log.Verbose("[IM] Disposing {Count} textures", count);
        }

        if (!deferredDisposeDisposables.IsEmpty)
        {
            // Not logging; the main purpose of this is to keep resources used for rendering the frame to be kept
            // referenced until the resources are actually done being used, and it is expected that this will be
            // frequent.
            while (deferredDisposeDisposables.TryTake(out var d))
                d.Dispose();
        }
    }

    private unsafe void SetupHooks
    (
        FontAtlasFactory fontAtlasFactory
    )
    {
        dalamudAtlas = fontAtlasFactory
            .CreateFontAtlas(nameof(InterfaceManager), FontAtlasAutoRebuildMode.Disable);

        using (dalamudAtlas.SuppressAutoRebuild())
        {
            DefaultFontHandle = (FontHandle)dalamudAtlas.NewDelegateFontHandle(e => e.OnPreBuild(tk => tk.AddDalamudDefaultFont(-1)));
            IconFontHandle = (FontHandle)dalamudAtlas.NewDelegateFontHandle
            (e => e.OnPreBuild
             (tk => tk.AddFontAwesomeIconFont
              (
                  new()
                  {
                      SizePx           = Service<FontAtlasFactory>.Get().DefaultFontSpec.SizePx,
                      GlyphMinAdvanceX = DefaultFontSizePx,
                      GlyphMaxAdvanceX = DefaultFontSizePx
                  }
              )
             )
            );
            IconFontFixedWidthHandle = (FontHandle)dalamudAtlas.NewDelegateFontHandle
            (e => e.OnPreBuild
             (tk => tk.AddDalamudAssetFont
              (
                  DalamudAsset.FontAwesomeFreeSolid,
                  new()
                  {
                      SizePx      = Service<FontAtlasFactory>.Get().DefaultFontSpec.SizePx,
                      GlyphRanges = [0x20, 0x20, 0x00]
                  }
              )
             )
            );
            MonoFontHandle = (FontHandle)dalamudAtlas.NewDelegateFontHandle
            (e => e.OnPreBuild
             (tk => tk.AddDalamudAssetFont
              (
                  DalamudAsset.InconsolataRegular,
                  new()
                  {
                      SizePx = Service<FontAtlasFactory>.Get().DefaultFontSpec.SizePx
                  }
              )
             )
            );
            dalamudAtlas.BuildStepChange += e => e.OnPostBuild
            (tk =>
                {
                    // Fill missing glyphs in MonoFont from DefaultFont.
                    tk.CopyGlyphsAcrossFonts
                    (
                        tk.GetFont(DefaultFontHandle),
                        tk.GetFont(MonoFontHandle),
                        true
                    );

                    // Fill missing glyphs in IconFontFixedWidth with IconFont and fit ratio
                    tk.CopyGlyphsAcrossFonts
                    (
                        tk.GetFont(IconFontHandle),
                        tk.GetFont(IconFontFixedWidthHandle),
                        true
                    );
                    tk.FitRatio(tk.GetFont(IconFontFixedWidthHandle));
                }
            );
            DefaultFontHandle.ImFontChanged += (_, font) =>
            {
                var fontLocked = font.NewRef();
                framework.RunOnFrameworkThread
                (() =>
                    {
                        // Update the ImGui default font.
                        ImGui.GetIO().Handle->FontDefault = fontLocked.ImFont;

                        // Update the reference to the resources of the default font.
                        defaultFontResourceLock?.Dispose();
                        defaultFontResourceLock = fontLocked;

                        // Broadcast to auto-rebuilding instances.
                        AfterBuildFonts.InvokeSafely();
                    }
                );
            };
        }

        // This will wait for scene on its own. We just wait for this.dalamudAtlas.BuildTask in this.InitScene.
        _ = dalamudAtlas.BuildFontsAsync();

        SwapChainHelper.BusyWaitForGameDeviceSwapChain();
        var swapChainDesc = default(DXGI_SWAP_CHAIN_DESC);
        if (SwapChainHelper.GameDeviceSwapChain->GetDesc(&swapChainDesc).SUCCEEDED)
            gameWindowHandle = swapChainDesc.OutputWindow;

        try
        {
            // Requires that game window to be there, which will be the case once game swap chain is initialized.
            if (Service<DalamudConfiguration>.Get().WindowIsImmersive)
                SetImmersiveModeFromSystemTheme();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Could not enable immersive mode");
        }

        setCursorHook = Hook<SetCursorDelegate>.FromImport
        (
            null,
            "user32.dll",
            "SetCursor",
            0,
            SetCursorDetour
        );

        if (ReShadeAddonInterface.ReShadeIsSignedByReShade &&
            dalamudConfiguration.ReShadeHandlingMode is ReShadeHandlingMode.ReShadeAddonPresent or ReShadeHandlingMode.ReShadeAddonReShadeOverlay)
        {
            Log.Warning("Signed ReShade binary detected");
            Service<NotificationManager>
                .GetAsync()
                .ContinueWith
                (nmt => nmt.Result.AddNotification
                 (
                     new()
                     {
                         MinimizedText = Loc.Localize
                         (
                             "ReShadeNoAddonSupportNotificationMinimizedText",
                             "Wrong ReShade installation"
                         ),
                         Content = Loc.Localize
                         (
                             "ReShadeNoAddonSupportNotificationContent",
                             "Your installation of ReShade does not have full addon support, and may not work with Dalamud and/or the game.\n" +
                             "Download and install ReShade with full addon-support."
                         ),
                         Type                        = NotificationType.Warning,
                         InitialDuration             = TimeSpan.MaxValue,
                         ShowIndeterminateIfNoExpiry = false
                     }
                 )
                ).ContinueWith
                (t =>
                    {
                        t.Result.DrawActions += _ =>
                        {
                            ImGuiHelpers.ScaledDummy(2);

                            if (DalamudComponents.PrimaryButton(Loc.Localize("LearnMore", "Learn more...")))
                                Util.OpenLink("https://dalamud.dev/news/2024/07/23/reshade/");
                        };
                    }
                );
        }

        Log.Information("===== S W A P C H A I N =====");
        var sb = new StringBuilder();

        foreach (var m in ReShadeAddonInterface.AllReShadeModules)
        {
            sb.Clear();
            sb.Append("ReShade detected: ");
            sb.Append(m.FileName).Append('(');
            sb.Append(m.FileVersionInfo.OriginalFilename);
            sb.Append("; ").Append(m.FileVersionInfo.ProductName);
            sb.Append("; ").Append(m.FileVersionInfo.ProductVersion);
            sb.Append("; ").Append(m.FileVersionInfo.FileDescription);
            sb.Append("; ").Append(m.FileVersionInfo.FileVersion);
            sb.Append($"@ 0x{m.BaseAddress:X}");
            if (!ReferenceEquals(m, ReShadeAddonInterface.ReShadeModule))
                sb.Append(" [ignored by Dalamud]");
            Log.Information(sb.ToString());
        }

        if (ReShadeAddonInterface.AllReShadeModules.Length > 1)
            Log.Warning("Multiple ReShade dlls are detected.");

        ResizeBuffersDelegate                dxgiSwapChainResizeBuffersDelegate;
        ReShadeDxgiSwapChainPresentDelegate? reShadeDxgiSwapChainPresentDelegate = null;
        DxgiSwapChainPresentDelegate?        dxgiSwapChainPresentDelegate        = null;
        nint                                 pfnReShadeDxgiSwapChainPresent      = 0;

        switch (dalamudConfiguration.ReShadeHandlingMode)
        {
            // If ReShade is not found, do no special handling.
            case var _ when ReShadeAddonInterface.ReShadeModule is null:
                goto default;

            // This is the only mode honored when SwapChainHookMode is set to VTable.
            case ReShadeHandlingMode.Default:
            case ReShadeHandlingMode.UnwrapReShade:
                if (SwapChainHelper.UnwrapReShade())
                    Log.Information("Unwrapped ReShade");
                else
                    Log.Warning("Could not unwrap ReShade");
                goto default;

            // Do no special ReShade handling.
            // If SwapChainHookMode is set to VTable, do no special handling.
            case ReShadeHandlingMode.None:
            case var _ when dalamudConfiguration.SwapChainHookMode == SwapChainHelper.HookMode.VTable:
            default:
                dxgiSwapChainResizeBuffersDelegate = AsHookDxgiSwapChainResizeBuffersDetour;
                dxgiSwapChainPresentDelegate       = DxgiSwapChainPresentDetour;
                break;

            // Register Dalamud as a ReShade addon.
            case ReShadeHandlingMode.ReShadeAddonPresent:
            case ReShadeHandlingMode.ReShadeAddonReShadeOverlay:
                if (!ReShadeAddonInterface.TryRegisterAddon(out reShadeAddonInterface))
                {
                    Log.Warning("Could not register as ReShade addon");
                    goto default;
                }

                Log.Information("Registered as a ReShade addon");
                dxgiSwapChainResizeBuffersDelegate = AsReShadeAddonDxgiSwapChainResizeBuffersDetour;
                break;

            // Hook ReShade's DXGISwapChain::on_present. This is the legacy and the default option.
            case ReShadeHandlingMode.HookReShadeDxgiSwapChainOnPresent:
                pfnReShadeDxgiSwapChainPresent = ReShadeAddonInterface.FindReShadeDxgiSwapChainOnPresent();

                if (pfnReShadeDxgiSwapChainPresent == 0)
                {
                    Log.Warning("ReShade::DXGISwapChain::on_present could not be found");
                    goto default;
                }

                Log.Information
                (
                    "Found ReShade::DXGISwapChain::on_present at {addr}",
                    Util.DescribeAddress(pfnReShadeDxgiSwapChainPresent)
                );
                reShadeDxgiSwapChainPresentDelegate = ReShadeDxgiSwapChainOnPresentDetour;
                dxgiSwapChainResizeBuffersDelegate  = AsHookDxgiSwapChainResizeBuffersDetour;
                break;
        }

        switch (dalamudConfiguration.SwapChainHookMode)
        {
            case SwapChainHelper.HookMode.ByteCode:
            default:
            {
                Log.Information("Hooking using bytecode...");
                dxgiSwapChainResizeBuffersHook = Hook<ResizeBuffersDelegate>.FromAddress
                (
                    (nint)SwapChainHelper.GameDeviceSwapChainVtbl->ResizeBuffers,
                    dxgiSwapChainResizeBuffersDelegate
                );
                Log.Information
                (
                    "Hooked IDXGISwapChain::ResizeBuffers using bytecode: {addr}",
                    Util.DescribeAddress(dxgiSwapChainResizeBuffersHook.Address)
                );

                if (dxgiSwapChainPresentDelegate is not null)
                {
                    dxgiSwapChainPresentHook = Hook<DxgiSwapChainPresentDelegate>.FromAddress
                    (
                        (nint)SwapChainHelper.GameDeviceSwapChainVtbl->Present,
                        dxgiSwapChainPresentDelegate
                    );
                    Log.Information
                    (
                        "Hooked IDXGISwapChain::Present using bytecode: {addr}",
                        Util.DescribeAddress(dxgiSwapChainPresentHook.Address)
                    );
                }

                if (reShadeDxgiSwapChainPresentDelegate is not null && pfnReShadeDxgiSwapChainPresent != 0)
                {
                    reShadeDxgiSwapChainPresentHook = Hook<ReShadeDxgiSwapChainPresentDelegate>.FromAddress
                    (
                        pfnReShadeDxgiSwapChainPresent,
                        reShadeDxgiSwapChainPresentDelegate
                    );
                    Log.Information
                    (
                        "Hooked ReShade::DXGISwapChain::on_present using bytecode: {addr}",
                        Util.DescribeAddress(reShadeDxgiSwapChainPresentHook.Address)
                    );
                }

                break;
            }

            case SwapChainHelper.HookMode.VTable:
            {
                Log.Information("Hooking using VTable...");
                dxgiSwapChainHook = new(SwapChainHelper.GameDeviceSwapChain);
                dxgiSwapChainResizeBuffersHook = dxgiSwapChainHook.CreateHook
                (
                    nameof(IDXGISwapChain.ResizeBuffers),
                    dxgiSwapChainResizeBuffersDelegate
                );
                Log.Information
                (
                    "Hooked IDXGISwapChain::ResizeBuffers using VTable: {addr}",
                    Util.DescribeAddress(dxgiSwapChainResizeBuffersHook.Address)
                );

                if (dxgiSwapChainPresentDelegate is not null)
                {
                    dxgiSwapChainPresentHook = dxgiSwapChainHook.CreateHook
                    (
                        nameof(IDXGISwapChain.Present),
                        dxgiSwapChainPresentDelegate
                    );
                    Log.Information
                    (
                        "Hooked IDXGISwapChain::Present using VTable: {addr}",
                        Util.DescribeAddress(dxgiSwapChainPresentHook.Address)
                    );
                }

                Log.Information
                (
                    "Detouring vtable at {addr}: {prev} to {new}",
                    Util.DescribeAddress(dxgiSwapChainHook.Address),
                    Util.DescribeAddress(dxgiSwapChainHook.OriginalVTableAddress),
                    Util.DescribeAddress(dxgiSwapChainHook.OverridenVTableAddress)
                );
                break;
            }
        }

        setCursorHook.Enable();
        reShadeDxgiSwapChainPresentHook?.Enable();
        dxgiSwapChainResizeBuffersHook.Enable();
        dxgiSwapChainPresentHook?.Enable();
        dxgiSwapChainHook?.Enable();

        // Set up ReShade callbacks after we are sure we are set
        if (reShadeAddonInterface is null)
            return;

        reShadeAddonInterface.InitSwapChain    += ReShadeAddonInterfaceOnInitSwapChain;
        reShadeAddonInterface.DestroySwapChain += ReShadeAddonInterfaceOnDestroySwapChain;

        if (dalamudConfiguration.ReShadeHandlingMode == ReShadeHandlingMode.ReShadeAddonPresent)
            reShadeAddonInterface.Present += ReShadeAddonInterfaceOnPresent;
        else
            reShadeAddonInterface.ReShadeOverlay += ReShadeAddonInterfaceOnReShadeOverlay;
    }

    private nint SetCursorDetour(nint hCursor)
    {
        if (lastWantCapture && (!backend?.IsImGuiCursor(hCursor) ?? false) && OverrideGameCursor)
            return default;

        return setCursorHook?.IsDisposed is not false ?
                   SetCursor((HCURSOR)hCursor) :
                   setCursorHook.Original(hCursor);
    }

    private void OnNewInputFrame()
    {
        var io               = ImGui.GetIO();
        var dalamudInterface = Service<DalamudInterface>.GetNullable();
        var gamepadState     = Service<GamepadState>.GetNullable();
        var keyState         = Service<KeyState>.GetNullable();

        if (dalamudInterface == null || gamepadState == null || keyState == null)
            return;

        // Prevent setting the footgun from ImGui Demo; the Space key isn't removing the flag at the moment.
        io.ConfigFlags &= ~ImGuiConfigFlags.NoMouse;

        // fix for keys in game getting stuck, if you were holding a game key (like run)
        // and then clicked on an imgui textbox - imgui would swallow the keyup event,
        // so the game would think the key remained pressed continuously until you left
        // imgui and pressed and released the key again
        var externalTextActive = Service<DalamudIme>.GetNullable()?.HasActiveExternalTarget == true;
        if (io.WantTextInput || externalTextActive)
            keyState.ClearAll();

        // TODO: mouse state?

        var gamepadEnabled = (io.BackendFlags & ImGuiBackendFlags.HasGamepad) > 0;

        // Plugins can enable/disable this in io state without us noticing or showing the notifier
        gamepadState.EnableGamepadNav = (io.ConfigFlags & ImGuiConfigFlags.NavEnableGamepad) > 0;

        // NOTE (Chiv) Activate ImGui navigation  via L1+L3 press
        // (mimicking how mouse navigation is activated via L1+R3 press in game).
        if (gamepadEnabled && gamepadState.Raw(GamepadButtons.L1) > 0 && gamepadState.Pressed(GamepadButtons.L3) > 0)
            gamepadState.EnableGamepadNav ^= true;

        if (!gamepadState.EnableGamepadNav || !dalamudConfiguration.AutoExitGamepadNavigation)
            gamepadAutoExit.Reset();
        else if (gamepadAutoExit.ShouldExit())
            gamepadState.EnableGamepadNav = false;

        if (gamepadEnabled && (io.ConfigFlags & ImGuiConfigFlags.NavEnableGamepad) > 0)
        {
            var northButton = gamepadState.Raw(GamepadButtons.North)     != 0;
            var eastButton  = gamepadState.Raw(GamepadButtons.East)      != 0;
            var southButton = gamepadState.Raw(GamepadButtons.South)     != 0;
            var westButton  = gamepadState.Raw(GamepadButtons.West)      != 0;
            var dPadUp      = gamepadState.Raw(GamepadButtons.DpadUp)    != 0;
            var dPadRight   = gamepadState.Raw(GamepadButtons.DpadRight) != 0;
            var dPadDown    = gamepadState.Raw(GamepadButtons.DpadDown)  != 0;
            var dPadLeft    = gamepadState.Raw(GamepadButtons.DpadLeft)  != 0;
            var leftStickUp = gamepadState.LeftStick.Y > 0 ?
                                  gamepadState.LeftStick.Y / 100f :
                                  0;
            var leftStickRight = gamepadState.LeftStick.X > 0 ?
                                     gamepadState.LeftStick.X / 100f :
                                     0;
            var leftStickDown = gamepadState.LeftStick.Y < 0 ?
                                    -gamepadState.LeftStick.Y / 100f :
                                    0;
            var leftStickLeft = gamepadState.LeftStick.X < 0 ?
                                    -gamepadState.LeftStick.X / 100f :
                                    0;
            var l1Button = gamepadState.Raw(GamepadButtons.L1) != 0;
            var l2Button = gamepadState.Raw(GamepadButtons.L2) != 0;
            var r1Button = gamepadState.Raw(GamepadButtons.R1) != 0;
            var r2Button = gamepadState.Raw(GamepadButtons.R2) != 0;

            io.AddKeyEvent(ImGuiKey.GamepadFaceUp,    northButton);
            io.AddKeyEvent(ImGuiKey.GamepadFaceRight, eastButton);
            io.AddKeyEvent(ImGuiKey.GamepadFaceDown,  southButton);
            io.AddKeyEvent(ImGuiKey.GamepadFaceLeft,  westButton);

            io.AddKeyEvent(ImGuiKey.GamepadDpadUp,    dPadUp);
            io.AddKeyEvent(ImGuiKey.GamepadDpadRight, dPadRight);
            io.AddKeyEvent(ImGuiKey.GamepadDpadDown,  dPadDown);
            io.AddKeyEvent(ImGuiKey.GamepadDpadLeft,  dPadLeft);

            io.AddKeyAnalogEvent(ImGuiKey.GamepadLStickUp,    leftStickUp    != 0, leftStickUp);
            io.AddKeyAnalogEvent(ImGuiKey.GamepadLStickRight, leftStickRight != 0, leftStickRight);
            io.AddKeyAnalogEvent(ImGuiKey.GamepadLStickDown,  leftStickDown  != 0, leftStickDown);
            io.AddKeyAnalogEvent(ImGuiKey.GamepadLStickLeft,  leftStickLeft  != 0, leftStickLeft);

            io.AddKeyEvent(ImGuiKey.GamepadL1, l1Button);
            io.AddKeyEvent(ImGuiKey.GamepadL2, l2Button);
            io.AddKeyEvent(ImGuiKey.GamepadR1, r1Button);
            io.AddKeyEvent(ImGuiKey.GamepadR2, r2Button);

            if (gamepadState.Pressed(GamepadButtons.R3) > 0)
            {
                var configuration = Service<DalamudConfiguration>.Get();
                dalamudInterface.TogglePluginInstallerWindowTo(configuration.PluginInstallerOpen);
            }
        }
    }

    private void Display()
    {
        if (framework.IsFrameworkUnloading)
            return;

        // this is more or less part of what reshade/etc do to avoid having to manually
        // set the cursor inside the ui
        // This will just tell ImGui to draw its own software cursor instead of using the hardware cursor
        // The scene internally will handle hiding and showing the hardware (game) cursor
        // If the player has the game software cursor enabled, we can't really do anything about that and
        // they will see both cursors.
        // Doing this here because it's somewhat application-specific behavior
        // ImGui.GetIO().MouseDrawCursor = ImGui.GetIO().WantCaptureMouse;
        LastImGuiIoPtr  = ImGui.GetIO();
        lastWantCapture = LastImGuiIoPtr.WantCaptureMouse;

        WindowSystem.HasAnyWindowSystemFocus      = false;
        WindowSystem.FocusedWindowSystemNamespace = string.Empty;
        WindowSystem.ShouldInhibitAtkCloseEvents  = false;
        WindowSystem.ShouldInhibitAtkCollisions   = false;

        Service<WebViewManager>.GetNullable()?.SyncUiVisibility(IsDispatchingEvents);

        if (IsDispatchingEvents)
        {
            try
            {
                Draw?.Invoke();
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Error when invoking global Draw");

                // We should always handle this in the callbacks.
                Util.Fatal("An internal error occurred while drawing the Dalamud UI and the game must close.\nPlease report this error.", "Dalamud");
            }

            Service<NotificationManager>.GetNullable()?.Draw();
            Service<WebViewManager>.GetNullable()?.Draw();
        }
    }

    /// <summary>
    ///     Represents an instance of InstanceManager with scene ready for use.
    /// </summary>
    [ServiceManager.ProvidedService]
    public class InterfaceManagerWithScene : IServiceType
    {
        /// <summary>
        ///     Initializes a new instance of the <see cref="InterfaceManagerWithScene" /> class.
        /// </summary>
        /// <param name="interfaceManager">An instance of <see cref="InterfaceManager" />.</param>
        internal InterfaceManagerWithScene(InterfaceManager interfaceManager) =>
            Manager = interfaceManager;

        /// <summary>
        ///     Gets the associated InterfaceManager.
        /// </summary>
        public InterfaceManager Manager { get; init; }
    }
}
