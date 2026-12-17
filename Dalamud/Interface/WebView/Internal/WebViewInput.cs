using Dalamud.Hooking.WndProcHook;
using Dalamud.Interface.Internal;

using TerraFX.Interop.Windows;

namespace Dalamud.Interface.WebView.Internal;

/// <summary>
/// Connects WebView input after the IME has subscribed to WndProc. The IME needs the first
/// frame, but synchronous startup plugins can resolve the WebView manager before the game resumes.
/// </summary>
[ServiceManager.EarlyLoadedService]
internal sealed class WebViewInput : IInternalDisposableService
{
    private readonly WebViewManager manager;
    private readonly WndProcHookManager wndProcHookManager;
    private readonly DalamudIme ime;
    private bool disposed;

    [ServiceManager.ServiceConstructor]
    private WebViewInput(WebViewManager manager, WndProcHookManager wndProcHookManager, DalamudIme ime)
    {
        this.manager = manager;
        this.wndProcHookManager = wndProcHookManager;
        this.ime = ime;

        this.ime.SetExternalTargetProvider(this.GetActiveImeTarget);
        this.wndProcHookManager.PreWndProc += this.OnPreWndProc;
    }

    /// <inheritdoc/>
    void IInternalDisposableService.DisposeService()
    {
        if (this.disposed)
            return;

        this.disposed = true;
        this.wndProcHookManager.PreWndProc -= this.OnPreWndProc;
        this.ime.SetExternalTargetProvider(null);
    }

    private IExternalIMETarget? GetActiveImeTarget() =>
        this.manager.FocusedWindow is { WantsTextInput: true } win ? win : null;

    private void OnPreWndProc(WndProcEventArgs args)
    {
        if (this.disposed || args.SuppressCall)
            return;

        var focusedWin = this.manager.FocusedWindow;
        if (focusedWin is null)
            return;

        if (!focusedWin.HasWebFocus)
        {
            focusedWin.ClearWebFocusAndIME();
            return;
        }

        // Let Windows IME consume VK_PROCESSKEY and candidate selection keys without leaking to DOM.
        if ((int)args.WParam == VK.VK_PROCESSKEY || this.ime.IsComposingExternal)
            return;

        switch (args.Message)
        {
            case WM.WM_KEYDOWN:
            case WM.WM_KEYUP:
            case WM.WM_SYSKEYDOWN:
            case WM.WM_SYSKEYUP:
            case WM.WM_CHAR:
                focusedWin.Surface.ForwardKeyEvent(args.Message, args.WParam.Value, args.LParam.Value);
                args.SuppressCall = true;
                return;
        }
    }
}
