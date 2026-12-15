using System.Numerics;
using System.Threading;
using Dalamud.Bindings.ImGui;
using Dalamud.Hooking.WndProcHook;
using Serilog;
using TerraFX.Interop.Windows;
using static TerraFX.Interop.Windows.Windows;

namespace Dalamud.Interface.Internal;

internal sealed unsafe partial class DalamudIme
{
    private Func<IExternalIMETarget?>? externalTargetProvider;
    private bool                       hadExternalTarget;
    private bool                       usingExternalViewport;

    /// <summary>
    /// Gets a value indicating whether an external IME target currently has active composition or candidates.
    /// </summary>
    public bool IsComposingExternal { get; private set; }

    /// <summary>
    /// Gets a value indicating whether an external IME target currently owns text input focus.
    /// </summary>
    public bool HasActiveExternalTarget => this.GetActiveExternalTarget() is not null;

    /// <summary>
    /// Registers or clears the callback supplying the active external IME target.
    /// </summary>
    /// <param name="provider">Provider delegate, or null to clear.</param>
    public void SetExternalTargetProvider(Func<IExternalIMETarget?>? provider) =>
        Volatile.Write(ref this.externalTargetProvider, provider);

    private IExternalIMETarget? GetActiveExternalTarget() =>
        Volatile.Read(ref this.externalTargetProvider)?.Invoke();

    private static void SyncNativeImeWindowPosition(HWND hwnd, HIMC hImc, Vector2 screenPos)
    {
        if (hwnd == default || hImc == default)
            return;

        var pt = new POINT((int)MathF.Round(screenPos.X), (int)MathF.Round(screenPos.Y));
        _ = ScreenToClient(hwnd, &pt);

        var compForm = new COMPOSITIONFORM
        {
            dwStyle      = CFS_POINT,
            ptCurrentPos = pt
        };
        _ = ImmSetCompositionWindow(hImc, &compForm);

        var candForm = new CANDIDATEFORM
        {
            dwIndex      = 0,
            dwStyle      = CFS_CANDIDATEPOS,
            ptCurrentPos = pt
        };
        _ = ImmSetCandidateWindow(hImc, &candForm);
    }

    private void ResetExternalTargetState()
    {
        if (this.hadExternalTarget || this.usingExternalViewport)
            this.associatedViewport = default;

        this.hadExternalTarget     = false;
        this.usingExternalViewport = false;
        this.IsComposingExternal   = false;
    }

    private void HandleExternalComposition(HIMC hImc, int lParamFlags, IExternalIMETarget externalTarget)
    {
        if (lParamFlags == 0)
        {
            this.ClearState(hImc, true, externalTarget);
            return;
        }

        var hasResult = (lParamFlags & GCS.GCS_RESULTSTR) != 0;
        var hasComp   = (lParamFlags & GCS.GCS_COMPSTR)   != 0;

        if (hasResult)
        {
            var result = ImmGetCompositionString(hImc, GCS.GCS_RESULTSTR);
            this.ReflectCharacterEncounters(result);
            if (!string.IsNullOrEmpty(result))
                externalTarget.OnIMECommit(result);
        }

        if (hasComp)
            this.ReplaceCompositionString(hImc, false, externalTarget);
        else if (hasResult)
            this.ClearState(hImc, false, externalTarget);

        Log.Debug
        (
            "[WebViewIME] comp lParam=0x{LParam:X} hasResult={HasResult} hasComp={HasComp} compLen={CompLen}",
            lParamFlags,
            hasResult,
            hasComp,
            this.compositionString.Length
        );
    }

    private static void HandleExternalImeChar(WndProcEventArgs args, IExternalIMETarget externalTarget)
    {
        if ((int)args.WParam is > 0 and <= 0xFFFF)
            externalTarget.OnIMECommit(((char)args.WParam).ToString());
    }

    private static bool TryPrepareExternalDraw(DalamudIme ime)
    {
        if (ime.GetActiveExternalTarget() is { } activeWebTarget)
        {
            ime.cursorScreenPos       = activeWebTarget.IMEAnchorScreenPos;
            ime.associatedViewport    = ImGui.GetMainViewport();
            ime.usingExternalViewport = true;
            return true;
        }

        if (ime.usingExternalViewport)
        {
            ime.usingExternalViewport = false;

            if (!ImGui.GetIO().WantTextInput)
            {
                ime.associatedViewport = default;
                return false;
            }
        }

        return true;
    }

    private static float ComputeExternalCandidateWindowY
    (
        DalamudIme       ime,
        ImGuiViewportPtr viewport,
        Vector2          windowSize,
        Vector2          pad
    )
    {
        var expandUpward = ime.cursorScreenPos.Y + windowSize.Y > viewport.WorkPos.Y + viewport.WorkSize.Y;
        return expandUpward ?
                   ime.cursorScreenPos.Y      - windowSize.Y - 4f :
                   ime.cursorScreenPos.Y + 4f - pad.Y;
    }
}
