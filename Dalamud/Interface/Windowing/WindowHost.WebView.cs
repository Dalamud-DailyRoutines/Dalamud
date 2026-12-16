using Dalamud.Bindings.ImGui;
using Dalamud.Interface.Internal;
using Dalamud.Interface.WebView.Internal;

namespace Dalamud.Interface.Windowing;

public partial class WindowHost
{
    internal float? InternalAlpha
    {
        get => this.internalAlpha;
        set
        {
            var clamped = value.HasValue ? Math.Clamp(value.Value, 0.2f, 1f) : (float?)null;
            if (this.internalAlpha == clamped)
                return;

            this.internalAlpha = clamped;
            this.presetDirty   = true;
        }
    }

    internal float? InternalBlurFactorOverride
    {
        get => this.internalBlurFactorOverride;
        set
        {
            var clamped = value.HasValue ? Math.Clamp(value.Value, 0f, 1f) : (float?)null;
            if (this.internalBlurFactorOverride == clamped)
                return;

            this.internalBlurFactorOverride = clamped;
            this.presetDirty                = true;
        }
    }

    internal bool ClickthroughBypassActive { get; set; }

    internal void MarkPresetDirty() => this.presetDirty = true;

    private void BringTopMostInMainViewportIfNeeded()
    {
        if (this.Window.IsTopMost
            && !ImGui.IsPopupOpen(string.Empty, ImGuiPopupFlags.AnyPopupId | ImGuiPopupFlags.AnyPopupLevel))
        {
            ImGuiP.BringWindowToDisplayFront(ImGuiP.GetCurrentWindow());
        }
    }

    private void DrawWebViewDevToolsMenuItem()
    {
        if (this.Window is IDevToolsHostWindow devWin
            && Service<DalamudInterface>.GetNullable()?.IsDevMenuOpen == true)
        {
            ImGui.SameLine();
            if (ImGui.Button("DevTools"))
                devWin.OpenDevToolsFromHost();
        }
    }
}
