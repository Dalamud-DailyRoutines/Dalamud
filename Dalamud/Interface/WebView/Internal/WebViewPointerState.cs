namespace Dalamud.Interface.WebView.Internal;

/// <summary>Only a button pressed on this canvas can deliver an up event to it.</summary>
internal struct WebViewPointerState
{
    private int held;

    public readonly bool HasCapture => this.held != 0;

    public bool Press(int button, bool clickedOnCanvas)
    {
        var bit = 1 << button;
        if (!clickedOnCanvas || (this.held & bit) != 0)
            return false;

        this.held |= bit;
        return true;
    }

    public bool Release(int button)
    {
        var bit = 1 << button;
        if ((this.held & bit) == 0)
            return false;

        this.held &= ~bit;
        return true;
    }
}
