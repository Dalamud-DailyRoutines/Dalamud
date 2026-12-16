using System.Numerics;

namespace Dalamud.Interface.Internal;

/// <summary>
/// External text input surface (such as an off-screen WebView) hosted by <see cref="DalamudIme"/>.
/// </summary>
internal interface IExternalIMETarget
{
    /// <summary>Gets the screen-space anchor bottom-left coordinate for the candidate list.</summary>
    Vector2 IMEAnchorScreenPos { get; }

    /// <summary>Notifies the target of updated live IME composition text.</summary>
    /// <param name="text">Current uncommitted composition string.</param>
    void OnIMEComposition(string text);

    /// <summary>Commits finalized IME text into the target.</summary>
    /// <param name="text">Committed text string.</param>
    void OnIMECommit(string text);

    /// <summary>Cancels active IME composition in the target.</summary>
    void OnIMECancel();
}
