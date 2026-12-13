using System.Numerics;

namespace Dalamud.Interface.Internal;

/// <summary>
/// External text input surface (such as an off-screen WebView) hosted by <see cref="DalamudIme"/>.
/// </summary>
internal interface IExternalImeTarget
{
    /// <summary>Gets the screen-space anchor bottom-left coordinate for the candidate list.</summary>
    Vector2 ImeAnchorScreenPos { get; }

    /// <summary>Notifies the target of updated live IME composition text.</summary>
    /// <param name="text">Current uncommitted composition string.</param>
    void OnImeComposition(string text);

    /// <summary>Commits finalized IME text into the target.</summary>
    /// <param name="text">Committed text string.</param>
    void OnImeCommit(string text);

    /// <summary>Cancels active IME composition in the target.</summary>
    void OnImeCancel();
}
