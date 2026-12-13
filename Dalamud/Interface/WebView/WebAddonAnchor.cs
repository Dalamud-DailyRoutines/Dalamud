using System.Numerics;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Reference edge/corner on a target FFXIV <c>AtkUnitBase</c> addon used for window anchoring.
/// </summary>
public enum WebAddonAnchorPoint
{
    /// <summary>Top-left corner of the target addon.</summary>
    TopLeft = 0,

    /// <summary>Top-right corner of the target addon.</summary>
    TopRight = 1,

    /// <summary>Bottom-left corner of the target addon.</summary>
    BottomLeft = 2,

    /// <summary>Bottom-right corner of the target addon.</summary>
    BottomRight = 3,

    /// <summary>Geometric center of the target addon.</summary>
    Center = 4,
}

/// <summary>
/// Binds an <see cref="IWebWindow"/> to follow an in-game FFXIV UI addon's screen position and visibility.
/// </summary>
/// <param name="AddonName">Exact FFXIV <c>AtkUnitBase</c> name (for example <c>PartyList</c>).</param>
/// <param name="Offset">Offset from the chosen anchor point in logical pixels.</param>
/// <param name="Anchor">Anchor corner or center on the target addon.</param>
/// <param name="Index">1-based addon instance index.</param>
/// <param name="HideWhenAddonHidden">Hide the web window automatically whenever the addon is hidden/closed.</param>
/// <param name="ScaleOffsetWithAddon">Multiply <paramref name="Offset"/> by the addon's runtime scale.</param>
public sealed record WebAddonAnchor(
    string AddonName,
    Vector2 Offset = default,
    WebAddonAnchorPoint Anchor = WebAddonAnchorPoint.TopLeft,
    int Index = 1,
    bool HideWhenAddonHidden = true,
    bool ScaleOffsetWithAddon = true);
