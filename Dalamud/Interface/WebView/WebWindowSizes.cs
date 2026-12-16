using System.Numerics;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Standard responsive window size presets aligned with the Dalamud overlay UI breakpoints.
/// </summary>
public static class WebWindowSizes
{
    /// <summary>Gets the compact SM preset (<c>480x400</c>, matching the <c>sm: 480px</c> UI breakpoint).</summary>
    public static Vector2 Sm => new(480f, 400f);

    /// <summary>Gets the default MD preset (<c>640x460</c>, matching the <c>md: 640px</c> UI breakpoint).</summary>
    public static Vector2 Md => new(640f, 460f);

    /// <summary>Gets the wide LG preset (<c>840x520</c>, matching the <c>lg: 800px</c> UI breakpoint).</summary>
    public static Vector2 Lg => new(840f, 520f);
}
