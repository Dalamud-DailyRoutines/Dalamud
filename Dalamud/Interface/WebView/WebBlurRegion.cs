using System.Numerics;

namespace Dalamud.Interface.WebView;

/// <summary>
/// Defines a CSS/surface-local rectangular region that receives Dalamud DX11 background blur.
/// </summary>
/// <param name="X">Left edge relative to the WebView content surface in pixels.</param>
/// <param name="Y">Top edge relative to the WebView content surface in pixels.</param>
/// <param name="Width">Width of the blur region in pixels.</param>
/// <param name="Height">Height of the blur region in pixels.</param>
/// <param name="Rounding">Corner radius in pixels.</param>
/// <param name="BlurStrength">Gaussian blur strength factor (0.05 to 8.0).</param>
/// <param name="TintColor">Optional RGBA tint overlay blended over the blurred backdrop.</param>
/// <param name="NoiseOpacity">Optional Acrylic grain noise opacity (0 disables grain).</param>
public readonly record struct WebBlurRegion(
    float X,
    float Y,
    float Width,
    float Height,
    float Rounding = 0f,
    float BlurStrength = 1.5f,
    Vector4 TintColor = default,
    float NoiseOpacity = 0.17f);
