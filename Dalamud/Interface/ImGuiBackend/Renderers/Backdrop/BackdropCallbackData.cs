using System.Numerics;
using System.Runtime.InteropServices;

namespace Dalamud.Interface.ImGuiBackend.Renderers;

/// <summary>
/// Built-in or custom DX11 backdrop shader kind.
/// </summary>
internal enum BackdropEffectKind : int
{
    Glass = 0,
    Gaussian = 1,
    Custom = 2,
}

/// <summary>
/// Parameter block for the <see cref="CustomImDrawCallbackEnum.BackdropEffect"/> draw callback.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct BackdropCallbackData
{
    public BackdropEffectKind Kind;
    public int CustomEffectId;
    public float Rounding;

    /// <summary>Mask of rounded corners in TL, TR, BL, BR order.</summary>
    public int Corners;
    public float BlurStrength;
    public float Refraction;
    public float Chroma;
    public float EdgeWidth;
    public float Time;
    public float HoverAmount;
    public float GlowStrength;
    public float GlowRadius;
    public float MaterialId;
    public float LiquidWarp;
    public float TintStrength;
    public Vector2 MousePos;
    public Vector4 GlowColor;
    public Vector4 TintColor;
}
