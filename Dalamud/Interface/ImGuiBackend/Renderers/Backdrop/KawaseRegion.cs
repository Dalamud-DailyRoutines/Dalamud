using System.Numerics;

using TerraFX.Interop.Windows;

namespace Dalamud.Interface.ImGuiBackend.Renderers;

/// <summary>Scissors in each pass's own coordinates. The viewports and texture UVs stay unchanged.</summary>
internal readonly record struct KawaseRegion(
    RECT Capture, RECT DownHalf, RECT DownQuarter, RECT Eighth, RECT UpQuarter, RECT UpHalf, RECT Composite)
{
    internal static KawaseRegion Calculate(Vector4 rect, int width, int height, float strength)
    {
        // Include the composite shader's antialiased edge. Work backwards from its footprint.
        var final = new RECT(
            (int)Math.Clamp(MathF.Floor(rect.X) - 1, 0, width),
            (int)Math.Clamp(MathF.Floor(rect.Y) - 1, 0, height),
            (int)Math.Clamp(MathF.Ceiling(rect.Z) + 1, 0, width),
            (int)Math.Clamp(MathF.Ceiling(rect.W) + 1, 0, height));

        // Furthest taps are (1 + strength) source texels on upsample, half that on
        // downsample. Round outwards and allow another texel for bilinear filtering.
        var spread = Math.Abs(1d + strength);
        var upHalf = Source(final, 1, 2, spread);
        var upQuarter = Source(upHalf, 2, 4, spread);
        var eighth = Source(upQuarter, 4, 8, spread);
        var downQuarter = Source(eighth, 8, 4, spread / 2);
        var downHalf = Source(downQuarter, 4, 2, spread / 2);
        var capture = Source(downHalf, 2, 1, spread / 2);
        return new(capture, downHalf, downQuarter, eighth, upQuarter, upHalf, final);

        RECT Source(RECT dst, int dstDiv, int srcDiv, double radius)
        {
            var sw = Math.Max(1, width / srcDiv);
            var sh = Math.Max(1, height / srcDiv);
            var sx = (double)sw / Math.Max(1, width / dstDiv);
            var sy = (double)sh / Math.Max(1, height / dstDiv);
            return new RECT(
                (int)Math.Max(0, Math.Floor(dst.left * sx - radius - 1)),
                (int)Math.Max(0, Math.Floor(dst.top * sy - radius - 1)),
                (int)Math.Min(sw, Math.Ceiling(dst.right * sx + radius + 1)),
                (int)Math.Min(sh, Math.Ceiling(dst.bottom * sy + radius + 1)));
        }
    }
}
