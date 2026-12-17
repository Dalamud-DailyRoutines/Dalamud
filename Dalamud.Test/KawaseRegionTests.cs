using System;
using System.Numerics;

using Dalamud.Interface.ImGuiBackend.Renderers;
using TerraFX.Interop.Windows;

using Xunit;

namespace Dalamud.Test;

public class KawaseRegionTests
{
    [Theory]
    [InlineData(1920, 1080, 0f)]
    [InlineData(1919, 1079, 1.75f)]
    [InlineData(127, 95, 6f)]
    [InlineData(3, 1, 2f)]
    public void ScissorsCoverAllBilinearTaps(int width, int height, float strength)
    {
        Vector4[] panels =
        [
            new(-15, -8, 89, 57),
            new(width * 0.4f, height * 0.3f, width * 0.6f, height * 0.7f),
            new(width - 17.5f, height - 29.5f, width + 1, height + 1),
            new(0, 0, width, height),
        ];

        foreach (var panel in panels)
        {
            var r = KawaseRegion.Calculate(panel, width, height, strength);
            CheckPass(r.Capture, r.DownHalf, 1, 2, 0.5);
            CheckPass(r.DownHalf, r.DownQuarter, 2, 4, 1);
            CheckPass(r.DownQuarter, r.Eighth, 4, 8, 2);
            CheckPass(r.Eighth, r.UpQuarter, 8, 4, 8);
            CheckPass(r.UpQuarter, r.UpHalf, 4, 2, 4);
            CheckPass(r.UpHalf, r.Composite, 2, 1, 2);
        }

        void CheckPass(RECT src, RECT dst, int srcDiv, int dstDiv, double offset)
        {
            CheckAxis(width, src.left, src.right, dst.left, dst.right);
            CheckAxis(height, src.top, src.bottom, dst.top, dst.bottom);

            void CheckAxis(int size, int first, int end, int startPixel, int endPixel)
            {
                var input = Math.Max(1, size / srcDiv);
                var output = Math.Max(1, size / dstDiv);
                Assert.InRange(first, 0, input - 1);
                Assert.InRange(end, first + 1, input);
                var delta = offset * (1 + strength) / size;
                var min = ((startPixel + 0.5) / output - delta) * input - 0.5;
                var max = ((endPixel - 0.5) / output + delta) * input - 0.5;
                Assert.InRange(Math.Clamp((int)Math.Floor(min), 0, input - 1), first, end - 1);
                Assert.InRange(Math.Clamp((int)Math.Ceiling(max), 0, input - 1), first, end - 1);
            }
        }
    }

    [Fact]
    public void SmallPanelRestrictsCopyAndEveryDraw()
    {
        var r = KawaseRegion.Calculate(new Vector4(400, 300, 650, 420), 1920, 1080, 2f);
        RECT[] scissors = [r.Capture, r.DownHalf, r.DownQuarter, r.Eighth, r.UpQuarter, r.UpHalf, r.Composite];
        foreach (var rect in scissors)
        {
            Assert.True(rect.left > 0);
            Assert.True(rect.top > 0);
        }

        Assert.Equal(399, r.Composite.left);
        Assert.Equal(421, r.Composite.bottom);
    }
}
