using System.Numerics;

using Xunit;

using DevBarLayout = Dalamud.Interface.Internal.WebUI.DalamudWebDevBarWindow.DevBarLayout;

namespace Dalamud.Test;

public class DevBarLayoutTests
{
    [Theory]
    [InlineData(2560, 1440, 1.35f)]
    [InlineData(2560, 1440, 1.5f)]
    [InlineData(1920, 1080, 1f)]
    [InlineData(1920, 1080, 1.2f)]
    [InlineData(1280, 720, 3f)]
    [InlineData(3440, 1440, 0.8f)]
    [InlineData(3840, 2160, 2f)]
    public void WindowHostScalingPreservesViewportPixels(int width, int height, float scale)
    {
        var origin = new Vector2(-1920, 75);
        var layout = DevBarLayout.FromViewport(origin, new Vector2(width, height), scale);
        var bounds = layout.Constraints;
        var pixels = Vector2.Clamp(layout.LogicalSize, bounds.MinimumSize, bounds.MaximumSize) * scale;
        Assert.Equal(origin, layout.Position);
        Assert.Equal(width, (int)pixels.X);
        Assert.Equal(height - 8, (int)pixels.Y);
    }

    [Fact]
    public void ScaleAndPositionChangesInvalidateOneShotLayout()
    {
        var viewport = new Vector2(1920, 1088);
        var layout = DevBarLayout.FromViewport(Vector2.Zero, viewport, 1f);
        Assert.NotEqual(layout, DevBarLayout.FromViewport(Vector2.Zero, viewport, 1.5f));
        Assert.NotEqual(layout, DevBarLayout.FromViewport(new Vector2(50, 20), viewport, 1f));

        // Even identical logical dimensions must be reapplied when the pixel size changes.
        var larger = DevBarLayout.FromViewport(Vector2.Zero, new Vector2(2880, 1628), 1.5f);
        Assert.Equal(layout.LogicalSize, larger.LogicalSize);
        Assert.NotEqual(layout, larger);
    }

    [Fact]
    public void MissingViewportUsesScaledFallbackUntilFirstValidSize()
    {
        var fallback = DevBarLayout.FromViewport(new Vector2(-1), Vector2.Zero, 1.25f);
        Assert.Equal(Vector2.Zero, fallback.Position);
        Assert.Equal(new Vector2(1280, 720), fallback.LogicalSize * 1.25f);
        Assert.NotEqual(fallback, DevBarLayout.FromViewport(Vector2.Zero, new Vector2(2560, 1440), 1.25f));
    }
}
