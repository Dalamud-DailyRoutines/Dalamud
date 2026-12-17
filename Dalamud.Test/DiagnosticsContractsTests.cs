using System.Collections.Generic;
using Dalamud.Interface.Internal.WebUI;
using Xunit;

namespace Dalamud.Test;

public sealed class DiagnosticsContractsTests
{
    [Theory]
    [InlineData(null, "draw")]
    [InlineData("", "draw")]
    [InlineData("draw", "draw")]
    [InlineData("FRAMEWORK", "framework")]
    [InlineData("Hooks", "hooks")]
    [InlineData("profiler", "profiler")]
    [InlineData("hitch", "hitch")]
    [InlineData("unknown", "draw")]
    public void NormalizeTabHandlesAllVariants(string? input, string expected)
    {
        Assert.Equal(expected, DiagnosticsContracts.NormalizeTab(input));
    }

    [Theory]
    [InlineData(-10, 1)]
    [InlineData(0, 1)]
    [InlineData(15.5, 15.5)]
    [InlineData(500, 500)]
    [InlineData(1200, 500)]
    public void ClampHitchMsClampsIntoValidRange(double input, double expected)
    {
        Assert.Equal(expected, DiagnosticsContracts.ClampHitchMs(input));
    }

    [Fact]
    public void AssignProfilerLanesPlacesOverlappingSpansOnSeparateDepths()
    {
        var spans = new List<DiagnosticsContracts.ProfilerInputSpan>
        {
            new(1, [1], 10, 50),
            new(2, [1, 2], 15, 30),
            new(3, [1, 3], 30, 45),
            new(4, [4], 55, 70),
        };

        var result = DiagnosticsContracts.AssignProfilerLanes(spans);
        Assert.Equal(4, result.Count);
        Assert.Equal(0, result[0].Depth);
        Assert.Equal(1, result[1].Depth);
        Assert.Equal(1, result[2].Depth);
        Assert.Equal(0, result[3].Depth);
    }
}
