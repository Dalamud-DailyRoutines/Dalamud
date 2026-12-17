using System.Collections.Generic;
using Dalamud.Interface.Internal.WebUI;
using Xunit;

namespace Dalamud.Test;

public sealed class DiagnosticsContractsTests
{
    [Fact]
    public void AssignProfilerLanesPlacesOverlappingSpansOnSeparateDepths()
    {
        var spans = new List<DiagnosticsContracts.ProfilerInputSpan>
        {
            new(1, [1], 10, 50),
            new(2, [1, 2], 15, 30),
            new(3, [1, 3], 30, 45),
            new(4, [4], 55, 70)
        };

        var result = DiagnosticsContracts.AssignProfilerLanes(spans);
        Assert.Equal(4, result.Count);
        Assert.Equal(0, result[0].Depth);
        Assert.Equal(1, result[1].Depth);
        Assert.Equal(1, result[2].Depth);
        Assert.Equal(0, result[3].Depth);
    }
}
