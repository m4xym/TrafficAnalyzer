using TrafficAnalyzer.Core;
using Xunit;

namespace TrafficAnalyzer.Tests;

public class CaptureSessionTests
{
    [Fact]
    public void SnapshotStartsEmptyAndCountsConcurrentCallbacks()
    {
        var session = new CaptureSession("lo");
        var initial = session.Snapshot();
        Assert.Equal(0L, initial.Packets);
        Assert.Equal(0L, initial.CapturedBytes);

        Parallel.For(0, 1000, _ => session.Record(98));
        session.Record(0);
        var result = session.Snapshot();
        Assert.Equal(initial.SessionId, result.SessionId);
        Assert.Equal(initial.StartedUtc, result.StartedUtc);
        Assert.Equal("lo", result.InterfaceName);
        Assert.Equal(1001L, result.Packets);
        Assert.Equal(98000L, result.CapturedBytes);
        Assert.Equal(result.Packets, result.Sequence);
    }
}
