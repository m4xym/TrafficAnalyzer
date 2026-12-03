using TrafficAnalyzer.Core;
using Xunit;

namespace TrafficAnalyzer.Tests;

public class CaptureSessionTests
{
    [Fact]
    public void CountsDistinctInitialSynPortsWithinOneUtcMinute()
    {
        var session = new CaptureSession("test");
        var start = DateTime.UnixEpoch;
        var syn = new FrameInfo(TrafficProtocol.Tcp, "192.0.2.1", "192.0.2.2", 55000, 1, InitialSyn: true);
        for (ushort port = 1; port <= 11; port++)
        {
            var frame = syn with { DestinationPort = port };
            session.Record(start, 54, frame);
            session.Record(start.AddSeconds(1), 54, frame);
        }
        session.Record(start, 54, syn with { DestinationPort = 12, InitialSyn = false });
        session.Record(start.AddMinutes(1), 54, syn with { DestinationPort = 12 });
        Assert.Empty(session.Analysis().Activity!.Findings);
        session.Record(start.AddSeconds(59), 54, syn with { DestinationPort = 12 });
        var finding = Assert.Single(session.Analysis().Activity!.Findings);
        Assert.Equal("port-fanout", finding.Pattern);
        Assert.Equal(12, finding.DistinctCount);
        Assert.Equal(start, finding.MinuteUtc);
    }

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
