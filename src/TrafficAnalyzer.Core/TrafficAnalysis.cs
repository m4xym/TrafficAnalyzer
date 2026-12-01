namespace TrafficAnalyzer.Core;

public enum TrafficProtocol { Other, Tcp, Udp, Icmp }

public readonly record struct FrameInfo(TrafficProtocol Protocol, string? Source, string? Destination);
public sealed record TrafficBucket(long UnixSecond, long Packets, long CapturedBytes);
public sealed record Conversation(string EndpointA, string EndpointB, long Packets, long CapturedBytes);
public sealed record TrafficAnalysis(
    Dictionary<string, long> ProtocolPackets,
    TrafficBucket[] Timeline,
    Conversation[] TopConversations,
    DateTime? FirstPacketUtc,
    DateTime? LastPacketUtc);

internal struct Counts
{
    public long Packets;
    public long Bytes;

    public void Add(int length)
    {
        Packets++;
        Bytes += length;
    }
}
