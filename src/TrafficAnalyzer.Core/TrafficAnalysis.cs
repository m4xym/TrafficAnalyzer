namespace TrafficAnalyzer.Core;

public enum TrafficProtocol { Other, Tcp, Udp, Icmp }

public readonly record struct FrameInfo(TrafficProtocol Protocol, string? Source, string? Destination,
    ushort? SourcePort = null, ushort? DestinationPort = null, DnsAnswer[]? DnsResponse = null, bool InitialSyn = false);
public sealed record TrafficBucket(long UnixSecond, long Packets, long CapturedBytes);
public sealed record Conversation(string EndpointA, string EndpointB, long Packets, long CapturedBytes);
public readonly record struct SocketEndpoint(string Address, ushort Port) : IComparable<SocketEndpoint>
{
    public int CompareTo(SocketEndpoint other)
    {
        var addressOrder = string.CompareOrdinal(Address, other.Address);
        return addressOrder != 0 ? addressOrder : Port.CompareTo(other.Port);
    }
}

public sealed record TransportConversation(string Transport, SocketEndpoint EndpointA, SocketEndpoint EndpointB,
    string? ServiceA, string? ServiceB, long Packets, long CapturedBytes);

public sealed record TrafficAnalysis(
    Dictionary<string, long> ProtocolPackets,
    TrafficBucket[] Timeline,
    Conversation[] TopConversations,
    DateTime? FirstPacketUtc,
    DateTime? LastPacketUtc,
    TransportConversation[]? TransportConversations = null, ObservedDns[]? ObservedDns = null,
    ActivitySummary? Activity = null);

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
