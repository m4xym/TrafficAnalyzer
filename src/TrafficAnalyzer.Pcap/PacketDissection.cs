namespace TrafficAnalyzer.Pcap;

public enum PacketStatus { Complete, Truncated, Malformed }

public sealed record EthernetHeader(string Source, string Destination, ushort TypeOrLength,
    ushort? EtherType, byte[] Bytes)
{
    public int HeaderLength => Bytes.Length;
}

public sealed record IpHeader(int Version, string Source, string Destination, int PacketLength,
    byte TrafficClass, byte HopLimit, byte NextHeader, byte? TransportProtocol, int FragmentOffset,
    bool MoreFragments, byte[] Bytes)
{
    public int HeaderLength => Bytes.Length;
}

[Flags]
public enum TcpFlags : ushort
{
    None = 0,
    Fin = 0x001,
    Syn = 0x002,
    Rst = 0x004,
    Psh = 0x008,
    Ack = 0x010,
    Urg = 0x020,
    Ece = 0x040,
    Cwr = 0x080,
    Ae = 0x100
}

public sealed record TcpHeader(ushort SourcePort, ushort DestinationPort, uint SequenceNumber,
    uint AcknowledgmentNumber, TcpFlags Flags, ushort WindowSize, ushort Checksum, ushort UrgentPointer,
    byte[] Bytes)
{
    public int HeaderLength => Bytes.Length;
}

public sealed record PacketDissection(PacketStatus Status)
{
    public EthernetHeader? Ethernet { get; init; }
    public IpHeader? Ip { get; init; }
    public TcpHeader? Tcp { get; init; }
    public byte[] Payload { get; init; } = [];
    public string? PayloadText { get; init; }
}
