using System.Buffers.Binary;
using System.Net;
using System.Text;
using System.Text.Unicode;
using SharpPcap;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

public static class FrameDecoder
{
    internal const int EthernetLinkType = 1;
    private const int EthernetLength = 14;
    private const int TcpMinimumLength = 20;
    private const ushort Ipv4Type = 0x0800;
    private const ushort Ipv6Type = 0x86dd;

    /// <summary>Dissects one Ethernet frame, retaining complete headers and captured TCP payload bytes.</summary>
    /// <remarks>PayloadText is populated for valid UTF-8. Fragment offsets are in bytes.</remarks>
    public static PacketDissection Dissect(ReadOnlySpan<byte> data)
    {
        if (data.Length < EthernetLength) return new(PacketStatus.Truncated);

        int offset = EthernetLength;
        ushort outerType = U16(data[12..]);
        ushort type = outerType;
        bool hasCompleteTags = ReadVlanTags(data, ref offset, ref type);
        var ethernet = new EthernetHeader(Mac(data.Slice(6, 6)), Mac(data[..6]), outerType,
            hasCompleteTags && type >= 0x0600 ? type : null, data[..offset].ToArray());
        if (!hasCompleteTags) return new(PacketStatus.Truncated) { Ethernet = ethernet };

        var ip = data[offset..];
        var status = ReadIp(type, ip, out var parsedIp);
        if (parsedIp is not { } layout) return new(status) { Ethernet = ethernet };

        bool ipv6 = type == Ipv6Type;
        var (source, destination) = Addresses(ip, ipv6);
        var ipHeader = new IpHeader(ipv6 ? 6 : 4, source, destination, layout.PacketLength,
            ipv6 ? (byte)((U16(ip) >> 4) & 0xff) : ip[1], ipv6 ? ip[7] : ip[8],
            ipv6 ? ip[6] : ip[9], layout.Protocol, layout.FragmentOffset, layout.MoreFragments,
            ip[..layout.HeaderLength].ToArray());
        if (layout.Protocol != 6 || layout.FragmentOffset != 0)
            return new(status) { Ethernet = ethernet, Ip = ipHeader };

        var segment = ip[layout.HeaderLength..Math.Min(ip.Length, layout.PacketLength)];
        var tcpStatus = ReadTcpHeaderLength(segment, out int tcpLength);
        if (tcpStatus != PacketStatus.Complete)
        {
            if (tcpStatus == PacketStatus.Truncated)
            {
                if (layout.MoreFragments) tcpStatus = status;
                else if (tcpLength > layout.PacketLength - layout.HeaderLength) tcpStatus = PacketStatus.Malformed;
            }
            return new(tcpStatus) { Ethernet = ethernet, Ip = ipHeader };
        }

        var tcp = new TcpHeader(U16(segment), U16(segment[2..]), U32(segment[4..]), U32(segment[8..]),
            Flags(segment), U16(segment[14..]), U16(segment[16..]),
            U16(segment[18..]), segment[..tcpLength].ToArray());
        var payload = segment[tcpLength..];
        return new(status)
        {
            Ethernet = ethernet,
            Ip = ipHeader,
            Tcp = tcp,
            Payload = payload.ToArray(),
            PayloadText = Utf8.IsValid(payload) ? Encoding.UTF8.GetString(payload) : null
        };
    }

    internal static void Record(CaptureSession session, PacketCapture packet) =>
        session.Record(packet.Header.Timeval.Date, packet.Data.Length,
            Decode((int)packet.Device.LinkType, packet.Data));

    private static FrameInfo Decode(int link, ReadOnlySpan<byte> data)
    {
        if (!TryGetIp(link, data, out ushort type, out var ip)) return default;
        ReadIp(type, ip, out var parsedIp);
        if (parsedIp is not { } layout) return default;

        bool ipv6 = type == Ipv6Type;
        var (source, destination) = Addresses(ip, ipv6);
        var frame = new FrameInfo(Protocol(layout.Protocol, ipv6), source, destination);
        if (layout.FragmentOffset != 0) return frame;
        int end = Math.Min(ip.Length, layout.PacketLength);
        return WithPorts(frame, ip[layout.HeaderLength..end], !layout.MoreFragments);
    }

    internal static bool TryReadTcp(int link, ReadOnlySpan<byte> data, out TcpSegment tcp)
    {
        tcp = default;
        if (!TryGetIp(link, data, out ushort type, out var ip)) return false;
        ReadIp(type, ip, out var parsedIp);
        if (parsedIp is not { Protocol: 6, FragmentOffset: 0, MoreFragments: false } layout) return false;

        var segment = ip[layout.HeaderLength..Math.Min(ip.Length, layout.PacketLength)];
        if (ReadTcpHeaderLength(segment, out int header) != PacketStatus.Complete) return false;

        var (source, destination) = Addresses(ip, type == Ipv6Type);
        tcp = new(new(source, U16(segment)), new(destination, U16(segment[2..])), U32(segment[4..]),
            Flags(segment), segment[header..], layout.PacketLength - layout.HeaderLength - header);
        return true;
    }

    // Link type numbers returned by libpcap. Unrecognized encapsulations still count in the report.
    private static bool TryGetIp(int link, ReadOnlySpan<byte> data, out ushort type, out ReadOnlySpan<byte> ip)
    {
        int offset;
        type = 0;
        ip = default;
        switch (link)
        {
            case EthernetLinkType when data.Length >= EthernetLength:
                offset = EthernetLength;
                type = U16(data[12..]);
                break;
            case 113 when data.Length >= 16: // Linux cooked v1
                offset = 16;
                type = U16(data[14..]);
                break;
            case 276 when data.Length >= 20: // Linux cooked v2
                offset = 20;
                type = U16(data);
                break;
            case 12 or 101 or 228 or 229 when data.Length > 0: // raw IP
                offset = 0;
                type = (data[0] >> 4) == 6 ? Ipv6Type : Ipv4Type;
                break;
            case 0 or 108 when data.Length > 4: // BSD null / loopback
                offset = 4;
                type = (data[4] >> 4) == 6 ? Ipv6Type : Ipv4Type;
                break;
            default:
                return false;
        }

        if (!ReadVlanTags(data, ref offset, ref type)) return false;
        ip = data[offset..];
        return true;
    }

    private static bool ReadVlanTags(ReadOnlySpan<byte> data, ref int offset, ref ushort type)
    {
        while (type is 0x8100 or 0x88a8)
        {
            if (data.Length - offset < 4) return false;
            type = U16(data[(offset + 2)..]);
            offset += 4;
        }
        return true;
    }

    private readonly record struct IpLayout(int PacketLength, int HeaderLength, byte? Protocol,
        int FragmentOffset, bool MoreFragments);

    private static PacketStatus ReadIp(ushort type, ReadOnlySpan<byte> ip, out IpLayout? layout)
    {
        layout = null;
        if (type == Ipv4Type)
        {
            if (ip.Length < 20) return PacketStatus.Truncated;
            int header = (ip[0] & 15) * 4;
            int length = U16(ip[2..]);
            if (ip[0] >> 4 != 4 || header < 20 || length < header) return PacketStatus.Malformed;
            if (header > ip.Length) return PacketStatus.Truncated;
            int fragment = U16(ip[6..]);
            layout = new(length, header, ip[9], (fragment & 0x1fff) * 8, (fragment & 0x2000) != 0);
            return length > ip.Length ? PacketStatus.Truncated : PacketStatus.Complete;
        }
        if (type != Ipv6Type) return PacketStatus.Complete;
        if (ip.Length < 40) return PacketStatus.Truncated;
        if (ip[0] >> 4 != 6) return PacketStatus.Malformed;

        byte next = ip[6];
        int packetLength = 40 + U16(ip[4..]);
        int end = Math.Min(ip.Length, packetLength);
        var status = packetLength > ip.Length ? PacketStatus.Truncated : PacketStatus.Complete;
        int pos = 40;
        int fragmentOffset = 0;
        bool moreFragments = false;
        while (next is 0 or 43 or 44 or 51 or 60)
        {
            int remaining = end - pos;
            int size = remaining < 2 ? 0 : next switch
            {
                44 => 8,
                51 => (ip[pos + 1] + 2) * 4,
                _ => (ip[pos + 1] + 1) * 8
            };
            if (size == 0 || size > remaining)
            {
                layout = new(packetLength, pos, null, fragmentOffset, moreFragments);
                return status == PacketStatus.Truncated ? status : PacketStatus.Malformed;
            }
            if (next == 44)
            {
                int fragment = U16(ip[(pos + 2)..]);
                moreFragments |= (fragment & 1) != 0;
                fragmentOffset = fragment & 0xfff8;
            }
            next = ip[pos];
            pos += size;
            if (fragmentOffset != 0) break;
        }
        layout = new(packetLength, pos, next, fragmentOffset, moreFragments);
        return status;
    }

    private static PacketStatus ReadTcpHeaderLength(ReadOnlySpan<byte> segment, out int header)
    {
        header = TcpMinimumLength;
        if (segment.Length < header) return PacketStatus.Truncated;
        header = (segment[12] >> 4) * 4;
        if (header < TcpMinimumLength) return PacketStatus.Malformed;
        return header > segment.Length ? PacketStatus.Truncated : PacketStatus.Complete;
    }

    private static FrameInfo WithPorts(FrameInfo frame, ReadOnlySpan<byte> payload, bool complete)
    {
        ReadOnlySpan<byte> message = default;
        if (frame.Protocol == TrafficProtocol.Tcp)
        {
            if (ReadTcpHeaderLength(payload, out int header) != PacketStatus.Complete) return frame;
            if (complete && U16(payload) == 53 && payload.Length - header >= 2)
            {
                int length = U16(payload[header..]);
                if (length == payload.Length - header - 2) message = payload[(header + 2)..];
            }
        }
        else if (frame.Protocol != TrafficProtocol.Udp || payload.Length < 8 || U16(payload[4..]) < 8)
            return frame;
        else if (complete && U16(payload) == 53 && U16(payload[4..]) <= payload.Length)
            message = payload.Slice(8, U16(payload[4..]) - 8);
        return frame with
        {
            SourcePort = U16(payload),
            DestinationPort = U16(payload[2..]),
            InitialSyn = frame.Protocol == TrafficProtocol.Tcp && (payload[13] & 0x17) == 0x02,
            DnsResponse = message.IsEmpty ? null : DnsDecoder.Read(message)
        };
    }

    private static ushort U16(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt16BigEndian(bytes);
    private static uint U32(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt32BigEndian(bytes);
    private static TcpFlags Flags(ReadOnlySpan<byte> segment) =>
        (TcpFlags)(((segment[12] & 1) << 8) | segment[13]);
    private static string Mac(ReadOnlySpan<byte> bytes) => BitConverter.ToString(bytes.ToArray()).Replace('-', ':');
    private static string Address(ReadOnlySpan<byte> bytes) => new IPAddress(bytes).ToString();
    private static (string Source, string Destination) Addresses(ReadOnlySpan<byte> ip, bool ipv6) => ipv6
        ? (Address(ip.Slice(8, 16)), Address(ip.Slice(24, 16)))
        : (Address(ip.Slice(12, 4)), Address(ip.Slice(16, 4)));

    private static TrafficProtocol Protocol(byte? value, bool ipv6) => value switch
    {
        6 => TrafficProtocol.Tcp,
        17 => TrafficProtocol.Udp,
        1 when !ipv6 => TrafficProtocol.Icmp,
        58 when ipv6 => TrafficProtocol.Icmp,
        _ => TrafficProtocol.Other
    };
}
