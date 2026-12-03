using System.Buffers.Binary;
using System.Net;
using SharpPcap;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

internal static class FrameDecoder
{
    internal static void Record(CaptureSession session, PacketCapture packet) =>
        session.Record(packet.Header.Timeval.Date, packet.Data.Length,
            Decode((int)packet.Device.LinkType, packet.Data));

    // Link type numbers returned by libpcap. Unrecognized encapsulations still count.
    private static FrameInfo Decode(int link, ReadOnlySpan<byte> data)
    {
        int offset, type;
        switch (link)
        {
            case 1 when data.Length >= 14: // Ethernet
                offset = 14;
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
                type = (data[0] >> 4) == 6 ? 0x86dd : 0x0800;
                break;
            case 0 or 108 when data.Length > 4: // BSD null / loopback
                offset = 4;
                type = (data[4] >> 4) == 6 ? 0x86dd : 0x0800;
                break;
            default:
                return default;
        }

        while (type is 0x8100 or 0x88a8)
        {
            if (data.Length - offset < 4) return default;
            type = U16(data[(offset + 2)..]);
            offset += 4;
        }
        var ip = data[offset..];
        if (type == 0x0800 && ip.Length >= 20 && ip[0] >> 4 == 4)
        {
            int header = (ip[0] & 15) * 4;
            if (header < 20 || header > ip.Length || U16(ip[2..]) < header) return default;
            var frame = new FrameInfo(Protocol(ip[9], false), Address(ip.Slice(12, 4)), Address(ip.Slice(16, 4)));
            if ((U16(ip[6..]) & 0x1fff) != 0) return frame;
            int limit = Math.Min(ip.Length, U16(ip[2..]));
            return WithPorts(frame, ip[header..limit], (U16(ip[6..]) & 0x2000) == 0);
        }
        if (type != 0x86dd || ip.Length < 40 || ip[0] >> 4 != 6) return default;

        byte next = ip[6];
        int end = Math.Min(ip.Length, 40 + U16(ip[4..]));
        int pos = 40;
        bool laterFragment = false, complete = true;
        while (next is 0 or 43 or 44 or 51 or 60)
        {
            if (end - pos < 2) { next = 255; break; }
            int size = next switch
            {
                44 => 8,
                51 => (ip[pos + 1] + 2) * 4,
                _ => (ip[pos + 1] + 1) * 8
            };
            if (size > end - pos) { next = 255; break; }
            if (next == 44 && (U16(ip[(pos + 2)..]) & 1) != 0) complete = false;
            laterFragment = next == 44 && (U16(ip[(pos + 2)..]) & 0xfff8) != 0;
            next = ip[pos];
            pos += size;
            if (laterFragment) break;
        }
        var ipv6 = new FrameInfo(Protocol(next, true), Address(ip.Slice(8, 16)), Address(ip.Slice(24, 16)));
        return laterFragment ? ipv6 : WithPorts(ipv6, ip[pos..end], complete);
    }

    private static FrameInfo WithPorts(FrameInfo frame, ReadOnlySpan<byte> payload, bool complete)
    {
        ReadOnlySpan<byte> message = default;
        if (frame.Protocol == TrafficProtocol.Tcp)
        {
            if (payload.Length < 20) return frame;
            int header = (payload[12] >> 4) * 4;
            if (header < 20 || header > payload.Length) return frame;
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
            SourcePort = (ushort)U16(payload),
            DestinationPort = (ushort)U16(payload[2..]),
            InitialSyn = frame.Protocol == TrafficProtocol.Tcp && (payload[13] & 0x17) == 0x02,
            DnsResponse = message.IsEmpty ? null : DnsDecoder.Read(message)
        };
    }

    private static int U16(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt16BigEndian(bytes);
    private static string Address(ReadOnlySpan<byte> bytes) => new IPAddress(bytes).ToString();
    private static TrafficProtocol Protocol(byte value, bool ipv6) => value switch
    {
        6 => TrafficProtocol.Tcp,
        17 => TrafficProtocol.Udp,
        1 when !ipv6 => TrafficProtocol.Icmp,
        58 when ipv6 => TrafficProtocol.Icmp,
        _ => TrafficProtocol.Other
    };
}
