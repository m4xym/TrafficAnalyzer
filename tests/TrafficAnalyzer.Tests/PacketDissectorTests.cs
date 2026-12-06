using TrafficAnalyzer.Pcap;
using Xunit;

namespace TrafficAnalyzer.Tests;

public class PacketDissectorTests
{
    private static byte[] Ipv4Frame() => Convert.FromHexString(
        "00112233445566778899AABB0800" +
        "46B900331234400040060000C0000201C633640201010000" +
        "C35001BB0102030405060708611850A1B2C30000020405B4" +
        "68C3A9");

    private static byte[] Ipv6Frame() => Convert.FromHexString(
        "00112233445566778899AABB88A800018100000286DD" +
        "6AB00000001E3C2020010DB800000000000000000000000120010DB8000000000000000000000002" +
        "0600010400000000" +
        "C350005000000001000000005002100000000000" +
        "FFFE");

    [Fact]
    public void ReadsIpv4AndTcpOptionsWithoutTreatingEthernetPaddingAsPayload()
    {
        byte[] frame = [.. Ipv4Frame(), 0xff, 0xff];
        var result = FrameDecoder.Dissect(frame);

        Assert.Equal(PacketStatus.Complete, result.Status);
        var ethernet = Assert.IsType<EthernetHeader>(result.Ethernet);
        Assert.Equal("66:77:88:99:AA:BB", ethernet.Source);
        Assert.Equal("00:11:22:33:44:55", ethernet.Destination);
        Assert.Equal((ushort)0x0800, ethernet.EtherType);
        Assert.Equal(frame[..14], ethernet.Bytes);

        var ip = Assert.IsType<IpHeader>(result.Ip);
        Assert.Equal(4, ip.Version);
        Assert.Equal("192.0.2.1", ip.Source);
        Assert.Equal("198.51.100.2", ip.Destination);
        Assert.Equal(24, ip.HeaderLength);
        Assert.Equal(51, ip.PacketLength);
        Assert.Equal((byte)64, ip.HopLimit);
        Assert.Equal((byte)0xb9, ip.TrafficClass);
        Assert.Equal(frame[14..38], ip.Bytes);

        var tcp = Assert.IsType<TcpHeader>(result.Tcp);
        Assert.Equal((ushort)50000, tcp.SourcePort);
        Assert.Equal((ushort)443, tcp.DestinationPort);
        Assert.Equal(0x01020304u, tcp.SequenceNumber);
        Assert.Equal(0x05060708u, tcp.AcknowledgmentNumber);
        Assert.Equal(TcpFlags.Ae | TcpFlags.Ack | TcpFlags.Psh, tcp.Flags);
        Assert.Equal((ushort)0x50a1, tcp.WindowSize);
        Assert.Equal((ushort)0xb2c3, tcp.Checksum);
        Assert.Equal(24, tcp.HeaderLength);
        Assert.Equal(frame[38..62], tcp.Bytes);
        Assert.Equal(new byte[] { 0x68, 0xc3, 0xa9 }, result.Payload);
        Assert.Equal("hé", result.PayloadText);
    }

    [Fact]
    public void ReadsStackedVlansAndIpv6ExtensionAndPreservesBinaryPayload()
    {
        var result = FrameDecoder.Dissect(Ipv6Frame());

        Assert.Equal(PacketStatus.Complete, result.Status);
        var ethernet = Assert.IsType<EthernetHeader>(result.Ethernet);
        Assert.Equal((ushort)0x88a8, ethernet.TypeOrLength);
        Assert.Equal((ushort)0x86dd, ethernet.EtherType);
        Assert.Equal(22, ethernet.HeaderLength);

        var ip = Assert.IsType<IpHeader>(result.Ip);
        Assert.Equal(6, ip.Version);
        Assert.Equal("2001:db8::1", ip.Source);
        Assert.Equal("2001:db8::2", ip.Destination);
        Assert.Equal((byte)0xab, ip.TrafficClass);
        Assert.Equal((byte)60, ip.NextHeader);
        Assert.Equal((byte)6, ip.TransportProtocol);
        Assert.Equal(48, ip.HeaderLength);
        Assert.Equal(TcpFlags.Syn, Assert.IsType<TcpHeader>(result.Tcp).Flags);
        Assert.Equal(new byte[] { 0xff, 0xfe }, result.Payload);
        Assert.Null(result.PayloadText);
    }

    [Fact]
    public void FramePrefixesRetainOnlyCompleteHeadersAndCapturedPayload()
    {
        byte[] frame = Ipv4Frame();
        for (int length = 0; length < frame.Length; length++)
        {
            var result = FrameDecoder.Dissect(frame.AsSpan(0, length));

            Assert.Equal(PacketStatus.Truncated, result.Status);
            Assert.Equal(length >= 14, result.Ethernet is not null);
            Assert.Equal(length >= 38, result.Ip is not null);
            Assert.Equal(length >= 62, result.Tcp is not null);
            Assert.Equal(Math.Max(0, length - 62), result.Payload.Length);
        }
        Assert.Equal("h", FrameDecoder.Dissect(frame.AsSpan(0, 63)).PayloadText);
        Assert.Null(FrameDecoder.Dissect(frame.AsSpan(0, 64)).PayloadText);

        var partialTag = FrameDecoder.Dissect(Ipv6Frame().AsSpan(0, 21));
        Assert.Equal(PacketStatus.Truncated, partialTag.Status);
        Assert.Null(Assert.IsType<EthernetHeader>(partialTag.Ethernet).EtherType);
        Assert.Null(partialTag.Ip);
    }

    [Fact]
    public void RejectsHeadersThatDoNotFitTheirDeclaredPacketLength()
    {
        byte[] frame = Ipv4Frame();
        frame[17] = 20;
        var badIp = FrameDecoder.Dissect(frame);
        Assert.Equal(PacketStatus.Malformed, badIp.Status);
        Assert.NotNull(badIp.Ethernet);
        Assert.Null(badIp.Ip);

        frame[17] = 44;
        var badTcp = FrameDecoder.Dissect(frame);
        Assert.Equal(PacketStatus.Malformed, badTcp.Status);
        Assert.NotNull(badTcp.Ip);
        Assert.Null(badTcp.Tcp);
        Assert.Empty(badTcp.Payload);

        frame[17] = 51;
        frame[50] = 0x40;
        Assert.Equal(PacketStatus.Malformed, FrameDecoder.Dissect(frame).Status);

        byte[] ipv6 = Ipv6Frame();
        ipv6[63] = byte.MaxValue;
        var badExtension = FrameDecoder.Dissect(ipv6);
        Assert.Equal(PacketStatus.Malformed, badExtension.Status);
        Assert.Null(Assert.IsType<IpHeader>(badExtension.Ip).TransportProtocol);
        Assert.Null(badExtension.Tcp);
    }

    [Fact]
    public void LaterFragmentsDoNotProduceTcpHeaders()
    {
        byte[] ipv4 = Ipv4Frame();
        ipv4[20] = 0x20;
        ipv4[21] = 0x03;
        byte[] ipv6 = Ipv6Frame();
        ipv6[28] = 44;
        ipv6[64] = 0;
        ipv6[65] = 0x19;

        foreach (byte[] frame in new[] { ipv4, ipv6 })
        {
            var result = FrameDecoder.Dissect(frame);
            Assert.Equal(PacketStatus.Complete, result.Status);
            var ip = Assert.IsType<IpHeader>(result.Ip);
            Assert.True(ip.MoreFragments);
            Assert.Equal(24, ip.FragmentOffset);
            Assert.Null(result.Tcp);
            Assert.Empty(result.Payload);
        }
    }

    [Fact]
    public void ReportsOnlyHeadersPresentInTheFrame()
    {
        byte[] frame = Ipv4Frame();
        frame[13] = 0x06;
        var arp = FrameDecoder.Dissect(frame);
        Assert.Equal(PacketStatus.Complete, arp.Status);
        Assert.Equal((ushort)0x0806, Assert.IsType<EthernetHeader>(arp.Ethernet).EtherType);
        Assert.Null(arp.Ip);
        Assert.Null(arp.Tcp);

        frame[13] = 0;
        frame[23] = 17;
        var udp = FrameDecoder.Dissect(frame);
        Assert.Equal(PacketStatus.Complete, udp.Status);
        Assert.Equal((byte)17, Assert.IsType<IpHeader>(udp.Ip).TransportProtocol);
        Assert.Null(udp.Tcp);
        Assert.Empty(udp.Payload);
    }
}
