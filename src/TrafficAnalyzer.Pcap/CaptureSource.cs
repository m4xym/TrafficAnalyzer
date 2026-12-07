using SharpPcap;
using SharpPcap.LibPcap;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

public interface ICaptureSource : IDisposable
{
    CaptureSession Session { get; }
    void Stop();
    /// <summary>Transfers ownership of the staged capture file after stopping.</summary>
    string? TakeCaptureFile() => null;
}

public sealed record CapturePacketInfo(long Number, DateTime TimestampUtc, int CapturedBytes, string LinkType);
public sealed record CapturePacket(CapturePacketInfo Info, byte[] FrameBytes, PacketDissection? Dissection);

public static class CaptureFile
{
    public static CaptureSession Read(string path, string label, CancellationToken cancellation)
    {
        var session = new CaptureSession(label);
        Visit(path, cancellation, (_, packet) =>
        {
            FrameDecoder.Record(session, packet);
            return true;
        });
        return session;
    }

    public static List<CapturePacketInfo> ReadPage(string path, long offset, int limit, CancellationToken cancellation)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        var page = new List<CapturePacketInfo>(limit);
        Visit(path, cancellation, (number, packet) =>
        {
            if (number <= offset) return true;
            page.Add(Describe(number, packet));
            return page.Count < limit;
        });
        return page;
    }

    public static CapturePacket? ReadPacket(string path, long packetNumber, CancellationToken cancellation)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(packetNumber);
        CapturePacket? result = null;
        Visit(path, cancellation, (number, packet) =>
        {
            if (number < packetNumber) return true;
            var dissection = (int)packet.Device.LinkType == FrameDecoder.EthernetLinkType
                ? FrameDecoder.Dissect(packet.Data)
                : null;
            result = new CapturePacket(Describe(number, packet), packet.Data.ToArray(), dissection);
            return false;
        });
        return result;
    }

    public static HttpCaptureAnalysis ReadHttpTransactions(string path, CancellationToken cancellation)
    {
        var analyzer = new HttpCaptureAnalyzer();
        Visit(path, cancellation, (number, packet) =>
            !FrameDecoder.TryReadTcp((int)packet.Device.LinkType, packet.Data, out var tcp) ||
            analyzer.Add(tcp, new(number, packet.Header.Timeval.Date)));
        return analyzer.Finish(cancellation);
    }

    private static CapturePacketInfo Describe(long number, PacketCapture packet) =>
        new(number, packet.Header.Timeval.Date, packet.Data.Length, packet.Device.LinkType.ToString());

    private delegate bool PacketVisitor(long number, PacketCapture packet);

    private static void Visit(string path, CancellationToken cancellation, PacketVisitor visit)
    {
        using var reader = new CaptureFileReaderDevice(path);
        reader.Open();
        long number = 0;
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            switch (reader.GetNextPacket(out var packet))
            {
                case GetPacketStatus.PacketRead:
                    if (!visit(++number, packet)) return;
                    break;
                case GetPacketStatus.NoRemainingPackets:
                    return;
                default:
                    throw new InvalidDataException("The capture contains an unreadable record.");
            }
        }
    }
}
