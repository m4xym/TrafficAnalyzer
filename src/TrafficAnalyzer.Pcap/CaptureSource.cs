using SharpPcap;
using SharpPcap.LibPcap;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

public interface ICaptureSource : IDisposable
{
    CaptureSession Session { get; }
    void Stop();
}

public static class CaptureFile
{
    public static CaptureSession Read(string path, string label, CancellationToken cancellation)
    {
        using var reader = new CaptureFileReaderDevice(path);
        reader.Open();
        var session = new CaptureSession(label);
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            switch (reader.GetNextPacket(out var packet))
            {
                case GetPacketStatus.PacketRead:
                    FrameDecoder.Record(session, packet);
                    break;
                case GetPacketStatus.NoRemainingPackets:
                    return session;
                default:
                    throw new InvalidDataException("The capture contains an unreadable record.");
            }
        }
    }
}
