using SharpPcap;
using SharpPcap.LibPcap;

namespace TrafficAnalyzer.Pcap;

internal sealed class PcapRecorder : IDisposable
{
    private const int FileHeaderBytes = 24;
    private const int PacketHeaderBytes = 16;
    private readonly CaptureFileWriterDevice writer;
    private readonly FileStream reservation;
    private string? path;
    private bool closed;

    public PcapRecorder(string path, DeviceConfiguration configuration)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.ReadWrite
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        // Reserve a private file and keep a shared handle while libpcap writes it.
        reservation = new FileStream(path, options);
        writer = new CaptureFileWriterDevice(path);
        try { writer.Open(configuration); }
        catch
        {
            writer.Dispose();
            reservation.Dispose();
            File.Delete(path);
            throw;
        }
        this.path = path;
    }

    public void Write(PacketCapture packet)
    {
        var header = (PcapHeader)packet.Header;
        writer.Write(packet.Data, ref header);
    }

    public string? Take(long packets, long capturedBytes)
    {
        if (path is not { } completed) return null;
        CloseWriter();
        reservation.Flush(flushToDisk: true);
        // libpcap's dump writes do not return a status.
        if (new FileInfo(completed).Length != FileHeaderBytes + packets * PacketHeaderBytes + capturedBytes)
            throw new IOException("The live PCAP is incomplete.");
        File.SetLastWriteTimeUtc(completed, DateTime.UtcNow);
        reservation.Dispose();
        path = null;
        return completed;
    }

    public void Dispose()
    {
        CloseWriter();
        reservation.Dispose();
        if (path is not { } unused) return;
        File.Delete(unused);
        path = null;
    }

    private void CloseWriter()
    {
        if (closed) return;
        writer.Dispose();
        closed = true;
    }
}
