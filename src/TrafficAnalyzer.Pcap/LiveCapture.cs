using SharpPcap;
using SharpPcap.LibPcap;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

public sealed class LiveCapture : ICaptureSource
{
    private readonly LibPcapLiveDevice device;
    public CaptureSession Session { get; }
    private readonly object callbacks = new();
    private PcapRecorder? recorder;
    private Exception? recordingError;
    private bool stopped;
    private bool disposed;

    private LiveCapture(LibPcapLiveDevice device)
    {
        this.device = device;
        Session = new(device.Name);
    }

    public static string[] Interfaces() =>
        LibPcapLiveDeviceList.Instance.Select(device => device.Name).ToArray();

    public static LiveCapture Start(string name, string? filter) => Start(name, filter, null);

    public static LiveCapture Start(string name, string? filter, string? capturePath)
    {
        var device = LibPcapLiveDeviceList.Instance.FirstOrDefault(d => d.Name == name)
            ?? throw new ArgumentException($"Unknown capture interface '{name}'.");

        var capture = new LiveCapture(device);
        try
        {
            var configuration = new DeviceConfiguration();
            device.Open(configuration);
            if (!string.IsNullOrWhiteSpace(filter))
                device.Filter = filter;

            if (capturePath is not null)
            {
                capture.recorder = new PcapRecorder(capturePath, new DeviceConfiguration
                {
                    LinkLayerType = device.LinkType,
                    TimestampResolution = device.TimestampResolution,
                    Snaplen = configuration.Snaplen
                });
            }
            device.OnPacketArrival += capture.OnPacket;
            device.StartCapture();
            return capture;
        }
        catch
        {
            device.OnPacketArrival -= capture.OnPacket;
            device.Dispose();
            capture.recorder?.Dispose();
            throw;
        }
    }

    private void OnPacket(object sender, PacketCapture packet)
    {
        lock (callbacks)
        {
            if (stopped) return;
            if (recordingError is null)
            {
                try { recorder?.Write(packet); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PcapException)
                {
                    recordingError = ex;
                }
            }
            FrameDecoder.Record(Session, packet);
        }
    }

    public CaptureSnapshot Snapshot() => Session.Snapshot();

    public void Stop()
    {
        if (stopped) return;
        device.StopCapture();
        lock (callbacks) stopped = true;
        device.OnPacketArrival -= OnPacket;
    }

    public string? TakeCaptureFile()
    {
        if (!stopped) throw new InvalidOperationException("Stop the capture before taking its PCAP file.");
        if (recordingError is not null) throw new IOException("Writing the live PCAP failed.", recordingError);
        var snapshot = Session.Snapshot();
        return recorder?.Take(snapshot.Packets, snapshot.CapturedBytes);
    }

    public void Dispose()
    {
        if (disposed) return;
        Stop();
        device.Dispose();
        recorder?.Dispose();
        disposed = true;
    }
}
