using SharpPcap;
using SharpPcap.LibPcap;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

public sealed class LiveCapture : ICaptureSource
{
    private readonly LibPcapLiveDevice device;
    public CaptureSession Session { get; }
    private readonly object callbacks = new();
    private bool stopped;
    private bool disposed;

    private LiveCapture(LibPcapLiveDevice device)
    {
        this.device = device;
        Session = new(device.Name);
    }

    public static string[] Interfaces() =>
        LibPcapLiveDeviceList.Instance.Select(device => device.Name).ToArray();

    public static LiveCapture Start(string name, string? filter)
    {
        var device = LibPcapLiveDeviceList.Instance.FirstOrDefault(d => d.Name == name)
            ?? throw new ArgumentException($"Unknown capture interface '{name}'.");

        var capture = new LiveCapture(device);
        try
        {
            device.Open();
            if (!string.IsNullOrWhiteSpace(filter))
                device.Filter = filter;

            device.OnPacketArrival += capture.OnPacket;
            device.StartCapture();
            return capture;
        }
        catch
        {
            device.OnPacketArrival -= capture.OnPacket;
            device.Dispose();
            throw;
        }
    }

    private void OnPacket(object sender, PacketCapture packet)
    {
        lock (callbacks)
        {
            if (!stopped) FrameDecoder.Record(Session, packet);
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

    public void Dispose()
    {
        if (disposed) return;
        Stop();
        device.Dispose();
        disposed = true;
    }
}
