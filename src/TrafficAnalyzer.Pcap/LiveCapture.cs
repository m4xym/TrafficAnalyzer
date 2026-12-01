using SharpPcap;
using SharpPcap.LibPcap;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

public sealed class LiveCapture : IDisposable
{
    private readonly LibPcapLiveDevice device;
    private readonly CaptureSession session;

    private LiveCapture(LibPcapLiveDevice device)
    {
        this.device = device;
        session = new(device.Name);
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

    private void OnPacket(object sender, PacketCapture packet) =>
        session.Record(packet.Data.Length);

    public CaptureSnapshot Snapshot() => session.Snapshot();

    public void Dispose()
    {
        try
        {
            device.StopCapture();
        }
        finally
        {
            device.OnPacketArrival -= OnPacket;
            device.Dispose();
        }
    }
}
