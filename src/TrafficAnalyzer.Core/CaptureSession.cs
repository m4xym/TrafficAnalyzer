namespace TrafficAnalyzer.Core;

public sealed record CaptureSnapshot(
    Guid SessionId,
    string InterfaceName,
    DateTime StartedUtc,
    DateTime SampledUtc,
    long Sequence,
    long Packets,
    long CapturedBytes);

public sealed class CaptureSession(string interfaceName)
{
    private readonly object gate = new();
    private readonly Guid id = Guid.NewGuid();
    private readonly DateTime started = DateTime.UtcNow;
    private long packets;
    private long bytes;

    public void Record(int capturedLength)
    {
        lock (gate)
        {
            packets++;
            bytes += capturedLength;
        }
    }

    public CaptureSnapshot Snapshot()
    {
        lock (gate)
        {
            // One increment per observed packet, including zero-length records.
            return new(id, interfaceName, started, DateTime.UtcNow,
                packets, packets, bytes);
        }
    }
}
