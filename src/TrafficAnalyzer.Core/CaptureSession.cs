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

    private readonly long[] protocols = new long[4];
    private readonly Dictionary<long, Counts> buckets = new();
    private readonly Dictionary<(string A, string B), Counts> pairs = new();
    private readonly Dictionary<(TrafficProtocol Protocol, SocketEndpoint A, SocketEndpoint B), Counts> flows = new();
    private readonly ActivityDetector activity = new();
    private readonly DnsObservations dns = new();
    private DateTime? first;
    private DateTime? last;

    public void Record(int capturedLength) => Record(DateTime.UtcNow, capturedLength, default);

    public void Record(DateTime utc, int capturedLength, FrameInfo frame)
    {
        lock (gate)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(capturedLength);
            long second = new DateTimeOffset(utc).ToUnixTimeSeconds();
            if (first is null || utc < first) first = utc;
            if (last is null || utc > last) last = utc;
            protocols[(int)frame.Protocol]++;
            Add(buckets, second, capturedLength);
            if (frame.Source is { } src && frame.Destination is { } dst)
            {
                if (frame.InitialSyn && frame.DestinationPort is ushort port)
                    activity.Record(utc, src, dst, port);
                dns.Record(src, dst, utc, frame.DnsResponse);
                var pair = string.CompareOrdinal(src, dst) <= 0 ? (src, dst) : (dst, src);
                Add(pairs, pair, capturedLength);
                if (frame.SourcePort is ushort sp && frame.DestinationPort is ushort dp)
                {
                    var a = new SocketEndpoint(src, sp);
                    var b = new SocketEndpoint(dst, dp);
                    if (a.CompareTo(b) > 0) (a, b) = (b, a);
                    Add(flows, (frame.Protocol, a, b), capturedLength);
                }
            }
            packets++;
            bytes += capturedLength;
        }
    }

    private static void Add<TKey>(Dictionary<TKey, Counts> groups, TKey key, int length)
        where TKey : notnull
    {
        groups.TryGetValue(key, out var counts);
        counts.Add(length);
        groups[key] = counts;
    }

    public TrafficAnalysis Analysis(Func<TrafficProtocol, ushort, string?>? serviceName = null)
    {
        lock (gate)
        {
            var timeline = buckets.OrderBy(kv => kv.Key)
                .Select(kv => new TrafficBucket(kv.Key, kv.Value.Packets, kv.Value.Bytes)).ToArray();
            var top = pairs.OrderByDescending(kv => kv.Value.Bytes)
                .ThenBy(kv => kv.Key.A, StringComparer.Ordinal)
                .ThenBy(kv => kv.Key.B, StringComparer.Ordinal).Take(10)
                .Select(kv => new Conversation(kv.Key.A, kv.Key.B, kv.Value.Packets, kv.Value.Bytes))
                .ToArray();
            var transport = flows.OrderByDescending(kv => kv.Value.Bytes)
                .ThenBy(kv => kv.Key.Protocol).ThenBy(kv => kv.Key.A).ThenBy(kv => kv.Key.B)
                .Take(10).Select(kv => new TransportConversation(
                    kv.Key.Protocol.ToString().ToLowerInvariant(), kv.Key.A, kv.Key.B,
                    serviceName?.Invoke(kv.Key.Protocol, kv.Key.A.Port),
                    serviceName?.Invoke(kv.Key.Protocol, kv.Key.B.Port),
                    kv.Value.Packets, kv.Value.Bytes)).ToArray();
            return new(Enum.GetValues<TrafficProtocol>().ToDictionary(
                p => p.ToString().ToLowerInvariant(), p => protocols[(int)p]), timeline, top, first, last, transport,
                dns.ForPairs(top.Select(c => (c.EndpointA, c.EndpointB))
                    .Concat(transport.Select(c => (c.EndpointA.Address, c.EndpointB.Address)))), activity.Summarize());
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
