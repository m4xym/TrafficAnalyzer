using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

internal readonly ref struct TcpSegment(SocketEndpoint source, SocketEndpoint destination, uint sequence,
    TcpFlags flags, ReadOnlySpan<byte> payload, int payloadLength)
{
    public SocketEndpoint Source { get; } = source;
    public SocketEndpoint Destination { get; } = destination;
    public uint Sequence { get; } = sequence;
    public TcpFlags Flags { get; } = flags;
    public ReadOnlySpan<byte> Payload { get; } = payload;
    public int PayloadLength { get; } = payloadLength;
}

internal readonly record struct PacketStamp(long Number, DateTime TimestampUtc);

internal sealed class ReassemblyBudget
{
    private int bytesRemaining = 32 * 1024 * 1024;
    private int piecesRemaining = 100_000;

    public bool TryReserve(int bytes)
    {
        if (bytes > bytesRemaining || piecesRemaining == 0) return false;
        bytesRemaining -= bytes;
        piecesRemaining--;
        return true;
    }
}

internal sealed class TcpStream
{
    private sealed record Piece(long Start, byte[] Bytes, PacketStamp Packet)
    {
        public long End => Start + Bytes.Length;
    }

    private readonly List<Piece> pieces = [];
    private long? highWater;
    private long? furthestPayload;
    private long? firstByte;
    private long? fin;
    private long? conflict;

    public bool HasFin => fin.HasValue;

    public bool Add(TcpSegment segment, PacketStamp stamp, ReassemblyBudget budget)
    {
        bool syn = (segment.Flags & TcpFlags.Syn) != 0;
        uint sequence = unchecked(segment.Sequence + (syn ? 1u : 0u));
        // TCP sequence numbers wrap at 2^32. Unwrap near the furthest observed offset.
        long start = highWater is { } checkpoint
            ? checkpoint + unchecked((int)(sequence - (uint)checkpoint))
            : sequence;
        long declaredEnd = start + segment.PayloadLength;
        highWater = Math.Max(highWater ?? declaredEnd, declaredEnd);
        if (segment.PayloadLength > 0)
            furthestPayload = Math.Max(furthestPayload ?? declaredEnd, declaredEnd);
        if (syn) firstByte ??= start;
        if ((segment.Flags & TcpFlags.Fin) != 0) fin ??= declaredEnd;
        if (segment.Payload.IsEmpty) return true;

        var remaining = segment.Payload;
        int index = FirstPieceEndingAfter(start);
        while (!remaining.IsEmpty)
        {
            if (index == pieces.Count || start < pieces[index].Start)
            {
                int length = index == pieces.Count
                    ? remaining.Length
                    : (int)Math.Min(remaining.Length, pieces[index].Start - start);
                if (!budget.TryReserve(length)) return false;
                pieces.Insert(index++, new(start, remaining[..length].ToArray(), stamp));
                remaining = remaining[length..];
                start += length;
                continue;
            }

            var existing = pieces[index];
            int overlap = (int)Math.Min(remaining.Length, existing.End - start);
            var retained = existing.Bytes.AsSpan((int)(start - existing.Start), overlap);
            if (!remaining[..overlap].SequenceEqual(retained))
            {
                int mismatch = 0;
                while (remaining[mismatch] == retained[mismatch]) mismatch++;
                long offset = start + mismatch;
                conflict = Math.Min(conflict ?? offset, offset);
            }
            remaining = remaining[overlap..];
            start += overlap;
            index++;
        }
        return true;
    }

    public AssembledStream Assemble()
    {
        long origin = firstByte ?? (pieces.Count == 0 ? highWater ?? 0 : pieces[0].Start);
        long end = origin;
        long limit = Math.Min(fin ?? long.MaxValue, conflict ?? long.MaxValue);
        int first = FirstPieceEndingAfter(origin);
        int last = first;
        while (last < pieces.Count && pieces[last].Start <= end && end < limit)
        {
            end = Math.Min(pieces[last++].End, limit);
        }

        byte[] bytes = new byte[(int)(end - origin)];
        var ranges = new StreamRange[last - first];
        for (int index = first; index < last; index++)
        {
            var piece = pieces[index];
            int start = (int)(Math.Max(origin, piece.Start) - origin);
            int stop = (int)(Math.Min(end, piece.End) - origin);
            piece.Bytes.AsSpan((int)(origin + start - piece.Start), stop - start).CopyTo(bytes.AsSpan(start));
            ranges[index - first] = new(start, stop, piece.Packet);
        }
        return new(bytes, ranges, fin == end && conflict is null,
            conflict.HasValue || furthestPayload > end || fin > end);
    }

    private int FirstPieceEndingAfter(long offset)
    {
        int lower = 0, upper = pieces.Count;
        while (lower < upper)
        {
            int middle = lower + (upper - lower) / 2;
            if (pieces[middle].End <= offset) lower = middle + 1;
            else upper = middle;
        }
        return lower;
    }
}

internal readonly record struct StreamRange(int Start, int End, PacketStamp Packet);

internal sealed record AssembledStream(byte[] Bytes, StreamRange[] Ranges, bool Closed, bool Incomplete)
{
    private const int MaxPacketLinks = 32;

    public StreamEvidence Evidence(int start, int end)
    {
        int index = Array.BinarySearch(Ranges, new StreamRange(0, start + 1, default), StreamRangeEndComparer.Instance);
        if (index < 0) index = ~index;
        var first = Ranges[index].Packet;
        DateTime observedThrough = first.TimestampUtc;
        var packets = new HashSet<long>();
        bool truncated = false;
        for (; index < Ranges.Length && Ranges[index].Start < end; index++)
        {
            var packet = Ranges[index].Packet;
            if (packet.TimestampUtc > observedThrough) observedThrough = packet.TimestampUtc;
            if (packets.Count < MaxPacketLinks) packets.Add(packet.Number);
            else if (!packets.Contains(packet.Number)) truncated = true;
        }
        return new(first, observedThrough, packets.Order().ToArray(), truncated);
    }

    private sealed class StreamRangeEndComparer : IComparer<StreamRange>
    {
        public static readonly StreamRangeEndComparer Instance = new();
        public int Compare(StreamRange x, StreamRange y) => x.End.CompareTo(y.End);
    }
}

internal readonly record struct StreamEvidence(PacketStamp First, DateTime ObservedThroughUtc, long[] Packets,
    bool PacketListTruncated);
