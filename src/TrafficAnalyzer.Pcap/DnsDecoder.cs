using System.Buffers.Binary;
using System.Net;
using System.Text;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

internal static class DnsDecoder
{
    // Only complete successful standard responses with one Internet-class question.
    internal static DnsAnswer[]? Read(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12 || (U16(data, 2) & 0xfa0f) != 0x8000 || U16(data, 4) != 1) return null;
        int count = U16(data, 6);
        if (count is 0 or > 128) return null;
        int pos = 12;
        var question = Name(data, ref pos);
        if (question is null || data.Length - pos < 4 || U16(data, pos + 2) != 1) return null;
        pos += 4;
        var aliases = new Dictionary<string, (string Target, uint Ttl)>();
        var records = new List<DnsAnswer>();
        for (int i = 0; i < count; i++)
        {
            var owner = Name(data, ref pos);
            if (owner is null || data.Length - pos < 10) return null;
            int type = U16(data, pos), cls = U16(data, pos + 2), length = U16(data, pos + 8);
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(data[(pos + 4)..]);
            pos += 10;
            if (length > data.Length - pos) return null;
            if (cls == 1 && ((type == 1 && length == 4) || (type == 28 && length == 16)))
                records.Add(new(owner, new IPAddress(data.Slice(pos, length)).ToString(), ttl));
            if (cls == 1 && type == 5)
            {
                int cursor = pos;
                var target = Name(data, ref cursor);
                if (target is null || cursor != pos + length) return null;
                aliases[owner] = (target, ttl);
            }
            pos += length;
        }
        string name = question;
        uint ttlLimit = uint.MaxValue;
        var visited = new HashSet<string>();
        while (aliases.TryGetValue(name, out var alias))
        {
            if (!visited.Add(name)) return null;
            name = alias.Target;
            ttlLimit = Math.Min(ttlLimit, alias.Ttl);
        }
        return records.Where(rr => rr.Name == name)
            .Select(rr => rr with { Name = question, TtlSeconds = Math.Min(rr.TtlSeconds, ttlLimit) }).ToArray();
    }

    private static int U16(ReadOnlySpan<byte> data, int pos) =>
        BinaryPrimitives.ReadUInt16BigEndian(data[pos..]);

    private static string? Name(ReadOnlySpan<byte> data, ref int pos)
    {
        var text = new StringBuilder();
        int cursor = pos, resume = -1, jumps = 0;
        while (cursor < data.Length)
        {
            int length = data[cursor++];
            if (length == 0)
            {
                pos = resume < 0 ? cursor : resume;
                return text.Length == 0 ? null : text.ToString().ToLowerInvariant();
            }
            if ((length & 0xc0) == 0xc0)
            {
                if (cursor >= data.Length || ++jumps > 32) return null;
                int target = ((length & 63) << 8) | data[cursor++];
                if (target >= cursor - 2) return null;
                if (resume < 0) resume = cursor;
                cursor = target;
                continue;
            }
            if (length > 63 || length > data.Length - cursor) return null;
            if (text.Length != 0) text.Append('.');
            if (text.Length + length > 253) return null;
            foreach (var b in data.Slice(cursor, length))
            {
                if (!(char.IsAsciiLetterOrDigit((char)b) || b is (byte)'-' or (byte)'_')) return null;
                text.Append((char)b);
            }
            cursor += length;
        }
        return null;
    }
}
