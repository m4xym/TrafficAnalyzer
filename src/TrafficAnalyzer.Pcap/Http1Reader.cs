using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Unicode;

namespace TrafficAnalyzer.Pcap;

internal static class Http1Reader
{
    private const int MaxHeaderBytes = 32 * 1024;
    private const int MaxLineBytes = 8192;
    private const int MaxPreviewBytes = 4096;

    private readonly record struct Headers(long? ContentLength, bool Chunked, string? ContentType);

    public static CapturedHttpRequest? ReadRequest(AssembledStream stream, ref int position)
    {
        int start = position;
        int cursor = start;
        if (!ReadLine(stream.Bytes, ref cursor, out var line)) return null;
        int first = line.IndexOf((byte)' ');
        int last = line.LastIndexOf((byte)' ');
        if (first <= 0 || last <= first + 1 || !IsToken(line[..first]) || !IsVersion(line[(last + 1)..]))
            return null;
        var target = line[(first + 1)..last];
        foreach (byte ch in target)
            if (ch is < 33 or > 126) return null;

        var details = ReadDetails(stream, start, ref cursor, noBody: false, closeDelimited: false);
        position = cursor;
        return new(Encoding.ASCII.GetString(line[..first]), Encoding.ASCII.GetString(target),
            Encoding.ASCII.GetString(line[(last + 1)..]), details);
    }

    public static CapturedHttpResponse? ReadResponse(AssembledStream stream, string method, ref int position)
    {
        int start = position;
        int cursor = start;
        if (!ReadLine(stream.Bytes, ref cursor, out var line) || line.Length < 12 ||
            !IsVersion(line[..8]) || line[8] != ' ' || (line.Length > 12 && line[12] != ' ') ||
            !int.TryParse(Encoding.ASCII.GetString(line[9..12]), NumberStyles.None, CultureInfo.InvariantCulture,
                out int status) || status is < 100 or > 599)
            return null;

        bool noBody = method == "HEAD" || status < 200 || status is 204 or 304 ||
            (method == "CONNECT" && status is >= 200 and < 300);
        var details = ReadDetails(stream, start, ref cursor, noBody, closeDelimited: true);
        position = cursor;
        return new(status, line.Length > 12 ? Encoding.Latin1.GetString(line[13..]) : "",
            Encoding.ASCII.GetString(line[..8]), details);
    }

    private static HttpMessageDetails ReadDetails(AssembledStream stream, int start, ref int position,
        bool noBody, bool closeDelimited)
    {
        var bytes = stream.Bytes.AsSpan();
        int headerEnd = Math.Min(bytes.Length, start + MaxHeaderBytes);
        bool complete = ReadHeaders(bytes[..headerEnd], ref position, out var headers);
        Span<byte> preview = stackalloc byte[MaxPreviewBytes];
        long bodyBytes = 0;
        if (complete && !noBody)
        {
            if (headers.Chunked)
                complete = ReadChunks(bytes, ref position, preview, out bodyBytes);
            else if (headers.ContentLength is { } declared)
            {
                int available = (int)Math.Min(declared, bytes.Length - position);
                AppendBody(bytes.Slice(position, available), preview, ref bodyBytes);
                position += available;
                complete = bodyBytes == declared;
            }
            else if (closeDelimited)
            {
                AppendBody(bytes[position..], preview, ref bodyBytes);
                position = bytes.Length;
                complete = stream.Closed;
            }
        }
        var bodyPreview = preview[..(int)Math.Min(bodyBytes, MaxPreviewBytes)];
        bool previewTruncated = bodyBytes > MaxPreviewBytes;
        var evidence = stream.Evidence(start, position);
        return new(headers.ContentType, bodyBytes, DecodePreview(bodyPreview, complete && !previewTruncated),
            previewTruncated, complete, evidence.First.TimestampUtc, evidence.ObservedThroughUtc,
            evidence.Packets, evidence.PacketListTruncated);
    }

    private static string? DecodePreview(ReadOnlySpan<byte> preview, bool complete)
    {
        Span<char> decoded = stackalloc char[preview.Length];
        var status = Utf8.ToUtf16(preview, decoded, out _, out int written,
            replaceInvalidSequences: false, isFinalBlock: complete);
        return written > 0 && status is OperationStatus.Done or OperationStatus.NeedMoreData
            ? new string(decoded[..written]) : null;
    }

    private static bool ReadHeaders(ReadOnlySpan<byte> bytes, scoped ref int position, out Headers headers)
    {
        headers = default;
        while (ReadLine(bytes, ref position, out var line))
        {
            if (line.IsEmpty) return !headers.Chunked || headers.ContentLength is null;
            int colon = line.IndexOf((byte)':');
            if (colon <= 0 || !IsToken(line[..colon])) return false;
            string name = Encoding.ASCII.GetString(line[..colon]);
            var value = Encoding.Latin1.GetString(line[(colon + 1)..]).Trim(' ', '\t');
            if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long length) ||
                    (headers.ContentLength is { } previous && previous != length))
                    return false;
                headers = headers with { ContentLength = length };
            }
            else if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
            {
                if (headers.Chunked || !value.Equals("chunked", StringComparison.OrdinalIgnoreCase)) return false;
                headers = headers with { Chunked = true };
            }
            else if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                headers = headers with { ContentType = value };
        }
        return false;
    }

    private static bool ReadChunks(ReadOnlySpan<byte> bytes, scoped ref int position, Span<byte> preview,
        out long bodyBytes)
    {
        bodyBytes = 0;
        while (ReadLine(bytes, ref position, out var line))
        {
            int extension = line.IndexOf((byte)';');
            if (extension >= 0) line = line[..extension];
            if (!long.TryParse(Encoding.ASCII.GetString(line), NumberStyles.AllowHexSpecifier,
                CultureInfo.InvariantCulture, out long size) || size < 0)
                return false;
            if (size == 0)
            {
                int trailerEnd = Math.Min(bytes.Length, position + MaxHeaderBytes);
                return ReadHeaders(bytes[..trailerEnd], ref position, out _);
            }
            int available = (int)Math.Min(size, bytes.Length - position);
            AppendBody(bytes.Slice(position, available), preview, ref bodyBytes);
            position += available;
            if (available != size || !bytes[position..].StartsWith("\r\n"u8)) return false;
            position += 2;
        }
        return false;
    }

    private static void AppendBody(ReadOnlySpan<byte> body, Span<byte> preview, ref long seen)
    {
        int offset = (int)Math.Min(seen, preview.Length);
        body[..Math.Min(body.Length, preview.Length - offset)].CopyTo(preview[offset..]);
        seen += body.Length;
    }

    private static bool ReadLine(ReadOnlySpan<byte> bytes, scoped ref int position, out ReadOnlySpan<byte> line)
    {
        var remaining = bytes.Slice(position, Math.Min(MaxLineBytes, bytes.Length - position));
        int end = remaining.IndexOf("\r\n"u8);
        if (end < 0)
        {
            position += remaining.Length;
            line = default;
            return false;
        }
        position += end + 2;
        line = remaining[..end];
        return true;
    }

    private static bool IsVersion(ReadOnlySpan<byte> bytes) =>
        bytes.SequenceEqual("HTTP/1.0"u8) || bytes.SequenceEqual("HTTP/1.1"u8);

    private static bool IsToken(ReadOnlySpan<byte> bytes)
    {
        foreach (byte ch in bytes)
            if (ch is not (>= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or >= (byte)'0' and <= (byte)'9') &&
                !"!#$%&'*+-.^`_|~"u8.Contains(ch))
                return false;
        return !bytes.IsEmpty;
    }
}
