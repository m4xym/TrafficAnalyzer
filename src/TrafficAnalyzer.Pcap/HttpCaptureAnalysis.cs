using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Pcap;

public sealed record HttpCaptureAnalysis(HttpTransaction[] Transactions, int IncompleteStreams, bool Limited);

public sealed record HttpTransaction(SocketEndpoint Client, SocketEndpoint Server, CapturedHttpRequest Request,
    CapturedHttpResponse? Response, double? ResponseDelayMs)
{
    public bool Complete => Request.Details.Complete && Response?.Details.Complete == true;
}

public sealed record CapturedHttpRequest(string Method, string Target, string Version, HttpMessageDetails Details);

public sealed record CapturedHttpResponse(int StatusCode, string Reason, string Version, HttpMessageDetails Details);

public sealed record HttpMessageDetails(string? ContentType, long BodyBytes, string? BodyText, bool PreviewTruncated,
    bool Complete, DateTime FirstByteUtc, DateTime ObservedThroughUtc, long[] Packets, bool PacketListTruncated);

internal sealed class HttpCaptureAnalyzer
{
    private const int MaxConnections = 4096;
    private const int MaxTransactions = 200;
    private readonly Dictionary<(SocketEndpoint A, SocketEndpoint B), Connection> current = [];
    private readonly List<Connection> connections = [];
    private readonly ReassemblyBudget budget = new();
    private bool limited;

    private sealed class Connection((SocketEndpoint A, SocketEndpoint B) endpoints,
        (SocketEndpoint Source, uint Sequence)? openingSyn)
    {
        public (SocketEndpoint A, SocketEndpoint B) Endpoints { get; } = endpoints;
        public (SocketEndpoint Source, uint Sequence)? OpeningSyn { get; } = openingSyn;
        public TcpStream Forward { get; } = new();
        public TcpStream Reverse { get; } = new();
        public bool Reset { get; set; }
    }

    public bool Add(TcpSegment segment, PacketStamp stamp)
    {
        bool opens = (segment.Flags & (TcpFlags.Syn | TcpFlags.Ack)) == TcpFlags.Syn;
        if (segment.PayloadLength == 0 && (segment.Flags & (TcpFlags.Syn | TcpFlags.Fin | TcpFlags.Rst)) == 0)
            return true;

        bool forward = segment.Source.CompareTo(segment.Destination) <= 0;
        var key = forward ? (segment.Source, segment.Destination) : (segment.Destination, segment.Source);
        current.TryGetValue(key, out var connection);
        var syn = (segment.Source, segment.Sequence);
        if (connection is null || (opens && (connection.OpeningSyn != syn || connection.Reset ||
            (connection.Forward.HasFin && connection.Reverse.HasFin))))
        {
            if (segment.PayloadLength == 0 && (segment.Flags & TcpFlags.Syn) == 0) return true;
            if (connections.Count == MaxConnections)
            {
                limited = true;
                return false;
            }
            connection = new(key, opens ? syn : null);
            current[key] = connection;
            connections.Add(connection);
        }

        if ((segment.Flags & TcpFlags.Rst) != 0) connection.Reset = true;
        if (connection.Reset) return true;
        var direction = forward ? connection.Forward : connection.Reverse;
        if (direction.Add(segment, stamp, budget)) return true;
        limited = true;
        return false;
    }

    public HttpCaptureAnalysis Finish(CancellationToken cancellation)
    {
        var transactions = new List<HttpTransaction>();
        int incompleteStreams = 0;
        foreach (var connection in connections)
        {
            cancellation.ThrowIfCancellationRequested();
            var client = connection.OpeningSyn?.Source ?? connection.Endpoints.A;
            var server = client == connection.Endpoints.A ? connection.Endpoints.B : connection.Endpoints.A;
            var forward = connection.Forward.Assemble();
            var reverse = connection.Reverse.Assemble();
            if (forward.Incomplete) incompleteStreams++;
            if (reverse.Incomplete) incompleteStreams++;

            var (requests, responses) = client == connection.Endpoints.A ? (forward, reverse) : (reverse, forward);
            int requestOffset = 0, responseOffset = 0;
            var request = Http1Reader.ReadRequest(requests, ref requestOffset);
            if (request is null && connection.OpeningSyn is null)
            {
                (client, server) = (server, client);
                (requests, responses) = (responses, requests);
                requestOffset = 0;
                request = Http1Reader.ReadRequest(requests, ref requestOffset);
            }

            bool pairResponses = true;
            for (; request is not null; request = Http1Reader.ReadRequest(requests, ref requestOffset))
            {
                if (transactions.Count == MaxTransactions)
                {
                    limited = true;
                    break;
                }
                var response = pairResponses ? FinalResponse(responses, request, ref responseOffset) : null;
                pairResponses = response?.Details.Complete == true;
                double? delay = response is not null && request.Details.Complete &&
                    response.Details.FirstByteUtc >= request.Details.ObservedThroughUtc
                    ? (response.Details.FirstByteUtc - request.Details.ObservedThroughUtc).TotalMilliseconds
                    : null;
                transactions.Add(new(client, server, request, response, delay));
                if (!request.Details.Complete || response?.StatusCode == 101 ||
                    (request.Method == "CONNECT" && response?.StatusCode is >= 200 and < 300))
                    break;
            }
        }
        return new(transactions.OrderBy(t => t.Request.Details.FirstByteUtc).ToArray(), incompleteStreams, limited);
    }

    private static CapturedHttpResponse? FinalResponse(AssembledStream stream, CapturedHttpRequest request,
        ref int position)
    {
        while (Http1Reader.ReadResponse(stream, request.Method, ref position) is { } response)
        {
            if (response.Details.FirstByteUtc < request.Details.FirstByteUtc) return null;
            if (!response.Details.Complete || response.StatusCode == 101 || response.StatusCode >= 200)
                return response;
        }
        return null;
    }
}
