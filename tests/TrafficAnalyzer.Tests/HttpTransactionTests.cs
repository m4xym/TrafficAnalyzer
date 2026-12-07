using System.Text;
using TrafficAnalyzer.Core;
using TrafficAnalyzer.Pcap;
using Xunit;

namespace TrafficAnalyzer.Tests;

public sealed class HttpTransactionTests
{
    private static readonly SocketEndpoint Client = new("127.0.0.1", 53142);
    private static readonly SocketEndpoint Server = new("127.0.0.1", 8091);

    [Fact]
    public void ReassemblesOutOfOrderPayloadAndKeepsFirstCaptureEvidence()
    {
        var capture = new HttpCaptureAnalyzer();
        Open(capture, 1000, 9000, 1);
        const string request = "POST /orders HTTP/1.1\r\nContent-Length: 24\r\n\r\norder_id=42 action=check";
        const string response = "HTTP/1.0 200 OK\r\nContent-Length: 35\r\n\r\naccepted: order_id=42 action=check\n";
        int split = request.Length - " action=check".Length;
        Add(capture, Client, 1001u + (uint)split, 3, request[split..]);
        Add(capture, Client, 1001, 4, request[..split]);
        Add(capture, Client, 1001u + (uint)(split - 4), 5, request[(split - 4)..]);
        Add(capture, Server, 9001, 6, response[..25]);
        Add(capture, Server, 9026, 7, response[25..]);

        var analysis = capture.Finish(CancellationToken.None);
        var transaction = Assert.Single(analysis.Transactions);
        Assert.True(transaction.Complete);
        Assert.Equal(0, analysis.IncompleteStreams);
        Assert.Equal(Client, transaction.Client);
        Assert.Equal(Server, transaction.Server);
        Assert.Equal("/orders", transaction.Request.Target);
        Assert.Equal("order_id=42 action=check", transaction.Request.Details.BodyText);
        Assert.Equal(new long[] { 3, 4 }, transaction.Request.Details.Packets);
        Assert.Equal("accepted: order_id=42 action=check\n", transaction.Response!.Details.BodyText);
        Assert.Equal(new long[] { 6, 7 }, transaction.Response.Details.Packets);
        Assert.Equal(4d, transaction.ResponseDelayMs);
    }

    [Fact]
    public void SequenceWrapAndMissingBytesProduceAPartialRequest()
    {
        var capture = new HttpCaptureAnalyzer();
        const uint syn = uint.MaxValue - 8;
        Open(capture, syn, 9000, 1);
        const string prefix = "POST /orders HTTP/1.1\r\nContent-Length: 5\r\n\r\nhe";
        Add(capture, Client, unchecked(syn + 1 + (uint)prefix.Length + 1), 3, "lo");
        Add(capture, Client, syn + 1, 4, prefix[..7]);
        Add(capture, Client, syn + 8, 5, prefix[7..]);

        var analysis = capture.Finish(CancellationToken.None);
        var transaction = Assert.Single(analysis.Transactions);
        Assert.Equal(1, analysis.IncompleteStreams);
        Assert.False(transaction.Complete);
        Assert.Null(transaction.Response);
        Assert.Null(transaction.ResponseDelayMs);
        Assert.Equal(2, transaction.Request.Details.BodyBytes);
        Assert.Equal("he", transaction.Request.Details.BodyText);
        Assert.Equal(new long[] { 4, 5 }, transaction.Request.Details.Packets);
    }

    [Fact]
    public void PairsPersistentRequestsWithFinalResponsesAndHandlesChunkedBodies()
    {
        var capture = new HttpCaptureAnalyzer();
        Open(capture, 1000, 9000, 1);
        Add(capture, Client, 1001, 3, "HEAD /status HTTP/1.1\r\n\r\nPOST /orders HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        Add(capture, Server, 9001, 4,
            "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n" +
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n" +
            "3\r\nabc\r\n2\r\nde\r\n0\r\nX-Result: ok\r\n\r\n");

        var transactions = capture.Finish(CancellationToken.None).Transactions;
        Assert.Collection(transactions, head =>
        {
            Assert.True(head.Complete);
            Assert.Equal("HEAD", head.Request.Method);
            Assert.Equal(0, head.Response!.Details.BodyBytes);
        }, post =>
        {
            Assert.True(post.Complete);
            Assert.Equal("POST", post.Request.Method);
            Assert.Equal(201, post.Response!.StatusCode);
            Assert.Equal("abcde", post.Response.Details.BodyText);
        });
    }

    [Fact]
    public void SeparatesConnectionsThatReuseEndpointsAndRequiresFinForCloseFraming()
    {
        var capture = new HttpCaptureAnalyzer();
        Open(capture, 1000, 9000, 1);
        const string first = "GET /first HTTP/1.0\r\n\r\n";
        const string reply = "HTTP/1.0 200 OK\r\n\r\nfirst";
        Add(capture, Client, 1001, 3, first);
        Add(capture, Server, 9001, 4, reply);
        Add(capture, Client, 1001 + (uint)first.Length, 5, "", TcpFlags.Fin);
        Add(capture, Server, 9001 + (uint)reply.Length, 6, "", TcpFlags.Fin);
        Open(capture, 1000, 9000, 7);
        Add(capture, Client, 1001, 9, "GET /second HTTP/1.0\r\n\r\n");
        Add(capture, Server, 9001, 10, "HTTP/1.0 200 OK\r\n\r\nsecond");

        Assert.Collection(capture.Finish(CancellationToken.None).Transactions, completed =>
        {
            Assert.True(completed.Complete);
            Assert.Equal("/first", completed.Request.Target);
            Assert.Equal("first", completed.Response!.Details.BodyText);
        }, partial =>
        {
            Assert.False(partial.Complete);
            Assert.Equal("/second", partial.Request.Target);
            Assert.Equal("second", partial.Response!.Details.BodyText);
        });
    }

    [Fact]
    public void TruncatedPayloadCountsOnlyCapturedBytes()
    {
        var capture = new HttpCaptureAnalyzer();
        Open(capture, 1000, 9000, 1);
        const string bytes = "POST /orders HTTP/1.1\r\nContent-Length: 10\r\n\r\nthree";
        Add(capture, Client, 1001, 3, bytes, declared: bytes.Length + 5);

        var analysis = capture.Finish(CancellationToken.None);
        var request = Assert.Single(analysis.Transactions).Request;
        Assert.Equal(1, analysis.IncompleteStreams);
        Assert.False(request.Details.Complete);
        Assert.Equal("three", request.Details.BodyText);
        Assert.Equal(5, request.Details.BodyBytes);
    }

    [Fact]
    public void ConflictingRetransmissionPreservesOnlyTheAgreedPrefix()
    {
        var capture = new HttpCaptureAnalyzer();
        Open(capture, 1000, 9000, 1);
        const string prefix = "GET /first HTTP/1.1\r\n\r\nPOST /orders HTTP/1.1\r\nContent-Length: 4\r\n\r\nab";
        Add(capture, Client, 1001, 3, prefix + "cd");
        Add(capture, Client, 1001, 4, prefix + "Xd");

        var analysis = capture.Finish(CancellationToken.None);
        Assert.Equal(1, analysis.IncompleteStreams);
        Assert.Collection(analysis.Transactions,
            first => Assert.True(first.Request.Details.Complete),
            post =>
            {
                Assert.False(post.Request.Details.Complete);
                Assert.Equal("ab", post.Request.Details.BodyText);
                Assert.Equal(new long[] { 3 }, post.Request.Details.Packets);
            });
    }

    [Fact]
    public void PreviewRetainsTextWhenTheByteLimitSplitsACharacter()
    {
        var capture = new HttpCaptureAnalyzer();
        Open(capture, 1000, 9000, 1);
        string prefix = new('x', 4095);
        Add(capture, Client, 1001, 3, "POST /orders HTTP/1.1\r\nContent-Length: 4098\r\n\r\n" + prefix + "€");

        var details = Assert.Single(capture.Finish(CancellationToken.None).Transactions).Request.Details;
        Assert.True(details.Complete);
        Assert.True(details.PreviewTruncated);
        Assert.Equal(4098, details.BodyBytes);
        Assert.Equal(prefix, details.BodyText);
    }

    private static void Open(HttpCaptureAnalyzer capture, uint client, uint server, long frame)
    {
        Add(capture, Client, client, frame, "", TcpFlags.Syn);
        Add(capture, Server, server, frame + 1, "", TcpFlags.Syn | TcpFlags.Ack);
    }

    private static void Add(HttpCaptureAnalyzer capture, SocketEndpoint source, uint sequence, long frame,
        string text, TcpFlags flags = TcpFlags.Ack | TcpFlags.Psh, int? declared = null)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        var segment = new TcpSegment(source, source == Client ? Server : Client, sequence, flags,
            bytes, declared ?? bytes.Length);
        Assert.True(capture.Add(segment, new(frame, DateTime.UnixEpoch.AddMilliseconds(frame * 2))));
    }
}
