using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TrafficAnalyzer.Web.Providers;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using TrafficAnalyzer.Core;
using TrafficAnalyzer.Pcap;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using SharpPcap;
using SharpPcap.LibPcap;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using TrafficAnalyzer.Storage;
using TrafficAnalyzer.Web;
using Xunit;

namespace TrafficAnalyzer.Tests;

public class ApiTests : IDisposable
{
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory();
    private string DatabasePath => Path.Combine(directory.FullName, "reports.db");
    private string CaptureDirectory => DatabasePath + ".captures";
    private WebApplicationFactory<CaptureHub> OpenHost() => new TestHost(DatabasePath);

    private sealed class TestHost(string path) : WebApplicationFactory<CaptureHub>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.ConfigureServices(services =>
            {
                services.RemoveAll<IDbContextFactory<ReportDb>>();
                services.AddSingleton<IDbContextFactory<ReportDb>>(new DbFactory(path));
            });
        }
    }

    private sealed class DbFactory(string path) : IDbContextFactory<ReportDb>
    {
        public ReportDb CreateDbContext() => new(new DbContextOptionsBuilder<ReportDb>()
            .UseSqlite($"Data Source={path};Pooling=False").Options);
    }

    [Fact]
    public async Task FreshHostIsHealthyAndIdle()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        var health = await client.GetFromJsonAsync<Dictionary<string, string>>("/health");
        Assert.Equal("ok", health!["status"]);
        Assert.Equal(HttpStatusCode.NoContent,
            (await client.GetAsync("/api/captures/current")).StatusCode);
        Assert.Empty((await client.GetFromJsonAsync<SavedReport[]>("/api/reports"))!);
    }

    [Fact]
    public async Task DissectsRawFrameAndRetainsCapturedPayloadOnTruncation()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        byte[] frame = TcpFrame();

        using var content = new ByteArrayContent(frame);
        using var response = await client.PostAsync("/api/packets/dissect", content);
        response.EnsureSuccessStatusCode();
        var packet = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Complete", packet.GetProperty("status").GetString());
        Assert.Equal("66:77:88:99:AA:BB", packet.GetProperty("ethernet").GetProperty("source").GetString());
        Assert.Equal("192.0.2.1", packet.GetProperty("ip").GetProperty("source").GetString());
        Assert.Equal(80, packet.GetProperty("tcp").GetProperty("destinationPort").GetInt32());
        Assert.Equal("Psh, Ack", packet.GetProperty("tcp").GetProperty("flags").GetString());
        Assert.Equal(frame[54..], packet.GetProperty("payload").GetBytesFromBase64());
        Assert.Equal("Hello", packet.GetProperty("payloadText").GetString());

        using var truncated = new ByteArrayContent(frame[..^2]);
        using var partialResponse = await client.PostAsync("/api/packets/dissect", truncated);
        partialResponse.EnsureSuccessStatusCode();
        var partial = await partialResponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Truncated", partial.GetProperty("status").GetString());
        Assert.Equal("Hel", partial.GetProperty("payloadText").GetString());
    }

    [Theory]
    [InlineData(0, HttpStatusCode.BadRequest)]
    [InlineData(128 * 1024 + 1, HttpStatusCode.RequestEntityTooLarge)]
    public async Task RejectsEmptyAndOversizedDissectionRequests(int length, HttpStatusCode status)
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        using var content = new ByteArrayContent(new byte[length]);
        using var response = await client.PostAsync("/api/packets/dissect", content);
        Assert.Equal(status, response.StatusCode);
        var error = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrWhiteSpace(error.GetProperty("error").GetString()));
    }

    [Fact]
    public async Task InvalidCaptureAndMissingSessionReturnExpectedErrors()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        var invalid = await client.PostAsJsonAsync("/api/captures", new { interfaceName = " " });
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        var id = Guid.NewGuid();
        Assert.Equal(HttpStatusCode.NotFound,
            (await client.GetAsync($"/api/reports/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await client.PostAsync($"/api/captures/{id}/stop", null)).StatusCode);
    }

    [Fact]
    public async Task SavedReportSurvivesHostRestartAndRepeatedStop()
    {
        var id = Guid.NewGuid();
        using (var first = OpenHost())
        {
            using var db = first.Services.GetRequiredService<IDbContextFactory<ReportDb>>()
                .CreateDbContext();
            db.Reports.Add(new SavedReport
            {
                Id = id,
                InterfaceName = "lo",
                Filter = "icmp",
                StartedUtc = DateTime.UtcNow,
                EndedUtc = DateTime.UtcNow,
                Packets = 8,
                CapturedBytes = 784
            });
            db.SaveChanges();
        }

        using var second = OpenHost();
        using var client = second.CreateClient();
        var report = await client.GetFromJsonAsync<SavedReport>($"/api/reports/{id}");
        Assert.Equal(784L, report!.CapturedBytes);
        Assert.Equal(8L, report.Packets);
        for (int i = 0; i < 2; i++)
        {
            var response = await client.PostAsync($"/api/captures/{id}/stop", null);
            response.EnsureSuccessStatusCode();
            Assert.Equal(id, (await response.Content.ReadFromJsonAsync<SavedReport>())!.Id);
        }
        Assert.Equal(id, Assert.Single((await client.GetFromJsonAsync<SavedReport[]>("/api/reports"))!).Id);
    }

    private static byte[] Fixture(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    private static byte[] TcpFrame() => Convert.FromHexString(
        "00112233445566778899AABB0800" +
        "4500002D1234400040063C60C0000201C6336402" +
        "C3500050000000010000000250181000CC1A0000" +
        "48656C6C6F");

    private static byte[] SampleCapture(byte[][] frames, bool pcapng = false, ushort linkType = 1)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        if (pcapng)
        {
            // Section Header and Interface Description blocks.
            writer.Write(Convert.FromHexString(
                "0A0D0D0A1C0000004D3C2B1A01000000FFFFFFFFFFFFFFFF1C000000" +
                "0100000014000000"));
            writer.Write(linkType);
            writer.Write((ushort)0);
            writer.Write(65535);
            writer.Write(20);
        }
        else
        {
            writer.Write(Convert.FromHexString("D4C3B2A1020004000000000000000000FFFF0000"));
            writer.Write((uint)linkType);
        }
        for (int index = 0; index < frames.Length; index++)
        {
            var frame = frames[index];
            int seconds = 1700000000 + index;
            if (pcapng)
            {
                int padding = (4 - frame.Length % 4) % 4;
                int size = 32 + frame.Length + padding;
                long micros = seconds * 1_000_000L;
                writer.Write(6);
                writer.Write(size);
                writer.Write(0);
                writer.Write((uint)(micros >> 32));
                writer.Write((uint)micros);
                writer.Write(frame.Length);
                writer.Write(frame.Length);
                writer.Write(frame);
                writer.Write(new byte[padding]);
                writer.Write(size);
            }
            else
            {
                writer.Write(seconds);
                writer.Write(0);
                writer.Write(frame.Length);
                writer.Write(frame.Length);
                writer.Write(frame);
            }
        }
        return stream.ToArray();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadsHttpTransactionsFromRetainedCaptures(bool pcapng)
    {
        byte[] Frame(uint sequence, TcpFlags flags, string payload = "", bool fromServer = false)
        {
            byte[] frame = TcpFrame()[..54];
            if (fromServer)
            {
                byte[] source = frame[26..30];
                frame.AsSpan(30, 4).CopyTo(frame.AsSpan(26));
                source.CopyTo(frame, 30);
            }
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16), (ushort)(40 + payload.Length));
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(34), fromServer ? (ushort)8091 : (ushort)53142);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(36), fromServer ? (ushort)53142 : (ushort)8091);
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(38), sequence);
            frame[47] = (byte)flags;
            return [.. frame, .. System.Text.Encoding.ASCII.GetBytes(payload)];
        }

        const string request = "POST /orders HTTP/1.1\r\nContent-Length: 24\r\n\r\norder_id=42 action=check";
        const string response = "HTTP/1.0 200 OK\r\nContent-Length: 35\r\n\r\naccepted: order_id=42 action=check\n";
        byte[] capture = SampleCapture([
            Frame(1000, TcpFlags.Syn),
            Frame(9000, TcpFlags.Syn | TcpFlags.Ack, fromServer: true),
            Frame(1021, TcpFlags.Ack, request[20..]),
            Frame(1001, TcpFlags.Ack, request[..20]),
            Frame(9001, TcpFlags.Ack, response[..22], fromServer: true),
            Frame(9023, TcpFlags.Ack, response[22..], fromServer: true),
        ], pcapng);

        using var host = OpenHost();
        using var client = host.CreateClient();
        using var content = new ByteArrayContent(capture);
        using var uploaded = await client.PostAsync("/api/captures/import", content);
        uploaded.EnsureSuccessStatusCode();
        var report = (await uploaded.Content.ReadFromJsonAsync<SavedReport>())!;
        var http = await client.GetFromJsonAsync<HttpCaptureAnalysis>($"/api/reports/{report.Id}/http-transactions");
        var transaction = Assert.Single(http!.Transactions);
        Assert.True(transaction.Complete);
        Assert.Equal((ushort)8091, transaction.Server.Port);
        Assert.Equal("/orders", transaction.Request.Target);
        Assert.Equal(new long[] { 3, 4 }, transaction.Request.Details.Packets);
        Assert.Equal(200, transaction.Response!.StatusCode);
        Assert.Equal("accepted: order_id=42 action=check\n", transaction.Response.Details.BodyText);
        Assert.Equal(new long[] { 5, 6 }, transaction.Response.Details.Packets);
        Assert.Equal(1000d, transaction.ResponseDelayMs);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RetainsImportedCaptureAndInspectsPacketsAcrossRestarts(bool pcapng)
    {
        byte[] first = TcpFrame();
        byte[] second = [.. first, 0, 0];
        byte[] capture = SampleCapture([first, second], pcapng);
        var format = pcapng ? "pcapng" : "pcap";
        Guid id;
        string storedPath;
        using (var host = OpenHost())
        {
            using var client = host.CreateClient();
            using var content = new ByteArrayContent(capture);
            using var response = await client.PostAsync("/api/captures/import?name=example.cap", content);
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            var report = await response.Content.ReadFromJsonAsync<JsonElement>();
            id = report.GetProperty("id").GetGuid();
            Assert.True(report.GetProperty("hasCapture").GetBoolean());
            Assert.Equal(format, report.GetProperty("captureFormat").GetString());
            Assert.Equal(capture.Length, report.GetProperty("captureFileBytes").GetInt64());
            storedPath = Assert.Single(Directory.EnumerateFiles(CaptureDirectory));
            Assert.Equal(id.ToString("N") + "." + format, Path.GetFileName(storedPath));
            Assert.Equal(capture, File.ReadAllBytes(storedPath));
            if (!OperatingSystem.IsWindows())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(storedPath));
        }

        // Simulate an interruption after moving a capture aside and before changing the report row.
        File.Move(storedPath, storedPath + ".deleting");
        using var reopened = OpenHost();
        using var reader = reopened.CreateClient();
        string packets = $"/api/reports/{id}/packets";
        var page = await reader.GetFromJsonAsync<JsonElement>(packets + "?offset=1&limit=1");
        Assert.Equal(2, page.GetProperty("total").GetInt32());
        var item = Assert.Single(page.GetProperty("packets").EnumerateArray());
        Assert.Equal(2, item.GetProperty("number").GetInt64());
        Assert.Equal("Ethernet", item.GetProperty("linkType").GetString());
        Assert.Equal(second.Length, item.GetProperty("capturedBytes").GetInt32());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000001).UtcDateTime,
            item.GetProperty("timestampUtc").GetDateTime());

        var packet = await reader.GetFromJsonAsync<JsonElement>(packets + "/2");
        Assert.Equal(second, packet.GetProperty("frameBytes").GetBytesFromBase64());
        var dissection = packet.GetProperty("dissection");
        Assert.Equal("Complete", dissection.GetProperty("status").GetString());
        Assert.Equal("Hello", dissection.GetProperty("payloadText").GetString());
        using var beyond = await reader.GetAsync(packets + "/3");
        Assert.Equal(HttpStatusCode.NotFound, beyond.StatusCode);

        using var deleted = await reader.DeleteAsync($"/api/reports/{id}");
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Empty(Directory.EnumerateFiles(CaptureDirectory));
        using var missing = await reader.GetAsync(packets);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    [Fact]
    public async Task ReturnsOriginalBytesForRawIpCapture()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        byte[] frame = TcpFrame()[14..];
        using var content = new ByteArrayContent(SampleCapture([frame], linkType: 101));
        using var response = await client.PostAsync("/api/captures/import", content);
        response.EnsureSuccessStatusCode();
        var report = await response.Content.ReadFromJsonAsync<JsonElement>();
        var id = report.GetProperty("id").GetGuid();

        var packet = await client.GetFromJsonAsync<JsonElement>($"/api/reports/{id}/packets/1");
        Assert.Equal(frame, packet.GetProperty("frameBytes").GetBytesFromBase64());
        Assert.Equal(JsonValueKind.Null, packet.GetProperty("dissection").ValueKind);
    }

    [Fact]
    public async Task CleansUpFailedImportsAndRestoresCaptureAfterFailedDeletion()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        using var invalid = new ByteArrayContent(new byte[] { 1, 2, 3 });
        using var badRequest = await client.PostAsync("/api/captures/import", invalid);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, badRequest.StatusCode);
        Assert.Empty(Directory.EnumerateFiles(CaptureDirectory));

        using var db = host.Services.GetRequiredService<IDbContextFactory<ReportDb>>().CreateDbContext();
        db.Database.ExecuteSqlRaw("""
            CREATE TRIGGER fail_insert BEFORE INSERT ON Reports
            BEGIN SELECT RAISE(ABORT, 'Simulated import failure'); END;
            """);
        byte[] capture = SampleCapture([TcpFrame()]);
        using var rejectedContent = new ByteArrayContent(capture);
        using var failed = await client.PostAsync("/api/captures/import", rejectedContent);
        Assert.Equal(HttpStatusCode.InternalServerError, failed.StatusCode);
        Assert.Empty(db.Reports);
        Assert.Empty(Directory.EnumerateFiles(CaptureDirectory));
        db.Database.ExecuteSqlRaw("DROP TRIGGER fail_insert");

        using var content = new ByteArrayContent(capture);
        using var imported = await client.PostAsync("/api/captures/import", content);
        imported.EnsureSuccessStatusCode();
        var report = await imported.Content.ReadFromJsonAsync<JsonElement>();
        string path = "/api/reports/" + report.GetProperty("id").GetGuid();
        string archived = Assert.Single(Directory.EnumerateFiles(CaptureDirectory));
        db.Database.ExecuteSqlRaw("""
            CREATE TRIGGER fail_delete BEFORE DELETE ON Reports
            BEGIN SELECT RAISE(ABORT, 'Simulated delete failure'); END;
            """);
        using var deletion = await client.DeleteAsync(path);
        Assert.Equal(HttpStatusCode.InternalServerError, deletion.StatusCode);
        Assert.Equal(archived, Assert.Single(Directory.EnumerateFiles(CaptureDirectory)));
        using var inspected = await client.GetAsync(path + "/packets/1");
        Assert.Equal(HttpStatusCode.OK, inspected.StatusCode);
    }

    [Fact]
    public async Task OfflineFormatsProduceTheSameReportAcrossRestarts()
    {
        Guid id = default;
        string? reference = null;
        foreach (var name in new[] { "mixed.pcap", "mixed.pcapng", "mixed.pcap" })
        {
            using var host = OpenHost();
            using var client = host.CreateClient();
            using var content = new ByteArrayContent(Fixture(name));
            using var response = await client.PostAsync($"/api/captures/import?name={name}", content);
            Assert.Equal(HttpStatusCode.Created, response.StatusCode);
            var report = (await response.Content.ReadFromJsonAsync<SavedReport>())!;
            id = report.Id;
            Assert.Equal(5, report.SchemaVersion);
            Assert.Equal(6, report.Packets);
            Assert.Equal(277, report.CapturedBytes);
            Assert.Empty(report.Analysis!.Activity!.Findings);
            var analysis = Assert.IsType<TrafficAnalysis>(report.Analysis);
            Assert.Equal(3L, analysis.TransportConversations!.Sum(flow => flow.Packets));
            Assert.Contains(analysis.TransportConversations!, flow => flow.Transport == "tcp" &&
                (flow.EndpointA.Port == 80 || flow.EndpointB.Port == 80));
            Assert.Equal(2, analysis.ProtocolPackets["tcp"]);
            Assert.Equal(1, analysis.ProtocolPackets["udp"]);
            Assert.Equal(1, analysis.ProtocolPackets["icmp"]);
            Assert.Equal(2, analysis.ProtocolPackets["other"]);
            Assert.Equal(new long[] { 54, 112, 111 }, analysis.Timeline.Select(t => t.CapturedBytes));
            Assert.Equal(new long[] { 1, 2, 3 }, analysis.Timeline.Select(t => t.Packets));
            Assert.Equal(1700000000L, analysis.Timeline[0].UnixSecond);
            Assert.Equal(new Conversation("192.0.2.1", "192.0.2.2", 2, 108), analysis.TopConversations[0]);
            Assert.Equal(TimeSpan.FromSeconds(2), report.EndedUtc - report.StartedUtc);
            reference ??= JsonSerializer.Serialize(analysis);
            Assert.Equal(reference, JsonSerializer.Serialize(analysis));
        }
        using var reopened = OpenHost();
        using var reader = reopened.CreateClient();
        var saved = await reader.GetFromJsonAsync<SavedReport>($"/api/reports/{id}");
        Assert.Equal(reference, JsonSerializer.Serialize(saved!.Analysis));
    }

    [Fact]
    public async Task ServiceNamesFollowTransportAndOnlyReadableHeadersContribute()
    {
        var path = Path.Combine(directory.FullName, "services");
        File.WriteAllText(path, "test-smb 445/tcp alias # comment\ncustom-udp 445/udp\n");
        using var original = OpenHost();
        using var host = original.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.AddSingleton(ServiceNames.Load(path))));
        using var client = host.CreateClient();
        using var content = new ByteArrayContent(Fixture("ports.pcap"));
        using var response = await client.PostAsync("/api/captures/import", content);
        response.EnsureSuccessStatusCode();
        var report = (await response.Content.ReadFromJsonAsync<SavedReport>())!;
        var analysis = report.Analysis!;
        Assert.Equal(7, report.Packets);
        Assert.Equal(5, analysis.ProtocolPackets["tcp"]);
        Assert.Equal(2, analysis.ProtocolPackets["udp"]);
        // Two TCP directions, one UDP frame behind an IPv6 extension. Later fragments,
        // a truncated TCP header and Ethernet padding contribute no invented ports.
        Assert.Collection(analysis.TransportConversations!,
            tcp =>
            {
                Assert.Equal("tcp", tcp.Transport);
                Assert.Equal(2, tcp.Packets);
                Assert.Equal(108, tcp.CapturedBytes);
                Assert.Equal((ushort)55000, tcp.EndpointA.Port);
                Assert.Null(tcp.ServiceA);
                Assert.Equal("test-smb", tcp.ServiceB);
            },
            udp =>
            {
                Assert.Equal("udp", udp.Transport);
                Assert.Equal(1, udp.Packets);
                Assert.Equal("custom-udp", udp.ServiceB);
            });
    }

    [Fact]
    public async Task HostnamesValidateCacheAndRetryTransientFailures()
    {
        using var original = OpenHost();
        var calls = new List<string>();
        using var host = original.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.AddSingleton<ResolveHost>(_ => (address, token) =>
            {
                calls.Add(address);
                return address switch
                {
                    "192.0.2.1" => Task.FromResult(new IPHostEntry { HostName = "nas.home.arpa" }),
                    "192.0.2.2" => throw new SocketException((int)SocketError.HostNotFound),
                    "192.0.2.3" => throw new SocketException((int)SocketError.TryAgain),
                    _ => Task.FromResult(new IPHostEntry { HostName = address })
                };
            })));
        using var client = host.CreateClient();
        const string path = "/api/hostnames?address=";
        Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(path + "example.org")).StatusCode);
        for (var i = 0; i < 2; i++)
        {
            var result = await client.GetFromJsonAsync<JsonElement>(path + "192.0.2.1");
            Assert.Equal("nas.home.arpa", result.GetProperty("hostname").GetString());
            Assert.Equal("192.0.2.1", result.GetProperty("address").GetString());
            Assert.True(result.GetProperty("lookedUpUtc").TryGetDateTimeOffset(out _));
            var absent = await client.GetFromJsonAsync<JsonElement>(path + "192.0.2.2");
            Assert.Null(absent.GetProperty("hostname").GetString());
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync(path + "192.0.2.3")).StatusCode);
        }
        var v6 = await client.GetFromJsonAsync<JsonElement>(path + "2001%3Adb8%3A%3A1");
        Assert.Null(v6.GetProperty("hostname").GetString());
        Assert.Equal(new[] { "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.3", "2001:db8::1" }, calls);
    }

    [Fact]
    public async Task AwsSnapshotLabelsOnlyPublishedRanges()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        using var response = await client.PostAsJsonAsync("/api/providers",
            new[] { "3.4.12.4", "2406:daba:f000::1", "192.0.2.1" });
        response.EnsureSuccessStatusCode();
        var data = await response.Content.ReadFromJsonAsync<JsonElement>();
        var labels = data.GetProperty("labels");
        Assert.Equal("AWS", labels.GetProperty("3.4.12.4").GetString());
        Assert.Equal("AWS", labels.GetProperty("2406:daba:f000::1").GetString());
        Assert.False(labels.TryGetProperty("192.0.2.1", out _));
        Assert.Equal(DateTimeKind.Utc, data.GetProperty("publishedUtc").GetDateTime().Kind);
    }

    [Fact]
    public async Task CaptureNamesUseMatchingClientAnswerAndTtl()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        using var content = new ByteArrayContent(Fixture("names.pcap"));
        using var response = await client.PostAsync("/api/captures/import?name=names.pcap", content);
        response.EnsureSuccessStatusCode();
        var created = (await response.Content.ReadFromJsonAsync<SavedReport>())!;
        var saved = (await client.GetFromJsonAsync<SavedReport>($"/api/reports/{created.Id}"))!;
        var evidence = saved.Analysis!.ObservedDns!;
        Assert.Equal(new[] { "api.example", "two.example", "six.example" }, evidence.Select(e => e.Name));
        Assert.Equal("192.0.2.1", evidence[0].Client);
        Assert.Equal("3.4.12.4", evidence[0].Address);
        Assert.Equal(4u, evidence[0].TtlSeconds);
        Assert.Equal(TimeSpan.FromSeconds(2), evidence[0].MatchedUtc - evidence[0].AnswerUtc);
        Assert.Equal("2001:db8::99", evidence[2].Address);
    }

    [Theory]
    [InlineData("ctu13-donbot-syn-headers.pcap", 25, 40)]
    [InlineData("ctu13-sogou-syn-headers.pcap", 80, 13)]
    public async Task BotnetExcerptsProducePersistedEvidence(string fixture, int port, int hosts)
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        using var content = new ByteArrayContent(Fixture(fixture));
        using var response = await client.PostAsync("/api/captures/import", content);
        response.EnsureSuccessStatusCode();
        var imported = (await response.Content.ReadFromJsonAsync<SavedReport>())!;
        var saved = await client.GetFromJsonAsync<SavedReport>($"/api/reports/{imported.Id}");
        var summary = saved!.Analysis!.Activity!;
        var finding = Assert.Single(summary.Findings);
        Assert.Equal("147.32.84.165", finding.Source);
        Assert.Equal("host-fanout", finding.Pattern);
        Assert.Equal(port, finding.Port);
        Assert.Equal(hosts, finding.DistinctCount);
        Assert.False(summary.TrackingLimited);
    }

    [Fact]
    public async Task MalformedImportDoesNotLeaveAReport()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        foreach (var data in new[] { new byte[] { 1, 2, 3 }, Fixture("mixed.pcap")[..^3] })
        {
            using var content = new ByteArrayContent(data);
            using var response = await client.PostAsync("/api/captures/import", content);
            Assert.Equal(HttpStatusCode.UnprocessableEntity, response.StatusCode);
        }
        Assert.Empty((await client.GetFromJsonAsync<SavedReport[]>("/api/reports"))!);
    }

    private sealed class FlakyCapture(CaptureSession session, string stagedPath) : ICaptureSource
    {
        public CaptureSession Session => session;
        private string? staged = stagedPath;
        private int attempts;
        public void Stop()
        {
            if (++attempts == 1) throw new IOException("Simulated stop failure");
        }
        public string? TakeCaptureFile()
        {
            var path = staged;
            staged = null;
            return path;
        }
        public void Dispose()
        {
            if (staged is { } unused) File.Delete(unused);
        }
    }

    [Fact]
    public async Task StopCanRecoverFromDeviceThenDatabaseFailure()
    {
        byte[] frame = TcpFrame();
        byte[] capture = SampleCapture([frame]);
        int wireBytes = frame.Length + 20;
        BinaryPrimitives.WriteInt32LittleEndian(capture.AsSpan(36), wireBytes);
        var samplePath = Path.Combine(directory.FullName, "recording-source.pcap");
        File.WriteAllBytes(samplePath, capture);

        ICaptureSource Replay(string name)
        {
            Directory.CreateDirectory(CaptureDirectory);
            var staged = Path.Combine(CaptureDirectory, Guid.NewGuid().ToString("N") + ".upload");
            using var reader = new CaptureFileReaderDevice(samplePath);
            reader.Open();
            Assert.Equal(GetPacketStatus.PacketRead, reader.GetNextPacket(out var packet));
            using var recorder = new PcapRecorder(staged, new DeviceConfiguration
            {
                LinkLayerType = reader.LinkType,
                TimestampResolution = reader.TimestampResolution,
                Snaplen = 65535
            });
            recorder.Write(packet);
            Assert.Equal(staged, recorder.Take(1, frame.Length));
            return new FlakyCapture(CaptureFile.Read(staged, name, CancellationToken.None), staged);
        }

        using var original = OpenHost();
        using var host = original.WithWebHostBuilder(b => b.ConfigureServices(services =>
            services.AddSingleton<OpenCapture>(_ => (name, filter) => Replay(name))));
        using var client = host.CreateClient();
        var request = new { interfaceName = "test" };
        using var start = await client.PostAsJsonAsync("/api/captures", request);
        start.EnsureSuccessStatusCode();
        var id = (await start.Content.ReadFromJsonAsync<CaptureSnapshot>())!.SessionId;
        var path = $"/api/captures/{id}/stop";
        var staged = Assert.Single(Directory.EnumerateFiles(CaptureDirectory));
        Assert.EndsWith(".upload", staged);
        byte[] recorded = File.ReadAllBytes(staged);
        using var db = host.Services.GetRequiredService<IDbContextFactory<ReportDb>>().CreateDbContext();
        db.Database.ExecuteSqlRaw("""
            CREATE TRIGGER fail_save BEFORE INSERT ON Reports
            BEGIN SELECT RAISE(ABORT, 'Simulated save failure'); END;
            """);
        foreach (var state in new[] { "stopping", "pendingSave" })
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.PostAsync(path, null)).StatusCode);
            Assert.Equal(new CaptureStatus(id, state),
                await client.GetFromJsonAsync<CaptureStatus>("/api/captures/status"));
            Assert.Equal(HttpStatusCode.Conflict,
                (await client.PostAsJsonAsync("/api/captures", request)).StatusCode);
            Assert.Equal(staged, Assert.Single(Directory.EnumerateFiles(CaptureDirectory)));
            Assert.Equal(recorded, File.ReadAllBytes(staged));
        }
        db.Database.ExecuteSqlRaw("DROP TRIGGER fail_save");
        var stops = await Task.WhenAll(client.PostAsync(path, null), client.PostAsync(path, null));
        Assert.All(stops, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        var saved = Assert.Single(db.Reports.AsNoTracking());
        Assert.Equal(id, saved.Id);
        Assert.True(saved.HasCapture);
        Assert.Equal(recorded.LongLength, saved.CaptureFileBytes);
        var archived = Assert.Single(Directory.EnumerateFiles(CaptureDirectory));
        Assert.Equal(id.ToString("N") + ".pcap", Path.GetFileName(archived));
        Assert.Equal(recorded, File.ReadAllBytes(archived));
        using (var reader = new CaptureFileReaderDevice(archived))
        {
            reader.Open();
            Assert.Equal(GetPacketStatus.PacketRead, reader.GetNextPacket(out var archivedPacket));
            Assert.Equal((uint)wireBytes, Assert.IsType<PcapHeader>(archivedPacket.Header).PacketLength);
        }
        var packet = await client.GetFromJsonAsync<JsonElement>($"/api/reports/{id}/packets/1");
        Assert.Equal(frame, packet.GetProperty("frameBytes").GetBytesFromBase64());
        Assert.Equal("Hello", packet.GetProperty("dissection").GetProperty("payloadText").GetString());
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000).UtcDateTime,
            packet.GetProperty("info").GetProperty("timestampUtc").GetDateTime());
        Assert.Equal(new CaptureStatus(null, "idle"),
            await client.GetFromJsonAsync<CaptureStatus>("/api/captures/status"));
        Assert.Equal(HttpStatusCode.Created, (await client.PostAsJsonAsync("/api/captures", request)).StatusCode);
    }

    [Fact]
    public async Task LegacyDatabaseIsUpgradedInPlace()
    {
        var id = Guid.NewGuid();
        using (var connection = new SqliteConnection($"Data Source={DatabasePath};Pooling=False"))
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE Reports (Id TEXT PRIMARY KEY, InterfaceName TEXT NOT NULL, Filter TEXT,
                    StartedUtc TEXT NOT NULL, EndedUtc TEXT NOT NULL, Packets INTEGER NOT NULL,
                    CapturedBytes INTEGER NOT NULL, SchemaVersion INTEGER NOT NULL);
                INSERT INTO Reports VALUES ($id, 'lo', NULL, '2026-01-01', '2026-01-02', 2, 100, 1);
                """;
            command.Parameters.AddWithValue("$id", id);
            command.ExecuteNonQuery();
        }
        using var host = OpenHost();
        using var client = host.CreateClient();
        var report = await client.GetFromJsonAsync<SavedReport>($"/api/reports/{id}");
        Assert.Equal(1, report!.SchemaVersion);
        Assert.Equal(100, report.CapturedBytes);
        Assert.Null(report.Analysis);
        Assert.Null(report.CaptureFileBytes);
        using var packets = await client.GetAsync($"/api/reports/{id}/packets");
        Assert.Equal(HttpStatusCode.NotFound, packets.StatusCode);
        using var content = new ByteArrayContent(SampleCapture([TcpFrame()]));
        Assert.Equal(HttpStatusCode.Created, (await client.PostAsync("/api/captures/import", content)).StatusCode);
    }

    [Fact]
    public async Task ReportMetadataCanBeEditedAndDeleted()
    {
        using var host = OpenHost();
        using var client = host.CreateClient();
        using var content = new ByteArrayContent(Fixture("mixed.pcapng"));
        var imported = await client.PostAsync("/api/captures/import?name=mixed.pcapng", content);
        var original = (await imported.Content.ReadFromJsonAsync<SavedReport>())!;
        var path = $"/api/reports/{original.Id}";
        var edit = await client.PatchAsJsonAsync(path, new { title = "Fixture", notes = "Loopback comparison" });
        edit.EnsureSuccessStatusCode();
        var rejected = await client.PatchAsJsonAsync(path, new { title = "Discard this", packets = 1 });
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
        var partial = await client.PatchAsJsonAsync(path, new { notes = "Updated" });
        var current = (await partial.Content.ReadFromJsonAsync<SavedReport>())!;
        Assert.Equal("Fixture", current.Title);
        Assert.Equal("Updated", current.Notes);
        Assert.Equal(original.InterfaceName, current.InterfaceName);
        Assert.Equal(original.CapturedBytes, current.CapturedBytes);
        Assert.Equal("Fixture", Assert.Single((await client.GetFromJsonAsync<SavedReport[]>("/api/reports"))!).Title);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(path)).StatusCode);
    }

    public void Dispose() => directory.Delete(recursive: true);
}
