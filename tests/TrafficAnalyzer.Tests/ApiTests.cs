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
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using TrafficAnalyzer.Storage;
using TrafficAnalyzer.Web;
using Xunit;

namespace TrafficAnalyzer.Tests;

public class ApiTests : IDisposable
{
    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory();
    private WebApplicationFactory<CaptureHub> OpenHost() =>
        new TestHost(Path.Combine(directory.FullName, "reports.db"));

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

    private sealed class FlakyCapture(string name) : ICaptureSource
    {
        public CaptureSession Session { get; } = new(name);
        private int attempts;
        public void Stop()
        {
            if (++attempts == 1) throw new IOException("Simulated stop failure");
        }
        public void Dispose() { }
    }

    [Fact]
    public async Task StopCanRecoverFromDeviceThenDatabaseFailure()
    {
        using var original = OpenHost();
        using var host = original.WithWebHostBuilder(b => b.ConfigureServices(services =>
            services.AddSingleton<OpenCapture>(_ => (name, filter) => new FlakyCapture(name))));
        using var client = host.CreateClient();
        var request = new { interfaceName = "test" };
        using var start = await client.PostAsJsonAsync("/api/captures", request);
        var id = (await start.Content.ReadFromJsonAsync<CaptureSnapshot>())!.SessionId;
        var path = $"/api/captures/{id}/stop";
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
        }
        db.Database.ExecuteSqlRaw("DROP TRIGGER fail_save");
        var stops = await Task.WhenAll(client.PostAsync(path, null), client.PostAsync(path, null));
        Assert.All(stops, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        Assert.Equal(id, Assert.Single(db.Reports.AsNoTracking()).Id);
        Assert.Equal(new CaptureStatus(null, "idle"),
            await client.GetFromJsonAsync<CaptureStatus>("/api/captures/status"));
        Assert.Equal(HttpStatusCode.Created, (await client.PostAsJsonAsync("/api/captures", request)).StatusCode);
    }

    [Fact]
    public async Task LegacyDatabaseIsUpgradedInPlace()
    {
        var id = Guid.NewGuid();
        using (var connection = new SqliteConnection($"Data Source={Path.Combine(directory.FullName, "reports.db")};Pooling=False"))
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
        using var content = new ByteArrayContent(Fixture("mixed.pcap"));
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
