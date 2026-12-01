using System.Net;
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

    public void Dispose() => directory.Delete(recursive: true);
}
