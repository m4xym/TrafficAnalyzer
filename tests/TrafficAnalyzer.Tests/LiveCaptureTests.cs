using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR.Client;
using TrafficAnalyzer.Core;
using TrafficAnalyzer.Storage;
using Xunit;

namespace TrafficAnalyzer.Tests;

public sealed class LiveFactAttribute : FactAttribute
{
    public LiveFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ANALYZER_TEST_URL")))
            Skip = "Set ANALYZER_TEST_URL to a running capture-enabled test backend.";
    }
}

public class LiveCaptureTests
{
    [LiveFact]
    public async Task LoopbackCapturePublishesSnapshotAndSavesReport()
    {
        using var client = new HttpClient
        {
            BaseAddress = new Uri(Environment.GetEnvironmentVariable("ANALYZER_TEST_URL")!)
        };

        await using var hub = new HubConnectionBuilder()
            .WithUrl(new Uri(client.BaseAddress, "/hubs/traffic"))
            .Build();

        var options = new { interfaceName = "lo", filter = "icmp and host 127.0.0.1" };
        using var response = await client.PostAsJsonAsync("/api/captures", options);

        if (response.StatusCode != HttpStatusCode.Created)
        {
            var body = await response.Content.ReadAsStringAsync();
            Assert.Fail(
                $"POST /api/captures returned {(int)response.StatusCode} " +
                $"({response.StatusCode}). Expected 201 Created. Response body: {body}");
        }

        var started = (await response.Content.ReadFromJsonAsync<CaptureSnapshot>())!;
        var stopPath = $"/api/captures/{started.SessionId}/stop";
        CaptureSnapshot observed;

        try
        {
            var received = new TaskCompletionSource<CaptureSnapshot>(
                TaskCreationOptions.RunContinuationsAsynchronously);

            using var subscription = hub.On<CaptureSnapshot>("snapshot", item =>
            {
                if (item.SessionId == started.SessionId && item.Packets >= 4)
                    received.TrySetResult(item);
            });

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await hub.StartAsync(timeout.Token);

            using var duplicate = await client.PostAsJsonAsync("/api/captures", options, timeout.Token);
            Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);

            using var ping = Process.Start("ping", "-c 2 -w 5 127.0.0.1")!;
            await ping.WaitForExitAsync(timeout.Token);
            Assert.Equal(0, ping.ExitCode);

            observed = await received.Task.WaitAsync(timeout.Token);
            Assert.True(observed.CapturedBytes > 0);
        }
        finally
        {
            using var stopResponse = await client.PostAsync(stopPath, null);
            stopResponse.EnsureSuccessStatusCode();
        }

        var report = await client.GetFromJsonAsync<SavedReport>($"/api/reports/{started.SessionId}");
        Assert.NotNull(report);
        Assert.Equal(started.SessionId, report.Id);
        Assert.True(report.Packets >= observed.Packets);
        Assert.True(report.CapturedBytes >= observed.CapturedBytes);
        Assert.Equal("pcap", (await client.GetFromJsonAsync<JsonElement>($"/api/reports/{report.Id}"))
            .GetProperty("captureFormat").GetString());
        Assert.Equal(24 + 16 * report.Packets + report.CapturedBytes, report.CaptureFileBytes);
        var first = await client.GetFromJsonAsync<JsonElement>($"/api/reports/{report.Id}/packets/1");
        Assert.NotEmpty(first.GetProperty("frameBytes").GetBytesFromBase64());
    }
}
