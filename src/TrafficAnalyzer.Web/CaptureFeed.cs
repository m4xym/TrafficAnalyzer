using Microsoft.AspNetCore.SignalR;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Web;

public sealed class CaptureHub : Hub { }

public sealed class CaptureFeed(
    CaptureCoordinator captures,
    IHubContext<CaptureHub> hub) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            CaptureSnapshot? snapshot = captures.Current();
            if (snapshot is not null)
                await hub.Clients.All.SendAsync("snapshot", snapshot, stoppingToken);
        }
    }
}
