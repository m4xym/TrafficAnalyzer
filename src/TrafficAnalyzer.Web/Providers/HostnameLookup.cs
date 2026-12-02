using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Caching.Memory;

namespace TrafficAnalyzer.Web.Providers;

public delegate Task<IPHostEntry> ResolveHost(string address, CancellationToken cancellation);

internal sealed record HostnameResult(string Address, string? Hostname, DateTimeOffset LookedUpUtc);

internal sealed class HostnameLookup(ResolveHost resolve) : IDisposable
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(4);
    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = 1024 });
    private readonly SemaphoreSlim slots = new(8);

    internal static async Task<IResult> Handle(string address, HostnameLookup lookup, CancellationToken cancellation)
    {
        if (!IPAddress.TryParse(address, out var ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            return Results.BadRequest(new { error = "Supply a specific IPv4 or IPv6 address." });

        var key = ip.ToString();
        if (lookup.cache.TryGetValue(key, out HostnameResult? cached))
            return Results.Ok(cached);
        if (!lookup.slots.Wait(0))
            return Results.Problem(statusCode: 429, detail: "Hostname resolver busy. Try again shortly.");

        try
        {
            // Bound the HTTP wait even if the OS resolver finishes after the caller leaves.
            var result = await lookup.Query(key).WaitAsync(Timeout, cancellation);
            return Results.Ok(result);
        }
        catch (TimeoutException)
        {
            return Results.Problem(statusCode: 504, detail: "Hostname lookup timed out.");
        }
        catch (OperationCanceledException) when (!cancellation.IsCancellationRequested)
        {
            return Results.Problem(statusCode: 504, detail: "Hostname lookup timed out.");
        }
        catch (SocketException)
        {
            return Results.Problem(statusCode: 503, detail: "System resolver unavailable. Try again.");
        }
    }

    private async Task<HostnameResult> Query(string address)
    {
        try
        {
            using var deadline = new CancellationTokenSource(Timeout);
            string? hostname;
            try
            {
                var entry = await resolve(address, deadline.Token);
                hostname = string.IsNullOrWhiteSpace(entry.HostName) || IPAddress.TryParse(entry.HostName, out _)
                    ? null : entry.HostName;
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.HostNotFound or SocketError.NoData)
            {
                hostname = null;
            }
            var result = new HostnameResult(address, hostname, DateTimeOffset.UtcNow);
            cache.Set(address, result, new MemoryCacheEntryOptions
            {
                Size = 1,
                AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(hostname is null ? 1 : 10)
            });
            return result;
        }
        finally
        {
            slots.Release();
        }
    }

    public void Dispose() => cache.Dispose();
}
