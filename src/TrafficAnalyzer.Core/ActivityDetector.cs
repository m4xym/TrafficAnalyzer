namespace TrafficAnalyzer.Core;

public sealed record ActivityFinding(string Pattern, string Source, string? Target, int? Port,
    DateTime MinuteUtc, int DistinctCount, bool CountCapped);
public sealed record ActivitySummary(ActivityFinding[] Findings, int MatchingWindows, bool TrackingLimited);

internal sealed class ActivityDetector
{
    private const int Threshold = 12;
    private const int CountLimit = 64;
    private const int GroupLimit = 65536;
    private readonly Dictionary<(long Minute, string Source, ushort Port), HashSet<string>> hosts = new();
    private readonly Dictionary<(long Minute, string Source, string Target), HashSet<ushort>> ports = new();
    private bool limited;

    public void Record(DateTime utc, string source, string target, ushort port)
    {
        long minute = utc.Ticks / TimeSpan.TicksPerMinute;
        Track(hosts, (minute, source, port), target);
        Track(ports, (minute, source, target), port);
    }

    private void Track<TKey, TValue>(Dictionary<TKey, HashSet<TValue>> groups, TKey key, TValue value)
        where TKey : notnull
    {
        if (!groups.TryGetValue(key, out var distinct))
        {
            if (groups.Count >= GroupLimit)
            {
                limited = true;
                return;
            }
            groups[key] = distinct = new();
        }
        if (distinct.Count < CountLimit) distinct.Add(value);
    }

    public ActivitySummary Summarize()
    {
        var byHost = hosts.Where(kv => kv.Value.Count >= Threshold).Select(kv =>
            new ActivityFinding("host-fanout", kv.Key.Source, null, kv.Key.Port,
                MinuteStart(kv.Key.Minute), kv.Value.Count, kv.Value.Count == CountLimit));
        var byPort = ports.Where(kv => kv.Value.Count >= Threshold).Select(kv =>
            new ActivityFinding("port-fanout", kv.Key.Source, kv.Key.Target, null,
                MinuteStart(kv.Key.Minute), kv.Value.Count, kv.Value.Count == CountLimit));
        var matches = byHost.Concat(byPort).ToArray();
        var top = matches.OrderByDescending(f => f.DistinctCount).ThenBy(f => f.MinuteUtc)
            .ThenBy(f => f.Source, StringComparer.Ordinal).ThenBy(f => f.Pattern, StringComparer.Ordinal)
            .ThenBy(f => f.Target, StringComparer.Ordinal).ThenBy(f => f.Port).Take(20).ToArray();
        return new(top, matches.Length, limited);
    }

    private static DateTime MinuteStart(long minute) => new(minute * TimeSpan.TicksPerMinute, DateTimeKind.Utc);
}
