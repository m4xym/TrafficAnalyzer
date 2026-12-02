namespace TrafficAnalyzer.Core;

public sealed record DnsAnswer(string Name, string Address, uint TtlSeconds);
public sealed record ObservedDns(string Client, string Address, string Name,
    DateTime AnswerUtc, uint TtlSeconds, DateTime MatchedUtc);

// Called under the session lock. Keep evidence from distinct clients separate.
internal sealed class DnsObservations
{
    private const int MaxPairs = 4096;
    private const int MaxNames = 8;
    private readonly Dictionary<(string Client, string Address), List<ObservedDns>> answers = new();
    private readonly Dictionary<(string Client, string Address, string Name), ObservedDns> matches = new();

    private int responsesSinceCleanup;

    public void Record(string src, string dst, DateTime utc, DnsAnswer[]? response)
    {
        if (response is not null)
        {
            if (++responsesSinceCleanup >= 256)
            {
                responsesSinceCleanup = 0;
                foreach (var (key, entries) in answers)
                {
                    entries.RemoveAll(e => (utc - e.AnswerUtc).TotalSeconds >= e.TtlSeconds);
                    if (entries.Count == 0) answers.Remove(key);
                }
            }
            foreach (var rr in response)
            {
                var key = (dst, rr.Address);
                if (!answers.TryGetValue(key, out var list))
                {
                    if (answers.Count >= MaxPairs) continue;
                    answers[key] = list = new();
                }
                list.RemoveAll(e => e.Name == rr.Name || (utc - e.AnswerUtc).TotalSeconds >= e.TtlSeconds);
                if (rr.TtlSeconds > 0 && list.Count < MaxNames)
                    list.Add(new(dst, rr.Address, rr.Name, utc, rr.TtlSeconds, default));
            }
            return;
        }
        Match(src, dst, utc);
        Match(dst, src, utc);
    }

    private void Match(string client, string address, DateTime utc)
    {
        if (!answers.TryGetValue((client, address), out var list)) return;
        foreach (var answer in list)
        {
            double age = (utc - answer.AnswerUtc).TotalSeconds;
            if (age < 0 || age >= answer.TtlSeconds) continue;
            var key = (client, address, answer.Name);
            if (!matches.ContainsKey(key) && matches.Count < MaxPairs * MaxNames)
                matches.Add(key, answer with { MatchedUtc = utc });
        }
    }

    public ObservedDns[] ForPairs(IEnumerable<(string A, string B)> pairs)
    {
        var shown = pairs.ToHashSet();
        return matches.Values.Where(e => shown.Contains((e.Client, e.Address)) || shown.Contains((e.Address, e.Client)))
            .OrderBy(e => e.Client, StringComparer.Ordinal).ThenBy(e => e.Address, StringComparer.Ordinal)
            .ThenBy(e => e.Name, StringComparer.Ordinal).ToArray();
    }
}
