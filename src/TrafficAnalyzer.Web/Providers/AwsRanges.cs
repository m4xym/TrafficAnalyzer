using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text.Json;

namespace TrafficAnalyzer.Web.Providers;

internal sealed class AwsRanges
{
    private readonly System.Net.IPNetwork[] networks;
    public DateTime PublishedUtc { get; }

    public AwsRanges()
    {
        using var resource = typeof(AwsRanges).Assembly.GetManifestResourceStream("aws-ip-ranges.json.gz")!;
        using var stream = new GZipStream(resource, CompressionMode.Decompress);
        using var document = JsonDocument.Parse(stream);
        var json = document.RootElement;
        PublishedUtc = DateTime.ParseExact(json.GetProperty("createDate").GetString()!, "yyyy-MM-dd-HH-mm-ss",
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
        networks = Prefixes("prefixes", "ip_prefix").Concat(Prefixes("ipv6_prefixes", "ipv6_prefix"))
            .Distinct().Select(System.Net.IPNetwork.Parse).ToArray();

        IEnumerable<string> Prefixes(string array, string field) =>
            json.GetProperty(array).EnumerateArray().Select(item => item.GetProperty(field).GetString()!);
    }

    public static IResult Lookup(string[] addresses, AwsRanges ranges)
    {
        if (addresses.Length > 40) return Results.BadRequest(new { error = "Supply up to 40 addresses." });
        var labels = new Dictionary<string, string>();
        foreach (var address in addresses.Distinct())
        {
            if (!IPAddress.TryParse(address, out var ip))
                return Results.BadRequest(new { error = "Invalid IP address." });
            if (ranges.networks.Any(network => network.Contains(ip))) labels[address] = "AWS";
        }
        return Results.Ok(new { ranges.PublishedUtc, labels });
    }
}
