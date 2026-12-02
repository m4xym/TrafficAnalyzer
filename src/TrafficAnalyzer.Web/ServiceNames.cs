using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Web;

public sealed class ServiceNames
{
    private readonly Dictionary<(TrafficProtocol, ushort), string> names = new();

    public string? Lookup(TrafficProtocol protocol, ushort port) => names.GetValueOrDefault((protocol, port));

    public static ServiceNames Load(string path)
    {
        var catalog = new ServiceNames();
        try
        {
            foreach (var line in File.ReadLines(path))
            {
                var fields = line.Split('#', 2)[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 2) continue;
                var parts = fields[1].Split('/');
                if (parts.Length != 2 || !ushort.TryParse(parts[0], out var port)) continue;
                var protocol = parts[1] switch
                {
                    "tcp" => TrafficProtocol.Tcp,
                    "udp" => TrafficProtocol.Udp,
                    _ => TrafficProtocol.Other
                };
                if (protocol != TrafficProtocol.Other)
                    catalog.names.TryAdd((protocol, port), fields[0]);
            }
        }
        catch (IOException) { /* Numeric ports remain available. */ }
        catch (UnauthorizedAccessException) { /* Numeric ports remain available. */ }
        return catalog;
    }
}
