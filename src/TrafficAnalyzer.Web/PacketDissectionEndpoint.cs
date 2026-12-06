using System.Text.Json;
using System.Text.Json.Serialization;
using TrafficAnalyzer.Pcap;

namespace TrafficAnalyzer.Web;

internal static class PacketDissectionEndpoint
{
    private const int MaxFrameBytes = 128 * 1024;
    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter<PacketStatus>(), new JsonStringEnumConverter<TcpFlags>() }
    };

    public static async Task<IResult> Handle(HttpRequest request, CancellationToken cancellation)
    {
        if (request.ContentLength > MaxFrameBytes) return TooLarge();

        byte[] frame = new byte[(int?)request.ContentLength ?? MaxFrameBytes + 1];
        int length = await request.Body.ReadAtLeastAsync(frame, frame.Length, throwOnEndOfStream: false, cancellation);
        if (length == 0) return Results.BadRequest(new { error = "Supply the bytes of one Ethernet frame." });
        if (length > MaxFrameBytes) return TooLarge();

        return Results.Json(FrameDecoder.Dissect(frame.AsSpan(0, length)), JsonOptions);
    }

    private static IResult TooLarge() => Results.Json(new { error = "The frame exceeds 128 KiB." },
        statusCode: StatusCodes.Status413PayloadTooLarge);
}
