using Microsoft.EntityFrameworkCore;
using SharpPcap;
using TrafficAnalyzer.Pcap;
using TrafficAnalyzer.Storage;

namespace TrafficAnalyzer.Web;

internal static class ReportPackets
{
    public static IResult List(Guid id, long? offset, int? limit, ReportDb db, ILogger<ReportDb> logger,
        CancellationToken cancellation) => WithCapture(id, db, logger, (path, total) =>
    {
        long skip = Math.Max(0, offset ?? 0);
        var packets = skip < total
            ? CaptureFile.ReadPage(path, skip, Math.Clamp(limit ?? 25, 1, 100), cancellation)
            : [];
        return Results.Ok(new { total, packets });
    });

    public static IResult Read(Guid id, long number, ReportDb db, ILogger<ReportDb> logger,
        CancellationToken cancellation) => WithCapture(id, db, logger, (path, total) =>
    {
        if (number < 1 || number > total) return Results.NotFound();
        var packet = CaptureFile.ReadPacket(path, number, cancellation);
        return packet is null ? Results.NotFound() : Results.Json(packet, PacketDissectionEndpoint.JsonOptions);
    });

    public static IResult HttpTransactions(Guid id, ReportDb db, ILogger<ReportDb> logger,
        CancellationToken cancellation) => WithCapture(id, db, logger,
        (path, _) => Results.Ok(CaptureFile.ReadHttpTransactions(path, cancellation)));

    private static IResult WithCapture(Guid id, ReportDb db, ILogger<ReportDb> logger,
        Func<string, long, IResult> read)
    {
        var report = db.Reports.AsNoTracking().Where(r => r.Id == id)
            .Select(r => new { r.CaptureFileName, r.Packets }).SingleOrDefault();
        if (report is null) return Results.NotFound();
        if (report.CaptureFileName is null)
            return Results.NotFound(new { error = "Reimport the original capture to inspect this report's packets." });

        var path = new ReportCaptureFiles(db).PathFor(report.CaptureFileName);
        if (!File.Exists(path)) return MissingCapture();
        try { return read(path, report.Packets); }
        catch (Exception ex) when (ex is PcapException or InvalidDataException)
        {
            if (!File.Exists(path)) return MissingCapture();
            logger.LogWarning(ex, "Could not read capture for report {ReportId}", id);
            return Results.UnprocessableEntity(new { error = "The saved capture could not be read." });
        }
    }

    private static IResult MissingCapture() =>
        Results.NotFound(new { error = "The saved capture file is unavailable." });
}
