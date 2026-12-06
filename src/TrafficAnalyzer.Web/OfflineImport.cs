using Microsoft.EntityFrameworkCore;
using SharpPcap;
using TrafficAnalyzer.Pcap;
using TrafficAnalyzer.Storage;

namespace TrafficAnalyzer.Web;

internal static class OfflineImport
{
    public const long MaxBytes = 512L * 1024 * 1024;

    public static async Task<IResult> Handle(HttpRequest request, string? name,
        IDbContextFactory<ReportDb> databases, ILogger<ReportDb> logger, ServiceNames names, CancellationToken cancellation)
    {
        if (request.ContentLength > MaxBytes) return Results.StatusCode(413);
        var label = Path.GetFileName(name ?? "capture");
        if (string.IsNullOrWhiteSpace(label) || label.Length > 255)
            return Results.BadRequest(new { error = "Supply a capture name of 1 to 255 characters." });

        await using var db = await databases.CreateDbContextAsync(cancellation);
        var captures = new ReportCaptureFiles(db);
        var path = captures.NewStagingPath();
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.Read,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            await using var output = new FileStream(path, options);
            byte[] buffer = new byte[81920];
            int count;
            while ((count = await request.Body.ReadAsync(buffer, cancellation)) > 0)
            {
                if (output.Length + count > MaxBytes) return Results.StatusCode(413);
                await output.WriteAsync(buffer.AsMemory(0, count), cancellation);
            }
            await output.FlushAsync(cancellation);

            SavedReport report;
            try
            {
                var session = CaptureFile.Read(path, label, cancellation);
                report = SavedReport.FromSession(session, null, offline: true, serviceName: names.Lookup);
            }
            catch (Exception ex) when (ex is PcapException or InvalidDataException)
            {
                logger.LogWarning(ex, "Rejected unreadable capture file {CaptureName}", label);
                return Results.UnprocessableEntity(new { error = "Invalid or unsupported capture file." });
            }

            cancellation.ThrowIfCancellationRequested();
            output.Flush(flushToDisk: true);
            captures.Save(report, path, output);
            logger.LogInformation("Imported {CaptureName} as report {ReportId}: {Packets} packets, {CapturedBytes} bytes",
                label, report.Id, report.Packets, report.CapturedBytes);
            return Results.Created($"/api/reports/{report.Id}", report);
        }
        finally
        {
            ReportCaptureFiles.TryDelete(path, logger);
        }
    }
}
