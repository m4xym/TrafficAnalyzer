using TrafficAnalyzer.Web.Providers;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using TrafficAnalyzer.Pcap;
using TrafficAnalyzer.Storage;
using TrafficAnalyzer.Web;

var builder = WebApplication.CreateBuilder(args);
var path = Path.GetFullPath(
    builder.Configuration["Analyzer:DatabasePath"] ?? "data/traffic.db",
    builder.Environment.ContentRootPath);
Directory.CreateDirectory(Path.GetDirectoryName(path)!);

var connection = new SqliteConnectionStringBuilder { DataSource = path }.ToString();
builder.Services.AddDbContextFactory<ReportDb>(options => options.UseSqlite(connection));
builder.Services.AddSingleton<OpenCapture>(services => (name, filter) =>
{
    using var db = services.GetRequiredService<IDbContextFactory<ReportDb>>().CreateDbContext();
    return LiveCapture.Start(name, filter, new ReportCaptureFiles(db).NewStagingPath());
});
builder.Services.AddSingleton<CaptureCoordinator>();
builder.Services.AddSingleton(_ => ServiceNames.Load("/etc/services"));
builder.Services.AddHostedService<CaptureFeed>();
builder.Services.AddSingleton<AwsRanges>();
builder.Services.AddSingleton<ResolveHost>(_ => System.Net.Dns.GetHostEntryAsync);
builder.Services.AddSingleton<HostnameLookup>();
builder.Services.AddSignalR();
builder.Services.AddProblemDetails();

var app = builder.Build();
app.UseExceptionHandler();
app.UseDefaultFiles();
app.UseStaticFiles();

using (var db = app.Services.GetRequiredService<IDbContextFactory<ReportDb>>()
    .CreateDbContext())
{
    db.Initialize();
    new ReportCaptureFiles(db).Recover(app.Logger);
}

app.MapGet("/api/hostnames", HostnameLookup.Handle);
app.MapPost("/api/providers", AwsRanges.Lookup);
app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
app.MapGet("/api/interfaces", () => LiveCapture.Interfaces());
app.MapPost("/api/packets/dissect", PacketDissectionEndpoint.Handle);

app.MapPost("/api/captures", IResult (StartCapture request, CaptureCoordinator captures, ILogger<CaptureCoordinator> logger) =>
{
    if (string.IsNullOrWhiteSpace(request.InterfaceName))
        return Results.BadRequest(new { error = "interfaceName is required." });

    try
    {
        var snapshot = captures.Start(request.InterfaceName, request.Filter);
        return Results.Created("/api/captures/current", snapshot);
    }
    catch (CaptureConflict ex) { return Results.Conflict(new { error = ex.Message }); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (SharpPcap.PcapException ex)
    {
        logger.LogWarning(ex, "Capture setup failed on {InterfaceName} with {PcapError}", request.InterfaceName, ex.Error);
        if (OperatingSystem.IsLinux() && ex.Error == SharpPcap.PcapError.PermissionDenied)
            return Results.Problem(
                $"Live capture on {request.InterfaceName} was denied. Stop the backend and start it with scripts/run-live.sh to grant CAP_NET_RAW.",
                statusCode: 422, title: "Capture permission denied");
        return Results.Problem(ex.Message, statusCode: 422, title: "Capture setup failed");
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
    {
        logger.LogWarning(ex, "Could not create a live capture file for {InterfaceName}", request.InterfaceName);
        return Results.Problem("Check the capture directory permissions and available disk space.",
            statusCode: 500, title: "Could not create the live capture file");
    }
});

app.MapPost("/api/captures/import", OfflineImport.Handle)
    .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(OfflineImport.MaxBytes));

app.MapGet("/api/captures/status", (CaptureCoordinator captures) => captures.Status());

app.MapGet("/api/captures/current", IResult (CaptureCoordinator captures) =>
    captures.Current() is { } snapshot ? Results.Ok(snapshot) : Results.NoContent());

app.MapPost("/api/captures/{id:guid}/stop", IResult (Guid id, CaptureCoordinator captures, ILogger<CaptureCoordinator> logger) =>
{
    try { return captures.Stop(id) is { } report ? Results.Ok(report) : Results.NotFound(); }
    catch (CaptureRetry ex)
    {
        logger.LogWarning(ex, "Stop requires retry for {SessionId}", id);
        return Results.Problem(ex.Message, statusCode: 503, title: "Stop requires retry");
    }
});

app.MapGet("/api/reports", (ReportDb db, int? offset, int? limit) =>
    db.Reports.AsNoTracking().OrderByDescending(r => r.EndedUtc).ThenBy(r => r.Id)
        .Skip(Math.Max(0, offset ?? 0)).Take(Math.Clamp(limit ?? 50, 1, 200))
        .Select(r => new
        {
            r.Id,
            r.Title,
            r.InterfaceName,
            r.Filter,
            r.StartedUtc,
            r.EndedUtc,
            r.Packets,
            r.CapturedBytes,
            r.SchemaVersion
        }).ToList());

app.MapGet("/api/reports/{id:guid}", IResult (Guid id, ReportDb db) =>
    db.Reports.Find(id) is { } report ? Results.Ok(report) : Results.NotFound());
app.MapGet("/api/reports/{id:guid}/packets", ReportPackets.List);
app.MapGet("/api/reports/{id:guid}/packets/{number:long}", ReportPackets.Read);
app.MapGet("/api/reports/{id:guid}/http-transactions", ReportPackets.HttpTransactions);

app.MapPatch("/api/reports/{id:guid}", ReportEdits.Update);
app.MapDelete("/api/reports/{id:guid}", ReportEdits.Delete);

app.MapHub<CaptureHub>("/hubs/traffic");
app.Run();

public sealed record StartCapture(string InterfaceName, string? Filter);
