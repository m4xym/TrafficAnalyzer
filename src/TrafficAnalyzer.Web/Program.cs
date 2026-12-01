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
builder.Services.AddSingleton<CaptureCoordinator>();
builder.Services.AddHostedService<CaptureFeed>();
builder.Services.AddSignalR();
builder.Services.AddProblemDetails();

var app = builder.Build();
app.UseExceptionHandler();

using (var db = app.Services.GetRequiredService<IDbContextFactory<ReportDb>>()
    .CreateDbContext())
{
    db.Database.EnsureCreated();
}

app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
app.MapGet("/api/interfaces", () => LiveCapture.Interfaces());

app.MapPost("/api/captures", IResult (StartCapture request, CaptureCoordinator captures) =>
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
        return Results.Problem(ex.Message, statusCode: 422, title: "Capture setup failed");
    }
});

app.MapGet("/api/captures/current", IResult (CaptureCoordinator captures) =>
    captures.Current() is { } snapshot ? Results.Ok(snapshot) : Results.NoContent());

app.MapPost("/api/captures/{id:guid}/stop", IResult (Guid id, CaptureCoordinator captures) =>
    captures.Stop(id) is { } report ? Results.Ok(report) : Results.NotFound());

app.MapGet("/api/reports", (ReportDb db, int? offset, int? limit) =>
    db.Reports.AsNoTracking().OrderByDescending(r => r.EndedUtc).ThenBy(r => r.Id)
        .Skip(Math.Max(0, offset ?? 0)).Take(Math.Clamp(limit ?? 50, 1, 200))
        .ToList());

app.MapGet("/api/reports/{id:guid}", IResult (Guid id, ReportDb db) =>
    db.Reports.Find(id) is { } report ? Results.Ok(report) : Results.NotFound());

app.MapHub<CaptureHub>("/hubs/traffic");
app.Run();

public sealed record StartCapture(string InterfaceName, string? Filter);
