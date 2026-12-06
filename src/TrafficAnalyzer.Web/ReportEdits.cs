using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using TrafficAnalyzer.Storage;

namespace TrafficAnalyzer.Web;

internal static class ReportEdits
{
    public static IResult Update(Guid id, JsonElement changes, ReportDb db, ILogger<ReportDb> logger)
    {
        if (changes.ValueKind != JsonValueKind.Object)
            return Results.BadRequest(new { error = "Send an object containing title or notes." });
        var report = db.Reports.Find(id);
        if (report is null) return Results.NotFound();

        foreach (var field in changes.EnumerateObject())
        {
            if (field.Name is not ("title" or "notes") ||
                field.Value.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                return Results.BadRequest(new { error = "Only title and notes may be edited." });
            var value = field.Value.GetString()?.Trim();
            var limit = field.Name == "title" ? 160 : 4000;
            if (value?.Length > limit)
                return Results.BadRequest(new { error = $"{field.Name} exceeds {limit} characters." });
            if (string.IsNullOrEmpty(value)) value = null;
            if (field.Name == "title") report.Title = value;
            else report.Notes = value;
        }

        try { db.SaveChanges(); }
        catch (DbUpdateConcurrencyException) { return Results.NotFound(); }
        logger.LogInformation("Updated metadata for report {ReportId}", id);
        return Results.Ok(report);
    }

    public static IResult Delete(Guid id, ReportDb db, ILogger<ReportDb> logger)
    {
        using var transaction = db.Database.BeginTransaction();
        var reports = db.Reports.Where(r => r.Id == id);
        var report = reports.Select(r => new { r.CaptureFileName }).SingleOrDefault();
        if (report is null) return Results.NotFound();

        var captures = new ReportCaptureFiles(db);
        var staged = captures.StageDeletion(report.CaptureFileName);
        try
        {
            reports.ExecuteDelete();
            transaction.Commit();
        }
        catch
        {
            if (staged is not null) File.Move(staged, captures.PathFor(report.CaptureFileName!));
            throw;
        }
        if (staged is not null) ReportCaptureFiles.TryDelete(staged, logger);
        logger.LogInformation("Deleted report {ReportId}", id);
        return Results.NoContent();
    }
}
