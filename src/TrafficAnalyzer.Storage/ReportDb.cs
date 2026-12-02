using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using TrafficAnalyzer.Core;

namespace TrafficAnalyzer.Storage;

public sealed class ReportDb(DbContextOptions<ReportDb> options) : DbContext(options)
{
    public DbSet<SavedReport> Reports => Set<SavedReport>();

    public void Initialize()
    {
        Database.EnsureCreated();
        // Version 1 used EnsureCreated and has no EF migration history.
        using var tx = Database.BeginTransaction();
        var columns = Database.SqlQueryRaw<string>(
            """SELECT name AS Value FROM pragma_table_info('Reports')""").ToHashSet();
        if (!columns.Contains("Analysis"))
            Database.ExecuteSqlRaw("""ALTER TABLE "Reports" ADD COLUMN "Analysis" TEXT NULL""");
        if (!columns.Contains("Title"))
            Database.ExecuteSqlRaw("""ALTER TABLE "Reports" ADD COLUMN "Title" TEXT NULL""");
        if (!columns.Contains("Notes"))
            Database.ExecuteSqlRaw("""ALTER TABLE "Reports" ADD COLUMN "Notes" TEXT NULL""");
        tx.Commit();
    }

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<SavedReport>().Property(r => r.Analysis)
            .HasConversion(
                analysis => JsonSerializer.Serialize(analysis, JsonSerializerOptions.Default),
                json => JsonSerializer.Deserialize<TrafficAnalysis>(json, JsonSerializerOptions.Default));
        model.Entity<SavedReport>().HasIndex(r => r.EndedUtc);
    }
}

public sealed class SavedReport
{
    public Guid Id { get; set; }
    public required string InterfaceName { get; set; }
    public string? Title { get; set; }
    public string? Notes { get; set; }
    public string? Filter { get; set; }
    public DateTime StartedUtc { get; set; }
    public DateTime EndedUtc { get; set; }
    public long Packets { get; set; }
    public long CapturedBytes { get; set; }
    public TrafficAnalysis? Analysis { get; set; }

    public static SavedReport FromSession(CaptureSession session, string? filter, bool offline = false,
        Func<TrafficProtocol, ushort, string?>? serviceName = null)
    {
        var snapshot = session.Snapshot();
        var analysis = session.Analysis(serviceName);
        return new SavedReport
        {
            Id = snapshot.SessionId,
            InterfaceName = snapshot.InterfaceName,
            Filter = filter,
            StartedUtc = offline ? analysis.FirstPacketUtc ?? snapshot.StartedUtc : snapshot.StartedUtc,
            EndedUtc = offline ? analysis.LastPacketUtc ?? snapshot.StartedUtc : snapshot.SampledUtc,
            Packets = snapshot.Packets,
            CapturedBytes = snapshot.CapturedBytes,
            SchemaVersion = 4,
            Analysis = analysis
        };
    }

    public int SchemaVersion { get; set; } = 1;
}
