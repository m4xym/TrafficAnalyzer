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
        var hasAnalysis = Database.SqlQueryRaw<int>(
            """SELECT COUNT(*) AS Value FROM pragma_table_info('Reports') WHERE name = 'Analysis'""").Single();
        if (hasAnalysis == 0)
            Database.ExecuteSqlRaw("""ALTER TABLE "Reports" ADD COLUMN "Analysis" TEXT NULL""");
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
    public string? Filter { get; set; }
    public DateTime StartedUtc { get; set; }
    public DateTime EndedUtc { get; set; }
    public long Packets { get; set; }
    public long CapturedBytes { get; set; }
    public TrafficAnalysis? Analysis { get; set; }

    public static SavedReport FromSession(CaptureSession session, string? filter, bool offline = false)
    {
        var snapshot = session.Snapshot();
        var analysis = session.Analysis();
        return new SavedReport
        {
            Id = snapshot.SessionId, InterfaceName = snapshot.InterfaceName, Filter = filter,
            StartedUtc = offline ? analysis.FirstPacketUtc ?? snapshot.StartedUtc : snapshot.StartedUtc,
            EndedUtc = offline ? analysis.LastPacketUtc ?? snapshot.StartedUtc : snapshot.SampledUtc,
            Packets = snapshot.Packets, CapturedBytes = snapshot.CapturedBytes,
            SchemaVersion = 2, Analysis = analysis
        };
    }

    public int SchemaVersion { get; set; } = 1;
}
