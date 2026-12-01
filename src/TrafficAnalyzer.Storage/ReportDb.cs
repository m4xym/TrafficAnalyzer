using Microsoft.EntityFrameworkCore;

namespace TrafficAnalyzer.Storage;

public sealed class ReportDb(DbContextOptions<ReportDb> options) : DbContext(options)
{
    public DbSet<SavedReport> Reports => Set<SavedReport>();

    protected override void OnModelCreating(ModelBuilder model)
    {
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
    public int SchemaVersion { get; set; } = 1;
}
