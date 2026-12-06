using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Storage;
using System.Text.Json;
using System.Text.Json.Serialization;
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
        var columns = TableInfo(nameof(Reports)).Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        string[] optionalColumns = [nameof(SavedReport.Analysis), nameof(SavedReport.Title), nameof(SavedReport.Notes),
            nameof(SavedReport.CaptureFileName)];
        var upgrade = new MigrationBuilder(Database.ProviderName!);
        foreach (var name in optionalColumns.Where(name => !columns.Contains(name)))
            upgrade.AddColumn<string>(name, nameof(Reports), type: "TEXT", nullable: true);
        if (!columns.Contains(nameof(SavedReport.CaptureFileBytes)))
            upgrade.AddColumn<long>(nameof(SavedReport.CaptureFileBytes), nameof(Reports), type: "INTEGER", nullable: true);

        var generator = this.GetService<IMigrationsSqlGenerator>();
        var connection = this.GetService<IRelationalConnection>();
        foreach (var command in generator.Generate(upgrade.Operations))
            command.ExecuteNonQuery(connection);
        tx.Commit();
    }

    [DbFunction("pragma_table_info", IsBuiltIn = true)]
    private IQueryable<TableColumn> TableInfo(string table) => FromExpression(() => TableInfo(table));

    private sealed class TableColumn
    {
        public required string Name { get; init; }
    }

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<TableColumn>().HasNoKey().ToView("pragma_table_info")
            .Property(c => c.Name).HasColumnName("name");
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
    [JsonIgnore]
    public string? CaptureFileName { get; set; }
    public long? CaptureFileBytes { get; set; }
    public bool HasCapture => CaptureFileName is not null;
    public string? CaptureFormat => CaptureFileName is { } name ? Path.GetExtension(name).TrimStart('.') : null;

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
            SchemaVersion = 5,
            Analysis = analysis
        };
    }

    public int SchemaVersion { get; set; } = 1;
}
