using Microsoft.EntityFrameworkCore;
using TrafficAnalyzer.Core;
using TrafficAnalyzer.Pcap;
using TrafficAnalyzer.Storage;

namespace TrafficAnalyzer.Web;

public delegate ICaptureSource OpenCapture(string name, string? filter);
public sealed record CaptureStatus(Guid? SessionId, string State, string? Filter = null);

// Device ownership and database commits are serialized; packet callbacks use only the session.
public sealed class CaptureCoordinator(IDbContextFactory<ReportDb> databases, OpenCapture open,
    ILogger<CaptureCoordinator> logger, ServiceNames names) : IDisposable
{
    private sealed record PendingCapture(SavedReport Report, string? StagedPath);

    private readonly object gate = new();
    private ICaptureSource? active;
    private string? filter;
    private PendingCapture? pending;
    private bool stopping;

    public CaptureSnapshot Start(string name, string? requestedFilter)
    {
        lock (gate)
        {
            if (active is not null || pending is not null)
                throw new CaptureConflict("Stop and save the current session first.");
            active = open(name, requestedFilter);
            filter = requestedFilter;
            var snapshot = active.Session.Snapshot();
            logger.LogInformation("Capture {SessionId} started on {InterfaceName}", snapshot.SessionId, name);
            return snapshot;
        }
    }

    public CaptureSnapshot? Current()
    {
        lock (gate) return active?.Session.Snapshot();
    }

    public CaptureStatus Status()
    {
        lock (gate)
        {
            if (active is not null)
                return new(active.Session.Snapshot().SessionId, stopping ? "stopping" : "running", filter);
            return pending is null ? new(null, "idle") : new(pending.Report.Id, "pendingSave", pending.Report.Filter);
        }
    }

    public SavedReport? Stop(Guid id)
    {
        lock (gate)
        {
            if (active?.Session.Snapshot().SessionId == id)
            {
                stopping = true;
                try
                {
                    active.Stop();
                    if (pending is null)
                    {
                        var report = SavedReport.FromSession(active.Session, filter, serviceName: names.Lookup);
                        string? stagedPath = null;
                        try { stagedPath = active.TakeCaptureFile(); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            logger.LogError(ex, "Could not retain the PCAP for live capture {SessionId}", id);
                        }
                        pending = new(report, stagedPath);
                    }
                    active.Dispose();
                }
                catch (Exception ex)
                {
                    throw new CaptureRetry("Capture finalization failed. Retry stop using the same session ID.", ex);
                }
                active = null;
                stopping = false;
            }

            try
            {
                using var db = databases.CreateDbContext();
                var existing = db.Reports.Find(id);
                if (existing is not null)
                {
                    if (pending?.Report.Id == id)
                    {
                        if (pending.StagedPath is { } stagedPath) ReportCaptureFiles.TryDelete(stagedPath, logger);
                        pending = null;
                    }
                    return existing;
                }
                if (pending?.Report.Id != id) return null;
                var report = pending.Report;
                new ReportCaptureFiles(db).Save(report, pending.StagedPath);
                pending = null;
                logger.LogInformation("Saved live capture {SessionId} on {InterfaceName}: {Packets} packets, {CapturedBytes} bytes",
                    id, report.InterfaceName, report.Packets, report.CapturedBytes);
                return report;
            }
            catch (Exception ex) when (pending?.Report.Id == id)
            {
                throw new CaptureRetry("The report is pending save. Retry stop using the same session ID.", ex);
            }
        }
    }

    public void Dispose()
    {
        lock (gate) active?.Dispose();
    }
}

public sealed class CaptureConflict(string message) : Exception(message);
public sealed class CaptureRetry(string message, Exception inner) : Exception(message, inner);
