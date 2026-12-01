using Microsoft.EntityFrameworkCore;
using TrafficAnalyzer.Core;
using TrafficAnalyzer.Pcap;
using TrafficAnalyzer.Storage;

namespace TrafficAnalyzer.Web;

// Serializes device lifecycle operations. Packet callbacks only touch CaptureSession.
public sealed class CaptureCoordinator(IDbContextFactory<ReportDb> databases) : IDisposable
{
    private readonly object gate = new();
    private LiveCapture? active;
    private string? filter;
    private SavedReport? pending;

    public CaptureSnapshot Start(string name, string? requestedFilter)
    {
        lock (gate)
        {
            if (active is not null || pending is not null)
                throw new CaptureConflict("Stop and save the current session first.");

            active = LiveCapture.Start(name, requestedFilter);
            filter = requestedFilter;
            return active.Snapshot();
        }
    }

    public CaptureSnapshot? Current()
    {
        lock (gate)
            return active?.Snapshot();
    }

    public SavedReport? Stop(Guid id)
    {
        lock (gate)
        {
            using var db = databases.CreateDbContext();

            if (active?.Snapshot().SessionId == id)
            {
                var capture = active;
                active = null;
                capture.Dispose();
                var final = capture.Snapshot();
                pending = new SavedReport
                {
                    Id = id,
                    InterfaceName = final.InterfaceName,
                    Filter = filter,
                    StartedUtc = final.StartedUtc,
                    EndedUtc = final.SampledUtc,
                    Packets = final.Packets,
                    CapturedBytes = final.CapturedBytes
                };
            }

            var existing = db.Reports.Find(id);
            if (existing is not null)
            {
                if (pending?.Id == id) pending = null;
                return existing;
            }

            if (pending?.Id != id) return null;

            // Keep the frozen report until the commit succeeds, so stop can be retried.
            var report = pending;
            db.Reports.Add(report);
            db.SaveChanges();
            pending = null;
            return report;
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            active?.Dispose();
            active = null;
        }
    }
}

public sealed class CaptureConflict(string message) : Exception(message) { }
