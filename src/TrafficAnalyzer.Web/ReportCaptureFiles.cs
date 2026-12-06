using System.Buffers.Binary;
using Microsoft.EntityFrameworkCore;
using TrafficAnalyzer.Storage;

namespace TrafficAnalyzer.Web;

internal sealed class ReportCaptureFiles(ReportDb db)
{
    private const string DeleteSuffix = ".deleting";
    private const string UploadSuffix = ".upload";
    private readonly string directory = Path.GetFullPath(db.Database.GetDbConnection().DataSource) + ".captures";

    public string NewStagingPath()
    {
        Directory.CreateDirectory(directory);
        return PathFor(Guid.NewGuid().ToString("N") + UploadSuffix);
    }

    public string PathFor(string fileName) => Path.Combine(directory, fileName);

    public void Save(SavedReport report, string? stagedPath, FileStream? upload = null)
    {
        if (stagedPath is null)
        {
            db.Reports.Add(report);
            db.SaveChanges();
            return;
        }

        using var transaction = db.Database.BeginTransaction();
        upload?.Dispose();
        Span<byte> magic = stackalloc byte[4];
        long length;
        using (var file = File.OpenRead(stagedPath))
        {
            file.ReadExactly(magic);
            length = file.Length;
        }
        var extension = BinaryPrimitives.ReadUInt32BigEndian(magic) == 0x0a0d0d0a ? ".pcapng" : ".pcap";
        var fileName = report.Id.ToString("N") + extension;
        var path = PathFor(fileName);
        report.CaptureFileName = fileName;
        report.CaptureFileBytes = length;
        db.Reports.Add(report);
        db.SaveChanges();
        File.Move(stagedPath, path);
        try { transaction.Commit(); }
        catch
        {
            File.Move(path, stagedPath);
            throw;
        }
    }

    public string? StageDeletion(string? fileName)
    {
        if (fileName is null) return null;
        var path = PathFor(fileName);
        var staged = path + DeleteSuffix;
        try { File.Move(path, staged); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        return staged;
    }

    public void Recover(ILogger logger)
    {
        if (!Directory.Exists(directory)) return;
        // Saving and deleting reports hold the same SQLite write lock while renaming files.
        using var transaction = db.Database.BeginTransaction();
        var retained = db.Reports.Where(r => r.CaptureFileName != null)
            .Select(r => r.CaptureFileName!).ToHashSet(StringComparer.Ordinal);
        var staleBefore = DateTime.UtcNow.AddDays(-1);
        foreach (var path in Directory.EnumerateFiles(directory))
        {
            var name = Path.GetFileName(path);
            if (name.EndsWith(DeleteSuffix, StringComparison.Ordinal))
            {
                var original = name[..^DeleteSuffix.Length];
                if (!IsCaptureFile(original)) continue;
                if (retained.Contains(original) && !File.Exists(PathFor(original)))
                {
                    try { File.Move(path, PathFor(original)); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        logger.LogWarning(ex, "Could not restore capture file {FileName}", original);
                    }
                }
                else
                    TryDelete(path, logger);
            }
            else if (IsCaptureFile(name) && !retained.Contains(name))
                TryDelete(path, logger);
            else if (Path.GetExtension(name) == UploadSuffix &&
                Guid.TryParseExact(Path.GetFileNameWithoutExtension(name), "N", out _) &&
                File.GetLastWriteTimeUtc(path) < staleBefore)
            {
                // An active upload or live recording keeps a shared handle on its staged file.
                try { using var upload = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
                TryDelete(path, logger);
            }
        }
        transaction.Commit();
    }

    public static void TryDelete(string path, ILogger logger)
    {
        try { File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Could not remove capture file {FileName}", Path.GetFileName(path));
        }
    }

    private static bool IsCaptureFile(string name) =>
        (Path.GetExtension(name) is ".pcap" or ".pcapng") &&
        Guid.TryParseExact(Path.GetFileNameWithoutExtension(name), "N", out _);
}
