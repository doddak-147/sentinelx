using System.Diagnostics.Eventing.Reader;
using System.Security.Cryptography;
using System.Text;
using SentinelX.LabTransport;

namespace SentinelX.Agent;

internal sealed record CaptureResult(string CaptureMode, string DataClass, int Examined, int Queued,
    int OutOfScope, int Unsupported, long? SourceRecordId, long SpoolSequence, string LossStatus, int HealthQueued);

internal static class SysmonCapture
{
    private const long ArchiveLimit = 128L * 1024 * 1024;
    private const string Selector = "Provider[@Name='Microsoft-Windows-Sysmon'] and (EventID=1 or EventID=3 or EventID=5 or EventID=11)";
    private sealed class SourceGap(string message) : IOException(message);

    internal static CaptureResult Run(Spool spool, string mode, string policyPath, string? filePath, int limit)
    {
        var policy = SysmonPolicy.Load(policyPath);
        if (mode != "sysmon-xml-fixture" && policy.FixtureRebootsUtc is not null)
            throw new InvalidDataException("Synthetic boot markers require the Sysmon fixture mode.");
        using var archive = filePath is null ? null : File.Open(Path.GetFullPath(filePath), FileMode.Open, FileAccess.Read, FileShare.Read);
        if (archive is { Length: > ArchiveLimit })
            throw new InvalidDataException("Sysmon capture file exceeds 128 MiB.");
        var contentHash = archive is null ? null : Convert.ToHexStringLower(SHA256.HashData(archive));
        if (archive is not null)
            archive.Position = 0;
        var digest = LabBatch.Digest(policy.FixtureRebootsUtc is null
            ? LabBatch.Canonical(new { mode, policy = new { policy.FixtureImage, policy.FixtureFileRoot, policy.SinkPort,
                policy.BootId, policy.ClassifyFixtureAsUserWritable }, contentHash })
            : LabBatch.Canonical(new { mode, policy, contentHash }));
        var binding = $"sysmon:{mode}:{policy.BootId}:{digest}";
        var (cursor, fileIdentityKey, epoch) = spool.OpenSysmon(binding);
        var after = cursor;
        var boots = BootTimeline.Read(mode, policy, spool.ReadState().Stream);
        var examined = 0;
        var queued = 0;
        var unsupported = 0;
        var health = 0;
        var unknownBoot = false;

        try
        {
            var input = mode == "sysmon-xml-fixture"
                ? ReadFixture(archive!, after, policy, fileIdentityKey, epoch.FixtureSkipThrough)
                : ReadNative(filePath is null ? SysmonProjection.Channel : Path.GetFullPath(filePath), filePath is not null,
                    after, policy, fileIdentityKey);
            foreach (var item in input.Take(limit))
            {
                var boot = item.Observation is { } observation ? boots.At(observation.Time) : BootTimeline.Unknown;
                var stored = spool.AppendSysmon(item, cursor, binding, boot, mode, epoch.Id);
                cursor = stored.Cursor;
                health += stored.HealthQueued ? 1 : 0;
                unknownBoot |= boot == BootTimeline.Unknown && item.Observation is not null;
                examined++;
                queued += item.Observation is null ? 0 : 1;
                unsupported += item.Unsupported ? 1 : 0;
            }
            if (unknownBoot)
                health += spool.RecordSysmonHealth(cursor, binding, mode, epoch.Id, "unavailable", "boot-unconfirmed") ? 1 : 0;
            else if (unsupported == 0)
                health += spool.RecordSysmonHealth(cursor, binding, mode, epoch.Id, "available", "read-ok") ? 1 : 0;
        }
        catch (SourceGap)
        {
            spool.RecordSysmonHealth(cursor, binding, mode, epoch.Id, "source-gap", "bookmark-lost");
            throw;
        }
        catch (UnauthorizedAccessException error)
        {
            spool.RecordSysmonHealth(cursor, binding, mode, epoch.Id, "permission-denied", "channel-access");
            throw new InvalidDataException("Windows denied access to the selected Sysmon source.", error);
        }
        catch (EventLogNotFoundException error)
        {
            spool.RecordSysmonHealth(cursor, binding, mode, epoch.Id, "unavailable", "channel-missing");
            throw new InvalidDataException("The selected Windows Event Log source is unavailable.", error);
        }
        catch (EventLogException error)
        {
            spool.RecordSysmonHealth(cursor, binding, mode, epoch.Id, "unavailable", "read-failed");
            throw new InvalidDataException("Windows Event Log could not read or resume the selected Sysmon source.", error);
        }
        catch (System.Xml.XmlException error)
        {
            spool.RecordSysmonHealth(cursor, binding, mode, epoch.Id, "unsupported", "event-shape");
            throw new InvalidDataException("Sysmon event XML is malformed or exceeds the parsing limits.", error);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileIdentityKey);
        }

        return new CaptureResult(mode, LabBatch.CaptureDataClass(mode), examined, queued,
            examined - queued - unsupported, unsupported, cursor?.RecordId, spool.ReadState().Position, "unknown", health);
    }

    private static IEnumerable<ProjectedSysmon> ReadNative(string path, bool archive, SysmonCursor? cursor,
        SysmonPolicy policy, byte[] fileIdentityKey)
    {
        var query = new EventLogQuery(path, archive ? PathType.FilePath : PathType.LogName, $"*[System[{Selector}]]");
        using var reader = new EventLogReader(query);
        if (cursor is not null)
        {
            if (cursor.Bookmark is null)
                throw new SourceGap("Native Sysmon bookmark is missing.");
            // Seek to the anchor itself so a non-strict seek cannot silently select the next available record.
            try
            {
                reader.Seek(new EventBookmark(cursor.Bookmark));
                using var anchor = reader.ReadEvent();
                if (anchor?.RecordId != cursor.RecordId || LabBatch.Digest(Encoding.UTF8.GetBytes(anchor.ToXml())) != cursor.Digest)
                    throw new SourceGap("Sysmon bookmark anchor is missing or changed. Source coverage is unknown.");
            }
            catch (EventLogException)
            {
                throw new SourceGap("Windows Event Log could not resolve the saved bookmark.");
            }
        }
        while (true)
        {
            using var record = reader.ReadEvent();
            if (record is null)
                yield break;
            yield return SysmonProjection.Read(record.ToXml(), record.Bookmark.BookmarkXml, policy, fileIdentityKey);
        }
    }

    private static IEnumerable<ProjectedSysmon> ReadFixture(Stream stream, SysmonCursor? cursor, SysmonPolicy policy,
        byte[] fileIdentityKey, long skipThrough)
    {
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true), leaveOpen: true);
        var anchored = cursor is null;
        long last = 0;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var item = SysmonProjection.Read(line, null, policy, fileIdentityKey);
            if (item.RecordId <= last)
                throw new InvalidDataException("Synthetic Sysmon records must use strictly increasing native IDs.");
            last = item.RecordId;
            if (item.RecordId <= skipThrough)
                continue;
            if (anchored)
                yield return item;
            else if (item.RecordId == cursor!.RecordId && item.SourceDigest == cursor.Digest)
                anchored = true;
            else if (item.RecordId >= cursor.RecordId)
                break;
        }
        if (!anchored)
            throw new SourceGap("Synthetic Sysmon bookmark anchor is missing or changed.");
    }
}
