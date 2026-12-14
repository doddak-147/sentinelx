using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Xml;
using System.Xml.Linq;
using SentinelX.LabTransport;

namespace SentinelX.Agent;

internal sealed record SysmonPolicy(string FixtureImage, string FixtureFileRoot, int SinkPort, string BootId,
    bool ClassifyFixtureAsUserWritable, string[]? FixtureRebootsUtc = null)
{
    internal static SysmonPolicy Load(string file)
    {
        using var stream = File.OpenRead(file);
        using var doc = LabBatch.ReadStrict(LabBatch.ReadBoundedAsync(stream, 8192, CancellationToken.None)
            .GetAwaiter().GetResult());
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            RespectRequiredConstructorParameters = true
        };
        var result = doc.RootElement.Deserialize<SysmonPolicy>(options) ?? throw new InvalidDataException("Sysmon scope is missing.");
        if (result.SinkPort is < 1024 or > 65535 || result.BootId == Guid.Empty.ToString("D") ||
            !Guid.TryParseExact(result.BootId, "D", out var boot) || boot.ToString("D") != result.BootId ||
            result.FixtureRebootsUtc is { Length: > 128 } ||
            (result.FixtureRebootsUtc?.Any(time => !LabBatch.TryParseTimestamp(time, out _)) ?? false))
            throw new InvalidDataException("Sysmon scope must specify a boot UUID and an approved loopback port.");
        if (!TryLocalPath(result.FixtureImage, out var image) ||
            !TryLocalPath(result.FixtureFileRoot, out var directory) ||
            image.Length > 240 || directory.Length > 240 || directory.Length < 8 ||
            !image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Sysmon scope requires absolute local paths for the exact fixture .exe and file directory.");
        return result with { FixtureImage = image, FixtureFileRoot = Path.TrimEndingDirectorySeparator(directory) };
    }

    internal static bool TryLocalPath(string? path, out string normalized)
    {
        normalized = "";
        if (path is null || path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] is not ('\\' or '/') ||
            path[2..].Contains(':'))
            return false;
        try
        {
            normalized = Path.GetFullPath(path);
            return true;
        }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }
}

internal sealed record SysmonObservation(long RecordId, int Code, int Version, string Type, string Time,
    Dictionary<string, object> Process, object Payload);

internal sealed record ProjectedSysmon(long RecordId, string? Bookmark, string SourceDigest,
    SysmonObservation? Observation, bool Unsupported = false);

internal static class SysmonProjection
{
    internal const string Provider = "Microsoft-Windows-Sysmon";
    internal const string Channel = "Microsoft-Windows-Sysmon/Operational";
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";
    private const string SysmonProviderGuid = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}";
    private static readonly string[] SelectedFields =
        ["UtcTime", "ProcessGuid", "ProcessId", "Image", "ParentProcessGuid", "ParentProcessId", "ParentImage",
         "TargetFilename", "Protocol", "Initiated", "DestinationIp", "DestinationPort"];

    internal static ProjectedSysmon Read(string xml, string? bookmark, SysmonPolicy policy, byte[] fileIdentityKey)
    {
        if (xml.Length > 128 * 1024)
            throw new InvalidDataException("Sysmon event exceeds XML size limit.");
        using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 128 * 1024
        });
        var root = XDocument.Load(reader).Root;
        var system = root?.Element(Ns + "System") ?? throw new InvalidDataException("Sysmon System fields missing.");
        var provider = system.Element(Ns + "Provider");
        if ((string?)provider?.Attribute("Name") != Provider ||
            !string.Equals((string?)provider?.Attribute("Guid"), SysmonProviderGuid, StringComparison.OrdinalIgnoreCase) ||
            (string?)system.Element(Ns + "Channel") != Channel ||
            !long.TryParse((string?)system.Element(Ns + "EventRecordID"), NumberStyles.None, CultureInfo.InvariantCulture, out var recordId) ||
            recordId <= 0)
            throw new InvalidDataException("Sysmon provider, channel or record identity is invalid.");

        var digest = LabBatch.Digest(Encoding.UTF8.GetBytes(xml));
        if (!int.TryParse((string?)system.Element(Ns + "EventID"), out var code) ||
            !int.TryParse((string?)system.Element(Ns + "Version"), out var version) ||
            (code, version) is not ((1, 5) or (3, 5) or (5, 3) or (11, 2)))
            return new ProjectedSysmon(recordId, bookmark, digest, null, Unsupported: true);

        var data = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var field in root!.Element(Ns + "EventData")?.Elements(Ns + "Data") ?? [])
            if ((string?)field.Attribute("Name") is { } name && SelectedFields.Contains(name) && !data.TryAdd(name, field.Value))
                throw new InvalidDataException("Duplicate Sysmon observation field.");
        string? Get(string field) => data.GetValueOrDefault(field);

        if (!SysmonPolicy.TryLocalPath(Get("Image"), out var image))
            return new ProjectedSysmon(recordId, bookmark, digest, null, Unsupported: true);
        if (!image.Equals(policy.FixtureImage, StringComparison.OrdinalIgnoreCase))
            return new ProjectedSysmon(recordId, bookmark, digest, null);
        if (!Guid.TryParse(Get("ProcessGuid"), out var identity) || identity == Guid.Empty ||
            !uint.TryParse(Get("ProcessId"), out var pid) || pid == 0 ||
            !DateTimeOffset.TryParseExact(Get("UtcTime"),
                ["yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd HH:mm:ss.fffffff"], CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
            return new ProjectedSysmon(recordId, bookmark, digest, null, Unsupported: true);

        var utc = time.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        var process = new Dictionary<string, object>
        {
            ["pid"] = pid, ["source_guid"] = identity.ToString("D"), ["image_basename"] = Path.GetFileName(policy.FixtureImage)
        };
        object payload;
        string type;
        switch (code)
        {
            case 1:
                type = "process.start";
                process.Add("created_at", utc);
                if (IsSamePath(Get("ParentImage"), policy.FixtureImage) &&
                    Guid.TryParse(Get("ParentProcessGuid"), out var parent) && parent != Guid.Empty && parent != identity &&
                    uint.TryParse(Get("ParentProcessId"), out var parentPid) && parentPid > 0 && parentPid != pid)
                {
                    process.Add("parent_source_guid", parent.ToString("D"));
                    process.Add("parent_pid", parentPid);
                }
                payload = new { image_origin = policy.ClassifyFixtureAsUserWritable ? "user-writable" : "approved-lab" };
                break;
            case 5:
                type = "process.exit";
                payload = new { };
                break;
            case 11:
                if (!SysmonPolicy.TryLocalPath(Get("TargetFilename"), out var file) ||
                    !file.StartsWith(policy.FixtureFileRoot + "\\", StringComparison.OrdinalIgnoreCase))
                    return new ProjectedSysmon(recordId, bookmark, digest, null);
                type = "file.create";
                payload = new { scope = "approved-lab", file_id = Convert.ToHexStringLower(
                    HMACSHA256.HashData(fileIdentityKey, Encoding.UTF8.GetBytes(file.ToUpperInvariant()))) };
                break;
            default:
                if (Get("DestinationIp") is not ("127.0.0.1" or "::1") || Get("Protocol") != "tcp" ||
                    Get("Initiated") != "true" || !int.TryParse(Get("DestinationPort"), out var port) || port != policy.SinkPort)
                    return new ProjectedSysmon(recordId, bookmark, digest, null);
                type = "network.connect";
                payload = new { scope = "lab-sink", transport = "tcp", port };
                break;
        }
        return new ProjectedSysmon(recordId, bookmark, digest,
            new SysmonObservation(recordId, code, version, type, utc, process, payload));
    }

    private static bool IsSamePath(string? candidate, string expected) =>
        SysmonPolicy.TryLocalPath(candidate, out var path) && path.Equals(expected, StringComparison.OrdinalIgnoreCase);
}
