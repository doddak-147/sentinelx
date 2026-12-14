using System.Text;
using System.Text.Json;
using SentinelX.LabTransport;

namespace SentinelX.Agent;

internal sealed record FixtureEvent(string Type, uint Pid, string Time, string? CreatedAt,
    uint? ParentPid, string? ParentCreatedAt, string? Boot, string? ImageOrigin);

internal sealed record FixtureReplay(byte[] Bytes, IReadOnlyList<FixtureEvent> Events)
{
    private const int MaxCorpusBytes = 16 * 1024 * 1024;
    internal const int MaxEvents = 100_000;

    internal static FixtureReplay Read(string file)
    {
        using var stream = File.OpenRead(file);
        if (stream.Length is 0 or > MaxCorpusBytes)
            throw new InvalidDataException("Fixture corpus must contain between 1 byte and 16 MiB.");
        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
            throw new InvalidDataException("Fixture corpus changed during import.");

        using var text = new StringReader(new UTF8Encoding(false, true).GetString(bytes));
        var events = new List<FixtureEvent>();
        while (text.ReadLine() is { } line)
        {
            if (events.Count == MaxEvents || line.Length is 0 or > 1024)
                throw new InvalidDataException("Fixture corpus has too many records or an invalid line length.");
            events.Add(Parse(line));
        }
        return new FixtureReplay(bytes, events);
    }

    private static FixtureEvent Parse(string line)
    {
        using var json = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 4 });
        if (json.RootElement.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Each fixture line must be a JSON object.");
        var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var field in json.RootElement.EnumerateObject())
        {
            if (field.Name is not ("type" or "pid" or "event_time" or "created_at" or "parent_pid" or
                "parent_created_at" or "boot_id" or "image_origin") || !fields.TryAdd(field.Name, field.Value))
                throw new InvalidDataException("Fixture has an unsupported or duplicate field.");
        }
        if (!new[] { "type", "pid", "event_time" }.All(fields.ContainsKey))
            throw new InvalidDataException("Fixture requires type, pid and event_time.");

        var type = fields["type"].GetString();
        var time = fields["event_time"].GetString();
        if (type is not ("process.start" or "process.exit" or "file.create" or "network.connect") ||
            !fields["pid"].TryGetUInt32(out var pid) || pid == 0 ||
            !LabBatch.TryParseTimestamp(time, out var at))
            throw new InvalidDataException("Fixture type, pid or UTC timestamp is invalid.");

        var created = ReadCreationTime(fields, "created_at", at);
        var parentCreated = ReadCreationTime(fields, "parent_created_at", at);
        uint? parent = null;
        if (fields.TryGetValue("parent_pid", out var parentValue))
        {
            if (type != "process.start" || !parentValue.TryGetUInt32(out var parentPid) || parentPid == 0 || parentPid == pid)
                throw new InvalidDataException("Fixture parent must be a different process on a start event.");
            parent = parentPid;
        }
        if ((parentCreated is not null && parent is null) ||
            (type == "process.start" && created is not null && created != time))
            throw new InvalidDataException("Fixture process creation metadata disagrees with the event.");

        var boot = fields.TryGetValue("boot_id", out var bootValue) ? bootValue.GetString() : null;
        if (fields.ContainsKey("boot_id") && (!Guid.TryParseExact(boot, "D", out var bootId) || bootId.ToString("D") != boot))
            throw new InvalidDataException("Fixture boot identity must be a canonical UUID.");
        var origin = fields.TryGetValue("image_origin", out var originValue) ? originValue.GetString() : null;
        if (fields.ContainsKey("image_origin") && (type != "process.start" ||
            origin is not ("approved-lab" or "user-writable" or "system" or "program-files" or "unknown")))
            throw new InvalidDataException("Fixture image origin is invalid.");
        return new FixtureEvent(type, pid, time!, created, parent, parentCreated, boot, origin);
    }

    private static string? ReadCreationTime(Dictionary<string, JsonElement> fields, string field, DateTimeOffset at)
    {
        if (!fields.TryGetValue(field, out var element))
            return null;
        var time = element.GetString();
        if (!LabBatch.TryParseTimestamp(time, out var created) || created > at)
            throw new InvalidDataException($"Fixture {field} is invalid or lies after the event.");
        return time;
    }
}
