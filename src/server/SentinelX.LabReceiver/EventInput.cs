using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Json.Schema;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record ChannelPosition(string? Epoch, bool Gap)
{
    internal static ChannelPosition Read(byte[] body)
    {
        using var document = JsonDocument.Parse(body);
        var record = document.RootElement;
        return new ChannelPosition(record.GetProperty("source").GetProperty("channel_epoch").GetString(), IsGap(record));
    }

    internal static bool IsGap(JsonElement record) => record.GetProperty("type").GetString() == "source.health" &&
        record.GetProperty("payload").GetProperty("reason").GetString() == "bookmark-lost";
}

internal sealed record EventInput(long Sequence, string Id, string Digest, string Previous, string Head, byte[] Bytes,
    ChannelPosition Channel, string? PreviousEpoch, string? ReplayActor, string EventTime, bool IsSourceHealth)
{
    internal string? ChannelEpoch => Channel.Epoch;
    private static readonly JsonSchema Envelope = LoadSchema();

    private static JsonSchema LoadSchema()
    {
        using var resource = typeof(EventInput).Assembly.GetManifestResourceStream("SentinelX.EventEnvelope.v1") ??
            throw new InvalidOperationException("Event schema resource not found.");
        using var reader = new StreamReader(resource);
        return JsonSchema.FromText(reader.ReadToEnd());
    }

    internal static IReadOnlyList<EventInput> Parse(byte[] batch, LabSettings settings)
    {
        var events = new List<EventInput>();
        var offset = 0;
        long last = 0;
        while (offset < batch.Length)
        {
            var length = Array.IndexOf(batch, (byte)'\n', offset) - offset;
            if (length is < 1 or > LabBatch.MaxRecordBytes || events.Count == LabBatch.MaxEvents)
                throw new InvalidDataException("Invalid NDJSON record size or batch count.");
            var input = ParseRecord(batch.AsMemory(offset, length), settings);
            if (input.Sequence <= last)
                throw new InvalidDataException("Batch sequences must be strictly increasing.");
            last = input.Sequence;
            events.Add(input);
            offset += length + 1;
        }
        if (events.Count == 0)
            throw new InvalidDataException("Batch is empty.");
        return events;
    }

    internal static EventInput ParseRecord(ReadOnlyMemory<byte> line, LabSettings settings)
    {
        if (line.Length is < 1 or > LabBatch.MaxRecordBytes)
            throw new InvalidDataException("Invalid record size.");
        using var doc = LabBatch.ReadStrict(line);
        var record = doc.RootElement;
        if (!Envelope.Evaluate(record).IsValid)
            throw new InvalidDataException("Event envelope does not match the contract.");
        if (record.GetProperty("agent_id").GetString() != settings.AgentId ||
            record.GetProperty("workspace_id").GetString() != settings.WorkspaceId ||
            record.GetProperty("stream_id").GetString() != settings.StreamId)
            throw new UnauthorizedAccessException("Event identity does not match this enrollment.");

        var source = record.GetProperty("source");
        var seqText = record.GetProperty("agent_seq").GetString();
        var id = record.GetProperty("event_id").GetString()!;
        var type = record.GetProperty("type").GetString();
        if (record.GetProperty("data_class").GetString() != settings.DataClass ||
            type is not ("process.start" or "process.exit" or "file.create" or "network.connect" or "source.health") ||
            !long.TryParse(seqText, NumberStyles.None, CultureInfo.InvariantCulture, out var sequence) ||
            sequence < 1 || sequence > (settings.JetStreamPort == 0 ? 10_000 : LabBatch.MaxStreamSequence) ||
            id != $"{settings.AgentId}/{settings.StreamId}/{seqText}" ||
            !LabBatch.TryParseTimestamp(record.GetProperty("event_time").GetString(), out var at) ||
            !LabBatch.TryParseTimestamp(record.GetProperty("observed_at").GetString(), out _))
            throw new InvalidDataException("This receiver only accepts the enrolled record class and sequence.");
        var (epoch, priorEpoch) = ValidateSource(record, source, type, sequence, settings);
        if (record.TryGetProperty("process", out var process))
            ValidateProcess(process, type, at);

        var canonical = LabBatch.CanonicalJson(record.GetRawText());
        if (!line.Span.SequenceEqual(canonical))
            throw new InvalidDataException("Event must use canonical JSON bytes.");
        var previous = record.GetProperty("previous_hash").GetString()!;
        var head = record.GetProperty("record_hash").GetString()!;
        if (ContentHead(canonical, previous) != head)
            throw new InvalidDataException("Event record hash does not match its content.");
        string? actor = null;
        var boot = record.GetProperty("boot_id").GetString();
        if (source.GetProperty("kind").GetString() == "sysmon" &&
            type is "process.start" or "process.exit" or "file.create" or "network.connect" &&
            boot != "00000000-0000-0000-0000-000000000000" && process.ValueKind == JsonValueKind.Object &&
            process.TryGetProperty("source_guid", out var guid) && process.TryGetProperty("pid", out var pid))
            actor = $"{boot}/{guid.GetString()}/{pid.GetRawText()}";
        return new EventInput(sequence, id, LabBatch.Digest(canonical), previous, head, canonical,
            new ChannelPosition(epoch, ChannelPosition.IsGap(record)), priorEpoch, actor,
            record.GetProperty("event_time").GetString()!, type == "source.health");
    }

    // These bytes already passed JCS comparison. Copy intact root members so nested
    // strings, escapes and property ordering remain exactly as the canonicalizer emitted them.
    private static string ContentHead(ReadOnlySpan<byte> canonical, string previous)
    {
        byte[]? rented = null;
        Span<byte> content = canonical.Length <= 4096 ? stackalloc byte[canonical.Length] :
            (rented = ArrayPool<byte>.Shared.Rent(canonical.Length));
        try
        {
            var reader = new Utf8JsonReader(canonical);
            reader.Read(); // Root object already validated against the event schema.
            content[0] = (byte)'{';
            var length = 1;
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                var start = (int)reader.TokenStartIndex;
                var isHash = reader.ValueTextEquals("previous_hash"u8) || reader.ValueTextEquals("record_hash"u8);
                reader.Read();
                reader.Skip();
                if (isHash)
                    continue;
                if (length != 1)
                    content[length++] = (byte)',';
                var member = canonical[start..(int)reader.BytesConsumed];
                member.CopyTo(content[length..]);
                length += member.Length;
            }
            content[length++] = (byte)'}';
            return LabBatch.RecordHead(previous, content[..length]);
        }
        finally
        {
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }

    internal bool FollowsChannel(string initialEpoch, ChannelPosition? previous)
    {
        if (ChannelEpoch is null)
            return true;
        if (previous is null)
            return ChannelEpoch == initialEpoch && PreviousEpoch is null;
        return PreviousEpoch is null ? ChannelEpoch == previous.Epoch :
            PreviousEpoch == previous.Epoch && ChannelEpoch != previous.Epoch && previous.Gap;
    }

    private static (string? Epoch, string? PreviousEpoch) ValidateSource(JsonElement record, JsonElement source,
        string type, long sequence, LabSettings settings)
    {
        if (settings.CaptureMode == "fixture")
        {
            if (type == "source.health" || source.GetProperty("kind").GetString() != "fixture" ||
                source.GetProperty("provider").GetString() != "SentinelX.Replay" ||
                source.GetProperty("event_version").GetInt32() != 1 ||
                source.TryGetProperty("capture_mode", out _) ||
                record.GetProperty("collection_policy_version").GetString() != "fixture-v1" ||
                !source.TryGetProperty("record_id", out var id) || id.GetString() != sequence.ToString(CultureInfo.InvariantCulture) ||
                (record.TryGetProperty("process", out var fixtureProcess) &&
                 (fixtureProcess.TryGetProperty("source_guid", out _) || fixtureProcess.TryGetProperty("parent_source_guid", out _))))
                throw new InvalidDataException("Record does not match the fixture enrollment.");
            return (null, null);
        }

        if (!source.TryGetProperty("channel", out var channel) || channel.GetString() != "Microsoft-Windows-Sysmon/Operational" ||
            !source.TryGetProperty("channel_epoch", out var epoch) || epoch.GetString() == Guid.Empty.ToString("D") ||
            !source.TryGetProperty("capture_mode", out var mode) || mode.GetString() != settings.CaptureMode ||
            record.GetProperty("collection_policy_version").GetString() != "sysmon-lab-v1")
            throw new InvalidDataException("Record does not match the enrolled Sysmon source.");

        if (type == "source.health")
        {
            var payload = record.GetProperty("payload");
            var status = payload.GetProperty("status").GetString();
            if (source.GetProperty("kind").GetString() != "agent-health" ||
                source.GetProperty("provider").GetString() != "SentinelX.Sysmon" ||
                source.GetProperty("event_code").GetInt32() != 0 || source.GetProperty("event_version").GetInt32() != 1 ||
                source.TryGetProperty("record_id", out _) || record.TryGetProperty("process", out _) ||
                record.GetProperty("boot_id").GetString() != Guid.Empty.ToString("D") ||
                !payload.TryGetProperty("reason", out var reason) ||
                (status, reason.GetString()) is not (("available", "read-ok") or ("source-gap", "bookmark-lost" or "operator-resume") or
                    ("permission-denied", "channel-access") or ("unsupported", "event-shape") or
                    ("unavailable", "channel-missing" or "read-failed" or "boot-unconfirmed")))
                throw new InvalidDataException("Invalid Sysmon source status.");
            if (reason.GetString() == "operator-resume")
            {
                if (settings.CaptureMode == "sysmon-evtx" ||
                    !payload.TryGetProperty("previous_epoch", out var previous) || previous.GetString() == Guid.Empty.ToString("D") ||
                    previous.GetString() == epoch.GetString() ||
                    !payload.TryGetProperty("previous_record_id", out var raw) ||
                    !long.TryParse(raw.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var native) || native < 1 ||
                    !payload.TryGetProperty("gap_sequence", out var gap) ||
                    gap.GetString() != (sequence - 1).ToString(CultureInfo.InvariantCulture))
                    throw new InvalidDataException("Invalid Sysmon channel recovery transition.");
                return (epoch.GetString(), previous.GetString());
            }
            if (payload.TryGetProperty("previous_epoch", out _) || payload.TryGetProperty("previous_record_id", out _) ||
                payload.TryGetProperty("gap_sequence", out _))
                throw new InvalidDataException("Recovery metadata requires an explicit channel transition.");
            return (epoch.GetString(), null);
        }

        var expected = type switch
        {
            "process.start" => (1, 5), "network.connect" => (3, 5),
            "process.exit" => (5, 3), "file.create" => (11, 2),
            _ => throw new InvalidDataException("Unsupported Sysmon event type.")
        };
        if (source.GetProperty("kind").GetString() != "sysmon" ||
            source.GetProperty("provider").GetString() != "Microsoft-Windows-Sysmon" ||
            !source.TryGetProperty("record_id", out var recordId) ||
            !long.TryParse(recordId.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var nativeId) || nativeId < 1 ||
            (source.GetProperty("event_code").GetInt32(), source.GetProperty("event_version").GetInt32()) != expected ||
            !record.TryGetProperty("process", out var process) || process.GetProperty("pid").GetUInt32() == 0 ||
            !process.TryGetProperty("source_guid", out var actor) || actor.GetString() == Guid.Empty.ToString("D") ||
            (type == "process.start" && !process.TryGetProperty("created_at", out _)) ||
            (process.TryGetProperty("parent_pid", out _) &&
             (!process.TryGetProperty("parent_source_guid", out var parent) || parent.GetString() == actor.GetString() ||
              parent.GetString() == Guid.Empty.ToString("D"))))
            throw new InvalidDataException("Record does not match the enrolled Sysmon source and process identity.");
        return (epoch.GetString(), null);
    }

    private static void ValidateProcess(JsonElement process, string? eventType, DateTimeOffset at)
    {
        if (process.TryGetProperty("created_at", out var created) &&
            (!LabBatch.TryParseTimestamp(created.GetString(), out var start) || start > at ||
             (eventType == "process.start" && start != at)))
            throw new InvalidDataException("Process creation time disagrees with the observation.");
        if (process.TryGetProperty("parent_pid", out var parent) &&
            (eventType != "process.start" || parent.GetUInt32() == process.GetProperty("pid").GetUInt32()))
            throw new InvalidDataException("Parent identity disagrees with the observation.");
        if (process.TryGetProperty("parent_created_at", out var parentCreated) &&
            (!LabBatch.TryParseTimestamp(parentCreated.GetString(), out var parentStart) || parentStart > at))
            throw new InvalidDataException("Parent creation time disagrees with the observation.");
    }
}
