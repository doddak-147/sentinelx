using System.Globalization;
using System.Security.Cryptography;
using SentinelX.LabTransport;

namespace SentinelX.Agent;

internal sealed record EventRecord(string Id, byte[] Bytes, string Head)
{
    internal static EventRecord Create(SpoolState state, FixtureEvent item, long sequence)
    {
        var seq = sequence.ToString(CultureInfo.InvariantCulture);
        var id = $"{state.Agent}/{state.Stream}/{seq}";
        var fields = new Dictionary<string, object?>
        {
            ["schema_version"] = 1,
            ["event_id"] = id,
            ["workspace_id"] = state.Workspace,
            ["agent_id"] = state.Agent,
            ["stream_id"] = state.Stream,
            ["agent_seq"] = seq,
            ["boot_id"] = item.Boot ?? state.Boot,
            ["event_time"] = item.Time,
            ["observed_at"] = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture),
            ["source"] = new { kind = "fixture", provider = "SentinelX.Replay", event_code = Code(item.Type), event_version = 1, record_id = seq },
            ["type"] = item.Type,
            ["process"] = ProcessMetadata(item),
            ["quality"] = new { identity = "unknown", loss = "unknown", clock = "estimated" },
            ["data_class"] = "synthetic",
            ["collection_policy_version"] = "fixture-v1",
            ["payload"] = Payload(item, seq)
        };

        return Seal(state, id, fields);
    }

    internal static EventRecord CreateSysmon(SpoolState state, SysmonObservation item, string boot, string mode, string epoch)
    {
        var seq = (state.Position + 1).ToString(CultureInfo.InvariantCulture);
        var id = $"{state.Agent}/{state.Stream}/{seq}";
        var fields = new Dictionary<string, object?>
        {
            ["schema_version"] = 1,
            ["event_id"] = id,
            ["workspace_id"] = state.Workspace,
            ["agent_id"] = state.Agent,
            ["stream_id"] = state.Stream,
            ["agent_seq"] = seq,
            ["boot_id"] = boot,
            ["event_time"] = item.Time,
            ["observed_at"] = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["source"] = new
            {
                kind = "sysmon", provider = SysmonProjection.Provider, event_code = item.Code, event_version = item.Version,
                record_id = item.RecordId.ToString(CultureInfo.InvariantCulture), channel = SysmonProjection.Channel,
                channel_epoch = epoch, capture_mode = mode
            },
            ["type"] = item.Type,
            ["process"] = item.Process,
            ["quality"] = new { identity = boot == BootTimeline.Unknown ? "unknown" : "source-confirmed", loss = "unknown", clock = "uncertain" },
            ["data_class"] = LabBatch.CaptureDataClass(mode),
            ["collection_policy_version"] = "sysmon-lab-v1",
            ["payload"] = item.Payload
        };
        return Seal(state, id, fields);
    }

    internal static EventRecord CreateSysmonHealth(SpoolState state, string mode, string epoch, string status, string reason,
        SysmonRecovery? recovery = null)
    {
        var seq = (state.Position + 1).ToString(CultureInfo.InvariantCulture);
        var id = $"{state.Agent}/{state.Stream}/{seq}";
        var now = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        var fields = new Dictionary<string, object?>
        {
            ["schema_version"] = 1,
            ["event_id"] = id,
            ["workspace_id"] = state.Workspace,
            ["agent_id"] = state.Agent,
            ["stream_id"] = state.Stream,
            ["agent_seq"] = seq,
            ["boot_id"] = BootTimeline.Unknown,
            ["event_time"] = now,
            ["observed_at"] = now,
            ["source"] = new
            {
                kind = "agent-health", provider = "SentinelX.Sysmon", event_code = 0, event_version = 1,
                channel = SysmonProjection.Channel, channel_epoch = epoch, capture_mode = mode
            },
            ["type"] = "source.health",
            ["quality"] = new { identity = "unknown", loss = status == "source-gap" ? "observed" : "unknown", clock = "uncertain" },
            ["data_class"] = LabBatch.CaptureDataClass(mode),
            ["collection_policy_version"] = "sysmon-lab-v1",
            ["payload"] = recovery is null ? new { status, reason } : new
            {
                status, reason, previous_epoch = recovery.PreviousEpoch,
                previous_record_id = recovery.PreviousRecordId.ToString(CultureInfo.InvariantCulture),
                gap_sequence = recovery.GapSequence.ToString(CultureInfo.InvariantCulture)
            }
        };
        return Seal(state, id, fields);
    }

    private static EventRecord Seal(SpoolState state, string id, Dictionary<string, object?> fields)
    {
        var head = LabBatch.RecordHead(state.Head, LabBatch.Canonical(fields));
        fields["previous_hash"] = state.Head;
        fields["record_hash"] = head;
        return new EventRecord(id, LabBatch.Canonical(fields), head);
    }

    internal static byte[] NewGenesis(string agent, string stream) => LabBatch.Canonical(new
    {
        agent_id = agent,
        stream_id = stream,
        nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32))
    });

    internal static string GenesisHead(byte[] genesis) => LabBatch.Digest([.. "SX/GENESIS/v1\0"u8, .. genesis]);

    private static Dictionary<string, object> ProcessMetadata(FixtureEvent item)
    {
        var process = new Dictionary<string, object> { ["pid"] = item.Pid, ["image_basename"] = "SentinelX.Fixture.exe" };
        if (item.CreatedAt is not null)
            process["created_at"] = item.CreatedAt;
        if (item.ParentPid is { } parentPid)
            process["parent_pid"] = parentPid;
        if (item.ParentCreatedAt is not null)
            process["parent_created_at"] = item.ParentCreatedAt;
        return process;
    }

    private static int Code(string type) => type switch
    {
        "process.start" => 1,
        "process.exit" => 2,
        "file.create" => 3,
        "network.connect" => 4,
        _ => throw new ArgumentOutOfRangeException(nameof(type))
    };

    private static object Payload(FixtureEvent item, string seq) => item.Type switch
    {
        "process.start" or "process.exit" => new { image_origin = item.ImageOrigin ?? "approved-lab" },
        "file.create" => new { scope = "approved-lab", file_id = $"fixture-{seq}" },
        "network.connect" => new { scope = "lab-sink", transport = "tcp", port = 8080 },
        _ => throw new ArgumentOutOfRangeException(nameof(item))
    };
}
