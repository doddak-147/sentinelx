using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelX.Agent;
using SentinelX.LabTransport;

try
{
    switch (args)
    {
        case ["init", var path]:
            using (var spool = new Spool(path, Spool.DefaultBudget))
                PrintState(spool);
            break;
        case ["init", var path, var capacity] when long.TryParse(capacity, NumberStyles.None, CultureInfo.InvariantCulture, out var budget)
                                                  && budget is >= 1 and <= Spool.MaximumBudget:
            using (var spool = new Spool(path, budget))
                PrintState(spool);
            break;
        case ["replay", var path, var fixture, "--rate", var speed, "--until", var boundary]
            when int.TryParse(speed, out var rate) && rate is >= 1 and <= 5000 &&
                 int.TryParse(boundary, out var until) && until is >= 1 and <= FixtureReplay.MaxEvents:
            using (var spool = new Spool(path))
                Console.WriteLine(JsonSerializer.Serialize(new { imported = spool.Import(FixtureReplay.Read(fixture), rate, until),
                    bookmark = spool.ReadState().Position }));
            break;
        case ["replay", var path, var fixture]:
            var replay = FixtureReplay.Read(fixture);
            using (var spool = new Spool(path))
                Console.WriteLine(JsonSerializer.Serialize(new { imported = spool.Import(replay), bookmark = spool.ReadState().Position }));
            break;
        case ["storage", var path]:
            using (var spool = new Spool(path))
                Console.WriteLine(JsonSerializer.Serialize(spool.Storage()));
            break;
        case ["status", var path]:
            using (var spool = new Spool(path))
                PrintState(spool);
            break;
        case ["prove-recovery", var path, var sequence, var head] when long.TryParse(sequence, NumberStyles.None,
            CultureInfo.InvariantCulture, out var checkpoint):
            using (var spool = new Spool(path))
                Console.WriteLine(JsonSerializer.Serialize(spool.ProveRecovery(checkpoint, head),
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            break;
        case ["sysmon-recover", var path, var sequence] when long.TryParse(sequence, NumberStyles.None,
            CultureInfo.InvariantCulture, out var gap) && gap > 0:
            using (var spool = new Spool(path))
                Console.WriteLine(JsonSerializer.Serialize(spool.RecoverSysmon(gap),
                    new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower }));
            break;
        case ["sysmon-channel" or "sysmon-evtx" or "sysmon-xml-fixture", ..]:
            var isChannel = args[0] == "sysmon-channel";
            var required = isChannel ? 3 : 4;
            var limit = 10_000;
            if (args.Length < required || args.Length > required + 1 ||
                (args.Length == required + 1 &&
                 (!int.TryParse(args[^1], NumberStyles.None, CultureInfo.InvariantCulture, out limit) ||
                  limit is < 1 or > 10_000)))
                throw new ArgumentException("Use sysmon-channel DB POLICY [MAX] or sysmon-evtx/sysmon-xml-fixture DB POLICY FILE [MAX].");
            using (var spool = new Spool(args[1]))
                Console.WriteLine(JsonSerializer.Serialize(SysmonCapture.Run(spool, args[0], args[2], isChannel ? null : args[3], limit),
                    new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower }));
            break;
        case ["peek", var path]:
            Console.OutputEncoding = new UTF8Encoding(false);
            using (var spool = new Spool(path))
                foreach (var record in spool.Peek())
                    Console.WriteLine(Encoding.UTF8.GetString(record.Bytes));
            break;
        case ["heartbeat-lab", _, _, _, _, _] or ["heartbeat-lab", _, _, _, _, _, "--watch"]:
            using (var spool = new Spool(args[1]))
                await LabSender.Send(spool, args[2], args[3], args[4], args[5], false, heartbeat: true, watch: args.Length == 7);
            break;
        case ["drain-lab", _, _, _, _, _, var duration] when int.TryParse(duration, out var seconds) && seconds is >= 1 and <= 3600:
            using (var spool = new Spool(args[1]))
                await LabSender.Send(spool, args[2], args[3], args[4], args[5], false, seconds);
            break;
        case ["send-lab", _, _, _, _, _] or ["send-lab", _, _, _, _, _, "--commits-only"]:
            using (var spool = new Spool(args[1]))
                await LabSender.Send(spool, args[2], args[3], args[4], args[5], args.Length == 7);
            break;
        case ["integrity-baseline", var root, var allowlist, var signer, var output]:
            await FileIntegrity.Create(root, allowlist, signer, output);
            break;
        case ["integrity-check", var root, var baseline, var trustedKey]:
            await FileIntegrity.Compare(root, baseline, trustedKey);
            break;
        case ["ack-fixture", var path, var eventId, var digest] when eventId.Length is >= 75 and <= 94 &&
                LabBatch.IsDigest(digest):
            using (var spool = new Spool(path))
                Console.WriteLine(JsonSerializer.Serialize(new { acknowledged = spool.Acknowledge(eventId, digest) }));
            break;
        default:
            Console.Error.WriteLine("Health: heartbeat-lab DB URL ROOT CERT KEY [--watch]");
            Console.Error.WriteLine("Recovery: storage DB | prove-recovery DB SEQUENCE HEAD | replay DB FIXTURE --rate EPS --until SEQUENCE | drain-lab DB URL ROOT CERT KEY DEADLINE_SECONDS");
            Console.Error.WriteLine("Commands: init DB [PENDING_BYTES] | replay DB FIXTURE.jsonl | status DB | peek DB | send-lab DB URL ROOT CERT KEY [--commits-only] | ack-fixture DB EVENT_ID SHA256");
            Console.Error.WriteLine("Integrity: integrity-baseline ROOT ALLOWLIST SIGNER_PEM OUTPUT | integrity-check ROOT BASELINE TRUSTED_PUBLIC_SEC1");
            Console.Error.WriteLine("Sysmon: sysmon-channel DB POLICY [MAX] | sysmon-evtx DB POLICY EVTX [MAX] | sysmon-xml-fixture DB POLICY XML_LINES [MAX]");
            Console.Error.WriteLine("Sysmon recovery: sysmon-recover DB CONFIRMED_GAP_SEQUENCE");
            return 2;
    }
    return 0;
}
catch (Exception error) when (error is IOException or InvalidDataException or SqliteException or InvalidOperationException or
                              CryptographicException or ArgumentException or JsonException or FormatException or
                              HttpRequestException or OperationCanceledException or UnauthorizedAccessException or NotSupportedException)
{
    Console.Error.WriteLine(error.Message);
    if (error is SqliteException && Environment.GetEnvironmentVariable("SENTINELX_LAB_TIMINGS") == "1")
        Console.Error.WriteLine(error.StackTrace);
    return 1;
}

static void PrintState(Spool spool)
{
    var state = spool.ReadState();
    var genesis = spool.ReadGenesis();
    var (mode, boot) = state.CorpusHash?.Split(':') is ["sysmon", var source, _, _]
        ? (source, spool.ReadSysmonBoot()) : ("fixture-replay", state.Boot);
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        mode, workspace_id = state.Workspace, agent_id = state.Agent,
        stream_id = state.Stream, boot_id = boot, bookmark = state.Position, chain_head = state.Head,
        pending_bytes = state.PendingBytes, max_pending_bytes = state.MaxPendingBytes,
        genesis_head = EventRecord.GenesisHead(genesis),
        genesis = JsonSerializer.Deserialize<JsonElement>(genesis)
    }));
}
