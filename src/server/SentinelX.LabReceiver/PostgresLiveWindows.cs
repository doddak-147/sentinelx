using System.Data;
using System.Globalization;
using System.Text.Json;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record WindowOutput(string Kind, long Sequence, string Identity, string Body);

internal sealed partial class PostgresEventStore
{
    private const int WindowBatchSize = 512;
    private const int WindowRecordLimit = 8192;
    private const long WindowByteLimit = 16 * 1024 * 1024;
    internal static readonly TimeSpan AllowedLateness = TimeSpan.FromSeconds(2);
    private static readonly long AncestorLookback = TimeSpan.FromSeconds(120).Ticks;

    internal async Task InitializeWindows(string pack, CancellationToken token)
    {
        await Initialize(token);
        await using var conn = await database.OpenConnectionAsync(token);
        await using var tx = await conn.BeginTransactionAsync(token);
        await Execute(conn, tx, """
            SET LOCAL synchronous_commit = 'on';
            SELECT pg_advisory_xact_lock(8194703);
            CREATE TABLE IF NOT EXISTS sentinelx_lab.window_state (
                pack text PRIMARY KEY, checkpoint bigint NOT NULL DEFAULT 0,
                high_tick bigint NOT NULL DEFAULT -1, sealed_tick bigint NOT NULL DEFAULT -1,
                dropped_tick bigint NOT NULL DEFAULT -1, last_input timestamptz,
                outcomes jsonb NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.window_context (
                pack text NOT NULL REFERENCES sentinelx_lab.window_state, tick bigint NOT NULL,
                seq bigint NOT NULL REFERENCES sentinelx_lab.events(seq), PRIMARY KEY(pack,tick,seq)
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.window_output (
                cursor bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                pack text NOT NULL REFERENCES sentinelx_lab.window_state,
                kind text NOT NULL CHECK(kind IN ('finding','review')),
                seq bigint NOT NULL REFERENCES sentinelx_lab.events(seq),
                identity text NOT NULL, body jsonb NOT NULL, UNIQUE(pack,kind,identity)
            );
            CREATE INDEX IF NOT EXISTS window_output_feed ON sentinelx_lab.window_output(pack,cursor);
            INSERT INTO sentinelx_lab.window_state(pack) VALUES (@pack) ON CONFLICT DO NOTHING;
            """, token, ("pack", pack));
        await tx.CommitAsync(token);
    }

    internal async Task<LiveProgress> AnalyzeWindows(string agent, RulePack pack, CancellationToken token)
    {
        var sessionStart = LabTiming.WorkerStamp(profileWorker);
        await using var conn = await database.OpenConnectionAsync(token);
        await using var tx = await conn.BeginTransactionAsync(token);
        await Execute(conn, tx, "SET LOCAL synchronous_commit = 'on'", token);
        var stateStart = LabTiming.WorkerStamp(profileWorker);
        long checkpoint, high, sealedThrough, droppedThrough;
        DateTime? lastInput;
        await using (var query = Command(conn, tx, """
            SELECT checkpoint,high_tick,sealed_tick,dropped_tick,last_input
            FROM sentinelx_lab.window_state WHERE pack=@pack FOR UPDATE
            """, ("pack", pack.Hash)))
        await using (var row = await query.ExecuteReaderAsync(token))
        {
            if (!await row.ReadAsync(token))
                throw new InvalidDataException("Live window checkpoint is missing.");
            checkpoint = row.GetInt64(0);
            high = row.GetInt64(1);
            sealedThrough = row.GetInt64(2);
            droppedThrough = row.GetInt64(3);
            lastInput = row.IsDBNull(4) ? null : row.GetDateTime(4);
        }

        var readStart = LabTiming.WorkerStamp(profileWorker);
        var nextSeal = sealedThrough;
        var original = checkpoint;
        var accepted = new List<(long Tick, long Seq)>();
        var outputs = new List<WindowOutput>();
        await using (var query = Command(conn, tx, """
            SELECT seq, (convert_from(body,'UTF8')::jsonb)->>'event_time', registered_at
            FROM sentinelx_lab.events WHERE seq>@seq ORDER BY seq LIMIT @limit
            """, ("seq", checkpoint), ("limit", WindowBatchSize)))
        await using (var rows = await query.ExecuteReaderAsync(token))
        {
            while (await rows.ReadAsync(token))
            {
                if (rows.GetInt64(0) != ++checkpoint)
                    throw new InvalidDataException("Live window checkpoint detected a committed sequence gap.");
                var tick = Ticks(rows.GetString(1));
                var registered = rows.GetDateTime(2);
                lastInput = registered;
                if (tick > registered.AddMinutes(5).Ticks)
                    outputs.Add(Review(checkpoint, "future-event-time"));
                else if (tick <= nextSeal)
                    outputs.Add(Review(checkpoint, "past-watermark"));
                else
                {
                    accepted.Add((tick, checkpoint));
                    high = Math.Max(high, tick);
                    nextSeal = Math.Max(nextSeal, high - AllowedLateness.Ticks);
                }
            }
        }

        if (checkpoint == original)
        {
            if (nextSeal == high || lastInput is null || DateTime.UtcNow - lastInput.Value < AllowedLateness)
                return new LiveProgress(checkpoint, 0, 0, 0);
            // Verify that registrations did not advance while the worker checked for an empty batch.
            var registered = (long)(await Scalar(conn, tx, """
                SELECT last_sequence FROM sentinelx_lab.stream_state WHERE singleton=true FOR SHARE
                """, token))!;
            if (registered != checkpoint)
                return new LiveProgress(checkpoint, 0, 0, 0);
            nextSeal = high;
        }

        var contextStart = LabTiming.WorkerStamp(profileWorker);
        if (accepted.Count > 0)
            await Execute(conn, tx, """
                INSERT INTO sentinelx_lab.window_context(pack,tick,seq)
                SELECT @pack,tick,seq FROM unnest(@ticks::bigint[],@seqs::bigint[]) AS input(tick,seq)
                """, token, ("pack", pack.Hash), ("ticks", accepted.Select(item => item.Tick).ToArray()),
                ("seqs", accepted.Select(item => item.Seq).ToArray()));

        var lookback = Math.Max(pack.Rules.Max(rule => rule.Window), AncestorLookback);
        string? outcomes = null;
        var evaluationTiming = profileWorker ? new WindowEvaluationTiming() : null;
        long windowRead = 0, serialize = 0;
        if (nextSeal > sealedThrough)
        {
            var firstTick = await Scalar(conn, tx, """
                SELECT min(tick) FROM sentinelx_lab.window_context WHERE pack=@pack AND tick>@prior AND tick<=@sealed
                """, token, ("pack", pack.Hash), ("prior", sealedThrough), ("sealed", nextSeal)) as long?;
            if (firstTick.HasValue || droppedThrough > sealedThrough)
            {
                var start = Math.Max(0, (firstTick ?? sealedThrough + 1) - lookback);
                var windowStart = LabTiming.WorkerStamp(profileWorker);
                var input = droppedThrough > sealedThrough || droppedThrough >= start ? null :
                    await ReadWindow(conn, tx, pack.Hash, start, nextSeal, checkpoint, token);
                windowRead = LabTiming.WorkerStamp(profileWorker) - windowStart;
                if (input is not null)
                {
                    var (alerts, status) = DetectionReplay.EvaluateWindow(input, agent, pack, dataClass, sealedThrough,
                        AncestorLookback, evaluationTiming);
                    var serializeStart = LabTiming.WorkerStamp(profileWorker);
                    if (status.All(rule => rule.Status != "budget-exceeded"))
                    {
                        outcomes = JsonSerializer.Serialize(status, AnalysisCommand.Output);
                        foreach (var alert in alerts)
                        {
                            var anchor = alert.Evidence[^1];
                            outputs.Add(new WindowOutput("finding", anchor.Sequence, alert.Id,
                                JsonSerializer.Serialize(alert, AnalysisCommand.Output)));
                        }
                    }
                    serialize = LabTiming.WorkerStamp(profileWorker) - serializeStart;
                }
                if (outcomes is null)
                {
                    // The interval also covers any unsealed references evicted from the bounded context.
                    outcomes = """[{"status":"budget-exceeded"}]""";
                    outputs.Add(new WindowOutput("review", checkpoint, $"window/{nextSeal}",
                        JsonSerializer.Serialize(new { reason = "window-budget-exceeded", after_tick = sealedThrough,
                            through_tick = nextSeal })));
                }
            }
        }

        var persistStart = LabTiming.WorkerStamp(profileWorker);
        // Send ordered statements together. The capacity check sees the preceding
        // time-based trim, and the checkpoint receives the evicted event ticks.
        await using (var batch = new NpgsqlBatch(conn, tx) { Timeout = conn.CommandTimeout })
        {
            if (outputs.Count > 0)
                Queue("""
                    INSERT INTO sentinelx_lab.window_output(pack,kind,seq,identity,body)
                    SELECT @pack,kind,seq,identity,body::jsonb
                    FROM unnest(@kinds::text[],@seqs::bigint[],@ids::text[],@bodies::text[])
                        WITH ORDINALITY AS input(kind,seq,identity,body,position)
                    ORDER BY position
                    """, ("pack", pack.Hash), ("kinds", outputs.Select(item => item.Kind).ToArray()),
                    ("seqs", outputs.Select(item => item.Sequence).ToArray()), ("ids", outputs.Select(item => item.Identity).ToArray()),
                    ("bodies", outputs.Select(item => item.Body).ToArray()));
            if (nextSeal > sealedThrough)
                Queue("DELETE FROM sentinelx_lab.window_context WHERE pack=@pack AND tick<@first",
                    ("pack", pack.Hash), ("first", nextSeal - lookback + 1));

            Queue("""
                WITH overflow AS (
                    SELECT tick,seq FROM sentinelx_lab.window_context WHERE pack=@pack
                    ORDER BY tick DESC,seq DESC OFFSET @limit
                ), removed AS (
                    DELETE FROM sentinelx_lab.window_context AS c USING overflow AS x
                    WHERE c.pack=@pack AND c.tick=x.tick AND c.seq=x.seq RETURNING c.tick
                )
                UPDATE sentinelx_lab.window_state
                SET checkpoint=@seq,high_tick=@high,sealed_tick=@sealed,
                    dropped_tick=greatest(@dropped,coalesce((SELECT max(tick) FROM removed),-1)),
                    last_input=@last,outcomes=coalesce(@outcomes::jsonb,outcomes)
                WHERE pack=@pack
                """, ("pack", pack.Hash), ("seq", checkpoint), ("high", high), ("sealed", nextSeal),
                ("dropped", droppedThrough), ("last", lastInput!.Value), ("outcomes", (object?)outcomes ?? DBNull.Value),
                ("limit", WindowRecordLimit));
            await batch.ExecuteNonQueryAsync(token);

            void Queue(string sql, params (string, object)[] parameters)
            {
                var command = new NpgsqlBatchCommand(sql);
                BindParameters(command.Parameters, parameters);
                batch.BatchCommands.Add(command);
            }
        }
        var retained = LabTiming.RangesEnabled
            ? (long?)await Scalar(conn, tx, "SELECT count(*) FROM sentinelx_lab.window_context WHERE pack=@pack",
                token, ("pack", pack.Hash)) : null;
        var commitStart = LabTiming.WorkerStamp(profileWorker);
        await tx.CommitAsync(token);
        var commitReturnedUs = LabTiming.CaptureCommitReturn();
        var commitEnded = LabTiming.WorkerStamp(profileWorker);
        var findings = outputs.Count(item => item.Kind == "finding");
        var processed = checked((int)(checkpoint - original));
        if (evaluationTiming is not null)
        {
            var context = persistStart - contextStart - windowRead - evaluationTiming.Graph - evaluationTiming.Prepare
                - evaluationTiming.Rules - serialize;
            LabTiming.RecordWorker(streamId, "window", processed, null, ("db_session", stateStart - sessionStart),
                ("db_state_lock", readStart - stateStart), ("load_new", contextStart - readStart), ("prepare_context", context),
                ("window_read", windowRead), ("graph", evaluationTiming.Graph), ("prepare_events", evaluationTiming.Prepare),
                ("rules", evaluationTiming.Rules), ("serialize", serialize),
                ("persist_output_and_state", commitStart - persistStart), ("commit", commitEnded - commitStart));
        }
        return new LiveProgress(checkpoint, processed, findings, outputs.Count - findings)
        {
            CommitReturnedUs = commitReturnedUs,
            FindingAnchors = retained.HasValue ? outputs.Where(item => item.Kind == "finding").Select(item => item.Sequence).ToArray() : null,
            RetainedWindowRows = retained
        };
    }

    private static WindowOutput Review(long sequence, string reason) =>
        new("review", sequence, sequence.ToString(CultureInfo.InvariantCulture), JsonSerializer.Serialize(new { reason }));

    private static async Task<RegisteredSnapshot?> ReadWindow(NpgsqlConnection conn, NpgsqlTransaction tx, string pack,
        long first, long last, long checkpoint, CancellationToken token)
    {
        var observations = new List<GraphObservation>();
        var bodies = new List<byte[]>();
        long size = 0;
        await using var query = Command(conn, tx, $$"""
            WITH registered AS (
                SELECT e.seq,e.event_id,e.body,convert_from(e.body,'UTF8')::jsonb AS record
                FROM sentinelx_lab.window_context AS c JOIN sentinelx_lab.events AS e USING(seq)
                WHERE c.pack=@pack AND c.tick BETWEEN @first AND @last
                ORDER BY c.tick,c.seq LIMIT @limit
            ) {{ObservationProjection}}
            """, ("pack", pack), ("first", first), ("last", last), ("raw", true), ("limit", WindowRecordLimit + 1));
        await using var rows = await query.ExecuteReaderAsync(token);
        while (await rows.ReadAsync(token))
        {
            var body = rows.GetFieldValue<byte[]>(14);
            size += body.Length;
            if (size > WindowByteLimit || observations.Count == WindowRecordLimit)
                return null;
            bodies.Add(body);
            observations.Add(ReadObservation(rows));
        }
        return new RegisteredSnapshot(checkpoint, observations, bodies);
    }

    internal async Task<object> ReadWindowResults(string pack, long after, CancellationToken token)
    {
        await using var conn = await database.OpenConnectionAsync(token);
        await using var tx = await conn.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(conn, tx, "SET TRANSACTION READ ONLY", token);
        long checkpoint, watermark;
        JsonElement status;
        await using (var query = Command(conn, tx, """
            SELECT checkpoint,sealed_tick,outcomes::text FROM sentinelx_lab.window_state WHERE pack=@pack
            """, ("pack", pack)))
        await using (var rows = await query.ExecuteReaderAsync(token))
        {
            if (!await rows.ReadAsync(token))
                throw new InvalidDataException("Rule pack has no live window checkpoint.");
            checkpoint = rows.GetInt64(0);
            watermark = rows.GetInt64(1);
            using var parsed = JsonDocument.Parse(rows.GetString(2));
            status = parsed.RootElement.Clone();
        }
        long cursor = after;
        var results = new List<object>();
        await using (var query = Command(conn, tx, """
            SELECT cursor,kind,seq,body::text FROM sentinelx_lab.window_output
            WHERE pack=@pack AND cursor>@after ORDER BY cursor LIMIT 50
            """, ("pack", pack), ("after", after)))
        await using (var rows = await query.ExecuteReaderAsync(token))
        {
            while (await rows.ReadAsync(token))
            {
                cursor = rows.GetInt64(0);
                using var parsed = JsonDocument.Parse(rows.GetString(3));
                results.Add(new { cursor, kind = rows.GetString(1), sequence = rows.GetInt64(2), result = parsed.RootElement.Clone() });
            }
        }
        return new { pack, checkpoint, sealed_through = watermark >= 0 ? ReplayTime(watermark) : null, outcomes = status,
            next_cursor = cursor, results };
    }
}
