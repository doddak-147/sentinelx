using System.Text.Json;
using Npgsql;

namespace SentinelX.LabReceiver;

internal sealed record LiveProgress(long Checkpoint, int Processed, int Findings, int ReviewItems)
{
    [System.Text.Json.Serialization.JsonIgnore]
    internal long CommitReturnedUs { get; init; }
    [System.Text.Json.Serialization.JsonIgnore]
    internal IReadOnlyList<long>? FindingAnchors { get; init; }
    [System.Text.Json.Serialization.JsonIgnore]
    internal long? RetainedWindowRows { get; init; }
}

internal sealed partial class PostgresEventStore
{
    internal async Task<NpgsqlConnection> OpenLiveListener(CancellationToken token)
    {
        var connection = await database.OpenConnectionAsync(token);
        try
        {
            await using var listen = Command(connection, null,
                $"SET application_name='sentinelx_live_listener'; LISTEN {RegistrationChannel}");
            await listen.ExecuteNonQueryAsync(token);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync();
            throw;
        }
    }

    internal async Task InitializeLive(string pack, CancellationToken token)
    {
        await Initialize(token);
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(token);
        await Execute(connection, tx, "SET LOCAL synchronous_commit = 'on'", token);
        await Execute(connection, tx, "SELECT pg_advisory_xact_lock(8194702)", token);
        await Execute(connection, tx, """
            CREATE TABLE IF NOT EXISTS sentinelx_lab.live_state (
                pack text PRIMARY KEY, checkpoint bigint NOT NULL CHECK(checkpoint >= 0), state jsonb NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.live_findings (
                pack text NOT NULL REFERENCES sentinelx_lab.live_state, id text NOT NULL,
                triggering_seq bigint NOT NULL REFERENCES sentinelx_lab.events(seq),
                finding jsonb NOT NULL, detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                status text NOT NULL DEFAULT 'detected', review_reason text, PRIMARY KEY(pack,id)
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.live_review (
                pack text NOT NULL REFERENCES sentinelx_lab.live_state,
                seq bigint NOT NULL REFERENCES sentinelx_lab.events(seq), reason text NOT NULL,
                PRIMARY KEY(pack,seq)
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.live_retired_boots (
                pack text NOT NULL REFERENCES sentinelx_lab.live_state, boot text NOT NULL,
                PRIMARY KEY(pack,boot)
            );
            DO $migration$
            BEGIN
                IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='sentinelx_lab.live_findings'::regclass
                    AND attname='review_reason' AND NOT attisdropped) THEN
                    ALTER TABLE sentinelx_lab.live_findings ADD COLUMN review_reason text;
                END IF;
            END $migration$;
            CREATE TABLE IF NOT EXISTS sentinelx_lab.live_finding_history (
                pack text NOT NULL, id text NOT NULL, revised_by_seq bigint NOT NULL REFERENCES sentinelx_lab.events(seq),
                previous_finding jsonb NOT NULL, previous_status text NOT NULL, previous_review_reason text,
                current_finding jsonb NOT NULL, current_status text NOT NULL, reason text NOT NULL,
                recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                PRIMARY KEY(pack,id,revised_by_seq),
                FOREIGN KEY(pack,id) REFERENCES sentinelx_lab.live_findings(pack,id)
            );
            CREATE INDEX IF NOT EXISTS live_findings_triggering ON sentinelx_lab.live_findings(pack,triggering_seq,id);
            CREATE INDEX IF NOT EXISTS live_history_revised ON sentinelx_lab.live_finding_history(pack,revised_by_seq,id);
            INSERT INTO sentinelx_lab.live_state VALUES (@pack, 0, '{}'::jsonb) ON CONFLICT DO NOTHING;
            """, token, ("pack", pack));
        await tx.CommitAsync(token);
    }

    internal async Task<LiveProgress> AnalyzeLive(DetectionRule rule, string pack, CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(token);
        await Execute(connection, tx, "SET LOCAL synchronous_commit = 'on'", token);
        long checkpoint;
        Dictionary<string, LiveBoot> state;
        await using (var query = Command(connection, tx,
            "SELECT checkpoint,state::text FROM sentinelx_lab.live_state WHERE pack=@pack FOR UPDATE", ("pack", pack)))
        await using (var row = await query.ExecuteReaderAsync(token))
        {
            if (!await row.ReadAsync(token))
                throw new InvalidDataException("Live checkpoint is missing.");
            checkpoint = row.GetInt64(0);
            state = JsonSerializer.Deserialize<Dictionary<string, LiveBoot>>(row.GetString(1), AnalysisCommand.Output)
                ?? throw new InvalidDataException("Live checkpoint is invalid.");
        }

        var batch = new List<(long Seq, byte[] Bytes, DateTime Registered)>(LiveCorrelation.BatchSize);
        await using (var query = Command(connection, tx, """
            SELECT seq,body,registered_at FROM sentinelx_lab.events WHERE seq > @checkpoint ORDER BY seq LIMIT @limit
            """, ("checkpoint", checkpoint), ("limit", LiveCorrelation.BatchSize)))
        await using (var row = await query.ExecuteReaderAsync(token))
            while (await row.ReadAsync(token))
            {
                var seq = row.GetInt64(0);
                if (seq != checkpoint + batch.Count + 1)
                    throw new InvalidDataException("Live checkpoint detected a committed sequence gap.");
                batch.Add((seq, row.GetFieldValue<byte[]>(1), row.GetDateTime(2)));
            }
        if (batch.Count == 0)
            return new LiveProgress(checkpoint, 0, 0, 0);

        var bootIds = batch.Select(item =>
        {
            using var parsed = JsonDocument.Parse(item.Bytes);
            return parsed.RootElement.GetProperty("boot_id").GetString()!;
        }).Distinct(StringComparer.Ordinal).ToArray();
        var retired = new HashSet<string>(StringComparer.Ordinal);
        await using (var query = Command(connection, tx,
            "SELECT boot FROM sentinelx_lab.live_retired_boots WHERE pack=@pack AND boot=ANY(@boots)",
            ("pack", pack), ("boots", bootIds)))
        await using (var row = await query.ExecuteReaderAsync(token))
            while (await row.ReadAsync(token))
                retired.Add(row.GetString(0));
        var correlation = new LiveCorrelation(rule, state, retired);
        var findings = 0;
        var reviews = 0;
        var pending = new List<(string Id, long Sequence, string Body, LiveChange Change)>();
        var pendingIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (seq, bytes, registered) in batch)
        {
            var change = correlation.Add(seq, bytes, registered);
            var replacement = change.Finding is { } current ? JsonSerializer.Serialize(current, AnalysisCommand.Output) : null;
            var reason = change.ReviewReason;
            var findingId = change.RecheckId ?? change.Finding?.Id;
            if (change.Finding is { } finding && change.RecheckId is null && change.ClosingHit is null && reason is null)
            {
                if (pendingIds.Contains(finding.Id))
                    await FlushFindings();
                pending.Add((finding.Id, seq, replacement!, change));
                pendingIds.Add(finding.Id);
                continue;
            }
            if (findingId is not null)
            {
                await FlushFindings();
                var inserted = change.Finding is null ? 0 :
                    await Execute(connection, tx, """
                        INSERT INTO sentinelx_lab.live_findings(pack,id,triggering_seq,finding)
                        VALUES (@pack,@id,@seq,@body::jsonb) ON CONFLICT DO NOTHING
                        """, token, ("pack", pack), ("id", change.Finding.Id), ("seq", seq), ("body", replacement!));
                findings += inserted;
                if (inserted == 0 && await ReviseLiveFinding(connection, tx, token, pack, findingId, seq, change, replacement) &&
                    change.ClosingHit is not null)
                    reason ??= "conflicting-process-exit";
            }
            if (reason is not null)
            {
                reviews += await Execute(connection, tx, """
                    INSERT INTO sentinelx_lab.live_review VALUES (@pack,@seq,@reason)
                    """, token, ("pack", pack), ("seq", seq), ("reason", reason));
            }
        }
        await FlushFindings();
        checkpoint = batch[^1].Seq;
        if (correlation.NewlyRetired.Count > 0)
            await Execute(connection, tx, """
                INSERT INTO sentinelx_lab.live_retired_boots(pack,boot)
                SELECT @pack, unnest(@boots::text[]) ON CONFLICT DO NOTHING
                """, token, ("pack", pack), ("boots", correlation.NewlyRetired.ToArray()));
        await Execute(connection, tx, """
            UPDATE sentinelx_lab.live_state SET checkpoint=@seq,state=@state::jsonb WHERE pack=@pack
            """, token, ("seq", checkpoint), ("pack", pack), ("state", JsonSerializer.Serialize(state, AnalysisCommand.Output)));
        await tx.CommitAsync(token);
        var commitReturnedUs = LabTiming.CaptureCommitReturn();
        return new LiveProgress(checkpoint, batch.Count, findings, reviews) { CommitReturnedUs = commitReturnedUs };

        async Task FlushFindings()
        {
            if (pending.Count == 0)
                return;
            await using (var insert = Command(connection, tx, """
                INSERT INTO sentinelx_lab.live_findings(pack,id,triggering_seq,finding)
                SELECT @pack,id,seq,body::jsonb FROM unnest(@ids::text[],@seqs::bigint[],@bodies::text[]) AS input(id,seq,body)
                ON CONFLICT DO NOTHING RETURNING id
                """, ("pack", pack), ("ids", pending.Select(item => item.Id).ToArray()),
                ("seqs", pending.Select(item => item.Sequence).ToArray()), ("bodies", pending.Select(item => item.Body).ToArray())))
            await using (var rows = await insert.ExecuteReaderAsync(token))
                while (await rows.ReadAsync(token))
                {
                    pendingIds.Remove(rows.GetString(0));
                    findings++;
                }
            foreach (var item in pending)
                if (pendingIds.Contains(item.Id))
                    await ReviseLiveFinding(connection, tx, token, pack, item.Id, item.Sequence, item.Change, item.Body);
            pending.Clear();
            pendingIds.Clear();
        }
    }

    private static async Task<bool> ReviseLiveFinding(NpgsqlConnection connection, NpgsqlTransaction tx,
        CancellationToken token, string pack, string id, long sequence, LiveChange change, string? replacement)
    {
        // An alternative match leaves valid evidence untouched. Check a termination against the stored
        // connection, even if the in-memory evaluator already found another valid connection.
        var changed = await Execute(connection, tx, """
            WITH previous AS (
                SELECT f.finding, f.status, f.review_reason, @replacement::jsonb AS replacement,
                    CASE WHEN @identity_conflict THEN 'conflicting-process-guid'
                         WHEN f.status = 'detected' THEN 'conflicting-process-exit'
                         ELSE 'replacement-evidence' END AS revision_reason
                FROM sentinelx_lab.live_findings AS f
                WHERE f.pack=@pack AND f.id=@id AND (
                    (@identity_conflict AND f.review_reason IS DISTINCT FROM 'conflicting-process-guid')
                    OR (@exit_seq > 0 AND f.status='detected' AND
                        ((f.finding#>>'{evidence,2,at}')::bigint, (f.finding#>>'{evidence,2,sequence}')::bigint)
                            > (@exit_at, @exit_seq))
                    OR (@replacement::jsonb IS NOT NULL AND f.status='needs-review'
                        AND f.review_reason='conflicting-process-exit')
                )
                FOR UPDATE OF f
            ), revised AS (
                UPDATE sentinelx_lab.live_findings AS f
                SET finding=coalesce(previous.replacement, previous.finding),
                    status=CASE WHEN previous.replacement IS NULL THEN 'needs-review' ELSE 'detected' END,
                    review_reason=CASE WHEN previous.replacement IS NULL THEN previous.revision_reason END
                FROM previous WHERE f.pack=@pack AND f.id=@id
                RETURNING previous.finding AS prior_finding, previous.status AS prior_status,
                    previous.review_reason AS prior_reason, f.finding AS new_finding, f.status AS new_status, previous.revision_reason
            )
            INSERT INTO sentinelx_lab.live_finding_history
                (pack,id,revised_by_seq,previous_finding,previous_status,previous_review_reason,current_finding,current_status,reason)
            SELECT @pack,@id,@seq,prior_finding,prior_status,prior_reason,new_finding,new_status,revision_reason FROM revised
            """, token, ("pack", pack), ("id", id), ("seq", sequence), ("replacement", (object?)replacement ?? DBNull.Value),
            ("identity_conflict", change.ReviewReason == "conflicting-process-guid"),
            ("exit_at", change.ClosingHit?.At ?? 0), ("exit_seq", change.ClosingHit?.Sequence ?? 0));
        return changed == 1;
    }
}
