using System.Data;
using System.Globalization;
using System.Text.Json;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record LiveWindowRevision(long TriggerSequence, string Reason);
internal sealed record LiveFindingView(LiveFinding Finding, long TriggeringSequence, string Status, string? ReviewReason,
    LiveWindowRevision? LatestRevisionInRange = null);
internal sealed record LiveRevision(long TriggerSequence, string Reason, string PreviousStatus, LiveFinding Previous,
    string CurrentStatus, LiveFinding Current, DateTime RecordedAt);
internal sealed record LiveHistory(LiveFindingView Current, IReadOnlyList<LiveRevision> Revisions, long? NextAfterSequence);
internal sealed record LiveComparison(long StartSequence, string Status, LiveFindingView? Live,
    IReadOnlyList<string> ReplayAlertIds);

internal static class LiveReadCommand
{
    internal static async Task<int> Run(string settingsPath, string dsn, string rulePath, string selector, string? cursor, bool replay)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var token = timeout.Token;
            var settings = await LabSettings.Load(settingsPath);
            var pack = await RulePack.Read(rulePath, token, settings.TrustedRuleKey);
            var rule = LiveCorrelation.RequireRule(pack);
            await using var store = new PostgresEventStore(dsn, settings);
            if (!replay)
            {
                if (!LabBatch.IsDigest(selector))
                    throw new ArgumentException("Expected a live finding SHA-256 identity.");
                var after = cursor is null ? 0 : long.Parse(cursor, NumberStyles.None, CultureInfo.InvariantCulture);
                var history = await store.ReadLiveHistory(pack.Hash, selector, after, token);
                Console.WriteLine(JsonSerializer.Serialize(history, AnalysisCommand.Output));
                return 0;
            }
            var first = long.Parse(selector, NumberStyles.None, CultureInfo.InvariantCulture);
            var last = long.Parse(cursor!, NumberStyles.None, CultureInfo.InvariantCulture);
            if (first < 1 || last < first || last > LabBatch.MaxStreamSequence || last - first >= 10_000)
                throw new ArgumentException("Replay requires an inclusive range of one to 10,000 registered sequences.");
            // The chosen registered prefix and the as-of live view are immutable once the checkpoint covers the range.
            var (checkpoint, existing) = await store.ReadLiveWindow(pack.Hash, first, last, token);
            var snapshot = await store.ReadSnapshot(last, includeRecords: true, token, first, rule.Window);
            var coverage = await store.ReadReplayCoverage(snapshot.Observations[0].Sequence, last, token);
            var report = DetectionReplay.Analyze(snapshot, settings.AgentId, pack, settings.DataClass, first, coverage);
            var byStart = report.Alerts.ToLookup(alert => alert.Evidence[0].Sequence);
            var liveByStart = existing.ToDictionary(item => item.Finding.Evidence[0].Sequence);
            var comparison = new List<LiveComparison>();
            foreach (var sequence in liveByStart.Keys.Concat(byStart.Select(group => group.Key)).Distinct().Order())
            {
                var live = liveByStart.GetValueOrDefault(sequence);
                var matches = byStart[sequence].ToArray();
                var status = live is null ? "replay-only" : matches.Length == 0 ? "live-only" :
                    live.Status == "detected" && matches.Any(alert => alert.Evidence.Select(item => item.EventId)
                        .SequenceEqual(live.Finding.Evidence.Select(item => item.Id))) ? "same-evidence" : "different-evidence";
                comparison.Add(new LiveComparison(sequence, status, live, matches.Select(alert => alert.Id).ToArray()));
            }
            var reportId = LabBatch.Digest(LabBatch.Canonical(new
            {
                settings.StreamId, pack.Hash, first, last, mode = "event-time-replay", contextVersion = 2, comparisonVersion = 2
            }));
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                report_id = reportId, first_sequence = first, last_sequence = last, live_checkpoint = checkpoint,
                context_event_count = snapshot.Observations.Count - (last - first + 1), comparison, report
            }, AnalysisCommand.Output));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or NpgsqlException or
            InvalidOperationException or ArgumentException or JsonException or FormatException or OverflowException or OperationCanceledException)
        {
            Console.Error.WriteLine(error is NpgsqlException ? "Live report database read failed." : error.Message);
            return 1;
        }
    }
}

internal sealed partial class PostgresEventStore
{
    internal async Task<ReplayCoverage> ReadReplayCoverage(long first, long last, CancellationToken token)
    {
        const int limit = 100;
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        await using var query = Command(connection, tx, """
            (SELECT seq,event_id,body FROM sentinelx_lab.events
                WHERE is_source_health AND seq<@first ORDER BY seq DESC LIMIT 1)
            UNION ALL
            (SELECT seq,event_id,body FROM sentinelx_lab.events
                WHERE is_source_health AND seq BETWEEN @first AND @last ORDER BY seq DESC LIMIT @limit)
            ORDER BY seq
            """, ("first", first), ("last", last), ("limit", limit + 1));
        var history = new List<SourceHealth>();
        await using (var rows = await query.ExecuteReaderAsync(token))
            while (await rows.ReadAsync(token))
            {
                using var record = JsonDocument.Parse(rows.GetFieldValue<byte[]>(2));
                history.Add(DetectionReplay.ReadHealth(rows.GetInt64(0), rows.GetString(1), record.RootElement));
            }
        var truncated = history.Count > limit;
        var status = history.Any(item => item.Status != "available") ? "partial" :
            truncated ? "history-truncated" : history.Count == 0 ? "unknown" : "available";
        var prior = history.Count > 0 && history[0].Sequence < first ? history[0] : null;
        var visible = prior is null ? history.TakeLast(limit).ToArray() : [prior, .. history.Skip(1).TakeLast(limit - 1)];
        return new ReplayCoverage(first, last, status, visible, truncated);
    }

    internal async Task<LiveHistory> ReadLiveHistory(string pack, string id, long after, CancellationToken token)
    {
        if (after < 0 || after > LabBatch.MaxStreamSequence)
            throw new ArgumentOutOfRangeException(nameof(after));
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        _ = await ReadLiveCheckpoint(connection, tx, pack, token);
        LiveFindingView current;
        await using (var query = Command(connection, tx, """
            SELECT finding::text,triggering_seq,status,review_reason FROM sentinelx_lab.live_findings
            WHERE pack=@pack AND id=@id
            """, ("pack", pack), ("id", id)))
        await using (var row = await query.ExecuteReaderAsync(token))
        {
            if (!await row.ReadAsync(token))
                throw new InvalidDataException("Finding is absent from this enrollment and rule pack.");
            current = FindingView(row);
        }
        const int limit = 200;
        var entries = new List<LiveRevision>();
        await using (var query = Command(connection, tx, """
            SELECT revised_by_seq,reason,previous_status,previous_finding::text,current_status,current_finding::text,recorded_at
            FROM sentinelx_lab.live_finding_history WHERE pack=@pack AND id=@id AND revised_by_seq>@after
            ORDER BY revised_by_seq LIMIT @limit
            """, ("pack", pack), ("id", id), ("after", after), ("limit", limit + 1)))
        await using (var row = await query.ExecuteReaderAsync(token))
            while (await row.ReadAsync(token))
                entries.Add(new LiveRevision(row.GetInt64(0), row.GetString(1), row.GetString(2), ReadFinding(row, 3),
                    row.GetString(4), ReadFinding(row, 5), row.GetDateTime(6)));
        await tx.CommitAsync(token);
        return new LiveHistory(current, entries.Take(limit).ToArray(), entries.Count > limit ? entries[limit - 1].TriggerSequence : null);
    }

    internal async Task<(long Checkpoint, IReadOnlyList<LiveFindingView> Findings)> ReadLiveWindow(string pack, long first, long last,
        CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        var checkpoint = await ReadLiveCheckpoint(connection, tx, pack, token);
        if (checkpoint < last)
            throw new InvalidDataException("Live analysis has not committed through the requested range.");
        const int maximumFindings = 2048;
        var findings = new List<LiveFindingView>();
        await using (var query = Command(connection, tx, """
            WITH revisions AS MATERIALIZED (
                SELECT DISTINCT ON (id) id,revised_by_seq,reason FROM sentinelx_lab.live_finding_history
                WHERE pack=@pack AND revised_by_seq BETWEEN @first AND @last
                ORDER BY id,revised_by_seq DESC
            ), candidates AS (
                SELECT id FROM sentinelx_lab.live_findings WHERE pack=@pack AND triggering_seq BETWEEN @first AND @last
                UNION
                SELECT id FROM revisions
            )
            SELECT coalesce(h.previous_finding,f.finding)::text,f.triggering_seq,
                coalesce(h.previous_status,f.status),
                CASE WHEN h.revised_by_seq IS NULL THEN f.review_reason ELSE h.previous_review_reason END,
                r.revised_by_seq,r.reason
            FROM candidates c JOIN sentinelx_lab.live_findings f ON f.pack=@pack AND f.id=c.id
            LEFT JOIN revisions r ON r.id=f.id
            LEFT JOIN LATERAL (
                SELECT previous_finding,previous_status,previous_review_reason,revised_by_seq
                FROM sentinelx_lab.live_finding_history WHERE pack=f.pack AND id=f.id AND revised_by_seq>@last
                ORDER BY revised_by_seq LIMIT 1
            ) h ON true
            ORDER BY f.triggering_seq,f.id LIMIT @limit
            """, ("pack", pack), ("first", first), ("last", last), ("limit", maximumFindings + 1)))
        await using (var row = await query.ExecuteReaderAsync(token))
            while (await row.ReadAsync(token))
                findings.Add(FindingView(row) with
                {
                    LatestRevisionInRange = row.IsDBNull(4) ? null : new LiveWindowRevision(row.GetInt64(4), row.GetString(5))
                });
        if (findings.Count > maximumFindings)
            throw new InvalidDataException("Replay comparison exceeds the finding limit. Use a smaller sequence range.");
        await tx.CommitAsync(token);
        return (checkpoint, findings);
    }

    private async Task<long> ReadLiveCheckpoint(NpgsqlConnection connection, NpgsqlTransaction tx, string pack, CancellationToken token)
    {
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        var checkpoint = await Scalar(connection, tx, """
            SELECT l.checkpoint FROM sentinelx_lab.live_state l CROSS JOIN sentinelx_lab.stream_state s
            WHERE l.pack=@pack AND s.enrollment=@enrollment
            """, token, ("pack", pack), ("enrollment", enrollment));
        return checkpoint is long value ? value : throw new InvalidDataException("Live rule pack or stream was not found.");
    }

    private static LiveFindingView FindingView(NpgsqlDataReader row) =>
        new(ReadFinding(row, 0), row.GetInt64(1), row.GetString(2), Text(row, 3));

    private static LiveFinding ReadFinding(NpgsqlDataReader row, int index) =>
        JsonSerializer.Deserialize<LiveFinding>(row.GetString(index), AnalysisCommand.Output)
            ?? throw new InvalidDataException("Stored live finding could not be decoded.");
}
