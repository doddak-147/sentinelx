using System.Data;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record CommitSnapshot(long Sequence, Dictionary<string, LabReceipt> Receipts, string? BrokerBinding);
internal sealed record PublishSubmission(LabReceiptBatch Receipts, double LookupMs, double PublishMs, PublicationTiming Timing);

internal static class CommitReceipts
{
    private static readonly JsonSerializerOptions QueryOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    internal static IReadOnlyList<LabReceiptQuery> ParseQuery(byte[] body, LabSettings settings)
    {
        using var json = LabBatch.ReadStrict(body);
        var entries = json.RootElement.Deserialize<LabReceiptQueries>(QueryOptions)?.Events;
        if (entries is null || entries.Count is < 1 or > LabBatch.MaxEvents)
            throw new InvalidDataException("Invalid commit query size.");
        var prefix = $"{settings.AgentId}/{settings.StreamId}/";
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            if (entry?.EventId is not { } id || !LabBatch.IsDigest(entry.Digest) ||
                !id.StartsWith(prefix, StringComparison.Ordinal) ||
                !long.TryParse(id.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var sequence) ||
                sequence < 1 || sequence > (settings.JetStreamPort == 0 ? 10_000 : LabBatch.MaxStreamSequence) ||
                id != prefix + sequence.ToString(CultureInfo.InvariantCulture) || !ids.Add(id))
                throw new InvalidDataException("Commit query requires unique identifiers in this enrollment.");
        }
        return entries;
    }

    internal static LabReceiptBatch Complete(IReadOnlyList<LabReceiptQuery> queries, Dictionary<string, LabReceipt> found) =>
        new(queries.Select(query => found.GetValueOrDefault(query.EventId) ??
            new LabReceipt(query.EventId, query.Digest, LabBatch.PendingCommit)).ToArray());

    internal static async Task<PublishSubmission> Submit(JetStreamLink broker, PostgresEventStore? store,
        OrderedIngress? ordered, IReadOnlyList<EventInput> events, ResumeApproval? expectedApproval, CancellationToken token)
    {
        var started = LabTiming.Start();
        var timing = new PublicationTiming();
        if (store is null)
        {
            var result = await broker.Publish(events, token, timing);
            return new PublishSubmission(result, 0, LabTiming.Milliseconds(started), timing);
        }
        var (sequence, durable, binding) = await store.ReadCommitSnapshot(
            events.Select(item => new LabReceiptQuery(item.Id, item.Digest)).ToArray(), token, expectedApproval,
            broker.RequiresDurableBinding);
        var conflicts = durable.Values.Where(receipt => receipt.Status == LabBatch.Conflict).ToArray();
        if (conflicts.Length > 0)
            await store.AuditConflicts(conflicts, token);
        var lookup = LabTiming.Milliseconds(started);
        var remaining = events.Where(item => !durable.ContainsKey(item.Id)).ToArray();
        var publish = 0.0;
        if (remaining.Length > 0)
        {
            var publishStarted = LabTiming.Start();
            var published = ordered is null ? await broker.Publish(remaining, token, timing, binding: binding) :
                await ordered.Publish(remaining, sequence, binding, token, timing);
            publish = LabTiming.Milliseconds(publishStarted);
            foreach (var receipt in published.Receipts)
                durable.Add(receipt.EventId, receipt);
        }
        return new PublishSubmission(new LabReceiptBatch(events.Select(item => durable[item.Id]).ToArray()), lookup, publish, timing);
    }
}

internal sealed partial class PostgresEventStore
{
    internal async Task AuditConflicts(LabReceipt[] conflicts, CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(token);
        await Execute(connection, tx, "SET LOCAL synchronous_commit = 'on'", token);
        var verified = await Scalar(connection, tx, """
            WITH conflicts AS (
                SELECT e.event_id,e.digest AS original,item.digest AS submitted
                FROM unnest(@ids::text[], @digests::text[]) AS item(id,digest)
                JOIN sentinelx_lab.events e ON e.event_id=item.id
                WHERE e.digest<>item.digest AND EXISTS (
                    SELECT FROM sentinelx_lab.stream_state WHERE singleton AND enrollment=@enrollment)
            ), audited AS (
                INSERT INTO sentinelx_lab.ingress_conflicts(event_id,original_digest,submitted_digest)
                SELECT event_id,original,submitted FROM conflicts ORDER BY event_id ON CONFLICT DO NOTHING
            )
            SELECT count(*) FROM conflicts
            """, token, ("ids", conflicts.Select(item => item.EventId).ToArray()),
            ("digests", conflicts.Select(item => item.Digest).ToArray()), ("enrollment", enrollment));
        if (verified is not long count || count != conflicts.Length)
            throw new InvalidOperationException("Conflict audit lost its original registration.");
        await tx.CommitAsync(token);
    }

    internal async Task<Dictionary<string, LabReceipt>> ReadCommitReceipts(IReadOnlyList<LabReceiptQuery> requested,
        ResumeApproval? expectedApproval, CancellationToken token) =>
        (await ReadCommitSnapshot(requested, token, expectedApproval)).Receipts;

    internal async Task<long> ReadRegisteredThrough(CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        return Math.Max(0, await ReadRegisteredThrough(connection, tx, token));
    }

    private async Task<long> ReadRegisteredThrough(NpgsqlConnection connection, NpgsqlTransaction tx,
        CancellationToken token, ResumeApproval? expectedApproval = null)
    {
        var schema = (string?)await Scalar(connection, tx, """
            SELECT CASE
                WHEN to_regclass('sentinelx_lab.stream_state') IS NULL THEN 'uninitialized'
                WHEN @check_resume AND to_regclass('sentinelx_lab.broker_resume') IS NOT NULL THEN 'resume'
                ELSE 'initialized'
            END
            """, token, ("check_resume", expectedApproval.HasValue));
        if (expectedApproval is { } expected)
        {
            // Use the receipt and binding snapshot. A receiver started before approval
            // can never begin serving the approved epoch without revalidating on startup.
            var current = schema == "resume" ? await ReadResumeApproval(connection, tx, token) : default;
            if (current != expected)
                throw new ResumeApprovalChangedException();
        }
        if (schema == "uninitialized")
            return -1; // The broker can accept its first batch before the worker initializes the DB.
        var registered = await Scalar(connection, tx, """
            SELECT last_sequence FROM sentinelx_lab.stream_state WHERE singleton=true AND enrollment=@enrollment
            """, token, ("enrollment", enrollment));
        return registered is long value ? value : throw new InvalidOperationException("Commit status database belongs to a different enrollment.");
    }

    internal async Task<CommitSnapshot> ReadCommitSnapshot(IReadOnlyList<LabReceiptQuery> requested, CancellationToken token,
        ResumeApproval? expectedApproval, bool includeBinding = false)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        var receipts = new Dictionary<string, LabReceipt>(StringComparer.Ordinal);
        var sequence = await ReadRegisteredThrough(connection, tx, token, expectedApproval);
        if (sequence < 0)
            return new CommitSnapshot(0, receipts, null);

        var bindingColumn = includeBinding ? ",(SELECT created FROM sentinelx_lab.broker_binding WHERE singleton)" : "";
        await using var query = Command(connection, tx, $"""
            SELECT item.id,item.digest,
                CASE WHEN e.digest=item.digest THEN '{LabBatch.Duplicate}'
                    WHEN e.event_id IS NOT NULL THEN '{LabBatch.Conflict}'
                    WHEN EXISTS (SELECT FROM sentinelx_lab.quarantine q WHERE q.event_id=item.id AND q.digest=item.digest)
                    THEN '{LabBatch.Quarantined}' END{bindingColumn}
            FROM unnest(@ids::text[], @digests::text[]) AS item(id,digest)
            LEFT JOIN sentinelx_lab.events e ON e.event_id=item.id
            """, ("ids", requested.Select(item => item.EventId).ToArray()), ("digests", requested.Select(item => item.Digest).ToArray()));
        await using var rows = await query.ExecuteReaderAsync(token);
        string? binding = null;
        while (await rows.ReadAsync(token))
        {
            if (!rows.IsDBNull(2))
                receipts.Add(rows.GetString(0), new LabReceipt(rows.GetString(0), rows.GetString(1), rows.GetString(2)));
            if (includeBinding && binding is null && !rows.IsDBNull(3))
                binding = rows.GetString(3);
        }
        return new CommitSnapshot(sequence, receipts, binding);
    }
}
