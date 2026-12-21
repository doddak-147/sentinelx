using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using NATS.Client.Core;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal readonly record struct ResumeApproval(string? Epoch, string? Generation, string? LedgerSha256);
internal sealed class ResumeApprovalChangedException : Exception;

internal static class RestoreResume
{
    internal static async Task<int> Run(string restoredPath, string nextPath, string proofPath, bool apply)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var token = timeout.Token;
            var restored = await LabSettings.Load(restoredPath);
            var next = await LabSettings.Load(nextPath);
            if (restored.RestoreGate is not { } trust || next.RestoreGate is not null ||
                restored.DataClass != "synthetic" || next.Enrollment != restored.Enrollment ||
                !restored.JetStreamRetainUntilTrim || !next.JetStreamRetainUntilTrim ||
                next.JetStreamEpoch is not { } epoch || epoch == restored.JetStreamEpoch ||
                next.CommitStatusDsn is null || next.RevocationDatabase != restored.RevocationDatabase ||
                next.RootCertificate != restored.RootCertificate || next.ClientFingerprint != restored.ClientFingerprint)
                throw new InvalidDataException("Resume requires matching synthetic enrollment settings, ledger and a fresh broker epoch.");
            await using var store = new PostgresEventStore(restored.CommitStatusDsn!, restored);
            await using var nextStore = new PostgresEventStore(next.CommitStatusDsn, next);
            if (store.Target != nextStore.Target)
                throw new InvalidDataException("Resume requires the same destination database.");
            var ledger = new LabRevocations(restored.RevocationDatabase!, restored.Enrollment, restored.ClientFingerprint);
            var anchor = await RestoreGate.Verify(restored, trust, ledger, store, token);
            using var input = File.OpenRead(proofPath);
            using var json = LabBatch.ReadStrict(await LabBatch.ReadBoundedAsync(input, 4096, token));
            var proof = json.RootElement.Deserialize<RecoverySpoolProof>(new JsonSerializerOptions(JsonSerializerDefaults.Web)
            {
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
                RespectRequiredConstructorParameters = true
            });
            if (proof is null || proof.WorkspaceId != restored.WorkspaceId || proof.AgentId != restored.AgentId ||
                proof.StreamId != restored.StreamId || proof.CheckpointSequence != anchor.Sequence ||
                proof.CheckpointHead != anchor.Head || proof.CapturedThrough < anchor.Sequence ||
                proof.CapturedThrough > LabBatch.MaxStreamSequence || !LabBatch.IsDigest(proof.CapturedHead) ||
                (proof.CapturedThrough == anchor.Sequence && proof.CapturedHead != anchor.Head))
                throw new InvalidDataException("The offline spool proof does not extend the verified recovery checkpoint.");

            var previous = await store.ReadBrokerBinding(token)
                ?? throw new InvalidDataException("The restored database has no retained broker binding.");
            var result = "planned";
            if (apply)
            {
                await using var broker = new JetStreamLink(next);
                var target = await broker.EnsureStream(token, createIfMissing: true);
                if (target.State.Messages != 0 || target.State.LastSeq != 0)
                    throw new InvalidDataException("The resume epoch requires a fresh empty stream.");
                result = await store.ResumeBroker(anchor, previous, target.Created.ToString("O", CultureInfo.InvariantCulture),
                    epoch, proof, trust.LedgerSha256, token);
            }
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                status = result, checkpoint = anchor.Sequence, new_epoch = epoch, pending = proof.CapturedThrough - anchor.Sequence
            }));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
            ArgumentException or NpgsqlException or NatsException or SqliteException or JsonException or
            CryptographicException or UnauthorizedAccessException or FormatException or OperationCanceledException)
        {
            Console.Error.WriteLine(error is NpgsqlException ? "Restore resume database operation failed." : error.Message);
            return 1;
        }
    }
}

internal sealed partial class PostgresEventStore
{
    internal async Task<string> ResumeBroker(RecoveryAnchor anchor, string previous, string target, string epoch,
        RecoverySpoolProof proof, string ledgerSha256, CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(token);
        await Execute(connection, tx, "SET LOCAL synchronous_commit = 'on'", token);
        await Execute(connection, tx, "SELECT pg_advisory_xact_lock(8194703)", token);
        var stillAnchored = await Scalar(connection, tx, """
            SELECT last_sequence=@seq AND head=@head FROM sentinelx_lab.stream_state
            WHERE singleton AND enrollment=@enrollment FOR UPDATE
            """, token, ("seq", anchor.Sequence), ("head", anchor.Head), ("enrollment", enrollment));
        if (stillAnchored is not true)
            throw new InvalidDataException("The restored stream advanced or changed during resume.");
        var bound = (string?)await Scalar(connection, tx, "SELECT created FROM sentinelx_lab.broker_binding WHERE singleton FOR UPDATE", token);
        await Execute(connection, tx, """
            CREATE TABLE IF NOT EXISTS sentinelx_lab.broker_resume (
                checkpoint bigint PRIMARY KEY, checkpoint_head text NOT NULL, from_created text NOT NULL,
                to_created text UNIQUE NOT NULL, epoch text UNIQUE NOT NULL, captured_through bigint NOT NULL,
                captured_head text NOT NULL, ledger_sha256 text, applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            ALTER TABLE sentinelx_lab.broker_resume ADD COLUMN IF NOT EXISTS ledger_sha256 text;
            """, token);
        var identical = await Scalar(connection, tx, """
            SELECT to_created=@target AND epoch=@epoch AND checkpoint_head=@head
                AND captured_through=@captured AND captured_head=@captured_head
            FROM sentinelx_lab.broker_resume WHERE checkpoint=@seq
            """, token, ("target", target), ("epoch", epoch), ("head", anchor.Head), ("seq", anchor.Sequence),
            ("captured", proof.CapturedThrough), ("captured_head", proof.CapturedHead));
        if (identical is true && bound == target)
        {
            await Execute(connection, tx, """
                UPDATE sentinelx_lab.broker_resume SET ledger_sha256=@ledger
                WHERE checkpoint=@seq AND ledger_sha256 IS NULL
                """, token, ("seq", anchor.Sequence), ("ledger", ledgerSha256));
            var approved = (string?)await Scalar(connection, tx,
                "SELECT ledger_sha256 FROM sentinelx_lab.broker_resume WHERE checkpoint=@seq", token, ("seq", anchor.Sequence));
            if (approved != ledgerSha256)
                throw new InvalidDataException("This broker transition has a different approved revocation snapshot.");
            await tx.CommitAsync(token);
            return "already-applied";
        }
        if (identical is not null || bound != previous || target == previous)
            throw new InvalidDataException("The recovery checkpoint already has a different broker transition.");
        await Execute(connection, tx, """
            INSERT INTO sentinelx_lab.broker_resume(checkpoint,checkpoint_head,from_created,to_created,epoch,
                captured_through,captured_head,ledger_sha256)
            VALUES (@seq,@head,@previous,@target,@epoch,@captured,@captured_head,@ledger);
            UPDATE sentinelx_lab.broker_binding SET created=@target WHERE singleton;
            """, token, ("seq", anchor.Sequence), ("head", anchor.Head), ("previous", previous), ("target", target),
            ("epoch", epoch), ("captured", proof.CapturedThrough), ("captured_head", proof.CapturedHead),
            ("ledger", ledgerSha256));
        await tx.CommitAsync(token);
        return "applied";
    }

    internal async Task<ResumeApproval> ReadActiveResumeApproval(CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        if (await Scalar(connection, tx, "SELECT to_regclass('sentinelx_lab.broker_resume') IS NOT NULL", token) is not true)
            return default;
        return await ReadResumeApproval(connection, tx, token);
    }

    private async Task<ResumeApproval> ReadResumeApproval(NpgsqlConnection connection, NpgsqlTransaction tx, CancellationToken token)
    {
        await using var query = Command(connection, tx, """
            SELECT r.epoch,b.created,to_jsonb(r)->>'ledger_sha256'
            FROM sentinelx_lab.broker_resume r
            JOIN sentinelx_lab.broker_binding b ON b.singleton AND b.created=r.to_created
            JOIN sentinelx_lab.stream_state s ON s.singleton AND s.enrollment=@enrollment
            """, ("enrollment", enrollment));
        await using var row = await query.ExecuteReaderAsync(token);
        return await row.ReadAsync(token)
            ? new ResumeApproval(row.GetString(0), row.GetString(1), row.IsDBNull(2) ? null : row.GetString(2))
            : default;
    }
}
