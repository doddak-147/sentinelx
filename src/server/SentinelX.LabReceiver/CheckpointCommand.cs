using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal static class CheckpointCommand
{
    internal static async Task<int> Run(string settingsPath, string dsn, string signer, string output, string? successor = null)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var token = timeout.Token;
            var settings = await LabSettings.Load(settingsPath);
            await using var store = new PostgresEventStore(dsn, settings);
            var (sequence, head) = await store.ReadCommittedHead(token);
            if (successor is not null)
            {
                using var oldKey = await EvidenceSignature.LoadKey(signer, token);
                using var newKey = await EvidenceSignature.LoadKey(successor, token);
                var previous = EvidenceSignature.KeyFingerprint(oldKey);
                var next = EvidenceSignature.KeyFingerprint(newKey);
                if (previous == next)
                    throw new InvalidDataException("Checkpoint key transition requires distinct keys.");
                var transition = new
                {
                    format_version = 1, workspace_id = settings.WorkspaceId, agent_id = settings.AgentId,
                    stream_id = settings.StreamId, genesis_sha256 = settings.GenesisHead,
                    last_seq = sequence.ToString(CultureInfo.InvariantCulture), head_sha256 = head,
                    old_key_sha256 = previous, new_key_sha256 = next
                };
                var statement = LabBatch.Canonical(transition);
                var authorization = LabBatch.Canonical(new
                {
                    transition,
                    old_signature = EvidenceSignature.Sign(oldKey, "SX/CHECKPOINT-KEY/v1\0"u8, statement),
                    new_signature = EvidenceSignature.Sign(newKey, "SX/CHECKPOINT-KEY/v1\0"u8, statement)
                });
                var target = Path.GetFullPath(output);
                await WriteNew(Path.GetDirectoryName(target)!, Path.GetFileName(target), authorization, token);
                Console.WriteLine(JsonSerializer.Serialize(new { last_sequence = sequence, head_sha256 = head, new_key_sha256 = next }));
                return 0;
            }
            var checkpoint = new
            {
                format_version = 1, workspace_id = settings.WorkspaceId, agent_id = settings.AgentId,
                stream_id = settings.StreamId, genesis_sha256 = settings.GenesisHead,
                last_seq = sequence.ToString(CultureInfo.InvariantCulture), head_sha256 = head
            };
            var payload = LabBatch.Canonical(checkpoint);
            var signature = await EvidenceSignature.Sign(signer, "SX/CHECKPOINT/v1\0"u8.ToArray(), payload, token);
            var envelope = LabBatch.Canonical(new { checkpoint, signature });
            var name = $"checkpoint-{sequence.ToString("D9", CultureInfo.InvariantCulture)}.json";
            await WriteNew(Path.GetFullPath(output), name, envelope, token);
            Console.WriteLine(JsonSerializer.Serialize(new { last_sequence = sequence, head_sha256 = head, file = name }));
            return 0;
        }
        catch (Exception error) when (error is IOException or NpgsqlException or CryptographicException or
            InvalidDataException or ArgumentException or UnauthorizedAccessException or JsonException or OperationCanceledException)
        {
            Console.Error.WriteLine(error is NpgsqlException ? "Committed checkpoint database read failed." : error.Message);
            return 1;
        }
    }

    private static async Task WriteNew(string directory, string name, byte[] bytes, CancellationToken token)
    {
        if (!Directory.Exists(directory) || File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("Checkpoint custody requires an existing regular directory.");
        var temporary = Path.Combine(directory, $".sentinelx-checkpoint-{Guid.NewGuid():N}.tmp");
        var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            await using (file)
            {
                await file.WriteAsync(bytes, token);
                file.Flush(flushToDisk: true);
            }
            File.Move(temporary, Path.Combine(directory, name));
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}

internal sealed partial class PostgresEventStore
{
    internal async Task<(long Sequence, string Head)> ReadCommittedHead(CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        await using var query = Command(connection, tx, """
            SELECT s.last_sequence,s.head FROM sentinelx_lab.stream_state s
            JOIN sentinelx_lab.events e ON e.seq=s.last_sequence AND e.record_head=s.head
            WHERE s.singleton AND s.enrollment=@enrollment
            """, ("enrollment", enrollment));
        await using var row = await query.ExecuteReaderAsync(token);
        if (!await row.ReadAsync(token) || !LabBatch.IsDigest(row.GetString(1)))
            throw new InvalidDataException("The enrolled stream has no matching committed event head.");
        return (row.GetInt64(0), row.GetString(1));
    }
}
