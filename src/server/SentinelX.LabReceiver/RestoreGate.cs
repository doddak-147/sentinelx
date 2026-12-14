using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.WebUtilities;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record RestoreGateOptions(string Checkpoint, string CustodyKey, string CheckpointSha256, string LedgerSha256);
internal sealed record RecoveryAnchor(long Sequence, string Head);

internal static class RestoreGate
{
    private sealed record Checkpoint(int FormatVersion, string WorkspaceId, string AgentId, string StreamId,
        string GenesisSha256, string LastSeq, string HeadSha256);
    private static readonly JsonSerializerOptions Format = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    internal static async Task<RecoveryAnchor> Verify(LabSettings settings, RestoreGateOptions trust, LabRevocations ledger,
        PostgresEventStore store, CancellationToken token)
    {
        if (ledger.RestoreDigest() != trust.LedgerSha256)
            throw new InvalidDataException("The recovery revocation state does not match the trusted snapshot.");
        using var file = File.OpenRead(trust.Checkpoint);
        var bytes = await LabBatch.ReadBoundedAsync(file, 4096, token);
        if (LabBatch.Digest(bytes) != trust.CheckpointSha256)
            throw new InvalidDataException("The recovery checkpoint does not match the trusted snapshot.");
        using var json = LabBatch.ReadStrict(bytes);
        var envelope = json.RootElement.Deserialize<CheckpointEnvelope>(Format);
        if (envelope?.Statement is not { } checkpoint || string.IsNullOrEmpty(envelope.Signature) ||
            checkpoint.FormatVersion != 1 || checkpoint.WorkspaceId != settings.WorkspaceId ||
            checkpoint.AgentId != settings.AgentId || checkpoint.StreamId != settings.StreamId ||
            checkpoint.GenesisSha256 != settings.GenesisHead || !LabBatch.IsDigest(checkpoint.HeadSha256) ||
            !long.TryParse(checkpoint.LastSeq, NumberStyles.None, CultureInfo.InvariantCulture, out var sequence) ||
            sequence is < 1 or > LabBatch.MaxStreamSequence)
            throw new InvalidDataException("The recovery checkpoint does not match the enrollment.");
        var signature = WebEncoders.Base64UrlDecode(envelope.Signature);
        using var key = await EvidenceSignature.LoadPublicKey(trust.CustodyKey, token);
        var statement = LabBatch.CanonicalJson(json.RootElement.GetProperty("checkpoint").GetRawText());
        byte[] signed = [.. "SX/CHECKPOINT/v1\0"u8, .. statement];
        if (signature.Length != 64 || WebEncoders.Base64UrlEncode(signature) != envelope.Signature ||
            !key.VerifyData(signed, signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("The recovery checkpoint signature is invalid.");
        await store.VerifyRestoredChain(settings, sequence, checkpoint.HeadSha256, token);
        return new RecoveryAnchor(sequence, checkpoint.HeadSha256);
    }

    private sealed record CheckpointEnvelope([property: JsonPropertyName("checkpoint")] Checkpoint Statement, string Signature);
}

internal sealed partial class PostgresEventStore
{
    internal async Task VerifyRestoredChain(LabSettings settings, long expectedSequence, string expectedHead,
        CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        if (await ReadRegisteredThrough(connection, tx, token) != expectedSequence ||
            (string?)await Scalar(connection, tx,
                "SELECT head FROM sentinelx_lab.stream_state WHERE singleton", token) != expectedHead)
            throw new InvalidDataException("The restored database head does not match the recovery checkpoint.");

        await using var command = Command(connection, tx, """
            SELECT seq,event_id,digest,record_head,octet_length(body),body
            FROM sentinelx_lab.events ORDER BY seq
            """);
        await using var rows = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess, token);
        var previous = settings.GenesisHead;
        long sequence = 0;
        while (await rows.ReadAsync(token))
        {
            if (++sequence > expectedSequence || rows.GetInt64(0) != sequence)
                throw new InvalidDataException("The restored event chain has an invalid sequence.");
            var id = rows.GetString(1);
            var digest = rows.GetString(2);
            var head = rows.GetString(3);
            if (rows.GetInt32(4) is < 1 or > LabBatch.MaxRecordBytes)
                throw new InvalidDataException("The restored event chain contains an invalid stored length.");
            var record = EventInput.ParseRecord(rows.GetFieldValue<byte[]>(5), settings);
            if (record.Sequence != sequence || record.Id != id || record.Digest != digest ||
                record.Previous != previous || record.Head != head)
                throw new InvalidDataException("The restored event bytes do not match the stored chain.");
            previous = record.Head;
        }
        if (sequence != expectedSequence || previous != expectedHead)
            throw new InvalidDataException("The restored event chain is incomplete.");
    }
}
