using System.Data;
using System.Globalization;
using System.Text.Json;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record EvidenceEnd(long Sequence, string Head);
internal sealed record EvidenceChunk(string FirstSeq, string LastSeq, string PreviousSha256, string HeadSha256,
    string Sha256, int SizeBytes);

internal static partial class EvidenceExport
{
    private const int ChunkBytes = 4 * 1024 * 1024;
    private const int ChunkRecords = 4096;
    private const int ChunkLimit = 1024;
    private const long PackageBytes = 1024L * 1024 * 1024;

    private static async Task<ExportResult> CreateChunked(PostgresEventStore database, EvidenceEnd end,
        LabSettings settings, RulePack rules, string keyFile, string output, string creator, CancellationToken token)
    {
        if (!Guid.TryParseExact(creator, "D", out var id) || id.ToString("D") != creator)
            throw new InvalidDataException("Export requires a valid creator identity.");
        if (end.Sequence > (long)ChunkRecords * ChunkLimit)
            throw new InvalidDataException("The registered prefix exceeds the chunked evidence budget.");
        var destination = Path.GetFullPath(output);
        var parent = Path.GetDirectoryName(destination);
        if (parent is null || !Directory.Exists(parent) || Path.Exists(destination))
            throw new IOException("Export requires a new directory under an existing parent.");

        var rulePack = LabBatch.Canonical(rules.Rules.Select(rule => rule.Definition));
        long totalBytes = rulePack.Length;
        long first = 1;
        var previous = settings.GenesisHead;
        var head = previous;
        var policies = new SortedSet<string>(StringComparer.Ordinal);
        var chunks = new List<EvidenceChunk>();
        using var buffer = new MemoryStream(ChunkBytes);
        var temporary = Path.Combine(parent, $".sentinelx-export-{Guid.NewGuid():N}");
        var objects = Path.Combine(temporary, "objects");
        Directory.CreateDirectory(objects);
        try
        {
            await database.VisitEvidence(end, async (sequence, bytes) =>
            {
                if (sequence - first == ChunkRecords || buffer.Length + bytes.Length + 1 > ChunkBytes)
                {
                    await WriteChunk(sequence - 1);
                    first = sequence;
                    previous = head;
                }
                head = VerifyRecord(bytes, settings.DataClass, head, policies);
                totalBytes += bytes.Length + 1;
                if (totalBytes > PackageBytes || policies.Count > 4096)
                    throw new InvalidDataException("The registered prefix exceeds the chunked evidence budget.");
                buffer.Write(bytes);
                buffer.WriteByte((byte)'\n');
            }, token);
            if (head != end.Head)
                throw new InvalidDataException("Stored evidence does not reach the pinned registered head.");
            await WriteChunk(end.Sequence);
            await File.WriteAllBytesAsync(Path.Combine(objects, rules.Hash), rulePack, token);

            var manifest = LabBatch.Canonical(new
            {
                format_version = 2, workspace_id = settings.WorkspaceId, case_id = Guid.NewGuid().ToString("D"),
                creator_id = creator, created_at = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                stream = new { agent_id = settings.AgentId, stream_id = settings.StreamId, first_seq = "1",
                    last_seq = end.Sequence.ToString(CultureInfo.InvariantCulture), head_sha256 = head },
                anchor = new { kind = "absent" },
                policy_sha256 = LabBatch.Digest(LabBatch.Canonical(policies)),
                rule_pack_sha256 = rules.Hash, rule_pack_size_bytes = rulePack.Length,
                event_kind = settings.DataClass == "synthetic" ? "synthetic" : "minimized-record",
                chunks = JsonSerializer.SerializeToElement(chunks, AnalysisCommand.Output),
            });
            VerifyManifest(manifest, "SentinelX.Evidence.v2");
            var signature = await EvidenceSignature.Sign(keyFile, "SX/MANIFEST/v2\0"u8.ToArray(), manifest, token);
            await File.WriteAllBytesAsync(Path.Combine(temporary, "manifest.json"), manifest, token);
            await File.WriteAllTextAsync(Path.Combine(temporary, "manifest.sig"), signature, token);
            Directory.Move(temporary, destination);
            return new ExportResult(LabBatch.Digest(manifest), end.Sequence, chunks.Count + 1, "external-anchor-unproven");
        }
        finally
        {
            if (Directory.Exists(temporary))
            {
                foreach (var path in Directory.EnumerateFiles(objects))
                    File.Delete(path);
                File.Delete(Path.Combine(temporary, "manifest.json"));
                File.Delete(Path.Combine(temporary, "manifest.sig"));
                Directory.Delete(objects);
                Directory.Delete(temporary);
            }
        }

        async Task WriteChunk(long last)
        {
            if (chunks.Count == ChunkLimit || buffer.Length == 0)
                throw new InvalidDataException("The registered prefix exceeds the chunked evidence budget.");
            var size = (int)buffer.Length;
            var bytes = buffer.GetBuffer().AsMemory(0, size);
            var digest = LabBatch.Digest(bytes.Span);
            var path = Path.Combine(objects, digest);
            await using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                await file.WriteAsync(bytes, token);
            chunks.Add(new EvidenceChunk(first.ToString(CultureInfo.InvariantCulture), last.ToString(CultureInfo.InvariantCulture),
                previous, head, digest, size));
            buffer.SetLength(0);
        }
    }
}

internal sealed partial class PostgresEventStore
{
    internal async Task<EvidenceEnd> PinEvidence(long? requested, CancellationToken token)
    {
        if (requested is <= 0 or > LabBatch.MaxStreamSequence)
            throw new InvalidDataException("Evidence requires a nonempty committed prefix.");
        await using var connection = await database.OpenConnectionAsync(token);
        await using var query = Command(connection, null, """
            SELECT e.seq,e.record_head FROM sentinelx_lab.stream_state s
            JOIN sentinelx_lab.events e ON e.seq=coalesce(nullif(@requested,0),s.last_sequence)
            WHERE s.singleton AND s.enrollment=@enrollment AND
                (e.seq<s.last_sequence OR (e.seq=s.last_sequence AND e.record_head=s.head))
            """, ("requested", requested ?? 0), ("enrollment", enrollment));
        await using var row = await query.ExecuteReaderAsync(token);
        if (!await row.ReadAsync(token) || !LabBatch.IsDigest(row.GetString(1)))
            throw new InvalidDataException("Evidence requires a nonempty committed prefix.");
        return new EvidenceEnd(row.GetInt64(0), row.GetString(1));
    }

    internal async Task VisitEvidence(EvidenceEnd end, Func<long, byte[], Task> accept, CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        var sequence = 1L;
        while (sequence <= end.Sequence)
        {
            var through = Math.Min(sequence + 511, end.Sequence);
            await using var query = Command(connection, tx, """
                SELECT seq,octet_length(body),body FROM sentinelx_lab.events WHERE seq BETWEEN @first AND @last ORDER BY seq
                """, ("first", sequence), ("last", through));
            await using var rows = await query.ExecuteReaderAsync(CommandBehavior.SequentialAccess, token);
            while (await rows.ReadAsync(token))
            {
                if (rows.GetInt64(0) != sequence || rows.GetInt32(1) is < 1 or > 64 * 1024)
                    throw new InvalidDataException("Registered evidence has a sequence gap or an oversized record.");
                await accept(sequence, rows.GetFieldValue<byte[]>(2));
                sequence++;
            }
            if (sequence != through + 1)
                throw new InvalidDataException("Registered evidence ends before its pinned checkpoint.");
        }
        await tx.CommitAsync(token);
    }
}
