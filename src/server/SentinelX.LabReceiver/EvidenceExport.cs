using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Json.Schema;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record ExportResult(string ManifestSha256, long LastSequence, int ObjectCount, string Completeness);

internal static partial class EvidenceExport
{
    internal static async Task<ExportResult> CreateForPrefix(PostgresEventStore store, EvidenceEnd end, LabSettings settings,
        RulePack rules, string keyFile, string output, string creator, CancellationToken token)
    {
        RegisteredSnapshot? input = null;
        if (end.Sequence <= 10_000)
        {
            try
            {
                input = await store.ReadSnapshot(end.Sequence, includeRecords: true, token);
            }
            catch (SnapshotSizeException)
            {
                // The same pinned prefix can be exported without building the full analysis report.
            }
        }
        if (input is null)
            return await CreateChunked(store, end, settings, rules, keyFile, output, creator, token);
        var report = DetectionReplay.Analyze(input, settings.AgentId, rules, settings.DataClass);
        return await Create(input, end, report, settings, rules, keyFile, output, creator, token);
    }

    private static async Task<ExportResult> Create(RegisteredSnapshot input, EvidenceEnd end, AnalysisReport report, LabSettings settings,
        RulePack rules, string keyFile, string output, string creator, CancellationToken token)
    {
        if (!Guid.TryParseExact(creator, "D", out var id) || id.ToString("D") != creator || input.Records.Count == 0)
            throw new InvalidDataException("Export requires a valid creator identity and a nonempty registered prefix.");

        var destination = Path.GetFullPath(output);
        var parent = Path.GetDirectoryName(destination);
        if (parent is null || !Directory.Exists(parent) || Path.Exists(destination))
            throw new IOException("Export requires a new directory under an existing parent.");

        var startHead = settings.GenesisHead;
        var policies = new SortedSet<string>(StringComparer.Ordinal);
        using var events = new MemoryStream();
        foreach (var bytes in input.Records)
        {
            startHead = VerifyRecord(bytes, settings.DataClass, startHead, policies);
            events.Write(bytes);
            events.WriteByte((byte)'\n');
        }
        if (startHead != end.Head)
            throw new InvalidDataException("Stored evidence does not reach the pinned registered head.");
        var objects = new[]
        {
            Entry(events.ToArray(), settings.DataClass == "synthetic" ? "synthetic" : "minimized-record"),
            Entry(LabBatch.Canonical(JsonSerializer.SerializeToElement(report, AnalysisCommand.Output)), "derived"),
            Entry(LabBatch.Canonical(rules.Rules.Select(rule => rule.Definition)), "derived")
        }.OrderBy(item => item.Digest, StringComparer.Ordinal).ToArray();

        var manifest = LabBatch.Canonical(new
        {
            format_version = 1, workspace_id = settings.WorkspaceId, case_id = Guid.NewGuid().ToString("D"),
            creator_id = creator,
            created_at = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            stream = new
            {
                agent_id = settings.AgentId, stream_id = settings.StreamId, first_seq = "1",
                last_seq = input.Sequence.ToString(CultureInfo.InvariantCulture), head_sha256 = startHead
            },
            anchor = new { kind = "absent" },
            policy_sha256 = LabBatch.Digest(LabBatch.Canonical(policies)),
            rule_pack_sha256 = rules.Hash,
            objects = objects.Select(item => new { sha256 = item.Digest, size_bytes = item.Bytes.Length, kind = item.Kind })
        });
        VerifyManifest(manifest, "SentinelX.Evidence.v1");

        var signature = await EvidenceSignature.Sign(keyFile, "SX/MANIFEST/v1\0"u8.ToArray(), manifest, token);

        var temporary = Path.Combine(parent, $".sentinelx-export-{Guid.NewGuid():N}");
        var store = Path.Combine(temporary, "objects");
        Directory.CreateDirectory(store);
        try
        {
            foreach (var item in objects)
                await File.WriteAllBytesAsync(Path.Combine(store, item.Digest), item.Bytes, token);
            await File.WriteAllBytesAsync(Path.Combine(temporary, "manifest.json"), manifest, token);
            await File.WriteAllTextAsync(Path.Combine(temporary, "manifest.sig"), signature, token);
            Directory.Move(temporary, destination);
        }
        finally
        {
            if (Directory.Exists(temporary))
            {
                foreach (var item in objects)
                    File.Delete(Path.Combine(store, item.Digest));
                File.Delete(Path.Combine(temporary, "manifest.json"));
                File.Delete(Path.Combine(temporary, "manifest.sig"));
                Directory.Delete(store);
                Directory.Delete(temporary);
            }
        }
        return new ExportResult(LabBatch.Digest(manifest), input.Sequence, objects.Length, "external-anchor-unproven");
    }

    private static (string Digest, byte[] Bytes, string Kind) Entry(byte[] bytes, string kind) =>
        (LabBatch.Digest(bytes), bytes, kind);

    private static void VerifyManifest(byte[] manifest, string contract)
    {
        using var resource = typeof(EvidenceExport).Assembly.GetManifestResourceStream(contract)!;
        using var reader = new StreamReader(resource);
        using var payload = JsonDocument.Parse(manifest);
        if (!JsonSchema.FromText(reader.ReadToEnd()).Evaluate(payload.RootElement).IsValid)
            throw new InvalidDataException("Generated evidence manifest did not meet its contract.");
    }

    private static string VerifyRecord(byte[] bytes, string dataClass, string previous, SortedSet<string> policies)
    {
        using var record = JsonDocument.Parse(bytes);
        var item = record.RootElement;
        if (item.GetProperty("data_class").GetString() != dataClass)
            throw new InvalidDataException("Stored event does not match the enrolled evidence class.");
        var head = item.GetProperty("record_hash").GetString()!;
        var content = item.EnumerateObject().Where(property => property.Name is not ("previous_hash" or "record_hash"))
            .ToDictionary(property => property.Name, property => property.Value, StringComparer.Ordinal);
        if (item.GetProperty("previous_hash").GetString() != previous ||
            LabBatch.RecordHead(previous, LabBatch.Canonical(content)) != head)
            throw new InvalidDataException("Stored event breaks the registered hash chain.");
        policies.Add(item.GetProperty("collection_policy_version").GetString()!);
        return head;
    }
}

internal static class EvidenceSignature
{
    internal static async Task<string> Sign(string keyFile, byte[] domain, byte[] payload, CancellationToken token)
    {
        using var key = await LoadKey(keyFile, token);
        return Sign(key, domain, payload);
    }

    internal static async Task<ECDsa> LoadKey(string keyFile, CancellationToken token)
    {
        var key = ECDsa.Create();
        try
        {
            using var pem = File.OpenRead(keyFile);
            var bytes = await LabBatch.ReadBoundedAsync(pem, 4096, token);
            try
            {
                key.ImportFromPem(new UTF8Encoding(false, true).GetString(bytes));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
            if (key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
                throw new InvalidDataException("Evidence signer must use P-256.");
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal static string KeyFingerprint(ECDsa key)
    {
        var point = key.ExportParameters(false).Q;
        return LabBatch.Digest([4, .. point.X!, .. point.Y!]);
    }

    internal static async Task<ECDsa> LoadPublicKey(string path, CancellationToken token)
    {
        using var file = File.OpenRead(path);
        var bytes = await LabBatch.ReadBoundedAsync(file, 65, token);
        if (bytes.Length != 65 || bytes[0] != 4)
            throw new InvalidDataException("Expected an uncompressed P-256 verification key.");
        return ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = bytes[1..33], Y = bytes[33..] }
        });
    }

    internal static string Sign(ECDsa key, ReadOnlySpan<byte> domain, byte[] payload)
    {
        var signature = key.SignData([.. domain, .. payload], HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return Convert.ToBase64String(signature).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
