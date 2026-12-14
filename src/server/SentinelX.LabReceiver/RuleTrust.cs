using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal static class RuleTrust
{
    private static string Sidecar(string path) =>
        Directory.Exists(path) ? Path.Combine(path, "pack.sig") : path + ".sig";

    private static byte[] SigningInput(RulePack pack) =>
        [.. "SX/RULE-PACK/v1\0"u8, .. Convert.FromHexString(pack.Hash)];

    internal static async Task Verify(string path, string publicFile, RulePack pack, CancellationToken token)
    {
        try
        {
            using var key = await EvidenceSignature.LoadPublicKey(publicFile, token);
            using var signature = File.OpenRead(Sidecar(path));
            var proof = await LabBatch.ReadBoundedAsync(signature, 64, token);
            if (proof.Length != 64 || !key.VerifyData(SigningInput(pack), proof, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new InvalidDataException("Rule pack signature mismatch.");
        }
        catch (CryptographicException error)
        {
            throw new InvalidDataException("Invalid rule verification key or signature.", error);
        }
    }

    internal static async Task<int> Run(string[] args)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        try
        {
            if (args[0] == "rule-compare")
            {
                var settings = await LabSettings.Load(args[1]);
                var trust = settings.TrustedRuleKey ?? throw new InvalidDataException("Pin trustedRuleKey to compare signed packs.");
                var before = await RulePack.Read(args[3], token, trust);
                var after = await RulePack.Read(args[4], token, trust);
                await using var store = new PostgresEventStore(args[2], settings);
                var snapshot = await store.ReadSnapshot(null, true, token);
                var prior = DetectionReplay.Analyze(snapshot, settings.AgentId, before, settings.DataClass);
                var current = DetectionReplay.Analyze(snapshot, settings.AgentId, after, settings.DataClass);
                if (prior.Rules.Concat(current.Rules).Any(item => item.Status == "budget-exceeded"))
                    throw new InvalidDataException("Cannot compare incomplete results.");
                // Version and pack hash change the alert ID. Compare the same ordered evidence instead.
                static string Occurrence(DetectionAlert alert) =>
                    $"{alert.Rule}/{string.Join(',', alert.Evidence.Select(item => item.Sequence))}";
                var left = prior.Alerts.Select(Occurrence).ToHashSet(StringComparer.Ordinal);
                var right = current.Alerts.Select(Occurrence).ToHashSet(StringComparer.Ordinal);
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    as_of_sequence = snapshot.Sequence, before = before.Hash, after = after.Hash,
                    previous_rules = prior.Rules, current_rules = current.Rules,
                    added = right.Except(left).Order(StringComparer.Ordinal),
                    removed = left.Except(right).Order(StringComparer.Ordinal), retained = left.Intersect(right).Count()
                }, AnalysisCommand.Output));
                return 0;
            }
            var pack = await RulePack.Read(args[1], token, args[0] == "rule-verify" ? args[2] : null);
            if (args[0] == "rule-sign")
            {
                using var key = await EvidenceSignature.LoadKey(args[2], token);
                var signature = key.SignData(SigningInput(pack), HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                using var file = File.Open(Sidecar(args[1]), FileMode.CreateNew, FileAccess.Write, FileShare.None);
                await file.WriteAsync(signature, token);
                file.Flush(true);
            }
            Console.WriteLine(JsonSerializer.Serialize(new { pack = pack.Hash, rules = pack.Rules.Count }));
            return 0;
        }
        catch (Exception error) when (error is IOException or CryptographicException or UnauthorizedAccessException or
            InvalidDataException or ArgumentException or JsonException or NpgsqlException or InvalidOperationException or
            OperationCanceledException or FormatException)
        {
            Console.Error.WriteLine($"Rule operation rejected ({error.GetType().Name}).");
            return 1;
        }
    }
}
