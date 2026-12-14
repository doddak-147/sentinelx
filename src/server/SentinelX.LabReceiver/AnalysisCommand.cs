using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Npgsql;

namespace SentinelX.LabReceiver;

internal static class AnalysisCommand
{
    internal static readonly JsonSerializerOptions Output = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    internal static async Task<int> Run(string settingsPath, string dsnPath, string rulePath, string? checkpoint,
        string? signingKey, string? destination, string? creator)
    {
        try
        {
            long? sequence = checkpoint is null ? null : long.Parse(checkpoint, NumberStyles.None, CultureInfo.InvariantCulture);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(signingKey is null ? 15 : 120));
            var settings = await LabSettings.Load(settingsPath);
            var rules = await RulePack.Read(rulePath, timeout.Token, settings.TrustedRuleKey);
            await using var store = new PostgresEventStore(dsnPath, settings);
            if (signingKey is null)
            {
                var input = await store.ReadSnapshot(sequence, includeRecords: true, timeout.Token);
                var report = DetectionReplay.Analyze(input, settings.AgentId, rules, settings.DataClass);
                Console.WriteLine(JsonSerializer.Serialize(report, Output));
            }
            else
            {
                var end = await store.PinEvidence(sequence, timeout.Token);
                var result = await EvidenceExport.CreateForPrefix(store, end, settings, rules, signingKey,
                    destination!, creator!, timeout.Token);
                Console.WriteLine(JsonSerializer.Serialize(result, Output));
            }
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or CryptographicException or
                                      InvalidOperationException or NpgsqlException or JsonException or ArgumentException or
                                      FormatException or OverflowException or OperationCanceledException)
        {
            Console.Error.WriteLine(error is NpgsqlException ? "Analysis database operation failed." : error.Message);
            return 1;
        }
    }
}
