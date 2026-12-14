using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.Webpki.JsonCanonicalizer;

namespace SentinelX.LabTransport;

public sealed record LabEvent(string Id, string Digest, byte[] Bytes);

public sealed record AgentHeartbeat(string AgentId, string StreamId, long Position, long PendingBytes,
    long BudgetBytes, long? LastCollectionMs, string SourceStatus, long ObservedGaps, bool StorageCritical);

public sealed record LabReceiptQuery(
    [property: JsonPropertyName("event_id")] string EventId,
    [property: JsonPropertyName("sha256")] string Digest);

public sealed record LabReceiptQueries(
    [property: JsonPropertyName("events")] IReadOnlyList<LabReceiptQuery> Events);

public sealed record LabReceipt(
    [property: JsonPropertyName("event_id")] string EventId,
    [property: JsonPropertyName("sha256")] string Digest,
    [property: JsonPropertyName("status")] string Status);

public sealed record LabReceiptBatch(
    [property: JsonPropertyName("receipts")] IReadOnlyList<LabReceipt> Receipts);

public static class LabBatch
{
    public const int MaxBytes = 1024 * 1024;
    public const int MaxEvents = 500;
    public const int MaxCommitQueryBytes = 128 * 1024;
    public const int MaxRecordBytes = 64 * 1024;
    public const int MaxStreamSequence = 100_000_000;
    public const string Route = "/agent/v1/events:batch";
    public const string CommitRoute = "/agent/v1/events:commits";
    public const string HeartbeatRoute = "/agent/v1/heartbeat";
    public const string JsonMediaType = "application/json";
    public const string MediaType = "application/x-ndjson";
    public const string Committed = "committed";
    public const string Duplicate = "committed-duplicate";
    public const string BrokerAccepted = "broker-accepted";
    public const string BrokerDuplicate = "broker-duplicate";
    public const string Quarantined = "quarantined";
    public const string Conflict = "registration-conflict";
    public const string PendingCommit = "not-committed";

    public static bool IsCommitted(string status) => status is Committed or Duplicate;

    public static string Digest(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    public static byte[] Canonical(object value) =>
        new JsonCanonicalizer(JsonSerializer.Serialize(value)).GetEncodedUTF8();

    public static byte[] CanonicalJson(string json) => new JsonCanonicalizer(json).GetEncodedUTF8();

    public static string RecordHead(string previous, byte[] canonicalContent) =>
        RecordHead(previous, canonicalContent.AsSpan());

    public static string RecordHead(string previous, ReadOnlySpan<byte> canonicalContent) =>
        Digest([.. "SX/RECORD/v1\0"u8, .. Convert.FromHexString(previous), .. SHA256.HashData(canonicalContent)]);

    public static bool IsDigest(string? value) => value is { Length: 64 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    public static string CaptureDataClass(string captureMode) => captureMode switch
    {
        "fixture" or "sysmon-xml-fixture" => "synthetic",
        "sysmon-evtx" => "evtx-replay",
        "sysmon-channel" => "approved-device",
        _ => throw new InvalidDataException("Unsupported SentinelX capture mode.")
    };

    public static bool TryParseTimestamp(string? value, out DateTimeOffset result) =>
        DateTimeOffset.TryParseExact(value, "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out result);

    public static JsonDocument ReadStrict(ReadOnlyMemory<byte> bytes)
    {
        var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 12 });
        try
        {
            CheckJson(doc.RootElement);
            return doc;
        }
        catch
        {
            doc.Dispose();
            throw;
        }
    }

    private static void CheckJson(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var keys = new HashSet<string>(StringComparer.Ordinal);
                foreach (var property in element.EnumerateObject())
                {
                    if (!keys.Add(property.Name))
                        throw new InvalidDataException("Duplicate JSON property.");
                    CheckJson(property.Value);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                    CheckJson(item);
                break;
            case JsonValueKind.String:
                _ = element.GetString();
                break;
            case JsonValueKind.Number:
                if (!element.TryGetInt64(out var number) || number is < -9007199254740991 or > 9007199254740991)
                    throw new InvalidDataException("Expected a safe JSON integer.");
                break;
        }
    }

    public static async Task<byte[]> ReadBoundedAsync(Stream input, int limit, CancellationToken cancellationToken)
    {
        using var bytes = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var count = await input.ReadAsync(buffer, cancellationToken);
            if (count == 0)
                return bytes.ToArray();
            if (bytes.Length + count > limit)
                throw new InvalidDataException("Batch exceeds size limit.");
            bytes.Write(buffer.AsSpan(0, count));
        }
    }
}
