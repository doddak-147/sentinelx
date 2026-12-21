using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record LabSettings(string? Database, string RootCertificate, string ServerCertificate, string ServerKey,
    string ClientFingerprint, string WorkspaceId, string AgentId, string StreamId, string GenesisHead,
    int Port = 0, int JetStreamPort = 0, string? RevocationDatabase = null, string CaptureMode = "fixture",
    int JetStreamMaxMessages = 15_000, bool JetStreamRetainUntilTrim = false, string? CommitStatusDsn = null,
    int? JetStreamPublishWindow = null, int PostgresRegistrationBatch = 16, bool LiveCommitWakeups = true,
    int PostgresInsertRows = 32, bool JetStreamOrderedIngress = true, string? TrustedRuleKey = null,
    int? JetStreamMaxUncommitted = null, string? JetStreamEpoch = null, RestoreGateOptions? RestoreGate = null,
    string? LegacyResumeLedgerSha256 = null, int? JetStreamMaxAckPending = null, bool JetStreamPrefetch = false)
{
    internal string Enrollment => $"{WorkspaceId}/{AgentId}/{StreamId}/{GenesisHead}" +
        (CaptureMode == "fixture" ? "" : $"/{CaptureMode}");
    internal string DataClass => LabBatch.CaptureDataClass(CaptureMode);
    internal FleetTelemetry? Telemetry { get; set; }
    internal ValidatedRecordCache? ValidatedRecords { get; set; }
    internal int EffectivePublishWindow => JetStreamPublishWindow ?? (JetStreamOrderedIngress && CommitStatusDsn is not null ? 4 : 8);

    internal static async Task<LabSettings> Load(string path)
    {
        using var input = File.OpenRead(path);
        using var json = LabBatch.ReadStrict(await LabBatch.ReadBoundedAsync(input, 16 * 1024, CancellationToken.None));
        var settings = json.RootElement.Deserialize<LabSettings>(new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            RespectRequiredConstructorParameters = true,
            UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
        });
        if (settings is null ||
            settings.CaptureMode is not ("fixture" or "sysmon-xml-fixture" or "sysmon-evtx" or "sysmon-channel") ||
            settings.JetStreamMaxMessages is < 1 or > 15_000 ||
            settings.JetStreamPublishWindow is < 1 or > 128 ||
            settings.PostgresRegistrationBatch is < 1 or > 128 ||
            settings.PostgresInsertRows is < 1 or > 128 ||
            (settings.JetStreamMaxAckPending is { } pending &&
                (pending is < 32 or > 128 || settings.JetStreamPort == 0)) ||
            (settings.JetStreamPrefetch && (settings.DataClass != "synthetic" || settings.JetStreamPort == 0)) ||
            (settings.JetStreamEpoch is { } epoch && (!settings.JetStreamRetainUntilTrim ||
                !Guid.TryParseExact(epoch, "N", out var epochId) || epochId == Guid.Empty || epochId.ToString("N") != epoch)) ||
            (settings.RestoreGate is { } restore &&
                (settings.CommitStatusDsn is null || settings.RevocationDatabase is null ||
                 string.IsNullOrWhiteSpace(restore.Checkpoint) || string.IsNullOrWhiteSpace(restore.CustodyKey) ||
                 !LabBatch.IsDigest(restore.CheckpointSha256) || !LabBatch.IsDigest(restore.LedgerSha256))) ||
            (settings.LegacyResumeLedgerSha256 is { } legacy &&
                (!LabBatch.IsDigest(legacy) || !settings.JetStreamRetainUntilTrim || settings.RestoreGate is not null ||
                 settings.CommitStatusDsn is null || settings.RevocationDatabase is null)) ||
            (settings.JetStreamMaxUncommitted is { } limit &&
                (limit is < 1 or > 4096 || !settings.JetStreamOrderedIngress || settings.CommitStatusDsn is null)) ||
            (settings.JetStreamPort == 0 && (settings.JetStreamRetainUntilTrim || settings.JetStreamMaxMessages != 15_000)) ||
            (settings.CommitStatusDsn is not null &&
                (settings.JetStreamPort == 0 || string.IsNullOrWhiteSpace(settings.CommitStatusDsn))) ||
            new[] { settings.RootCertificate, settings.ServerCertificate, settings.ServerKey }.Any(string.IsNullOrWhiteSpace) ||
            (settings.JetStreamPort == 0 ? string.IsNullOrWhiteSpace(settings.Database) : settings.Database is not null) ||
            (settings.RevocationDatabase is not null && string.IsNullOrWhiteSpace(settings.RevocationDatabase)) ||
            !new[] { settings.WorkspaceId, settings.AgentId, settings.StreamId }.All(IsId) ||
            !LabBatch.IsDigest(settings.ClientFingerprint) || !LabBatch.IsDigest(settings.GenesisHead) ||
            settings.Port is < 0 or > 65535 || settings.JetStreamPort is < 0 or > 65535)
            throw new InvalidDataException("Lab receiver settings have missing or invalid values.");
        return settings;
    }

    internal bool ValidClientCertificate(X509Certificate2 client, X509Certificate2 root)
        => ValidClientCertificate(client, root, out _);

    internal bool ValidClientCertificate(X509Certificate2 client, X509Certificate2 root,
        out (DateTime FromUtc, DateTime ThroughUtc) validity)
    {
        validity = default;
        try
        {
            return HasAgentSan(client, $"urn:sentinelx:agent:{AgentId}") &&
                   LabTls.VerifyLeaf(client, root, LabTls.ClientAuth, out validity);
        }
        catch (Exception error) when (error is CryptographicException or AsnContentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static bool IsId(string? text) => Guid.TryParseExact(text, "D", out var id) && id.ToString("D") == text;

    private static bool HasAgentSan(X509Certificate2 certificate, string expected)
    {
        if (certificate.Extensions["2.5.29.17"] is not { } san)
            return false;
        var reader = new AsnReader(san.RawData, AsnEncodingRules.DER);
        var names = reader.ReadSequence();
        var uri = new Asn1Tag(TagClass.ContextSpecific, 6);
        var uris = 0;
        var matched = false;
        while (names.HasData)
        {
            if (names.PeekTag().HasSameClassAndValue(uri))
            {
                uris++;
                matched |= names.ReadCharacterString(UniversalTagNumber.IA5String, uri) == expected;
            }
            else
                _ = names.ReadEncodedValue();
        }
        reader.ThrowIfNotEmpty();
        return uris == 1 && matched;
    }
}
