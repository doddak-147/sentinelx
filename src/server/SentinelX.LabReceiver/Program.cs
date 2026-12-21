using System.Net;
using System.Globalization;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Data.Sqlite;
using NATS.Client.Core;
using NATS.Client.JetStream;
using Npgsql;
using SentinelX.LabReceiver;
using SentinelX.LabTransport;

if (args is ["fleet", var fleetPath])
    return await LabFleet.Run(fleetPath, (settings, loss, stop) => Serve(settings, loss, stop));

if (args is ["broker-only-benchmark", var benchmarkPlan])
    return await BrokerOnlyBenchmark.Run(benchmarkPlan);

if (args is ["restore-resume", _, _, _] or ["restore-resume", _, _, _, "--apply"])
    return await RestoreResume.Run(args[1], args[2], args[3], args.Length == 5);

if (args is ["rule-sign" or "rule-verify", _, _] or ["rule-compare", _, _, _, _])
    return await RuleTrust.Run(args);

if (args is ["worker", _, _] or ["worker", _, _,
    "--commit-one-without-ack" or "--commit-batch-with-one-ack" or "--delay-ack-after-commit" or "--pause-after-prefetch"])
{
    var fault = args.ElementAtOrDefault(3) switch
    {
        "--commit-one-without-ack" => WorkerFault.SingleCommitWithoutAck,
        "--commit-batch-with-one-ack" => WorkerFault.BatchCommitWithPartialAck,
        "--delay-ack-after-commit" => WorkerFault.DelayedAckAfterCommit,
        "--pause-after-prefetch" => WorkerFault.PauseAfterPrefetch,
        _ => WorkerFault.None
    };
    return await IngestWorker.RunCommand(args[1], args[2], fault);
}

if (args is ["graph", _, _] or ["graph", _, _, _])
    return await GraphCommand.Print(args[1], args[2], args.Length == 4 ? args[3] : null);

if (args is ["analyze", _, _, _] or ["analyze", _, _, _, _])
    return await AnalysisCommand.Run(args[1], args[2], args[3], args.Length == 5 ? args[4] : null, null, null, null);

if (args is ["live", _, _, _] or ["live", _, _, _, "--once"])
    return await LiveCommand.Run(args[1], args[2], args[3], args.Length == 5);

if (args is ["live-results", _, _, _] or ["live-results", _, _, _, _])
    return await LiveCommand.Results(args[1], args[2], args[3], args.ElementAtOrDefault(4));

if (args is ["broker-trim", _, _] or ["broker-trim", _, _, "--apply"])
    return await BrokerTrimCommand.Run(args[1], args[2], args.Length == 4);

if (args is ["live-history", _, _, _, _] or ["live-history", _, _, _, _, _] or ["live-replay", _, _, _, _, _])
    return await LiveReadCommand.Run(args[1], args[2], args[3], args[4], args.Length == 6 ? args[5] : null,
        args[0] == "live-replay");

if (args is ["export", _, _, _, _, _, _] or ["export", _, _, _, _, _, _, _])
    return await AnalysisCommand.Run(args[1], args[2], args[3], args.Length == 8 ? args[7] : null,
        args[4], args[5], args[6]);

if (args is ["checkpoint", _, _, _, _])
    return await CheckpointCommand.Run(args[1], args[2], args[3], args[4]);
if (args is ["checkpoint-key-transition", _, _, _, _, _])
    return await CheckpointCommand.Run(args[1], args[2], args[3], args[5], successor: args[4]);

if (args is ["revocations-init" or "revocations-digest", _] or ["revoke-lab", _] or ["revoke-lab", _, _] or ["stage-lab-renewal", _, _, _])
    return await LabRevocations.Run(args[1], args[0], args.ElementAtOrDefault(2), args.ElementAtOrDefault(3));

var losePubAck = 0L;
var delayPubAck = 0L;
var pubAckDelayMs = 0;
var hasDelay = args is [_, "--delay-puback", var sequence, var duration] &&
    long.TryParse(sequence, NumberStyles.None, CultureInfo.InvariantCulture, out delayPubAck) &&
    delayPubAck is > 0 and <= LabBatch.MaxStreamSequence &&
    int.TryParse(duration, NumberStyles.None, CultureInfo.InvariantCulture, out pubAckDelayMs) && pubAckDelayMs is >= 1 and <= 4000;
if (args is not [_] && !hasDelay && !(args is [_, "--lose-puback", var loss] &&
    long.TryParse(loss, NumberStyles.None, CultureInfo.InvariantCulture, out losePubAck) &&
    losePubAck is > 0 and <= LabBatch.MaxStreamSequence))
{
    Console.Error.WriteLine("Usage: SentinelX.LabReceiver SETTINGS.json [--lose-puback SEQUENCE] | worker SETTINGS.json DSN_FILE [--commit-one-without-ack | --commit-batch-with-one-ack] | graph SETTINGS.json DSN_FILE [AS_OF_SEQUENCE]");
    Console.Error.WriteLine("PubAck delay fixture: SETTINGS.json --delay-puback SEQUENCE MILLISECONDS");
    Console.Error.WriteLine("Analysis: analyze SETTINGS DSN RULES [AS_OF] | export SETTINGS DSN RULES SIGNER_PEM NEW_DIR CREATOR_UUID [AS_OF]");
    Console.Error.WriteLine("Rules: rule-sign RULES PRIVATE_PEM | rule-verify RULES TRUSTED_SEC1 | rule-compare SETTINGS DSN BEFORE AFTER");
    Console.Error.WriteLine("Fleet: fleet ENROLLMENTS.json");
    Console.Error.WriteLine("Synthetic broker benchmark: broker-only-benchmark PLAN.json");
    Console.Error.WriteLine("Checkpoint: checkpoint SETTINGS DSN CUSTODY_SIGNER_PEM EXISTING_CUSTODY_DIR | checkpoint-key-transition SETTINGS DSN OLD_PEM NEW_PEM NEW_FILE");
    Console.Error.WriteLine("Live analysis: live SETTINGS DSN RULES [--once] | live-results SETTINGS DSN RULES [AFTER_CURSOR]");
    Console.Error.WriteLine("Broker maintenance: broker-trim SETTINGS DSN [--apply]");
    Console.Error.WriteLine("Restore resume: restore-resume RECOVERY_SETTINGS NEXT_SETTINGS SPOOL_PROOF [--apply]");
    Console.Error.WriteLine("Live reports: live-history SETTINGS DSN RULE FINDING_ID [AFTER_SEQ] | live-replay SETTINGS DSN RULE FIRST LAST");
    Console.Error.WriteLine("Lab identity: revocations-init SETTINGS | revocations-digest SETTINGS | stage-lab-renewal SETTINGS CLIENT_PEM OVERLAP_MINUTES | revoke-lab SETTINGS [FINGERPRINT]");
    return 2;
}

try
{
    var settings = await LabSettings.Load(args[0]);
    await Serve(settings, losePubAck, CancellationToken.None, delayPubAck, pubAckDelayMs);
    return 0;
}
catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
                              SqliteException or JsonException or CryptographicException or ArgumentException or
                              UnauthorizedAccessException or FormatException or NatsException or NpgsqlException or OperationCanceledException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static async Task Serve(LabSettings settings, long losePubAck, CancellationToken stopping, long delayPubAck = 0,
    int pubAckDelayMs = 0)
{
    if ((losePubAck > 0 || delayPubAck > 0) && settings.JetStreamPort == 0)
        throw new InvalidDataException("The PubAck fault fixture requires JetStream.");
    if (delayPubAck > 0 && settings.DataClass != "synthetic")
        throw new InvalidDataException("The PubAck delay fixture requires synthetic input.");
    using var root = X509Certificate2.CreateFromPem(File.ReadAllText(settings.RootCertificate));
    using var server = LabTls.LoadPemIdentity(settings.ServerCertificate, settings.ServerKey);
    var revocations = settings.RevocationDatabase is { } path
        ? new LabRevocations(path, settings.Enrollment, settings.ClientFingerprint) : null;
    var restore = settings.RestoreGate;
    var pinnedLedger = restore?.LedgerSha256;
    ResumeApproval? expectedApproval = null;
    PinnedChainCheck? pinnedCheck = null;
    bool AllowsClient(X509Certificate2 client)
    {
        var fingerprint = LabBatch.Digest(client.RawData);
        if (revocations is not null)
            return revocations.Allows(fingerprint, pinnedLedger) && settings.ValidClientCertificate(client, root);
        if (fingerprint != settings.ClientFingerprint)
            return false;
        var prior = Volatile.Read(ref pinnedCheck);
        var now = DateTime.UtcNow;
        if (prior is not null && now >= prior.ValidFrom && now <= prior.ValidThrough &&
            Stopwatch.GetElapsedTime(prior.CheckedAt) < TimeSpan.FromSeconds(2))
            return true;
        if (!settings.ValidClientCertificate(client, root, out var validity))
            return false;
        Volatile.Write(ref pinnedCheck, new PinnedChainCheck(validity.FromUtc, validity.ThroughUtc, Stopwatch.GetTimestamp()));
        return true;
    }
    if (!LabTls.VerifyLeaf(server, root, LabTls.ServerAuth))
        throw new InvalidDataException("Server certificate must be a current serverAuth leaf from the lab root.");
    var store = settings.JetStreamPort == 0 ? new ReceiptStore(settings) : null;
    await using var commitStore = settings.CommitStatusDsn is { } dsn ? new PostgresEventStore(dsn, settings) : null;
    if (restore is not null)
    {
        using var verificationTimeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        verificationTimeout.CancelAfter(TimeSpan.FromSeconds(30));
        await RestoreGate.Verify(settings, restore, revocations!, commitStore!, verificationTimeout.Token);
    }
    if (settings.JetStreamRetainUntilTrim && commitStore is null)
        throw new InvalidDataException("The retained receiver requires its commit database.");
    if (restore is null && settings.JetStreamRetainUntilTrim)
    {
        using var activation = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        activation.CancelAfter(TimeSpan.FromSeconds(5));
        var approval = await commitStore!.ReadActiveResumeApproval(activation.Token);
        expectedApproval = approval;
        if (approval.Epoch is not null)
        {
            if (settings.JetStreamEpoch != approval.Epoch)
                throw new InvalidDataException("The receiver epoch does not match the approved restore.");
            pinnedLedger = approval.LedgerSha256 ?? settings.LegacyResumeLedgerSha256;
            if (!LabBatch.IsDigest(pinnedLedger) || revocations is null || revocations.RestoreDigest() != pinnedLedger)
                throw new InvalidDataException("The resumed receiver requires the approved revocation snapshot.");
        }
    }
    await using var jetStream = settings.JetStreamPort != 0 && restore is null
        ? new JetStreamLink(settings, losePubAck, delayPubAck, pubAckDelayMs, commitStore) : null;
    using var ordered = settings.JetStreamOrderedIngress && commitStore is not null && jetStream is not null
        ? new OrderedIngress(jetStream!, commitStore, settings.JetStreamMaxUncommitted ?? 1024) : null;
    var publishDeferred = false;
    if (jetStream is not null)
    {
        using var startup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await jetStream.EnsureStream(startup.Token, createIfMissing: true);
        }
        catch (Exception error) when (commitStore is not null && error is (NatsException or OperationCanceledException or
            NpgsqlException or InvalidOperationException or InvalidDataException))
        {
            publishDeferred = true;
        }
    }

    var builder = WebApplication.CreateSlimBuilder();
    builder.Configuration.Sources.Clear();
    builder.Logging.ClearProviders();
    builder.WebHost.ConfigureKestrel(kestrel =>
    {
        kestrel.Limits.MaxRequestBodySize = LabBatch.MaxBytes;
        kestrel.Limits.MaxConcurrentConnections = 16;
        kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(5);
        kestrel.AddServerHeader = false;
        kestrel.Listen(IPAddress.Loopback, settings.Port, endpoint =>
        {
            endpoint.Protocols = HttpProtocols.Http1;
            endpoint.UseHttps(new HttpsConnectionAdapterOptions
            {
                ServerCertificate = server,
                SslProtocols = LabTls.Protocols,
                ClientCertificateMode = ClientCertificateMode.RequireCertificate,
                ClientCertificateValidation = (client, _, _) => AllowsClient(client),
                HandshakeTimeout = TimeSpan.FromSeconds(5)
            });
        });
    });

    await using var app = builder.Build();
    app.MapPost(LabBatch.Route, (Func<HttpContext, Task<IResult>>)(context => HandleEvents(context, commitOnly: false)));
    app.MapPost(LabBatch.CommitRoute, (Func<HttpContext, Task<IResult>>)(context => HandleEvents(context, commitOnly: true)));
    if (settings.Telemetry is not null)
        app.MapPost(LabBatch.HeartbeatRoute, (Func<HttpContext, Task<IResult>>)(context => HandleEvents(context, false, heartbeat: true)));

    async Task<IResult> HandleEvents(HttpContext context, bool commitOnly, bool heartbeat = false)
    {
        var start = LabTiming.Start();
        var receivedAt = LabTiming.Enabled ? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() : 0;
        var request = context.Request;
        if (!request.IsHttps || !IPAddress.Loopback.Equals(context.Connection.LocalIpAddress) ||
            context.Connection.ClientCertificate is not { } client || !AllowsClient(client))
            return Results.StatusCode(403);
        if (restore is not null && !commitOnly)
            return Unavailable("restore-read-only");
        var auth = LabTiming.Milliseconds(start);
        var decodeStart = LabTiming.Start();
        var mediaType = commitOnly || heartbeat ? LabBatch.JsonMediaType : LabBatch.MediaType;
        var bodyLimit = heartbeat ? 2048 : commitOnly ? LabBatch.MaxCommitQueryBytes : LabBatch.MaxBytes;
        if (!string.Equals(request.ContentType, mediaType, StringComparison.OrdinalIgnoreCase) ||
            request.Headers.ContainsKey("Content-Encoding"))
            return Results.StatusCode(415);
        if (request.ContentLength > bodyLimit)
            return Results.StatusCode(413);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var bytes = await LabBatch.ReadBoundedAsync(request.Body, bodyLimit, timeout.Token);
            if (heartbeat)
            {
                if (expectedApproval is { } expected &&
                    await commitStore!.ReadActiveResumeApproval(timeout.Token) != expected)
                    throw new ResumeApprovalChangedException();
                settings.Telemetry!.Observe(bytes, client.NotAfter.ToUniversalTime());
                return Results.NoContent();
            }
            if (commitOnly)
            {
                var keys = CommitReceipts.ParseQuery(bytes, settings);
                if (store is not null)
                    return Results.Json(store.ReadCommits(keys));
                if (commitStore is null)
                    return Unavailable("commit-store-unconfigured");
                var receipts = await commitStore.ReadCommitReceipts(keys, expectedApproval, timeout.Token);
                return Results.Json(CommitReceipts.Complete(keys, receipts));
            }
            var events = EventInput.Parse(bytes, settings);
            if (LabTiming.Enabled)
                LabTiming.RecordReceived(events, receivedAt);
            timeout.Token.ThrowIfCancellationRequested();
            var decode = LabTiming.Milliseconds(decodeStart);
            if (jetStream is null)
                return Results.Json(store!.Accept(events));
            var response = await CommitReceipts.Submit(jetStream, commitStore, ordered, events, expectedApproval, timeout.Token);
            if (LabTiming.HttpEnabled)
            {
                var stages = response.Timing;
                context.Response.Headers["Server-Timing"] = FormattableString.Invariant(
                    $"request_auth;dur={auth:F4},decode_validate;dur={decode:F4},commit_lookup;dur={response.LookupMs:F4},jetstream_publish;dur={response.PublishMs:F4},publish_gate;dur={stages.GateMs:F4},publish_enqueue;dur={stages.EnqueueMs:F4},publish_ack;dur={stages.AckMs:F4},publish_generation;dur={stages.GenerationMs:F4}");
            }
            return Results.Json(response.Receipts);
        }
        catch (PublicationWaitException error)
        {
            context.Response.Headers.RetryAfter = "1";
            if (error.CommittedThrough is { } through && error.NextSequence is { } next)
            {
                context.Response.Headers["X-SentinelX-Backpressure"] = "uncommitted-limit";
                if (LabTiming.HttpEnabled)
                {
                    context.Response.Headers["X-SentinelX-Commit-Through"] = through.ToString(CultureInfo.InvariantCulture);
                    context.Response.Headers["X-SentinelX-Next-Sequence"] = next.ToString(CultureInfo.InvariantCulture);
                }
            }
            return error.Busy ? Results.StatusCode(429) : Unavailable("sequence-wait");
        }
        catch (UnauthorizedAccessException) { return Results.StatusCode(403); }
        catch (ConflictException) { return Results.Conflict(); }
        catch (Microsoft.AspNetCore.Http.BadHttpRequestException error) { return Results.StatusCode(error.StatusCode); }
        catch (Exception error) when (error is InvalidDataException or JsonException or FormatException or ArgumentException)
        {
            return Results.BadRequest();
        }
        catch (OperationCanceledException) { return Results.StatusCode(408); }
        catch (ResumeApprovalChangedException)
        {
            context.Response.Headers.Connection = "close";
            return Unavailable("restore-approval-changed");
        }
        catch (SqliteException) { return Unavailable("local-store"); }
        catch (NpgsqlException) { return Unavailable("database"); }
        catch (BrokerGenerationException) { return Unavailable("broker-generation"); }
        catch (InvalidOperationException) { return Unavailable("receiver-state"); }
        catch (NatsJSPublishNoResponseException) { return Unavailable("broker-puback-unconfirmed"); }
        catch (NatsException error) when (error.InnerException is TimeoutException) { return Unavailable("broker-timeout"); }
        catch (NatsException) { return Unavailable("broker"); }

        IResult Unavailable(string reason)
        {
            settings.Telemetry?.Unavailable(reason);
            if (LabTiming.HttpEnabled && settings.DataClass == "synthetic")
                context.Response.Headers["X-SentinelX-Lab-Failure"] = reason;
            return Results.StatusCode(503);
        }
    }
    await app.StartAsync(stopping);
    Console.WriteLine(app.Urls.Single());
    if (publishDeferred)
        Console.Error.WriteLine("Broker unavailable at startup. Commit status remains available.");
    await app.WaitForShutdownAsync(stopping);
}

internal sealed record PinnedChainCheck(DateTime ValidFrom, DateTime ValidThrough, long CheckedAt);
