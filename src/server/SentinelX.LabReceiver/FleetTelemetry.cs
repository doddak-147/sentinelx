using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using NATS.Client.Core;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed class FleetTelemetry(LabSettings settings)
{
    private sealed record Pulse(AgentHeartbeat Data, DateTimeOffset ReceivedAt, DateTime CertificateExpires);
    private sealed record PublishedPoint(DateTimeOffset BrokerGeneration, ulong BrokerSequence,
        long AgentSequence, DateTimeOffset AdvancedAt);
    private sealed record CommittedPoint(long AgentSequence, DateTimeOffset AdvancedAt);
    private sealed record DatabasePosition(long Sequence, CommittedPoint? Commit);
    private sealed record ProbeResult<T>(T? Value, string Status, DateTimeOffset ObservedAt) where T : class;
    private sealed record AckPoint(DateTimeOffset BrokerGeneration, DateTimeOffset ConsumerCreated,
        ulong BrokerSequence, DateTimeOffset ObservedAt, DateTimeOffset? AdvanceObservedAt);
    private static readonly JsonSerializerOptions Strict = new()
    {
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };
    private static readonly JsonSerializerOptions Output = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private Pulse? pulse;
    private PublishedPoint? published;
    private CommittedPoint? committedPoint;
    private long registered;
    private long analyzed = -1;
    private long reusedValidations;
    private long fullValidations;
    private long registrationTicks = -1;
    private long analysisTicks = -1;
    private readonly ConcurrentDictionary<string, long> unavailable = new();

    internal void Unavailable(string reason) => unavailable.AddOrUpdate(reason, 1, static (_, count) => count + 1);

    internal void Observe(byte[] bytes, DateTime expires)
    {
        using var json = LabBatch.ReadStrict(bytes);
        var message = json.RootElement.Deserialize<AgentHeartbeat>(Strict);
        if (message is null || message.AgentId != settings.AgentId || message.StreamId != settings.StreamId)
            throw new UnauthorizedAccessException();
        var now = DateTimeOffset.UtcNow;
        if (message.Position is < 0 or > LabBatch.MaxStreamSequence ||
            message.BudgetBytes is <= 0 or > 2147483648L || message.PendingBytes < 0 ||
            message.PendingBytes > message.BudgetBytes || message.ObservedGaps < 0 || message.ObservedGaps > message.Position ||
            message.LastCollectionMs is < 0 || message.LastCollectionMs > now.AddMinutes(5).ToUnixTimeMilliseconds() ||
            message.SourceStatus is not ("unknown" or "available" or "unsupported" or "permission-denied" or "unavailable" or "source-gap"))
            throw new InvalidDataException("Invalid agent health sample.");
        Volatile.Write(ref pulse, new Pulse(message, now, expires));
    }

    internal void Publication(DateTimeOffset generation, ulong brokerSequence, long agentSequence, DateTimeOffset at)
    {
        // One publisher serializes its batches. Equal or older acknowledgments
        // from a retry leave the advancement timestamp intact.
        var prior = Volatile.Read(ref published);
        if (prior is null || prior.BrokerGeneration != generation || brokerSequence > prior.BrokerSequence)
            Volatile.Write(ref published, new PublishedPoint(generation, brokerSequence, agentSequence, at));
    }

    internal void Registration(TimeSpan elapsed, IReadOnlyList<string> results, IReadOnlyList<RegistrationInput> inputs)
    {
        var count = 0;
        long sequence = 0;
        for (var index = 0; index < results.Count; index++)
        {
            if (results[index] != "registered" || inputs[index].Event is not { } item)
                continue;
            count++;
            sequence = item.Sequence;
        }
        if (count > 0)
        {
            Interlocked.Add(ref registered, count);
            Volatile.Write(ref committedPoint, new CommittedPoint(sequence, DateTimeOffset.UtcNow));
        }
        Interlocked.Exchange(ref registrationTicks, elapsed.Ticks);
    }

    internal void Analysis(TimeSpan elapsed, LiveProgress progress)
    {
        Interlocked.Exchange(ref analyzed, progress.Checkpoint);
        if (progress.Processed > 0)
            Interlocked.Exchange(ref analysisTicks, elapsed.Ticks);
    }

    internal void Validation(bool reused)
    {
        if (reused)
            Interlocked.Increment(ref reusedValidations);
        else
            Interlocked.Increment(ref fullValidations);
    }

    internal async Task Report(string dsn, CancellationToken token)
    {
        await using var store = new PostgresEventStore(dsn, settings);
        await using var link = new JetStreamLink(settings);
        AckPoint? lastAck = null;
        var since = Stopwatch.GetTimestamp();
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        while (await timer.WaitForNextTickAsync(token))
        {
            var databaseProbe = Probe<DatabasePosition>(async read =>
                new DatabasePosition(await store.ReadRegisteredThrough(read), Volatile.Read(ref committedPoint)), token);
            var brokerProbe = Probe<BrokerAckSnapshot>(link.ReadAckSnapshot, token);
            await Task.WhenAll(databaseProbe, brokerProbe);
            var databaseResult = await databaseProbe;
            var brokerResult = await brokerProbe;
            var committed = databaseResult.Value?.Sequence;
            var commit = databaseResult.Value?.Commit;
            var broker = brokerResult.Value;

            var now = DateTimeOffset.UtcNow;
            AckPoint? ack = null;
            if (broker is not null)
            {
                DateTimeOffset? advance = null;
                if (lastAck is not null && lastAck.BrokerGeneration == broker.Generation &&
                    lastAck.ConsumerCreated == broker.ConsumerCreated)
                {
                    if (broker.BrokerSequence > lastAck.BrokerSequence)
                        advance = brokerResult.ObservedAt;
                    else if (broker.BrokerSequence == lastAck.BrokerSequence)
                        advance = lastAck.AdvanceObservedAt;
                }
                ack = new AckPoint(broker.Generation, broker.ConsumerCreated, broker.BrokerSequence, brokerResult.ObservedAt, advance);
                lastAck = ack;
            }
            var last = Volatile.Read(ref pulse);
            var checkpoint = Interlocked.Read(ref analyzed);
            var ingest = Interlocked.Read(ref registrationTicks);
            var analysis = Interlocked.Read(ref analysisTicks);
            var seconds = Stopwatch.GetElapsedTime(since).TotalSeconds;
            since = Stopwatch.GetTimestamp();
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                type = "fleet-health", stream = settings.StreamId, agent = settings.AgentId, observed_at = now,
                data_class = settings.DataClass,
                heartbeat = last is null ? "unknown" : now - last.ReceivedAt > TimeSpan.FromSeconds(30) ? "stale" : "recent",
                heartbeat_at = last?.ReceivedAt, agent_report = last?.Data,
                certificate_expires = last?.CertificateExpires,
                certificate_status = last is null ? "unknown" : last.CertificateExpires <= now.UtcDateTime ? "expired" :
                    last.CertificateExpires <= now.AddDays(7).UtcDateTime ? "expiring" : "current",
                registered_through = committed,
                database_probe = new { databaseResult.Status, databaseResult.ObservedAt },
                broker_probe = new { brokerResult.Status, brokerResult.ObservedAt },
                broker_unacknowledged = broker is null ? (ulong?)null : broker.LastStoredSequence - broker.BrokerSequence,
                publication_confirmed = Volatile.Read(ref published),
                database_commit = committed is null ? null : new
                {
                    agent_sequence = committed.Value, observed_at = databaseResult.ObservedAt,
                    advanced_at = commit?.AgentSequence == committed ? commit?.AdvancedAt : null
                },
                consumer_ack = ack,
                registered_eps = Math.Round(Interlocked.Exchange(ref registered, 0) / seconds, 2),
                reused_validations = Interlocked.Read(ref reusedValidations),
                full_validations = Interlocked.Read(ref fullValidations),
                http_503_by_reason = unavailable.ToArray().ToDictionary(),
                analysis_lag = checkpoint >= 0 && committed >= checkpoint ? committed - checkpoint : null,
                last_registration_batch_ms = ingest < 0 ? (double?)null : TimeSpan.FromTicks(ingest).TotalMilliseconds,
                last_analysis_batch_ms = analysis < 0 ? (double?)null : TimeSpan.FromTicks(analysis).TotalMilliseconds
            }, Output));
        }
    }

    private static async Task<ProbeResult<T>> Probe<T>(Func<CancellationToken, Task<T?>> read, CancellationToken stopping)
        where T : class
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        timeout.CancelAfter(TimeSpan.FromSeconds(4));
        try
        {
            var value = await read(timeout.Token);
            return new ProbeResult<T>(value, value is null ? "inconsistent" : "ok", DateTimeOffset.UtcNow);
        }
        catch (Exception error) when (!stopping.IsCancellationRequested &&
            error is NpgsqlException or NatsException or InvalidOperationException or OperationCanceledException or TimeoutException)
        {
            var status = timeout.IsCancellationRequested || error is TimeoutException || error.InnerException is TimeoutException
                ? "timeout" : "unavailable";
            return new ProbeResult<T>(null, status, DateTimeOffset.UtcNow);
        }
    }
}
