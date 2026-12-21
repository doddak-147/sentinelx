using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;
using NATS.Net;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record BrokerAckSnapshot(DateTimeOffset Generation, DateTimeOffset ConsumerCreated,
    ulong BrokerSequence, ulong LastStoredSequence);

internal sealed class BrokerGenerationException(string message) : InvalidOperationException(message);

internal sealed class JetStreamLink : IAsyncDisposable
{
    private sealed record PublishSession(long Revision, DateTimeOffset Generation);
    private sealed class ConfirmedPublication
    {
        internal ulong BrokerSequence { get; private set; }
        internal long AgentSequence { get; private set; }
        internal DateTimeOffset ConfirmedAt { get; private set; }

        internal void Observe(ulong brokerSequence, long agentSequence)
        {
            if (brokerSequence <= BrokerSequence)
                return;
            BrokerSequence = brokerSequence;
            AgentSequence = agentSequence;
            ConfirmedAt = DateTimeOffset.UtcNow;
        }
    }
    internal const string ConsumerName = "SX_LAB_REGISTER_V1";
    private readonly NatsClient client;
    private readonly NatsJSContext context;
    private readonly string stream;
    private readonly string subject;
    private readonly int maxMessages;
    private readonly bool retainUntilTrim;
    private readonly string? epoch;
    private readonly PostgresEventStore? retainedLookup;
    private readonly int publishWindow;
    private readonly int unacknowledgedLimit;
    private readonly ValidatedRecordCache? validatedRecords;
    private readonly FleetTelemetry? telemetry;
    private readonly string streamId;
    private readonly int pubAckSampleEvery;
    private readonly SemaphoreSlim publisher = new(1, 1);
    private readonly SemaphoreSlim publishStartup = new(1, 1);
    private long connectionRevision;
    private PublishSession? verifiedSession;
    private DateTimeOffset? retainedStreamCreated;
    private long losePubAck;
    private long delayPubAck;
    private readonly int pubAckDelayMs;
    private long publicationGroups;
    internal long ConnectionRevision => Volatile.Read(ref connectionRevision);
    internal bool RequiresDurableBinding => retainedLookup is not null;

    internal JetStreamLink(LabSettings settings, long losePubAck = 0, long delayPubAck = 0, int pubAckDelayMs = 0,
        PostgresEventStore? commitLookup = null)
    {
        if (settings.JetStreamPort == 0)
            throw new InvalidDataException("A loopback JetStream port is required.");
        client = new NatsClient(NatsOpts.Default with
        {
            Url = $"nats://127.0.0.1:{settings.JetStreamPort}",
            ConnectTimeout = TimeSpan.FromSeconds(2),
            RequestTimeout = TimeSpan.FromSeconds(3),
            CommandTimeout = TimeSpan.FromSeconds(3),
            PublishTimeoutOnDisconnected = true,
            MaxPayloadHardCap = 1024 * 1024
        });
        client.Connection.ConnectionDisconnected += (_, _) =>
        {
            Interlocked.Increment(ref connectionRevision);
            return ValueTask.CompletedTask;
        };
        context = new NatsJSContext(client.Connection);
        maxMessages = settings.JetStreamMaxMessages;
        retainUntilTrim = settings.JetStreamRetainUntilTrim;
        epoch = settings.JetStreamEpoch;
        retainedLookup = retainUntilTrim ? commitLookup : null;
        publishWindow = settings.EffectivePublishWindow;
        unacknowledgedLimit = settings.JetStreamMaxAckPending ?? Math.Max(32, settings.PostgresRegistrationBatch);
        validatedRecords = settings.ValidatedRecords;
        telemetry = settings.Telemetry;
        streamId = settings.StreamId;
        pubAckSampleEvery = LabTiming.HttpEnabled && telemetry is not null && settings.DataClass == "synthetic"
            ? LabTiming.PubAckSampleEvery : 0;
        this.losePubAck = losePubAck;
        this.delayPubAck = delayPubAck;
        this.pubAckDelayMs = pubAckDelayMs;
        stream = "SX_LAB_" + Guid.Parse(settings.StreamId).ToString("N");
        subject = "sx.lab.v1.events." + settings.WorkspaceId + "." + settings.StreamId;
        if (epoch is not null)
        {
            stream += "_" + epoch;
            subject += "." + epoch;
        }
    }

    internal async Task<StreamInfo> EnsureStream(CancellationToken token, bool createIfMissing = false)
    {
        var revision = Volatile.Read(ref connectionRevision);
        var binding = createIfMissing && retainedLookup is not null ? await retainedLookup.ReadBrokerBinding(token) : null;
        var config = new StreamConfig(stream, [subject])
        {
            Storage = StreamConfigStorage.File,
            Retention = StreamConfigRetention.Limits,
            Discard = StreamConfigDiscard.New,
            MaxAge = retainUntilTrim ? TimeSpan.Zero : TimeSpan.FromHours(24),
            MaxBytes = 64 * 1024 * 1024,
            MaxMsgs = maxMessages,
            MaxMsgSize = LabBatch.MaxRecordBytes,
            DuplicateWindow = TimeSpan.FromMinutes(10),
            NumReplicas = 1
        };
        StreamInfo info;
        try
        {
            info = (await context.GetStreamAsync(stream, cancellationToken: token)).Info;
        }
        catch (NatsJSApiException error) when (createIfMissing && binding is null && retainedStreamCreated is null && error.Error.Code == 404)
        {
            info = (await context.CreateStreamAsync(config, token)).Info;
        }
        // Never rewrite a durable stream on restart. Validate the relevant live settings.
        var actual = info.Config;
        if (actual.Subjects?.SequenceEqual([subject]) != true ||
            actual.Storage != config.Storage || actual.Retention != config.Retention || actual.Discard != config.Discard ||
            actual.MaxAge != config.MaxAge || actual.MaxBytes != config.MaxBytes || actual.MaxMsgs != config.MaxMsgs ||
            actual.MaxMsgSize != config.MaxMsgSize || actual.NumReplicas != config.NumReplicas ||
            actual.DuplicateWindow != config.DuplicateWindow)
            throw new InvalidOperationException("Existing stream differs from the lab configuration.");
        if (createIfMissing)
        {
            if (revision != Volatile.Read(ref connectionRevision))
                throw new BrokerGenerationException("Broker connection changed during stream verification.");
            if (retainedStreamCreated is { } accepted && accepted != info.Created)
                throw new BrokerGenerationException("The retained stream belongs to another broker incarnation.");
            if (binding is not null && binding != info.Created.ToString("O", System.Globalization.CultureInfo.InvariantCulture))
                throw new BrokerGenerationException("The retained stream differs from the committed database binding.");
            if (retainUntilTrim)
                retainedStreamCreated = info.Created;
            if (retainedLookup is null || binding is not null)
                Volatile.Write(ref verifiedSession, new PublishSession(revision, info.Created));
        }
        return info;
    }

    private string ConsumerFor(DateTimeOffset generation) => epoch is null ? ConsumerName :
        $"SX_LAB_REGISTER_{generation.UtcTicks:x16}";

    internal async Task<bool> IsCurrentGeneration(long revision, DateTimeOffset generation, CancellationToken token)
    {
        if (revision != ConnectionRevision)
            return false;
        var current = (await context.GetStreamAsync(stream, cancellationToken: token)).Info.Created;
        return revision == ConnectionRevision && current == generation;
    }

    internal async Task<BrokerAckSnapshot?> ReadAckSnapshot(CancellationToken token)
    {
        var revision = ConnectionRevision;
        var before = await EnsureStream(token);
        var consumer = await context.GetConsumerAsync(stream, ConsumerFor(before.Created), token);
        var after = await EnsureStream(token);
        var floor = consumer.Info.AckFloor.StreamSeq;
        return revision == ConnectionRevision && before.Created == after.Created && floor <= after.State.LastSeq
            ? new BrokerAckSnapshot(after.Created, consumer.Info.Created, floor, after.State.LastSeq)
            : null;
    }

    internal async Task<bool> IsCurrentConsumer(long revision, DateTimeOffset generation, DateTimeOffset consumerCreated,
        CancellationToken token)
    {
        if (revision != ConnectionRevision)
            return false;
        var current = await context.GetConsumerAsync(stream, ConsumerFor(generation), token);
        var match = current.Info.Created == consumerCreated && await IsCurrentGeneration(revision, generation, token);
        if (!match)
            Console.Error.WriteLine("The JetStream consumer observation differs from the worker or trim binding.");
        return match;
    }

    internal async Task<long> TrimBefore(ulong firstToKeep, BrokerAckSnapshot expected, CancellationToken token)
    {
        if (epoch is null || firstToKeep <= 1 ||
            !await IsCurrentConsumer(ConnectionRevision, expected.Generation, expected.ConsumerCreated, token))
            throw new InvalidDataException("Broker stream changed or the trim boundary is invalid.");
        var result = await context.PurgeStreamAsync(stream, new StreamPurgeRequest { Seq = firstToKeep, Filter = subject }, token);
        if (!result.Success)
            throw new InvalidOperationException("Broker did not confirm the bounded trim.");
        return result.Purged;
    }

    internal async Task<LabReceiptBatch> Publish(IReadOnlyList<EventInput> events, CancellationToken token,
        PublicationTiming timing, long? requiredRevision = null, string? binding = null)
    {
        var gateStart = LabTiming.Start();
        await publisher.WaitAsync(token);
        timing.GateMs += LabTiming.Milliseconds(gateStart);
        try
        {
            var session = await VerifyPublishSession(token);
            VerifyDurableBinding(session, binding);
            if (requiredRevision is { } expected && expected != session.Revision)
                throw new BrokerGenerationException("Broker connection changed before ordered publication.");
            await ConfirmGeneration();
            var receipts = new List<LabReceipt>(events.Count);
            var pending = new NatsJSPublishConcurrentFuture[Math.Min(publishWindow, events.Count)];
            var progress = telemetry is null ? null : new ConfirmedPublication();
            var sample = pubAckSampleEvery != 0 && events.Count != 0 && ++publicationGroups % pubAckSampleEvery == 0
                ? new PublicationAckObservation[events.Count] : null;
            var sampleBegan = LabTiming.WorkerStamp(sample is not null);
            var sampleBeganUs = sample is null ? 0 : LabTiming.UtcMicroseconds();
            try
            {
                for (var offset = 0; offset < events.Count; offset += publishWindow)
                    await PublishWindow(events, offset, session, pending, receipts, progress, timing, sample, token);
            }
            catch (Exception error) when (error is NatsException or InvalidOperationException or OperationCanceledException)
            {
                if (progress?.BrokerSequence > 0 && !token.IsCancellationRequested)
                {
                    try
                    {
                        await ConfirmGeneration();
                        ReportProgress();
                    }
                    catch (Exception check) when (check is NatsException or InvalidOperationException or OperationCanceledException) { }
                }
                throw;
            }
            await ConfirmGeneration();
            ReportProgress();
            if (sample is not null)
                LabTiming.RecordPubAckSample(streamId, sampleBeganUs, sampleBegan, sample);
            if (LabTiming.Enabled)
                LabTiming.RecordPublished(events);
            return new LabReceiptBatch(receipts);

            async Task ConfirmGeneration()
            {
                var start = LabTiming.Start();
                if (!await IsCurrentGeneration(session.Revision, session.Generation, token))
                    throw new BrokerGenerationException("The JetStream publication generation changed.");
                timing.GenerationMs += LabTiming.Milliseconds(start);
            }

            void ReportProgress()
            {
                if (progress?.BrokerSequence > 0)
                    telemetry!.Publication(session.Generation, progress.BrokerSequence, progress.AgentSequence, progress.ConfirmedAt);
            }
        }
        finally
        {
            publisher.Release();
        }
    }

    private async Task PublishWindow(IReadOnlyList<EventInput> events, int offset, PublishSession session,
        NatsJSPublishConcurrentFuture[] pending, List<LabReceipt> receipts, ConfirmedPublication? progress,
        PublicationTiming timing, PublicationAckObservation[]? sample, CancellationToken token)
    {
        var count = Math.Min(pending.Length, events.Count - offset);
        var issued = 0;
        var responses = sample is null ? null : new Task<PubAckResponse>[count];
        using var observerStop = sample is null ? null : CancellationTokenSource.CreateLinkedTokenSource(token);
        try
        {
            var queued = LabTiming.Start();
            for (; issued < count; issued++)
            {
                if (session.Revision != ConnectionRevision)
                    throw new BrokerGenerationException("Broker connection changed during publication.");
                var item = events[offset + issued];
                validatedRecords?.Remember(item);
                // This await queues the publish in order. Its future reads the reply on its own inbox.
                var enqueueStarted = LabTiming.WorkerStamp(sample is not null);
                pending[issued] = await context.PublishConcurrentAsync(subject, item.Bytes,
                    serializer: NatsRawSerializer<byte[]>.Default,
                    opts: new NatsJSPubOpts { ExpectedStream = stream, MsgId = $"{item.Id}:{item.Digest}" },
                    cancellationToken: token);
                if (responses is not null)
                    responses[issued] = ObservePubAck(pending[issued], sample!, offset + issued, item.Sequence,
                        enqueueStarted, observerStop!.Token);
            }
            timing.EnqueueMs += LabTiming.Milliseconds(queued);
            var receiving = LabTiming.Start();
            for (var index = 0; index < count; index++)
            {
                var item = events[offset + index];
                var ack = responses is null ? await pending[index].GetResponseAsync(token) : await responses[index];
                if (Interlocked.CompareExchange(ref losePubAck, 0, item.Sequence) == item.Sequence)
                    throw new NatsJSPublishNoResponseException();
                if (ack.Error is { } error)
                    throw new NatsJSApiException(error);
                if (session.Revision != ConnectionRevision)
                    throw new BrokerGenerationException("Broker connection changed while receiving an acknowledgment.");
                if (ack.Stream != stream || ack.Seq == 0)
                    throw new InvalidOperationException("JetStream returned an unexpected publish acknowledgment.");
                if (Interlocked.CompareExchange(ref delayPubAck, 0, item.Sequence) == item.Sequence)
                {
                    Console.WriteLine($"SX_PUBACK_DELAY {item.Sequence}");
                    await Task.Delay(pubAckDelayMs, token);
                }
                receipts.Add(new LabReceipt(item.Id, item.Digest,
                    ack.Duplicate ? LabBatch.BrokerDuplicate : LabBatch.BrokerAccepted));
                progress?.Observe(ack.Seq, item.Sequence);
            }
            timing.AckMs += LabTiming.Milliseconds(receiving);
        }
        finally
        {
            if (responses is not null)
            {
                await observerStop!.CancelAsync();
                // Later observations may have failed after an earlier reply stopped this window.
                // Join them before disposing the inboxes; the ordered loop reports its own failure.
                await ((Task)Task.WhenAll(responses.Take(issued))).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
            for (var index = 0; index < issued; index++)
                await pending[index].DisposeAsync();
        }
    }

    private static async Task<PubAckResponse> ObservePubAck(NatsJSPublishConcurrentFuture future,
        PublicationAckObservation[] samples, int index, long sequence, long enqueueStarted, CancellationToken token)
    {
        var response = await future.GetResponseAsync(token);
        samples[index] = new(sequence, enqueueStarted, LabTiming.WorkerStamp(true));
        return response;
    }

    internal async Task<long> VerifyPublication(string? binding, CancellationToken token)
    {
        var session = await VerifyPublishSession(token);
        VerifyDurableBinding(session, binding);
        return session.Revision;
    }

    private void VerifyDurableBinding(PublishSession session, string? binding)
    {
        if (RequiresDurableBinding && binding != session.Generation.ToString("O", System.Globalization.CultureInfo.InvariantCulture))
            throw new BrokerGenerationException("The request has no matching durable broker binding.");
    }

    private async Task<PublishSession> VerifyPublishSession(CancellationToken token)
    {
        var current = Volatile.Read(ref verifiedSession);
        if (current is not null && current.Revision == ConnectionRevision)
            return current;
        await publishStartup.WaitAsync(token);
        try
        {
            current = Volatile.Read(ref verifiedSession);
            if (current is null || current.Revision != ConnectionRevision)
                await EnsureStream(token, createIfMissing: true);
            current = Volatile.Read(ref verifiedSession);
            return current is not null && current.Revision == ConnectionRevision
                ? current : throw new BrokerGenerationException("A verified broker binding is unavailable.");
        }
        finally
        {
            publishStartup.Release();
        }
    }

    internal async ValueTask<INatsJSConsumer> GetConsumer(DateTimeOffset generation, CancellationToken token)
    {
        var name = ConsumerFor(generation);
        await context.CreateOrUpdateConsumerAsync(stream, new ConsumerConfig(name)
        {
            FilterSubject = subject,
            AckPolicy = ConsumerConfigAckPolicy.Explicit,
            AckWait = TimeSpan.FromSeconds(3),
            MaxAckPending = unacknowledgedLimit,
            MaxDeliver = -1
        }, token);
        return await context.GetConsumerAsync(stream, name, token);
    }

    public async ValueTask DisposeAsync()
    {
        await client.DisposeAsync();
        publishStartup.Dispose();
        publisher.Dispose();
    }
}
