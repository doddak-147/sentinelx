using System.Text.Json;
using NATS.Client.Core;
using NATS.Client.JetStream;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal enum WorkerFault { None, SingleCommitWithoutAck, BatchCommitWithPartialAck, DelayedAckAfterCommit, PauseAfterPrefetch }

internal static class IngestWorker
{
    private sealed record WorkerConsumer(long Revision, DateTimeOffset Created, string Generation,
        DateTimeOffset ConsumerCreated, INatsJSConsumer Consumer);
    private sealed record PulledBatch(List<INatsJSMsg<byte[]>> Messages, long WaitFirst, long FetchMore,
        long PullStartedUs, long FetchReturnedUs);

    internal static async Task<int> RunCommand(string settingsPath, string dsn, WorkerFault fault)
    {
        using var stopping = new CancellationTokenSource();
        Console.CancelKeyPress += (_, args) =>
        {
            args.Cancel = true;
            stopping.Cancel();
        };
        if (fault != WorkerFault.None)
            stopping.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            await Run(await LabSettings.Load(settingsPath), dsn, fault, stopping.Token);
            return 0;
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            return fault == WorkerFault.None ? 0 : 1;
        }
        catch (PostgresException error)
        {
            Console.Error.WriteLine($"PostgreSQL operation failed ({error.SqlState}). Message was not acknowledged by this attempt.");
            return 1;
        }
        catch (NatsJSApiException error)
        {
            Console.Error.WriteLine($"JetStream operation failed (HTTP-style status {error.Error.Code}, API code {error.Error.ErrCode}).");
            return 1;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or JsonException or
                                      NpgsqlException or NatsException or
                                      InvalidOperationException or OperationCanceledException)
        {
            Console.Error.WriteLine($"Worker operation failed ({error.GetType().Name}).");
            return 1;
        }
    }

    internal static async Task Run(LabSettings settings, string dsn, WorkerFault fault, CancellationToken token)
    {
        if (settings.RestoreGate is not null)
            throw new InvalidDataException("Recovery admission allows only commit receipt lookups.");
        if (fault == WorkerFault.DelayedAckAfterCommit && settings.DataClass != "synthetic")
            throw new InvalidDataException("The consumer replacement fixture requires synthetic input.");
        if (fault == WorkerFault.PauseAfterPrefetch && !settings.JetStreamPrefetch)
            throw new InvalidDataException("The buffered pull fixture requires synthetic prefetch.");
        await using var link = new JetStreamLink(settings);
        await using var store = new PostgresEventStore(dsn, settings);
        WorkerConsumer? session = await Connect(link, store, settings, token, initialize: true)
            ?? throw new InvalidOperationException("Broker connection changed during worker startup.");
        var maximum = fault == WorkerFault.SingleCommitWithoutAck ? 1 : settings.PostgresRegistrationBatch;
        var profile = LabTiming.ProfileWorker(settings);
        var prefetch = settings.JetStreamPrefetch && fault is WorkerFault.None or WorkerFault.PauseAfterPrefetch;
        PulledBatch? buffered = null;
        var sampleEvery = profile ? LabTiming.AckSampleEvery : 0;
        long registrationBatches = 0;
        Console.WriteLine("worker-ready");
        while (!token.IsCancellationRequested)
        {
            try
            {
                if (session is null || session.Revision != link.ConnectionRevision)
                {
                    buffered = null;
                    session = await Connect(link, store, settings, token);
                }
                if (session is null)
                {
                    await Task.Delay(200, token);
                    continue;
                }
                var fromBuffer = buffered is not null;
                var (messages, waitFirst, fetchMore, pullStartedUs, fetchReturnedUs) =
                    buffered ?? await FetchBatch(session.Consumer, maximum, profile, token);
                buffered = null;
                token.ThrowIfCancellationRequested();
                if (messages.Count == 0 || session.Revision != link.ConnectionRevision)
                    continue;
                var verifyStart = LabTiming.WorkerStamp(profile);
                var current = fromBuffer
                    ? await link.IsCurrentConsumer(session.Revision, session.Created, session.ConsumerCreated, token)
                    : await link.IsCurrentGeneration(session.Revision, session.Created, token);
                if (!current)
                {
                    if (session.Revision != link.ConnectionRevision)
                        continue;
                    throw new InvalidOperationException("The JetStream consumer generation changed before registration.");
                }
                if (fault == WorkerFault.BatchCommitWithPartialAck && messages.Count < 2)
                    throw new InvalidDataException("Partial ACK fixture requires at least two ready messages.");
                var prepareStart = LabTiming.WorkerStamp(profile);
                var inputs = messages.Select(message =>
                {
                    var metadata = message.Metadata ?? throw new InvalidDataException("Broker metadata is missing.");
                    var payload = message.Data ?? [];
                    var cache = settings.ValidatedRecords;
                    var digest = cache is null ? null : LabBatch.Digest(payload);
                    var reused = digest is null ? null : cache!.Take(digest, payload);
                    settings.Telemetry?.Validation(reused is not null);
                    var item = reused ?? Parse(payload, settings);
                    return new RegistrationInput(checked((long)metadata.Sequence.Stream), item,
                        digest ?? item?.Digest ?? LabBatch.Digest(payload));
                }).ToArray();
                var prepared = LabTiming.WorkerStamp(profile);
                var start = System.Diagnostics.Stopwatch.GetTimestamp();
                var (results, commitReturnedUs, registration) = await store.RegisterBatch(session.Generation, inputs, token);
                settings.Telemetry?.Registration(System.Diagnostics.Stopwatch.GetElapsedTime(start), results, inputs);
                if (LabTiming.RangesEnabled)
                {
                    var outcomes = results.ToList();
                    var lastRegistered = outcomes.LastIndexOf("registered");
                    if (lastRegistered >= 0)
                    {
                        var firstRegistered = outcomes.IndexOf("registered");
                        LabTiming.Record("postgres_commit_batch", inputs[lastRegistered].Event!.Sequence, LabTiming.Milliseconds(start));
                        LabTiming.RecordRange("COMMITTED", inputs[firstRegistered].Event!.Sequence, inputs[lastRegistered].Event!.Sequence,
                            commitReturnedUs, settings.Telemetry is null ? null : settings.StreamId);
                    }
                }

                // Each reply still has its own broker confirmation. Overlap the bounded batch
                // only after PostgreSQL commits; the fault probes retain their ordered boundaries.
                var ackStart = LabTiming.WorkerStamp(profile);
                long?[]? ackSamples = null;
                if (fault == WorkerFault.DelayedAckAfterCommit)
                {
                    Console.WriteLine("SX_ACK_AFTER_COMMIT_WAIT");
                    await Task.Delay(TimeSpan.FromSeconds(3), token);
                }
                var checkStart = LabTiming.WorkerStamp(profile);
                if (fault != WorkerFault.SingleCommitWithoutAck &&
                    !await link.IsCurrentConsumer(session.Revision, session.Created, session.ConsumerCreated, token))
                {
                    if (session.Revision != link.ConnectionRevision)
                        continue;
                    throw new InvalidOperationException("The JetStream consumer changed after the database commit.");
                }
                if (fault is WorkerFault.None or WorkerFault.PauseAfterPrefetch)
                {
                    if (sampleEvery != 0 && ++registrationBatches % sampleEvery == 0)
                        ackSamples = new long?[messages.Count];
                    var confirmStart = LabTiming.WorkerStamp(profile);
                    var confirmations = Task.WhenAll(Enumerable.Range(0, messages.Count).Select(Confirm));
                    using var pullCancellation = prefetch ? CancellationTokenSource.CreateLinkedTokenSource(token) : null;
                    var nextPull = pullCancellation is null ? null :
                        FetchBatch(session.Consumer, maximum, profile, pullCancellation.Token);
                    try
                    {
                        await confirmations;
                    }
                    catch
                    {
                        if (nextPull is not null)
                        {
                            await pullCancellation!.CancelAsync();
                            try { await nextPull; }
                            catch (Exception error) when (error is NatsException or OperationCanceledException) { }
                        }
                        throw;
                    }
                    if (profile)
                    {
                        var confirmEnd = LabTiming.WorkerStamp(profile);
                        var trace = new RegistrationBatchTrace(inputs[0].BrokerSequence, inputs[^1].BrokerSequence,
                            pullStartedUs, fetchReturnedUs, commitReturnedUs, LabTiming.UtcMicroseconds());
                        LabTiming.RecordWorker(settings.StreamId, "registration", messages.Count, trace, ("wait_first", waitFirst),
                            ("fetch_more", fetchMore), ("verify_generation", prepareStart - verifyStart),
                            ("prepare", prepared - prepareStart), ("db_session", registration.Session),
                            ("db_state_lock", registration.StateLock), ("db_binding", registration.Binding),
                            ("db_write", registration.Write), ("db_insert", registration.Insert),
                            ("db_final_batch", registration.FinalBatch), ("db_commit", registration.Commit),
                            ("post_commit_consumer_check", confirmStart - checkStart), ("ack_confirm", confirmEnd - confirmStart),
                            ("ack", confirmEnd - ackStart));
                    }
                    if (ackSamples is not null)
                        LabTiming.RecordAckSample(settings.StreamId, inputs[0].BrokerSequence, inputs[^1].BrokerSequence, ackSamples);
                    if (nextPull is not null)
                    {
                        buffered = await nextPull;
                        if (fault == WorkerFault.PauseAfterPrefetch && buffered.Messages.Count != 0)
                        {
                            Console.WriteLine("SX_BUFFERED_BEFORE_REGISTRATION");
                            await Task.Delay(TimeSpan.FromSeconds(4), token);
                        }
                    }
                }
                else
                {
                    for (var index = 0; index < messages.Count; index++)
                        await Confirm(index);
                    return;
                }

                async Task Confirm(int index)
                {
                    if (session.Revision != link.ConnectionRevision)
                        return;
                    var message = messages[index];
                    var input = inputs[index];
                    var result = results[index];
                    var ack = false;
                    if (result == "waiting-for-predecessor")
                        await message.NakAsync(new AckOpts { NakDelay = TimeSpan.FromSeconds(1) }, token);
                    else if (fault is WorkerFault.None or WorkerFault.DelayedAckAfterCommit or WorkerFault.PauseAfterPrefetch ||
                             (fault == WorkerFault.BatchCommitWithPartialAck && index == 0))
                    {
                        var ackStart = LabTiming.Start();
                        var sampleStart = LabTiming.WorkerStamp(ackSamples is not null);
                        await message.AckAsync(new AckOpts { DoubleAck = true }, token);
                        if (ackSamples is not null)
                            ackSamples[index] = LabTiming.WorkerStamp(true) - sampleStart;
                        ack = true;
                        if (result == "registered" && input.Event is { } item)
                            LabTiming.Record("consumer_ack", item.Sequence, LabTiming.Milliseconds(ackStart));
                    }
                    if (settings.Telemetry is null)
                        Console.WriteLine(JsonSerializer.Serialize(new { sequence = input.BrokerSequence, result, ack }));
                    else if (result != "registered")
                        Console.WriteLine(JsonSerializer.Serialize(new { sequence = input.BrokerSequence, result, ack, stream = settings.StreamId }));
                }
            }
            catch (NatsException) when (fault == WorkerFault.None && !token.IsCancellationRequested)
            {
                buffered = null;
                session = null;
                await Task.Delay(200, token);
            }
        }
    }

    private static async Task<PulledBatch> FetchBatch(
        INatsJSConsumer consumer, int maximum, bool profile, CancellationToken token)
    {
        var messages = new List<INatsJSMsg<byte[]>>(maximum);
        var pullStartedUs = profile ? LabTiming.UtcMicroseconds() : 0;
        var started = LabTiming.WorkerStamp(profile);
        var first = await consumer.NextAsync(serializer: NatsRawSerializer<byte[]>.Default,
            opts: new NatsJSNextOpts { Expires = TimeSpan.FromSeconds(2) }, cancellationToken: token);
        if (first is null)
            return new(messages, 0, 0, pullStartedUs, 0);
        var firstReturned = LabTiming.WorkerStamp(profile);
        messages.Add(first);
        if (maximum > 1)
            await foreach (var message in consumer.FetchNoWaitAsync(new NatsJSFetchOpts { MaxMsgs = maximum - 1 },
                               NatsRawSerializer<byte[]>.Default, token))
                messages.Add(message);
        return new(messages, firstReturned - started, LabTiming.WorkerStamp(profile) - firstReturned, pullStartedUs,
            profile ? LabTiming.UtcMicroseconds() : 0);
    }

    private static async Task<WorkerConsumer?> Connect(JetStreamLink link, PostgresEventStore store, LabSettings settings,
        CancellationToken token, bool initialize = false)
    {
        var revision = link.ConnectionRevision;
        var stream = await link.EnsureStream(token);
        var generation = stream.Created.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
        if (revision != link.ConnectionRevision)
            return null;
        if (initialize)
            await store.Initialize(token);
        if (settings.JetStreamRetainUntilTrim)
            await store.BindBroker(generation, token);
        var consumer = await link.GetConsumer(stream.Created, token);
        return revision == link.ConnectionRevision ? new WorkerConsumer(revision, stream.Created, generation,
            consumer.Info.Created, consumer) : null;
    }

    private static EventInput? Parse(byte[] payload, LabSettings settings)
    {
        try
        {
            return EventInput.ParseRecord(payload, settings);
        }
        catch (Exception error) when (error is InvalidDataException or UnauthorizedAccessException or
                                      JsonException or FormatException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }
}
