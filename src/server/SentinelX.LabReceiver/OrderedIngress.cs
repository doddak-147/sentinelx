using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed class PublicationWaitException(bool busy, long? committedThrough = null, long? nextSequence = null) : Exception
{
    internal bool Busy => busy;
    internal long? CommittedThrough => committedThrough;
    internal long? NextSequence => nextSequence;
}

internal sealed class OrderedIngress(JetStreamLink broker, PostgresEventStore store, int maxUncommitted) : IDisposable
{
    private const int MaxWaitingBatches = 8;
    private static readonly TimeSpan GapBudget = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(100);
    private readonly SemaphoreSlim gate = new(1, 1);
    private TaskCompletionSource advanced = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private long revision = -1;
    private long through;
    private int waiting;

    internal async Task<LabReceiptBatch> Publish(IReadOnlyList<EventInput> events, long committed, string? binding, CancellationToken token,
        PublicationTiming timing)
    {
        var receipts = new List<LabReceipt>(events.Count);
        var next = 0;
        var admitted = false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        var waitingToken = deadline.Token;
        var waitingStarted = false;
        try
        {
            while (next < events.Count)
            {
                Task notification;
                var gateStart = LabTiming.Start();
                await gate.WaitAsync(waitingToken);
                timing.GateMs += LabTiming.Milliseconds(gateStart);
                try
                {
                    // Bound the sequence space we can attempt even if a previous
                    // publish succeeded without its receipt, or the receiver restarted.
                    if (events[next].Sequence > committed + maxUncommitted)
                    {
                        committed = Math.Max(committed, await store.ReadRegisteredThrough(waitingToken));
                        if (events[next].Sequence > committed + maxUncommitted)
                            throw new PublicationWaitException(busy: true, committed, events[next].Sequence);
                    }
                    var generation = await broker.VerifyPublication(binding, waitingToken);
                    waitingToken.ThrowIfCancellationRequested();
                    if (generation != revision)
                    {
                        through = committed;
                        revision = generation;
                    }
                    through = Math.Max(through, committed);
                    var end = next;
                    var candidate = through;
                    while (end < events.Count && events[end].Sequence <= candidate + 1 &&
                        events[end].Sequence <= committed + maxUncommitted)
                    {
                        candidate = Math.Max(candidate, events[end].Sequence);
                        end++;
                    }

                    if (end > next)
                    {
                        ReleaseWaiting(ref admitted);
                        var contiguous = next == 0 && end == events.Count ? events : events.Skip(next).Take(end - next).ToArray();
                        try
                        {
                            var confirmed = await broker.Publish(contiguous, waitingToken, timing, requiredRevision: generation, binding: binding);
                            receipts.AddRange(confirmed.Receipts);
                            next = end;
                            if (candidate > through)
                            {
                                through = candidate;
                                SignalAdvance();
                            }
                        }
                        catch
                        {
                            // The broker may have persisted only part of a window. Reconcile with the DB before advancing again.
                            revision = -1;
                            SignalAdvance();
                            throw;
                        }
                        continue;
                    }

                    if (!admitted)
                    {
                        if (Interlocked.Increment(ref waiting) > MaxWaitingBatches)
                        {
                            Interlocked.Decrement(ref waiting);
                            throw new PublicationWaitException(busy: true);
                        }
                        admitted = true;
                        LabTiming.Record("ingress_wait", events[next].Sequence, 0);
                    }
                    if (!waitingStarted)
                    {
                        deadline.CancelAfter(GapBudget);
                        waitingStarted = true;
                    }
                    notification = advanced.Task;
                }
                finally
                {
                    gate.Release();
                }

                try
                {
                    await notification.WaitAsync(PollInterval, waitingToken);
                }
                catch (TimeoutException)
                {
                    committed = await store.ReadRegisteredThrough(waitingToken);
                }
            }
            return new LabReceiptBatch(receipts);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new PublicationWaitException(busy: false);
        }
        finally
        {
            ReleaseWaiting(ref admitted);
        }
    }

    private void ReleaseWaiting(ref bool admitted)
    {
        if (!admitted)
            return;
        admitted = false;
        Interlocked.Decrement(ref waiting);
    }

    private void SignalAdvance()
    {
        var prior = advanced;
        advanced = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        prior.TrySetResult();
    }

    public void Dispose() => gate.Dispose();
}
