using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using NATS.Client.Core;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal static class BrokerOnlyBenchmark
{
    private const int MaximumInputBytes = 256 * 1024 * 1024;
    private const int MaximumEvents = 150_000;
    private sealed record Member(string Settings, string Corpus);
    private sealed record Plan(int Rate, int Seconds, int RequestBatch, Member[] Members);
    private sealed record Source(JetStreamLink Link, EventInput[] Events);
    private sealed record Batch(int Count, double StartedMs, double ScheduledMs, double FinishedMs, double PublishMs,
        double EnqueueMs, double AckMs, double GenerationMs);

    internal static async Task<int> Run(string manifest)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(4));
        var token = timeout.Token;
        var sources = new List<Source>();
        try
        {
            using var file = File.OpenRead(manifest);
            using var input = LabBatch.ReadStrict(await LabBatch.ReadBoundedAsync(file, 64 * 1024, token));
            var plan = input.RootElement.Deserialize<Plan>(new JsonSerializerOptions(JsonSerializerDefaults.Web)
            {
                RespectRequiredConstructorParameters = true,
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
            });
            if (plan is null || plan.Rate is < 1 or > 5000 || plan.Seconds is < 1 or > 60 ||
                plan.RequestBatch is < 3 or > 240 || plan.Members is not { Length: >= 1 and <= 16 } ||
                (long)plan.Rate * plan.Seconds > MaximumEvents)
                throw new InvalidDataException("Invalid broker benchmark plan.");

            long bytesUsed = 0;
            var streamIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var member in plan.Members)
            {
                if (member is null || string.IsNullOrEmpty(member.Settings) || string.IsNullOrEmpty(member.Corpus))
                    throw new InvalidDataException("Each benchmark partition needs settings and a corpus.");
                var settings = await LabSettings.Load(member.Settings);
                if (settings.JetStreamPort == 0 || settings.DataClass != "synthetic" ||
                    !settings.JetStreamRetainUntilTrim || !streamIds.Add(settings.StreamId))
                    throw new InvalidDataException("The broker benchmark requires distinct synthetic JetStream enrollments with file retention.");
                await using var corpus = File.OpenRead(member.Corpus);
                if (corpus.Length < 1 || corpus.Length > MaximumInputBytes - bytesUsed)
                    throw new InvalidDataException("Benchmark corpus exceeds its byte budget.");
                var bytes = await LabBatch.ReadBoundedAsync(corpus, checked((int)(MaximumInputBytes - bytesUsed)), token);
                bytesUsed += bytes.Length;
                var events = new List<EventInput>();
                var previous = settings.GenesisHead;
                for (var start = 0; start < bytes.Length;)
                {
                    var end = Array.IndexOf(bytes, (byte)'\n', start);
                    if (end == -1 || events.Count >= settings.JetStreamMaxMessages)
                        throw new InvalidDataException("Expected a bounded corpus of newline-delimited records.");
                    var item = EventInput.ParseRecord(bytes.AsMemory(start, end - start), settings);
                    if (item.Sequence != events.Count + 1 || item.Previous != previous)
                        throw new InvalidDataException("The benchmark corpus does not extend its enrollment chain.");
                    events.Add(item);
                    previous = item.Head;
                    start = end + 1;
                }
                if (events.Count == 0 || events.Sum(item => (long)item.Bytes.Length) > 32 * 1024 * 1024)
                    throw new InvalidDataException("The benchmark partition exceeds its record or byte budget.");

                var link = new JetStreamLink(settings);
                sources.Add(new Source(link, events.ToArray()));
                var stream = await link.EnsureStream(token, createIfMissing: true);
                if (stream.State.Messages != 0 || stream.State.LastSeq != 0)
                    throw new InvalidDataException("Run the broker benchmark on fresh streams.");
            }

            var groups = plan.Rate * plan.Seconds / 3;
            for (var index = 0; index < sources.Count; index++)
            {
                var expected = 3 * (groups / sources.Count + (index < groups % sources.Count ? 1 : 0));
                if (sources[index].Events.Length != expected)
                    throw new InvalidDataException("The corpus sizes do not match the benchmark schedule.");
            }

            var startTick = Stopwatch.GetTimestamp() + Stopwatch.Frequency;
            var startUnixMs = DateTimeOffset.UtcNow.AddSeconds(1).ToUnixTimeMilliseconds();
            var perStream = (double)plan.Rate / sources.Count;
            var results = await Task.WhenAll(sources.Select(source =>
                Publish(source, plan.RequestBatch, perStream, startTick, token)));
            var samples = results.SelectMany(partition => partition).ToArray();
            var final = samples.Max(item => item.FinishedMs);
            var verified = 0;
            foreach (var source in sources)
            {
                var stream = await source.Link.EnsureStream(token);
                if (stream.State.Messages != source.Events.Length || stream.State.LastSeq != (ulong)source.Events.Length)
                    throw new InvalidDataException("Stored broker counts differ from the publication receipts.");
                verified += source.Events.Length;
            }
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                profile = "isolated-loopback-broker-publication",
                started_unix_ms = startUnixMs,
                target_eps = plan.Rate, seconds = plan.Seconds, partitions = sources.Count, request_batch = plan.RequestBatch,
                started_in_target = samples.Where(item => item.StartedMs <= plan.Seconds * 1000).Sum(item => item.Count),
                confirmed_in_target = samples.Where(item => item.FinishedMs <= plan.Seconds * 1000).Sum(item => item.Count),
                stored = verified,
                final_publish_ms = Math.Round(final, 3),
                processed_eps = Math.Round(verified * 1000 / final, 1),
                publish = Summary(samples.Select(item => item.PublishMs)),
                publish_enqueue = Summary(samples.Select(item => item.EnqueueMs)),
                publish_ack = Summary(samples.Select(item => item.AckMs)),
                publish_generation = Summary(samples.Select(item => item.GenerationMs)),
                scheduled_to_publish_start = Summary(samples.Select(item => item.StartedMs - item.ScheduledMs))
            }));
            return 0;
        }
        catch (Exception error) when (error is IOException or ArgumentException or JsonException or InvalidOperationException or
            InvalidDataException or OperationCanceledException or UnauthorizedAccessException or NatsException)
        {
            Console.Error.WriteLine($"Broker-only benchmark failed ({error.GetType().Name}): {error.Message}");
            return 1;
        }
        finally
        {
            foreach (var source in sources)
                await source.Link.DisposeAsync();
        }
    }

    private static async Task<List<Batch>> Publish(Source source, int batchSize, double rate, long began, CancellationToken token)
    {
        var results = new List<Batch>();
        for (var offset = 0; offset < source.Events.Length; offset += batchSize)
        {
            var due = TimeSpan.FromSeconds(offset / rate);
            var wait = due - Stopwatch.GetElapsedTime(began);
            if (wait > TimeSpan.Zero)
                await Task.Delay(wait, token);
            var batch = new ArraySegment<EventInput>(source.Events, offset, Math.Min(batchSize, source.Events.Length - offset));
            var started = Stopwatch.GetTimestamp();
            var timing = new PublicationTiming();
            var receipt = await source.Link.Publish(batch, token, timing);
            if (receipt.Receipts.Count != batch.Count || receipt.Receipts.Any(item => item.Status != LabBatch.BrokerAccepted))
                throw new InvalidDataException("The broker benchmark did not receive every original acceptance.");
            results.Add(new Batch(batch.Count, Stopwatch.GetElapsedTime(began, started).TotalMilliseconds,
                due.TotalMilliseconds, Stopwatch.GetElapsedTime(began).TotalMilliseconds,
                Stopwatch.GetElapsedTime(started).TotalMilliseconds, timing.EnqueueMs, timing.AckMs, timing.GenerationMs));
        }
        return results;
    }

    private static object Summary(IEnumerable<double> elapsed)
    {
        var sorted = elapsed.Order().ToArray();
        double At(double q) => Math.Round(sorted[(int)Math.Ceiling(q * sorted.Length) - 1], 3);
        return new { samples = sorted.Length, p50_ms = At(.50), p95_ms = At(.95), p99_ms = At(.99) };
    }
}
