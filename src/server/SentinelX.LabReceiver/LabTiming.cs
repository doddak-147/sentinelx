using System.Diagnostics;

namespace SentinelX.LabReceiver;

internal sealed class PublicationTiming
{
    internal double GateMs;
    internal double EnqueueMs;
    internal double AckMs;
    internal double GenerationMs;
}

internal readonly record struct RegistrationBatchTrace(long FirstBrokerSequence, long LastBrokerSequence,
    long PullStartedUs, long FetchReturnedUs, long CommitReturnedUs, long AckCompletedUs);

internal readonly record struct PublicationAckObservation(long Sequence, long EnqueueStarted, long Observed);

internal static class LabTiming
{
    internal static bool Enabled { get; } = Environment.GetEnvironmentVariable("SENTINELX_LAB_TIMINGS") == "1";
    internal static bool HttpEnabled { get; } = Enabled ||
        Environment.GetEnvironmentVariable("SENTINELX_LAB_HTTP_TIMINGS") == "1";
    internal static bool RangesEnabled { get; } = Enabled ||
        Environment.GetEnvironmentVariable("SENTINELX_LAB_RANGE_TIMINGS") == "1";
    private static bool WorkerEnabled { get; } = Environment.GetEnvironmentVariable("SENTINELX_LAB_WORKER_TIMINGS") == "1";
    internal static int AckSampleEvery { get; } =
        int.TryParse(Environment.GetEnvironmentVariable("SENTINELX_LAB_ACK_SAMPLE_EVERY"), out var sampleEvery)
        && sampleEvery is >= 1 and <= 1024 ? sampleEvery : 0;
    internal static int PubAckSampleEvery { get; } =
        int.TryParse(Environment.GetEnvironmentVariable("SENTINELX_LAB_PUBACK_SAMPLE_EVERY"), out var publicationSampleEvery)
        && publicationSampleEvery is >= 1 and <= 1024 ? publicationSampleEvery : 0;

    internal static bool ProfileWorker(LabSettings settings) =>
        WorkerEnabled && settings.Telemetry is not null && settings.DataClass == "synthetic";

    internal static long WorkerStamp(bool profile) => profile ? Stopwatch.GetTimestamp() : 0;

    internal static void RecordAckSample(string stream, long first, long last, long?[] samples)
    {
        var values = string.Join(',', samples.OfType<long>().Select(ticks =>
            FormattableString.Invariant($"{ticks * 1000.0 / Stopwatch.Frequency:F3}")));
        if (values.Length != 0)
            Console.WriteLine(FormattableString.Invariant($"SX_FLEET_ACK_SAMPLE {stream} {first} {last} {values}"));
    }

    internal static void RecordPubAckSample(string stream, long beganUs, long began, PublicationAckObservation[] samples)
    {
        var values = string.Join(',', samples.Select(sample => FormattableString.Invariant(
            $"{sample.Sequence}:{Stopwatch.GetElapsedTime(began, sample.EnqueueStarted).TotalMilliseconds:F3}:{Stopwatch.GetElapsedTime(began, sample.Observed).TotalMilliseconds:F3}")));
        Console.WriteLine(FormattableString.Invariant($"SX_FLEET_PUBACK_SAMPLE {stream} {beganUs} {values}"));
    }

    internal static void RecordWorker(string stream, string worker, int events, RegistrationBatchTrace? registration,
        params (string Stage, long Ticks)[] timings)
    {
        var values = string.Join(' ', timings.Select(timing => FormattableString.Invariant(
            $"{timing.Stage}={timing.Ticks * 1000.0 / Stopwatch.Frequency:F3}")));
        var batch = registration is { } trace ? FormattableString.Invariant(
            $" batch={trace.FirstBrokerSequence},{trace.LastBrokerSequence},{trace.PullStartedUs},{trace.FetchReturnedUs},{trace.CommitReturnedUs},{trace.AckCompletedUs}") : "";
        Console.WriteLine(FormattableString.Invariant($"SX_FLEET_STAGE {stream} {worker} {events}{batch} {values}"));
    }

    internal static long Start() => HttpEnabled ? Stopwatch.GetTimestamp() : 0;

    internal static double Milliseconds(long start) => HttpEnabled ? Stopwatch.GetElapsedTime(start).TotalMilliseconds : 0;

    internal static long UtcMicroseconds() => (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) / TimeSpan.TicksPerMicrosecond;

    internal static long CaptureCommitReturn(bool profile = false) => RangesEnabled || profile ? UtcMicroseconds() : 0;

    internal static void Record(string phase, long sequence, double milliseconds)
    {
        if (Enabled)
            Console.WriteLine(FormattableString.Invariant($"SX_TIMING {phase} {sequence} {milliseconds:F4}"));
    }

    internal static void RecordRange(string boundary, long first, long last, long commitReturnedUs, string? stream)
    {
        if (RangesEnabled)
        {
            if (stream is null)
                Console.WriteLine(FormattableString.Invariant($"SX_{boundary} {first} {last} {commitReturnedUs / 1000}"));
            else
                Console.WriteLine(FormattableString.Invariant(
                    $"SX_FLEET_{boundary} {stream} {first} {last} {commitReturnedUs} {UtcMicroseconds()}"));
        }
    }

    internal static void RecordReceived(IReadOnlyList<EventInput> events, long receivedAt)
        => RecordEventRanges("RECEIVED", events, receivedAt);

    internal static void RecordPublished(IReadOnlyList<EventInput> events)
        => RecordEventRanges("PUBLISHED", events, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

    private static void RecordEventRanges(string boundary, IReadOnlyList<EventInput> events, long timestamp)
    {
        var first = events[0].Sequence;
        var last = first;
        foreach (var item in events.Skip(1))
        {
            if (item.Sequence != last + 1)
            {
                Console.WriteLine($"SX_{boundary} {first} {last} {timestamp}");
                first = item.Sequence;
            }
            last = item.Sequence;
        }
        Console.WriteLine($"SX_{boundary} {first} {last} {timestamp}");
    }
}
