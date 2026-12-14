using System.Diagnostics;

namespace SentinelX.LabReceiver;

internal sealed class PublicationTiming
{
    internal double GateMs;
    internal double EnqueueMs;
    internal double AckMs;
    internal double GenerationMs;
}

internal static class LabTiming
{
    internal static bool Enabled { get; } = Environment.GetEnvironmentVariable("SENTINELX_LAB_TIMINGS") == "1";
    internal static bool HttpEnabled { get; } = Enabled ||
        Environment.GetEnvironmentVariable("SENTINELX_LAB_HTTP_TIMINGS") == "1";
    internal static bool RangesEnabled { get; } = Enabled ||
        Environment.GetEnvironmentVariable("SENTINELX_LAB_RANGE_TIMINGS") == "1";

    internal static long Start() => HttpEnabled ? Stopwatch.GetTimestamp() : 0;

    internal static double Milliseconds(long start) => HttpEnabled ? Stopwatch.GetElapsedTime(start).TotalMilliseconds : 0;

    internal static void Record(string phase, long sequence, double milliseconds)
    {
        if (Enabled)
            Console.WriteLine(FormattableString.Invariant($"SX_TIMING {phase} {sequence} {milliseconds:F4}"));
    }

    internal static void RecordRange(string boundary, long first, long last, string? stream = null)
    {
        if (RangesEnabled)
        {
            var label = stream is null ? $"SX_{boundary}" : $"SX_FLEET_{boundary} {stream}";
            Console.WriteLine(FormattableString.Invariant($"{label} {first} {last} {DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}"));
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
