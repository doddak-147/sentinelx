using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal static class LiveCommand
{
    internal static async Task<int> Run(string settingsPath, string dsn, string rulePath, bool once,
        CancellationToken stopping = default, LabSettings? enrollment = null, bool windowEngine = false)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        ConsoleCancelEventHandler interrupt = (_, args) =>
        {
            args.Cancel = true;
            stop.Cancel();
        };
        Console.CancelKeyPress += interrupt;
        try
        {
            var settings = enrollment ?? await LabSettings.Load(settingsPath);
            if (settings.RestoreGate is not null)
                throw new InvalidDataException("Recovery admission allows only commit receipt lookups.");
            if (settings.JetStreamPort == 0)
                throw new InvalidDataException("Live analysis requires a JetStream enrollment.");
            var pack = await RulePack.Read(rulePath, stop.Token, settings.TrustedRuleKey);
            var rule = windowEngine ? null : SelectRule(settings, pack);
            await using var store = new PostgresEventStore(dsn, settings);
            if (rule is null)
                await store.InitializeWindows(pack.Hash, stop.Token);
            else
                await store.InitializeLive(pack.Hash, stop.Token);
            await using var wakeup = !once && settings.LiveCommitWakeups ? new LiveWakeup(store) : null;
            if (!once)
                Console.WriteLine("live-ready");
            do
            {
                if (wakeup is not null)
                    await wakeup.Subscribe(stop.Token);
                var start = System.Diagnostics.Stopwatch.GetTimestamp();
                LiveProgress progress;
                try
                {
                    progress = rule is null ? await store.AnalyzeWindows(settings.AgentId, pack, stop.Token)
                        : await store.AnalyzeLive(rule, pack.Hash, stop.Token);
                }
                catch (NpgsqlException error) when (!once && error is not PostgresException &&
                    error.IsTransient && !stop.IsCancellationRequested)
                {
                    if (wakeup is not null)
                        await wakeup.DisposeAsync();
                    await Task.Delay(LiveWakeup.PollInterval, stop.Token);
                    continue;
                }
                settings.Telemetry?.Analysis(System.Diagnostics.Stopwatch.GetElapsedTime(start), progress);
                if (settings.Telemetry is not null && progress.RetainedWindowRows is { } rows)
                    Console.WriteLine(FormattableString.Invariant(
                        $"SX_FLEET_WINDOW {settings.StreamId} {progress.CommitReturnedUs} {LabTiming.UtcMicroseconds()} {rows} {string.Join(',', progress.FindingAnchors!)}"));
                if (progress.Processed > 0)
                {
                    LabTiming.Record(rule is null ? "window_analysis_commit" : "r09_analysis_commit",
                        progress.Checkpoint, LabTiming.Milliseconds(start));
                    LabTiming.RecordRange("ANALYZED", progress.Checkpoint - progress.Processed + 1, progress.Checkpoint,
                        progress.CommitReturnedUs, settings.Telemetry is null ? null : settings.StreamId);
                }
                if (once || (settings.Telemetry is null && (progress.Processed > 0 || progress.Findings > 0 || progress.ReviewItems > 0)))
                    Console.WriteLine(JsonSerializer.Serialize(progress, AnalysisCommand.Output));
                if (!once && progress.Processed == 0)
                {
                    if (wakeup is not null)
                        await wakeup.Wait(stop.Token);
                    else
                        await Task.Delay(LiveWakeup.PollInterval, stop.Token);
                }
            } while (!once);
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or NpgsqlException or
            InvalidOperationException or ArgumentException or JsonException or CryptographicException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(error is PostgresException pg ? $"Live database error ({pg.SqlState})." :
                error is NpgsqlException ? "Live database connection failed." : error.Message);
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= interrupt;
        }
    }

    internal static DetectionRule? SelectRule(LabSettings settings, RulePack pack)
    {
        var rule = LiveCorrelation.CompatibleRule(pack);
        if (rule is not null && settings.CaptureMode is not ("sysmon-channel" or "sysmon-xml-fixture"))
            throw new InvalidDataException("Live R09 requires a Sysmon enrollment.");
        return rule;
    }

    internal static async Task<int> Results(string settingsPath, string dsn, string rulePath, string? cursor)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var settings = await LabSettings.Load(settingsPath);
            var pack = await RulePack.Read(rulePath, timeout.Token, settings.TrustedRuleKey);
            if (SelectRule(settings, pack) is not null)
                throw new InvalidDataException("Use live-history and live-replay for the dedicated R09 worker.");
            var after = cursor is null ? 0 : long.Parse(cursor, NumberStyles.None, CultureInfo.InvariantCulture);
            await using var store = new PostgresEventStore(dsn, settings);
            var result = await store.ReadWindowResults(pack.Hash, after, timeout.Token);
            Console.WriteLine(JsonSerializer.Serialize(result, AnalysisCommand.Output));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or NpgsqlException or InvalidOperationException or
            ArgumentException or JsonException or CryptographicException or UnauthorizedAccessException or
            FormatException or OverflowException or OperationCanceledException)
        {
            Console.Error.WriteLine($"Live results unavailable ({error.GetType().Name}).");
            return 1;
        }
    }
}
