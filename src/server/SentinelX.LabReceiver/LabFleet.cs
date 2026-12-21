using System.Security.Cryptography;
using System.Text.Json;
using NATS.Client.Core;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal static class LabFleet
{
    internal sealed record Entry(string Settings, string WorkerDsn, string? LiveRule = null, bool WindowEngine = false);
    internal sealed record Member(Entry Files, LabSettings Settings);

    internal static async Task<List<Member>> Load(string path)
    {
        using var file = File.OpenRead(path);
        using var json = LabBatch.ReadStrict(await LabBatch.ReadBoundedAsync(file, 64 * 1024, CancellationToken.None));
        var entries = json.RootElement.Deserialize<Entry[]>(new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            RespectRequiredConstructorParameters = true,
            UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
        });
        if (entries is not { Length: >= 1 and <= 32 })
            throw new InvalidDataException("Provide one to 32 lab enrollments.");
        var members = new List<Member>();
        var agents = new HashSet<string>();
        var streams = new HashSet<string>();
        var fingerprints = new HashSet<string>();
        var ports = new HashSet<int>();
        var databases = new HashSet<(int, string)>();
        foreach (var entry in entries)
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.Settings) || string.IsNullOrWhiteSpace(entry.WorkerDsn))
                throw new InvalidDataException("Missing lab enrollment.");
            var settings = await LabSettings.Load(entry.Settings);
            if (settings.RestoreGate is not null)
                throw new InvalidDataException("A recovered receipt listener must start independently of a fleet.");
            if (entry.WindowEngine && (settings.DataClass != "synthetic" || string.IsNullOrWhiteSpace(entry.LiveRule)))
                throw new InvalidDataException("An explicit window engine requires a synthetic enrollment and a live rule pack.");
            if (settings.Port == 0 || settings.CommitStatusDsn is null || !settings.JetStreamOrderedIngress ||
                !agents.Add(settings.AgentId) || !streams.Add(settings.StreamId) || !ports.Add(settings.Port) ||
                !fingerprints.Add(settings.ClientFingerprint))
                throw new InvalidDataException("Each agent needs a unique identity, stream, fixed port and ordered receiver.");
            await using var worker = new PostgresEventStore(entry.WorkerDsn, settings);
            await using var lookup = new PostgresEventStore(settings.CommitStatusDsn, settings);
            if (worker.Target != lookup.Target || !databases.Add(worker.Target))
                throw new InvalidDataException("Worker and lookup must use the same dedicated database for each enrollment.");
            if (entry.LiveRule is not null)
            {
                LiveCommand.SelectRule(settings, await RulePack.Read(entry.LiveRule, CancellationToken.None, settings.TrustedRuleKey));
            }
            members.Add(new Member(entry, settings));
        }
        return members;
    }

    internal static async Task<int> Run(string path, Func<LabSettings, long, CancellationToken, Task> serve)
    {
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        try
        {
            var members = await Load(path);
            await Task.WhenAll(members.Select(member => RunMember(member, serve, stop.Token)));
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        catch (Exception error) when (error is IOException or InvalidDataException or ArgumentException or JsonException
            or InvalidOperationException or UnauthorizedAccessException or CryptographicException)
        {
            Console.Error.WriteLine($"Fleet configuration rejected ({error.GetType().Name}).");
            return 1;
        }
    }

    private static async Task RunMember(Member member, Func<LabSettings, long, CancellationToken, Task> serve,
        CancellationToken token)
    {
        var (files, settings) = member;
        settings.Telemetry = new FleetTelemetry(settings);
        settings.ValidatedRecords = new ValidatedRecordCache();
        var tasks = new List<Task>
        {
            Supervise("telemetry", () => settings.Telemetry.Report(files.WorkerDsn, token)),
            Supervise("receiver", () => serve(settings, 0, token)),
            Supervise("worker", () => IngestWorker.Run(settings, files.WorkerDsn, WorkerFault.None, token))
        };
        if (files.LiveRule is { } rule)
            tasks.Add(Supervise("live", () => LiveCommand.Run(files.Settings, files.WorkerDsn, rule, false, token,
                settings, files.WindowEngine)));
        await Task.WhenAll(tasks);

        async Task Supervise(string component, Func<Task> run)
        {
            var delay = 250;
            while (!token.IsCancellationRequested)
            {
                try { await run(); }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { return; }
                catch (Exception error) when (error is IOException or NpgsqlException or NatsException or
                    InvalidOperationException or InvalidDataException or OperationCanceledException or
                    CryptographicException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
                {
                    Console.Error.WriteLine($"{settings.StreamId} {component} {error.GetType().Name}");
                }
                if (!token.IsCancellationRequested)
                {
                    Console.Error.WriteLine($"{settings.StreamId} {component} retry in {delay} ms");
                    await Task.Delay(delay, token);
                    delay = Math.Min(delay * 2, 5000);
                }
            }
        }
    }
}
