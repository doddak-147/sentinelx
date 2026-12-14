using System.Text.Json;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record LiveHit(long Sequence, string Id, long At, uint Pid, int Step);
internal sealed record LiveFinding(string Id, string Boot, string ProcessGuid, LiveHit[] Evidence);
internal sealed record LiveChange(string? ReviewReason = null, LiveFinding? Finding = null,
    string? RecheckId = null, LiveHit? ClosingHit = null);

internal sealed class LiveBoot
{
    public long Maximum { get; set; }
    public Dictionary<string, List<LiveHit>> Actors { get; init; } = [];
}

internal sealed class LiveCorrelation
{
    internal const int BatchSize = 128;
    private const int MaxBoots = 64;
    private const int MaxHitsPerActor = 64;
    private const int MaxHitsPerBoot = 4096;
    private const int MaxBufferedHits = 8192;
    private const long AllowedDelay = 30 * TimeSpan.TicksPerSecond;
    private const long FutureTolerance = 5 * TimeSpan.TicksPerMinute;
    private static readonly string UnknownBoot = Guid.Empty.ToString("D");
    private readonly DetectionRule rule;
    private readonly Dictionary<string, LiveBoot> boots;
    private readonly Dictionary<string, int> hitCounts;
    private readonly HashSet<string> retired;
    private int bufferedHits;
    internal List<string> NewlyRetired { get; } = [];

    internal LiveCorrelation(DetectionRule rule, Dictionary<string, LiveBoot> state, HashSet<string> retired)
    {
        this.rule = rule;
        boots = state;
        this.retired = retired;
        hitCounts = boots.ToDictionary(item => item.Key, item => item.Value.Actors.Values.Sum(hits => hits.Count));
        bufferedHits = hitCounts.Values.Sum();
    }

    internal static DetectionRule RequireRule(RulePack pack)
    {
        return CompatibleRule(pack) ?? throw new InvalidDataException("Live history requires the Sysmon R09 sequence rule.");
    }

    internal static DetectionRule? CompatibleRule(RulePack pack) =>
        pack.Rules is [var rule] && rule.Id == "SX-R09" && rule.Sources is ["sysmon"] &&
        rule.Steps.Select(step => step.Type).SequenceEqual(new[] { "process.start", "file.create", "network.connect" }) &&
        rule.GroupBy.ToHashSet(StringComparer.Ordinal).SetEquals(new[] { "agent_id", "boot_id", "process.entity_id" }) &&
        rule.Required.ToHashSet(StringComparer.Ordinal).SetEquals(new[] { "event_time", "process.entity_id" }) ? rule : null;

    internal LiveChange Add(long sequence, byte[] bytes, DateTime receivedUtc)
    {
        using var document = JsonDocument.Parse(bytes);
        var record = document.RootElement;
        if (record.GetProperty("source").GetProperty("kind").GetString() != "sysmon")
            return new LiveChange();
        var boot = record.GetProperty("boot_id").GetString()!;
        if (boot == UnknownBoot)
            return new LiveChange("unconfirmed-boot");
        if (!LabBatch.TryParseTimestamp(record.GetProperty("event_time").GetString(), out var time))
            throw new InvalidDataException("Registered event time is invalid.");
        var at = time.UtcTicks;
        if (at > receivedUtc.Ticks + FutureTolerance)
            return new LiveChange("future-clock");
        if (retired.Contains(boot))
            return new LiveChange("retired-boot");
        if (boots.TryGetValue(boot, out var current) && at < current.Maximum - AllowedDelay)
            return new LiveChange("late");

        // A complete rule window plus the reorder allowance has passed for these other boots.
        var closedBefore = at - rule.Window - AllowedDelay;
        foreach (var (other, state) in boots)
        {
            if (other == boot || state.Maximum >= closedBefore)
                continue;
            bufferedHits -= hitCounts[other];
            hitCounts.Remove(other);
            boots.Remove(other);
            retired.Add(other);
            NewlyRetired.Add(other);
        }
        if (!boots.TryGetValue(boot, out var bootState))
        {
            if (boots.Count >= MaxBoots)
                return new LiveChange("boot-limit");
            boots.Add(boot, bootState = new LiveBoot());
            hitCounts.Add(boot, 0);
        }
        bootState.Maximum = Math.Max(bootState.Maximum, at);
        var earliest = bootState.Maximum - AllowedDelay - rule.Window;
        var removed = 0;
        foreach (var (key, hits) in bootState.Actors)
        {
            removed += hits.RemoveAll(hit => hit.At < earliest);
            if (hits.Count == 0)
                bootState.Actors.Remove(key);
        }
        hitCounts[boot] -= removed;
        bufferedHits -= removed;

        var process = record.GetProperty("process");
        var guid = process.GetProperty("source_guid").GetString()!;
        var type = record.GetProperty("type").GetString();
        var step = Array.FindIndex(rule.Steps, item => item.Type == type);
        var stepMatched = step >= 0 && rule.Steps[step].Where.Evaluate(field =>
            DetectionEvent.Field(record, field, guid)) == Truth.True;
        if (type is "file.create" or "network.connect" && !stepMatched)
            return new LiveChange();
        var unqualifiedStart = type == "process.start" && !stepMatched;
        if (unqualifiedStart)
            step = -2;
        var pid = process.GetProperty("pid").GetUInt32();
        var id = record.GetProperty("event_id").GetString()!;
        if (!bootState.Actors.TryGetValue(guid, out var actor))
            bootState.Actors.Add(guid, actor = []);
        if (actor.Count >= MaxHitsPerActor || hitCounts[boot] >= MaxHitsPerBoot || bufferedHits >= MaxBufferedHits)
        {
            if (actor.Count == 0)
                bootState.Actors.Remove(guid);
            return new LiveChange("state-limit");
        }
        var observed = new LiveHit(sequence, id, at, pid, step);
        actor.Add(observed);
        hitCounts[boot]++;
        bufferedHits++;
        var starts = actor.Where(hit => hit.Step is 0 or -2).OrderBy(hit => hit.Sequence).ToArray();
        if (starts.Length == 0)
            return new LiveChange();
        var start = starts[0];
        var findingId = LabBatch.Digest(LabBatch.Canonical(new { mode = "live", rule = rule.Hash, start = start.Id }));
        if (starts.Any(hit => hit.Pid != start.Pid || hit.At != start.At || hit.Step != start.Step))
            return new LiveChange("conflicting-process-guid", RecheckId: findingId);
        if (start.Step != 0)
            return new LiveChange();

        LiveHit? created = null;
        LiveFinding? finding = null;
        foreach (var hit in actor.Where(hit => hit.Pid == start.Pid).OrderBy(hit => hit.At).ThenBy(hit => hit.Sequence))
        {
            if (hit.At < start.At || hit.At == start.At && hit.Sequence <= start.Sequence)
                continue;
            if (hit.At - start.At > rule.Window || hit.Step == -1)
                break;
            if (hit.Step == 1)
                created ??= hit;
            if (hit.Step == 2 && created is not null)
            {
                finding = new LiveFinding(findingId, boot, guid, [start, created, hit]);
                break;
            }
        }
        // Only a termination belonging to this lifetime can invalidate its persisted evidence.
        if (type == "process.exit" && pid == start.Pid && (at, sequence).CompareTo((start.At, start.Sequence)) > 0)
            return new LiveChange(Finding: finding, RecheckId: findingId, ClosingHit: observed);
        return new LiveChange(Finding: finding);
    }
}
