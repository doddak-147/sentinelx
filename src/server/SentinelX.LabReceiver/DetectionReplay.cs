using System.Text.Json;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record MatchEvidence(long Sequence, string EventId, string EventType, string EventTime,
    string? ProcessId, string? ProcessConfidence, string? ProcessStartEventId);
internal sealed record DetectionAlert(string Id, string Rule, string Version, string Severity, JsonElement Attack,
    IReadOnlyList<MatchEvidence> Evidence);
internal sealed record RuleOutcome(string Id, string Version, string Status, int Matches, int UnknownEvents,
    IReadOnlyList<string> MissingSources, IReadOnlyList<string>? MissingEventTypes = null);
internal sealed record SourceHealth(long Sequence, string EventId, string ObservedAt, string Status, string Reason,
    string? ChannelEpoch, string? PreviousEpoch, string? PreviousRecordId, string? GapSequence);
internal sealed record ReplayCoverage(long FirstSequence, long LastSequence, string Status,
    IReadOnlyList<SourceHealth> History, bool HistoryTruncated);
internal sealed record AnalysisReport(string Mode, string DataClass, long AsOfSequence, string RulePackSha256,
    IReadOnlyList<RuleOutcome> Rules, IReadOnlyList<DetectionAlert> Alerts, GraphSnapshot Graph,
    IReadOnlyList<SourceHealth>? SourceHealth = null, ReplayCoverage? Coverage = null);

internal sealed class WindowEvaluationTiming
{
    internal long Graph;
    internal long Prepare;
    internal long Rules;
}

internal static class DetectionReplay
{
    private const int GroupLimit = 2048;
    private const int AlertLimit = 2048;
    private sealed record Partial(long First, DetectionEvent[] Evidence);

    internal static (IReadOnlyList<DetectionAlert> Alerts, IReadOnlyList<RuleOutcome> Outcomes) EvaluateWindow(
        RegisteredSnapshot input, string agent, RulePack pack, string dataClass, long after, long ancestorLookback,
        WindowEvaluationTiming? timing)
    {
        var report = Analyze(input, agent, pack, dataClass, window: (after, ancestorLookback), timing: timing);
        return (report.Alerts, report.Rules);
    }

    internal static AnalysisReport Analyze(RegisteredSnapshot input, string agent, RulePack pack, string dataClass,
        long firstFindingSequence = 1, ReplayCoverage? coverage = null, (long After, long AncestorLookback)? window = null,
        WindowEvaluationTiming? timing = null)
    {
        var started = LabTiming.WorkerStamp(timing is not null);
        var actors = new Dictionary<long, ActorAttribution>();
        var parents = new Dictionary<string, string>(StringComparer.Ordinal);
        var graph = ProcessGraph.Build(agent, input.Sequence, input.Observations, dataClass, actors, parents);
        var prepareStart = LabTiming.WorkerStamp(timing is not null);
        var events = new List<DetectionEvent>(input.Records.Count);
        for (var index = 0; index < input.Records.Count; index++)
        {
            using var parsed = JsonDocument.Parse(input.Records[index]);
            var observation = input.Observations[index];
            events.Add(new DetectionEvent(observation, parsed.RootElement.Clone(), actors.GetValueOrDefault(observation.Sequence)));
        }

        var ordered = events.OrderBy(item => item.Observation.At).ThenBy(item => item.Observation.Sequence).ToArray();
        var starts = ordered.Where(item => item.Observation.Type == "process.start" && item.Actor is not null)
            .GroupBy(item => item.Actor!.Id).Where(group => group.Count() == 1)
            .ToDictionary(group => group.Key, group => group.Single());
        var sources = ordered.Select(item => item.Source).ToHashSet(StringComparer.Ordinal);
        var health = coverage?.History ?? events.Where(item => item.Observation.Type == "source.health")
            .Select(item => ReadHealth(item.Observation.Sequence, item.Observation.EventId, item.Record)).ToArray();
        var results = new List<RuleOutcome>();
        var alerts = new List<DetectionAlert>();
        var rulesStart = LabTiming.WorkerStamp(timing is not null);
        foreach (var rule in pack.Rules)
        {
            var outcome = Run(rule, ordered, sources, alerts, firstFindingSequence, parents, starts, window);
            results.Add(rule.Sources.Contains("sysmon") && outcome.Status == "no-match" &&
                (coverage is { Status: "partial" or "history-truncated" } ||
                    health.Any(item => item.Status != "available"))
                ? outcome with { Status = "insufficient-coverage" } : outcome);
        }
        if (timing is not null)
        {
            timing.Graph = prepareStart - started;
            timing.Prepare = rulesStart - prepareStart;
            timing.Rules = LabTiming.WorkerStamp(true) - rulesStart;
        }
        return new AnalysisReport("event-time-replay", dataClass, input.Sequence, pack.Hash, results, alerts, graph,
            health.Count == 0 ? null : health.TakeLast(100).ToArray(), coverage);
    }

    internal static SourceHealth ReadHealth(long sequence, string id, JsonElement record)
    {
        var payload = record.GetProperty("payload");
        return new SourceHealth(sequence, id, record.GetProperty("observed_at").GetString()!,
            payload.GetProperty("status").GetString()!, payload.GetProperty("reason").GetString()!,
            Text(record.GetProperty("source"), "channel_epoch"), Text(payload, "previous_epoch"),
            Text(payload, "previous_record_id"), Text(payload, "gap_sequence"));
    }

    private static string? Text(JsonElement item, string key) =>
        item.TryGetProperty(key, out var value) ? value.GetString() : null;

    private static RuleOutcome Run(DetectionRule rule, DetectionEvent[] events, HashSet<string> sources,
        List<DetectionAlert> alerts, long firstFindingSequence, Dictionary<string, string> parents,
        Dictionary<string, DetectionEvent> starts, (long After, long AncestorLookback)? window)
    {
        var missing = rule.Sources.Where(source => !sources.Contains(source)).ToArray();
        if (missing.Length > 0)
            return new RuleOutcome(rule.Id, rule.Version, "insufficient-coverage", 0, 0, missing);
        if (rule.Sources.Contains("sysmon"))
        {
            var available = events.Where(item => rule.Sources.Contains(item.Source))
                .Select(item => item.Observation.Type).ToHashSet(StringComparer.Ordinal);
            var missingTypes = rule.Steps.Select(step => step.Type).Distinct().Where(type => !available.Contains(type)).ToArray();
            if (missingTypes.Length > 0)
                return new RuleOutcome(rule.Id, rule.Version, "insufficient-coverage", 0, 0, [], missingTypes);
        }

        var countBefore = alerts.Count;
        var unknown = 0;
        var budgetExceeded = false;
        var groups = new Dictionary<string, Partial?[]>(StringComparer.Ordinal);
        var counter = rule.Threshold > 0 ? new CountWindow(rule, GroupLimit) : null;
        foreach (var item in events)
        {
            if (!rule.Sources.Contains(item.Source) || !rule.Steps.Any(step => step.Type == item.Observation.Type))
                continue;
            if (rule.Required.Any(field => item.Field(field) is null))
            {
                unknown++;
                continue;
            }

            var states = rule.Steps.Select(step => step.Type == item.Observation.Type ? step.Where.Evaluate(item) : Truth.False).ToArray();
            if (states.Contains(Truth.Unknown))
                unknown++;
            if (!states.Contains(Truth.True))
                continue;
            var inScope = window is null || item.Observation.At > window.Value.After;

            if (inScope && alerts.Count == AlertLimit)
            {
                budgetExceeded = true;
                break;
            }
            if (rule.Ancestor is not null)
            {
                if (!inScope)
                    continue;
                var evidence = new List<DetectionEvent> { item };
                var id = item.Actor?.Confidence == "confirmed" ? item.Actor.Id : null;
                var uncertain = false;
                for (var depth = 0; depth < rule.MaxDepth; depth++)
                {
                    if (id is null || !starts.ContainsKey(id) || !parents.TryGetValue(id, out var parent) ||
                        !starts.TryGetValue(parent, out var start) || !rule.Sources.Contains(start.Source) ||
                        window is { } live && (item.Observation.At - start.Observation.At > live.AncestorLookback ||
                            item.Observation.At - starts[id].Observation.At > live.AncestorLookback))
                    {
                        uncertain = true;
                        break;
                    }
                    id = parent;
                    evidence.Add(start);
                    var match = rule.Ancestor.Evaluate(start);
                    if (match == Truth.True)
                    {
                        if (evidence.Any(hit => hit.Observation.Sequence >= firstFindingSequence))
                            alerts.Add(Alert(rule, evidence.AsEnumerable().Reverse().ToArray()));
                        uncertain = false;
                        break;
                    }
                    uncertain |= match == Truth.Unknown;
                }
                if (uncertain)
                    unknown++;
                continue;
            }
            if (rule.Steps.Length == 1 && rule.Threshold == 0)
            {
                if (inScope && item.Observation.Sequence >= firstFindingSequence)
                    alerts.Add(Alert(rule, [item]));
                continue;
            }
            var parts = rule.GroupBy.Select(item.Field).ToArray();
            if (parts.Contains(null) || item.Observation.Boot == Guid.Empty.ToString("D"))
            {
                unknown++;
                continue;
            }
            var key = string.Join('/', parts);
            if (counter is not null)
            {
                var value = rule.DistinctBy is null ? item.Observation.Sequence : item.Field(rule.DistinctBy);
                if (value is null)
                {
                    unknown++;
                    continue;
                }
                if (!counter.TryAppend(key, value, item, out var evidence))
                {
                    budgetExceeded = true;
                    break;
                }
                if (inScope && evidence is not null && evidence.Any(hit => hit.Observation.Sequence >= firstFindingSequence))
                    alerts.Add(Alert(rule, evidence));
                continue;
            }
            if (!groups.TryGetValue(key, out var partials))
            {
                if (states[0] != Truth.True)
                    continue;
                if (groups.Count == GroupLimit)
                {
                    budgetExceeded = true;
                    break;
                }
                groups.Add(key, partials = new Partial?[rule.Steps.Length - 1]);
            }

            // Step states are updated from right to left so one event cannot fill successive steps.
            var at = item.Observation.At;
            for (var index = states.Length - 1; index > 0; index--)
            {
                if (states[index] != Truth.True || partials[index - 1] is not { } previous ||
                    at - previous.First > rule.Window)
                    continue;
                DetectionEvent[] evidence = [.. previous.Evidence, item];
                if (index == states.Length - 1)
                {
                    // Event time orders rule steps. Registration order determines when the evidence is in scope.
                    if (inScope && evidence.Any(hit => hit.Observation.Sequence >= firstFindingSequence))
                        alerts.Add(Alert(rule, evidence));
                }
                else if (partials[index] is null || previous.First >= partials[index]!.First)
                    partials[index] = new Partial(previous.First, evidence);
            }
            if (states[0] == Truth.True)
                partials[0] = new Partial(at, [item]);
        }
        var matches = alerts.Count - countBefore;
        return new RuleOutcome(rule.Id, rule.Version, budgetExceeded ? "budget-exceeded" :
            matches > 0 ? "matched" : unknown > 0 ? "insufficient-coverage" : "no-match",
            matches, unknown, []);
    }

    private static DetectionAlert Alert(DetectionRule rule, DetectionEvent[] input)
    {
        var evidence = input.Select(item => new MatchEvidence(item.Observation.Sequence, item.Observation.EventId,
            item.Observation.Type, item.Record.GetProperty("event_time").GetString()!,
            item.Actor?.Id, item.Actor?.Confidence, item.Actor?.StartEventId)).ToArray();
        var identity = LabBatch.Digest(LabBatch.Canonical(new
        {
            rule = rule.Id, hash = rule.Hash, mode = "event-time-replay",
            evidence = evidence.Select(item => item.EventId)
        }));
        return new DetectionAlert(identity, rule.Id, rule.Version, rule.Severity, rule.Attack, evidence);
    }
}
