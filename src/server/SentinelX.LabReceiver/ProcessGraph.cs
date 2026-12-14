using System.Globalization;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record GraphObservation(long Sequence, string EventId, string Type, string Boot, long At,
    long? Pid, long? Created, long? ParentPid, long? ParentCreated, string? Image,
    string? FileId, string? Scope, string? Transport, string? Port, string? SourceGuid, string? ParentSourceGuid);

internal sealed record GraphNode(string Id, string Type, string Label, string? BootId = null, long? Pid = null,
    string? CreatedAt = null, string? ExitedAt = null, string? StartEventId = null, string? ExitEventId = null,
    bool? IdentityConflict = null);

internal sealed record GraphEdge(long Sequence, string EventId, string Type, string ActorId, string TargetId,
    string Confidence, string Reason, string ActorStartEventId, string? ActorExitEventId);

internal sealed record UnresolvedRelation(long Sequence, string EventId, string Type, string BootId,
    long? CandidatePid, string Reason, int CandidateCount);

internal sealed record GraphSnapshot(long AsOfSequence, IReadOnlyList<GraphNode> Nodes, IReadOnlyList<GraphEdge> Edges,
    IReadOnlyList<UnresolvedRelation> Unresolved, int OmittedNodes, int OmittedEdges, int OmittedUnresolved, string DataClass);

internal sealed record ActorAttribution(string Id, string Confidence, string StartEventId);

internal static class ProcessGraph
{
    private const int NodeLimit = 200;
    private const int EdgeLimit = 500;
    private static readonly string UnknownBoot = Guid.Empty.ToString("D");

    private readonly record struct PidKey(string Boot, long Pid);
    private readonly record struct ProcessKey(PidKey Pid, long Created);
    private readonly record struct SourceKey(string Boot, string Guid);
    private readonly record struct Resolution(Lifetime? Process, string Reason, int Count);

    private sealed class Lifetime(ProcessKey key, string id, GraphObservation start)
    {
        internal ProcessKey Key { get; } = key;
        internal string Id { get; } = id;
        internal GraphObservation Start { get; } = start;
        internal string? Image { get; set; } = start.Image;
        internal GraphObservation? Exit { get; set; }
        internal bool Conflict { get; set; }
        internal long Through => Exit?.At ?? long.MaxValue;
    }

    // A query counts starts and ends with binary searches. A prefix index finds the sole
    // active lifetime when the count is one, without scanning all instances of a reused PID.
    private sealed class LifetimeIndex
    {
        private readonly Lifetime[] latestEnd;
        private readonly long[] starts;
        private readonly long[] ends;
        private readonly long[] unlinkedExits;

        internal LifetimeIndex(IEnumerable<Lifetime> instances, IEnumerable<long> exits)
        {
            var ordered = instances.OrderBy(item => item.Key.Created).ToArray();
            starts = ordered.Select(item => item.Key.Created).ToArray();
            ends = ordered.Select(item => item.Through).Order().ToArray();
            unlinkedExits = exits.Order().ToArray();
            latestEnd = new Lifetime[ordered.Length];
            var candidate = ordered[0];
            for (var index = 0; index < ordered.Length; index++)
            {
                if (ordered[index].Through > candidate.Through)
                    candidate = ordered[index];
                latestEnd[index] = candidate;
            }
        }

        internal Resolution At(long at)
        {
            var started = CountBefore(starts, at, inclusive: true);
            var ended = CountBefore(ends, at, inclusive: false);
            var count = started - ended;
            return count switch
            {
                0 => new Resolution(null, "no-active-lifetime", 0),
                1 when latestEnd[started - 1].Conflict => new Resolution(null, "conflicting-process-evidence", 1),
                1 => ResolveUnique(latestEnd[started - 1], at),
                _ => new Resolution(null, "ambiguous-pid", count)
            };
        }

        private Resolution ResolveUnique(Lifetime process, long at)
        {
            var exits = CountBefore(unlinkedExits, at, inclusive: true);
            return exits != 0 && unlinkedExits[exits - 1] >= process.Key.Created ?
                new Resolution(null, "unlinked-exit", 1) : new Resolution(process, "single-observed-lifetime", 1);
        }

        private static int CountBefore(long[] sorted, long tick, bool inclusive)
        {
            var low = 0;
            var high = sorted.Length;
            while (low < high)
            {
                var middle = low + (high - low) / 2;
                if (sorted[middle] < tick || (inclusive && sorted[middle] == tick))
                    low = middle + 1;
                else
                    high = middle;
            }
            return low;
        }
    }

    internal static GraphSnapshot Build(string agent, long sequence, IReadOnlyList<GraphObservation> observations, string dataClass,
        Dictionary<long, ActorAttribution>? attributions = null, Dictionary<string, string>? confirmedParents = null)
    {
        var instances = BuildLifetimes(agent, observations);
        var sourceIds = new Dictionary<SourceKey, Lifetime>();
        foreach (var item in instances.Values)
        {
            if (item.Start.SourceGuid is not { } guid)
                continue;
            if (!sourceIds.TryAdd(new SourceKey(item.Start.Boot, guid), item))
            {
                sourceIds[new SourceKey(item.Start.Boot, guid)].Conflict = true;
                item.Conflict = true;
            }
        }
        LinkExits(observations, instances, sourceIds);
        var unlinkedExits = observations.Where(item => item.Type == "process.exit" && item.Pid is > 0 &&
                item.Created is null && item.SourceGuid is null)
            .ToLookup(item => new PidKey(item.Boot, item.Pid!.Value), item => item.At);
        var timeline = instances.Values.GroupBy(item => item.Key.Pid)
            .ToDictionary(group => group.Key, group => new LifetimeIndex(group, unlinkedExits[group.Key]));
        var nodes = new Dictionary<string, GraphNode>(StringComparer.Ordinal);
        foreach (var item in instances.Values)
            nodes.Add(item.Id, new GraphNode(item.Id, "process", item.Image ?? "Process",
                item.Key.Pid.Boot, item.Key.Pid.Pid, Timestamp(item.Key.Created),
                item.Exit is null ? null : Timestamp(item.Exit.At), item.Start.EventId, item.Exit?.EventId, item.Conflict));

        var edges = new List<GraphEdge>();
        var unresolved = new List<UnresolvedRelation>();
        foreach (var item in observations)
        {
            if (attributions is not null)
            {
                var creation = item.Type == "process.start" ? item.Created ?? item.At : item.Created;
                var actorLookup = Resolve(item.Pid, creation, item.SourceGuid, item.Boot, item.At, instances, timeline, sourceIds);
                if (actorLookup.Process is { } attributed)
                    attributions.Add(item.Sequence, new ActorAttribution(attributed.Id,
                        creation.HasValue || item.SourceGuid is not null ? "confirmed" : "inferred", attributed.Start.EventId));
            }
            var relation = item.Type switch
            {
                "process.start" when item.ParentPid is not null => "spawned",
                "file.create" => "created",
                "network.connect" => "connected-to",
                _ => null
            };
            if (relation is null)
                continue;

            var parent = relation == "spawned";
            var pid = parent ? item.ParentPid : item.Pid;
            var created = parent ? item.ParentCreated : item.Created;
            var guid = parent ? item.ParentSourceGuid : item.SourceGuid;
            var resolution = Resolve(pid, created, guid, item.Boot, item.At, instances, timeline, sourceIds);
            if (parent && resolution.Process is { } potential && potential.Key.Created >= item.At)
                resolution = new Resolution(null, "parent-not-observed-earlier", resolution.Count);
            if (resolution.Process is not { } actor)
            {
                unresolved.Add(new UnresolvedRelation(item.Sequence, item.EventId, relation,
                    item.Boot, pid, resolution.Reason, resolution.Count));
                continue;
            }

            GraphNode target;
            if (parent)
            {
                if (item.Pid is not { } child ||
                    !instances.TryGetValue(new ProcessKey(new PidKey(item.Boot, child), item.Created ?? item.At), out var childProcess) ||
                    childProcess.Conflict)
                {
                    unresolved.Add(new UnresolvedRelation(item.Sequence, item.EventId, relation,
                        item.Boot, pid, "unverified-child-instance", 0));
                    continue;
                }
                target = nodes[childProcess.Id];
                if (created.HasValue || guid is not null)
                    confirmedParents?.TryAdd(childProcess.Id, actor.Id);
            }
            else if (relation == "created")
            {
                var fileId = item.FileId ?? throw new InvalidDataException("File observation is missing its fixture identity.");
                target = new GraphNode(StableId("file", agent, item.Boot, item.Scope ?? "unclassified", fileId),
                    "file", fileId, item.Boot);
            }
            else
            {
                var scope = item.Scope ?? "unclassified";
                var transport = item.Transport ?? "unknown";
                var port = item.Port ?? "unspecified";
                target = new GraphNode(StableId("network", agent, scope, transport, port),
                    "network-scope", $"{scope} {transport}/{port}");
            }
            nodes.TryAdd(target.Id, target);
            edges.Add(new GraphEdge(item.Sequence, item.EventId, relation, actor.Id, target.Id,
                created.HasValue || guid is not null ? "confirmed" : "inferred", resolution.Reason,
                actor.Start.EventId, actor.Exit?.EventId));
        }

        return Limit(sequence, nodes, edges, unresolved, instances.Values, dataClass);
    }

    private static Dictionary<ProcessKey, Lifetime> BuildLifetimes(string agent, IReadOnlyList<GraphObservation> events)
    {
        var result = new Dictionary<ProcessKey, Lifetime>();
        foreach (var item in events)
        {
            if (item.Type != "process.start" || item.Pid is not > 0 ||
                (item.SourceGuid is not null && item.Boot == UnknownBoot))
                continue;
            var key = new ProcessKey(new PidKey(item.Boot, item.Pid.Value), item.Created ?? item.At);
            if (result.TryGetValue(key, out var known))
            {
                known.Conflict |= item.Image is not null && known.Image is not null &&
                    !string.Equals(item.Image, known.Image, StringComparison.OrdinalIgnoreCase);
                known.Conflict |= item.SourceGuid != known.Start.SourceGuid;
                known.Image ??= item.Image;
                continue;
            }
            result.Add(key, new Lifetime(key, StableId("process", agent, item.Boot,
                key.Pid.Pid.ToString(CultureInfo.InvariantCulture), key.Created.ToString(CultureInfo.InvariantCulture)), item));
        }
        return result;
    }

    private static void LinkExits(IReadOnlyList<GraphObservation> events, Dictionary<ProcessKey, Lifetime> instances,
        Dictionary<SourceKey, Lifetime> sourceIds)
    {
        foreach (var item in events)
        {
            if (item.Type != "process.exit" || item.Pid is not > 0)
                continue;
            var process = item.SourceGuid is { } guid ? sourceIds.GetValueOrDefault(new SourceKey(item.Boot, guid)) :
                item.Created is { } created ? instances.GetValueOrDefault(new ProcessKey(new PidKey(item.Boot, item.Pid.Value), created)) : null;
            if (process is null || (process.Conflict && item.SourceGuid is not null) || process.Key.Pid.Pid != item.Pid ||
                process.Key.Created > item.At || (item.Created.HasValue && item.Created.Value != process.Key.Created))
                continue;
            if (process.Exit is null || item.At < process.Exit.At)
                process.Exit = item;
        }
    }

    private static Resolution Resolve(long? pid, long? created, string? guid, string boot, long at,
        Dictionary<ProcessKey, Lifetime> instances, Dictionary<PidKey, LifetimeIndex> timeline, Dictionary<SourceKey, Lifetime> sourceIds)
    {
        if (pid is not > 0)
            return new Resolution(null, "missing-process-evidence", 0);
        if (guid is not null)
        {
            if (boot == UnknownBoot)
                return new Resolution(null, "unconfirmed-boot", 0);
            if (!sourceIds.TryGetValue(new SourceKey(boot, guid), out var source))
                return new Resolution(null, "missing-process-guid-observation", 0);
            if (source.Conflict || source.Key.Pid.Pid != pid || (created.HasValue && source.Key.Created != created.Value))
                return new Resolution(null, "conflicting-process-evidence", 1);
            return at < source.Key.Created || at > source.Through
                ? new Resolution(null, "outside-process-lifetime", 0)
                : new Resolution(source, "matched-process-guid", 1);
        }
        var key = new PidKey(boot, pid.Value);
        if (created is { } time)
        {
            if (!instances.TryGetValue(new ProcessKey(key, time), out var match))
                return new Resolution(null, "missing-creation-observation", 0);
            if (at < time || at > match.Through)
                return new Resolution(null, "outside-process-lifetime", 0);
            return match.Conflict ? new Resolution(null, "conflicting-process-evidence", 1) :
                new Resolution(match, "matched-creation-time", 1);
        }
        return timeline.TryGetValue(key, out var found) ? found.At(at) : new Resolution(null, "no-active-lifetime", 0);
    }

    private static GraphSnapshot Limit(long sequence, Dictionary<string, GraphNode> nodes, List<GraphEdge> edges,
        List<UnresolvedRelation> unresolved, IEnumerable<Lifetime> instances, string dataClass)
    {
        var selected = new HashSet<string>(StringComparer.Ordinal);
        var relationships = new List<GraphEdge>();
        for (var index = edges.Count - 1; index >= 0 && relationships.Count < EdgeLimit; index--)
        {
            var edge = edges[index];
            var needed = new[] { edge.ActorId, edge.TargetId }.Distinct(StringComparer.Ordinal).Count(id => !selected.Contains(id));
            if (selected.Count + needed > NodeLimit)
                continue;
            selected.Add(edge.ActorId);
            selected.Add(edge.TargetId);
            relationships.Add(edge);
        }
        foreach (var item in instances.OrderByDescending(instance => instance.Start.Sequence))
        {
            if (selected.Count == NodeLimit)
                break;
            selected.Add(item.Id);
        }
        relationships.Reverse();
        return new GraphSnapshot(sequence, selected.Order(StringComparer.Ordinal).Select(id => nodes[id]).ToArray(),
            relationships, unresolved.TakeLast(EdgeLimit).ToArray(),
            nodes.Count - selected.Count, edges.Count - relationships.Count, Math.Max(0, unresolved.Count - EdgeLimit), dataClass);
    }

    private static string Timestamp(long ticks) => new DateTime(ticks, DateTimeKind.Utc).ToString("O", CultureInfo.InvariantCulture);

    private static string StableId(string type, params string[] fields) => type + ":" + LabBatch.Digest(LabBatch.Canonical(fields));
}
