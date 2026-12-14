namespace SentinelX.LabReceiver;

// Events arrive in (event time, sequence) order. Keeping the most recent K distinct
// values is sufficient because every older occurrence expires before these K.
internal sealed class CountWindow(DetectionRule rule, int groupLimit)
{
    private sealed class Entry(string key, object value, DetectionEvent item)
    {
        internal string Key => key;
        internal object Value => value;
        internal DetectionEvent Event => item;
        internal LinkedListNode<Entry> ByTime { get; set; } = null!;
        internal LinkedListNode<Entry> ByGroup { get; set; } = null!;
    }

    private sealed class Group
    {
        internal LinkedList<Entry> Hits { get; } = [];
        internal Dictionary<object, Entry> Latest { get; } = [];
    }

    private readonly LinkedList<Entry> chronological = [];
    private readonly Dictionary<string, Group> groups = new(StringComparer.Ordinal);

    internal bool TryAppend(string key, object value, DetectionEvent item, out DetectionEvent[]? evidence)
    {
        evidence = null;
        while (chronological.First is { } oldest && item.Observation.At - oldest.Value.Event.Observation.At > rule.Window)
        {
            var expired = groups[oldest.Value.Key];
            Remove(expired, oldest.Value);
            if (expired.Hits.Count == 0)
                groups.Remove(oldest.Value.Key);
        }
        if (!groups.TryGetValue(key, out var group))
        {
            if (groups.Count >= groupLimit)
                return false;
            groups.Add(key, group = new Group());
        }
        if (group.Latest.TryGetValue(value, out var previous))
            Remove(group, previous);
        else if (group.Hits.Count == rule.Threshold)
            Remove(group, group.Hits.First!.Value);
        if (chronological.Count >= 8192)
            return false;
        var entry = new Entry(key, value, item);
        entry.ByTime = chronological.AddLast(entry);
        entry.ByGroup = group.Hits.AddLast(entry);
        group.Latest.Add(value, entry);
        if (group.Hits.Count == rule.Threshold)
            evidence = group.Hits.Select(hit => hit.Event).ToArray();
        return true;
    }

    private void Remove(Group group, Entry entry)
    {
        group.Latest.Remove(entry.Value);
        chronological.Remove(entry.ByTime);
        group.Hits.Remove(entry.ByGroup);
    }
}
