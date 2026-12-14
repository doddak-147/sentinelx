namespace SentinelX.LabReceiver;

// In a fleet process the receiver and worker share one cache per enrollment.
// This is a short-lived handoff for validation results. Registration still checks
// sequence, chain and channel continuity in the transaction.
internal sealed class ValidatedRecordCache
{
    private const int RecordLimit = 512;
    private const int ByteLimit = 2 * 1024 * 1024;
    private readonly object gate = new();
    private readonly LinkedList<EventInput> insertionOrder = [];
    private readonly Dictionary<string, LinkedListNode<EventInput>> byDigest = new(StringComparer.Ordinal);
    private int bytes;

    internal void Remember(EventInput item)
    {
        lock (gate)
        {
            if (byDigest.ContainsKey(item.Digest))
                return;
            while (byDigest.Count >= RecordLimit || bytes + item.Bytes.Length > ByteLimit)
                Remove(insertionOrder.First!);
            byDigest.Add(item.Digest, insertionOrder.AddLast(item));
            bytes += item.Bytes.Length;
        }
    }

    internal EventInput? Take(string digest, byte[] bytes)
    {
        lock (gate)
        {
            if (!byDigest.TryGetValue(digest, out var node) || !bytes.AsSpan().SequenceEqual(node.Value.Bytes))
                return null;
            Remove(node);
            return node.Value;
        }
    }

    private void Remove(LinkedListNode<EventInput> node)
    {
        bytes -= node.Value.Bytes.Length;
        byDigest.Remove(node.Value.Digest);
        insertionOrder.Remove(node);
    }
}
