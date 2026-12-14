using System.Text.Json;
using Json.Schema;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal enum Truth { False, True, Unknown }

internal sealed record DetectionEvent(GraphObservation Observation, JsonElement Record, ActorAttribution? Actor)
{
    internal string Source => Record.GetProperty("source").GetProperty("kind").GetString()!;

    internal object? Field(string name) => Field(Record, name, Actor?.Id);

    internal static object? Field(JsonElement record, string name, string? actorId)
    {
        if (name == "process.entity_id")
            return actorId;
        var value = record;
        foreach (var part in name.Split('.'))
            if (value.ValueKind != JsonValueKind.Object || !value.TryGetProperty(part, out value))
                return null;
        return DetectionPredicate.Scalar(value);
    }
}

internal sealed record DetectionPredicate(string Op, string? Field, object[] Choices, DetectionPredicate[] Children)
{
    internal Truth Evaluate(DetectionEvent item) => Evaluate(item.Field);

    internal Truth Evaluate(Func<string, object?> fieldValue)
    {
        if (Field is not null)
        {
            var value = fieldValue(Field);
            if (Op == "exists")
                return value is null ? Truth.False : Truth.True;
            return value is null ? Truth.Unknown : Choices.Contains(value) ? Truth.True : Truth.False;
        }
        if (Op == "not")
            return Children[0].Evaluate(fieldValue) switch
            {
                Truth.True => Truth.False, Truth.False => Truth.True, _ => Truth.Unknown
            };
        var all = Op == "all";
        var unknown = false;
        foreach (var child in Children)
        {
            var result = child.Evaluate(fieldValue);
            if (all && result == Truth.False || !all && result == Truth.True)
                return result;
            unknown |= result == Truth.Unknown;
        }
        return unknown ? Truth.Unknown : all ? Truth.True : Truth.False;
    }

    internal static object? Scalar(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number when element.TryGetInt64(out var number) => number,
        _ => null
    };
}

internal sealed record DetectionStep(string Type, DetectionPredicate Where);

internal sealed record DetectionRule(string Id, string Version, string Severity, string Hash,
    string[] Sources, string[] Required, DetectionStep[] Steps, string[] GroupBy, long Window,
    JsonElement Attack, JsonElement Definition, int Threshold, string? DistinctBy,
    DetectionPredicate? Ancestor, int MaxDepth);

internal sealed record RulePack(string Hash, IReadOnlyList<DetectionRule> Rules)
{
    private static readonly JsonSchema Schema = LoadSchema();

    internal static async Task<RulePack> Read(string path, CancellationToken token, string? trustedKey = null)
    {
        var files = Directory.Exists(path) ?
            Directory.EnumerateFiles(path, "*.rule.json").Take(33).ToArray() : [path];
        if (files.Length is 0 or > 32)
            throw new InvalidDataException("Expected one to 32 JSON rules.");

        var rules = new Dictionary<string, DetectionRule>(StringComparer.Ordinal);
        foreach (var file in files)
        {
            using var source = File.OpenRead(file);
            using var json = LabBatch.ReadStrict(await LabBatch.ReadBoundedAsync(source, 32 * 1024, token));
            if (!Schema.Evaluate(json.RootElement).IsValid)
                throw new InvalidDataException("Rule does not match the v1 contract.");
            var rule = Parse(json.RootElement.Clone());
            if (!rules.TryAdd(rule.Id, rule))
                throw new InvalidDataException("Duplicate rule ID in pack.");
        }
        var ordered = rules.Values.OrderBy(rule => rule.Id, StringComparer.Ordinal).ToArray();
        var pack = new RulePack(LabBatch.Digest(LabBatch.Canonical(ordered.Select(rule => rule.Definition))), ordered);
        if (trustedKey is not null)
            await RuleTrust.Verify(path, trustedKey, pack, token);
        return pack;
    }

    private static DetectionRule Parse(JsonElement rule)
    {
        var match = rule.GetProperty("match");
        var nodes = 0;
        var steps = new List<DetectionStep>();
        string[] groups = [];
        long window = 0;
        var threshold = 0;
        string? distinct = null;
        DetectionPredicate? ancestor = null;
        var depth = 0;
        if (match.TryGetProperty("group_by", out _))
        {
            groups = Strings(match, "group_by");
            if (!new[] { "agent_id", "boot_id" }.All(groups.Contains))
                throw new InvalidDataException("Window rules must group by agent and boot.");
            window = TimeSpan.FromSeconds(match.GetProperty("within_seconds").GetInt32()).Ticks;
        }
        if (match.TryGetProperty("sequence", out var sequence))
        {
            foreach (var item in sequence.EnumerateArray())
                AddStep(item);
        }
        else if (match.TryGetProperty("count", out var selection))
        {
            AddStep(selection);
            threshold = match.GetProperty("at_least").GetInt32();
            if (match.TryGetProperty("distinct_by", out var field))
            {
                distinct = field.GetString()!;
                if (distinct.StartsWith("payload.", StringComparison.Ordinal) && !SupportedPayload(steps[0].Type).Contains(distinct))
                    throw new InvalidDataException("Distinct field is unavailable for the selected type.");
            }
        }
        else if (match.TryGetProperty("ancestor", out var parent))
        {
            AddStep(match.GetProperty("event"));
            ancestor = ParsePredicate(parent, "process.start", ref nodes, 1);
            depth = match.GetProperty("max_depth").GetInt32();
        }
        else
            AddStep(match);

        return new DetectionRule(rule.GetProperty("id").GetString()!, rule.GetProperty("version").GetString()!,
            rule.GetProperty("severity").GetString()!, LabBatch.Digest(LabBatch.Canonical(rule)),
            Strings(rule, "required_sources"), Strings(rule, "required_fields"), [.. steps], groups,
            window, rule.GetProperty("attack"), rule, threshold, distinct, ancestor, depth);

        void AddStep(JsonElement item)
        {
            var type = item.GetProperty("type").GetString()!;
            steps.Add(new DetectionStep(type, ParsePredicate(item.GetProperty("where"), type, ref nodes, 1)));
        }
    }

    private static DetectionPredicate ParsePredicate(JsonElement node, string type, ref int count, int depth)
    {
        if (++count > 128 || depth > 12)
            throw new InvalidDataException("Rule exceeds the predicate budget.");
        var op = node.GetProperty("op").GetString()!;
        if (node.TryGetProperty("conditions", out var children))
        {
            var compiled = new List<DetectionPredicate>();
            foreach (var child in children.EnumerateArray())
                compiled.Add(ParsePredicate(child, type, ref count, depth + 1));
            return new DetectionPredicate(op, null, [], [.. compiled]);
        }
        var field = node.GetProperty("field").GetString()!;
        if (field.StartsWith("payload.", StringComparison.Ordinal) && !SupportedPayload(type).Contains(field))
            throw new InvalidDataException("Predicate field is unavailable for its event type.");
        var numeric = field is "process.pid" or "payload.port";
        var literals = op switch
        {
            "eq" => [node.GetProperty("value")],
            "in" => node.GetProperty("values").EnumerateArray().ToArray(),
            _ => Array.Empty<JsonElement>()
        };
        var values = literals.Select(DetectionPredicate.Scalar).ToArray();
        if (values.Any(value => numeric ? value is not long : value is not string))
            throw new InvalidDataException("Predicate literal has the wrong field type.");
        return new DetectionPredicate(op, field, values.Select(item => item!).ToArray(), []);
    }

    private static string[] SupportedPayload(string type) => type switch
    {
        "process.start" or "process.exit" => ["payload.image_origin"],
        "file.create" or "file.modify" => ["payload.scope"],
        "network.connect" => ["payload.scope", "payload.port"],
        "registry.change" => ["payload.target_class", "payload.operation"],
        "source.health" => ["payload.status"],
        _ => []
    };

    private static string[] Strings(JsonElement node, string key) =>
        node.GetProperty(key).EnumerateArray().Select(item => item.GetString()!).ToArray();

    private static JsonSchema LoadSchema()
    {
        using var resource = typeof(RulePack).Assembly.GetManifestResourceStream("SentinelX.Rule.v1") ??
            throw new InvalidOperationException("Rule schema not found.");
        using var reader = new StreamReader(resource);
        return JsonSchema.FromText(reader.ReadToEnd());
    }
}
