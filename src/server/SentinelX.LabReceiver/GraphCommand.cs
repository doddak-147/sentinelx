using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Npgsql;

namespace SentinelX.LabReceiver;

internal static class GraphCommand
{
    private static readonly JsonSerializerOptions Output = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    internal static async Task<int> Print(string settingsPath, string dsnPath, string? checkpoint)
    {
        try
        {
            long? sequence = checkpoint is null ? null :
                long.Parse(checkpoint, NumberStyles.None, CultureInfo.InvariantCulture);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var settings = await LabSettings.Load(settingsPath);
            await using var store = new PostgresEventStore(dsnPath, settings);
            var graph = await store.ReadGraph(settings.AgentId, sequence, timeout.Token);
            Console.WriteLine(JsonSerializer.Serialize(graph, Output));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
                                      NpgsqlException or JsonException or ArgumentException or FormatException or
                                      OverflowException or OperationCanceledException)
        {
            Console.Error.WriteLine($"Graph read failed ({error.GetType().Name}).");
            return 1;
        }
    }
}
