using System.Text.Json;
using NATS.Client.Core;
using Npgsql;

namespace SentinelX.LabReceiver;

internal static class BrokerTrimCommand
{
    internal static async Task<int> Run(string path, string dsn, bool apply)
    {
        try
        {
            var settings = await LabSettings.Load(path);
            if (apply && settings.RestoreGate is not null)
                throw new InvalidDataException("Recovery admission allows only commit receipt lookups.");
            if (!settings.JetStreamRetainUntilTrim)
                throw new InvalidDataException("Broker trim requires the explicit retained lab profile.");
            if (apply && settings.JetStreamEpoch is null)
                throw new InvalidDataException("Applying trim requires a generation-specific stream name.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var token = timeout.Token;
            await using var link = new JetStreamLink(settings);
            await using var store = new PostgresEventStore(dsn, settings);
            var state = await link.EnsureStream(token);
            var first = checked((long)state.State.FirstSeq);
            var ack = await link.ReadAckSnapshot(token);
            if (ack is null || ack.Generation != state.Created)
                throw new InvalidDataException("A stable consumer acknowledgment is required for trim.");
            var ackFloor = checked((long)ack.BrokerSequence);
            var last = Math.Min(Math.Min(ackFloor, checked((long)state.State.LastSeq)), first + 4999);
            var through = await store.ReadTrimThrough(state.Created.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                first, last, token);
            var purged = apply && through >= first && first > 0
                ? await link.TrimBefore(checked((ulong)(through + 1)), ack, token) : 0;
            Console.WriteLine(JsonSerializer.Serialize(new { apply, first, ack_floor = ackFloor, committed_through = through, purged }));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or InvalidOperationException or
            NatsException or NpgsqlException or JsonException or ArgumentException or OperationCanceledException or OverflowException)
        {
            Console.Error.WriteLine(error is NpgsqlException ? "Broker trim database verification failed." : error.Message);
            return 1;
        }
    }
}

internal sealed partial class PostgresEventStore
{
    internal async Task<string?> ReadBrokerBinding(CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        var registered = await ReadRegisteredThrough(connection, tx, token);
        if (registered < 0)
            return null;
        var bound = (string?)await Scalar(connection, tx, "SELECT created FROM sentinelx_lab.broker_binding", token);
        if (bound is null && registered != 0)
            throw new InvalidDataException("The retained database is missing its broker binding.");
        return bound;
    }

    internal async Task BindBroker(string created, CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(token);
        await Execute(connection, tx, "SET LOCAL synchronous_commit = 'on'", token);
        await Execute(connection, tx, "SELECT pg_advisory_xact_lock(8194703)", token);
        var current = (string?)await Scalar(connection, tx, "SELECT created FROM sentinelx_lab.broker_binding", token);
        if (current is null)
        {
            var hasRows = (bool?)await Scalar(connection, tx, """
                SELECT EXISTS(SELECT 1 FROM sentinelx_lab.events) OR EXISTS(SELECT 1 FROM sentinelx_lab.quarantine)
                """, token);
            if (hasRows != false)
                throw new InvalidDataException("Retained broker profile must bind before the first registration.");
            await Execute(connection, tx, "INSERT INTO sentinelx_lab.broker_binding VALUES (true,@created)", token, ("created", created));
        }
        else if (current != created)
            throw new InvalidDataException("This broker incarnation does not match the committed database.");
        await tx.CommitAsync(token);
    }

    internal async Task<long> ReadTrimThrough(string created, long first, long last, CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        var bound = (string?)await Scalar(connection, tx, """
            SELECT b.created FROM sentinelx_lab.broker_binding b CROSS JOIN sentinelx_lab.stream_state s
            WHERE s.enrollment=@enrollment
            """, token, ("enrollment", enrollment));
        if (bound != created)
            throw new InvalidDataException("No durable registration binding for this broker incarnation.");
        if (first <= 0 || last < first)
            return Math.Max(0, first - 1);
        await using var query = Command(connection, tx, """
            SELECT broker_seq FROM sentinelx_lab.events WHERE broker_generation=@generation AND broker_seq BETWEEN @first AND @last
            UNION SELECT broker_seq FROM sentinelx_lab.quarantine WHERE broker_generation=@generation AND broker_seq BETWEEN @first AND @last
            UNION SELECT broker_seq FROM sentinelx_lab.broker_duplicates WHERE broker_generation=@generation AND broker_seq BETWEEN @first AND @last
            ORDER BY broker_seq
            """, ("generation", created), ("first", first), ("last", last));
        await using var rows = await query.ExecuteReaderAsync(token);
        var through = first - 1;
        while (await rows.ReadAsync(token) && rows.GetInt64(0) == through + 1)
            through++;
        return through;
    }
}
