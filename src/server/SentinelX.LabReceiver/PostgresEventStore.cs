using System.Data;
using System.Globalization;
using System.Text;
using Npgsql;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed record RegisteredSnapshot(long Sequence, IReadOnlyList<GraphObservation> Observations, IReadOnlyList<byte[]> Records);
internal sealed record RegistrationInput(long BrokerSequence, EventInput? Event, string Digest);
internal readonly record struct RegistrationTiming(long Session, long StateLock, long Binding, long Write, long Insert,
    long FinalBatch, long Commit);
internal sealed class SnapshotSizeException() : IOException("Registered event snapshot exceeds 24 MiB.");

internal sealed partial class PostgresEventStore : IAsyncDisposable
{
    internal const string RegistrationChannel = "sentinelx_registration";
    private const string AdvanceRegistrationHead = "UPDATE sentinelx_lab.stream_state SET last_sequence=@seq,head=@head WHERE singleton=true";
    private const string InsertRegistrationEvents = """
        INSERT INTO sentinelx_lab.events (seq,broker_generation,broker_seq,event_id,digest,record_head,body,
            replay_actor,replay_time,is_source_health)
        SELECT seq,@generation,broker,id,digest,head,body,actor,event_time,is_health
        FROM unnest(@seqs::bigint[],@brokers::bigint[],@ids::text[],@digests::text[],@heads::text[],@bodies::bytea[],
                    @actors::text[],@times::text[],@health::boolean[])
            input(seq,broker,id,digest,head,body,actor,event_time,is_health)
        ORDER BY seq;
        """;
    private const int SnapshotByteLimit = 24 * 1024 * 1024;
    private static readonly string UnknownReplayBoot = Guid.Empty.ToString("D");
    private const string ReplayActor = """
        CASE WHEN record->'source'->>'kind'='sysmon'
            AND record->>'type' IN ('process.start','process.exit','file.create','network.connect')
            AND record->>'boot_id'<>'00000000-0000-0000-0000-000000000000'
        THEN (record->>'boot_id') || '/' || (record->'process'->>'source_guid') || '/' || (record->'process'->>'pid')
        END
        """;
    private const string ObservationProjection = """
        SELECT seq, event_id, record->>'type', record->>'boot_id', record->>'event_time',
            (record->'process'->>'pid')::bigint, record->'process'->>'created_at',
            (record->'process'->>'parent_pid')::bigint, record->'process'->>'parent_created_at',
            record->'process'->>'image_basename', record->'payload'->>'file_id',
            record->'payload'->>'scope', record->'payload'->>'transport', record->'payload'->>'port',
            CASE WHEN @raw THEN body ELSE NULL END,
            record->'process'->>'source_guid', record->'process'->>'parent_source_guid'
        FROM registered ORDER BY seq
        """;
    private readonly NpgsqlDataSource database;
    internal (int Port, string Database) Target { get; }
    private readonly string enrollment;
    private readonly string genesis;
    private readonly string dataClass;
    private readonly string streamId;
    private readonly bool trackBrokerTrims;
    private readonly bool notifyLive;
    private readonly bool profileWorker;
    private readonly int insertRows;

    internal PostgresEventStore(string dsnPath, LabSettings settings)
    {
        dataClass = settings.DataClass;
        streamId = settings.StreamId;
        trackBrokerTrims = settings.JetStreamRetainUntilTrim;
        notifyLive = settings.LiveCommitWakeups;
        profileWorker = LabTiming.ProfileWorker(settings);
        insertRows = settings.PostgresInsertRows;
        using var input = File.OpenRead(dsnPath);
        if (input.Length is < 1 or > 4096)
            throw new InvalidDataException("Invalid lab PostgreSQL connection file.");
        var raw = new byte[(int)input.Length];
        input.ReadExactly(raw);
        NpgsqlConnectionStringBuilder target;
        try
        {
            target = new NpgsqlConnectionStringBuilder(new UTF8Encoding(false, true).GetString(raw).Trim())
            {
                Timeout = 3, CommandTimeout = 3, MaxPoolSize = 4,
                IncludeErrorDetail = false, PersistSecurityInfo = false, Enlist = false
            };
        }
        catch (ArgumentException)
        {
            throw new InvalidDataException("Invalid lab PostgreSQL connection file.");
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(raw);
        }
        if (target.Host != "127.0.0.1" || target.Port is < 1 or > 65535 ||
            target.Database?.StartsWith("sentinelx_", StringComparison.Ordinal) != true ||
            target.Username?.StartsWith("sentinelx_", StringComparison.Ordinal) != true)
            throw new InvalidDataException("Worker requires a dedicated loopback SentinelX database and role.");

        enrollment = settings.Enrollment;
        Target = (target.Port, target.Database);
        genesis = settings.GenesisHead;
        database = NpgsqlDataSource.Create(target.ConnectionString);
    }

    internal async Task Initialize(CancellationToken token)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        if ((string?)await Scalar(connection, null, "SHOW fsync", token) != "on")
            throw new InvalidOperationException("Lab PostgreSQL fsync must be enabled.");

        await using var tx = await connection.BeginTransactionAsync(token);
        await Execute(connection, tx, "SET LOCAL synchronous_commit = 'on'", token);
        // Serialize bootstrap even if two recovery workers start at the same time.
        await Execute(connection, tx, "SELECT pg_advisory_xact_lock(8194701)", token);
        await Execute(connection, tx, $$"""
            CREATE SCHEMA IF NOT EXISTS sentinelx_lab;
            CREATE TABLE IF NOT EXISTS sentinelx_lab.stream_state (
                singleton boolean PRIMARY KEY CHECK (singleton),
                enrollment text NOT NULL,
                last_sequence bigint NOT NULL CHECK(last_sequence BETWEEN 0 AND {{LabBatch.MaxStreamSequence}}),
                head text NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.events (
                seq bigint PRIMARY KEY CHECK(seq BETWEEN 1 AND {{LabBatch.MaxStreamSequence}}),
                broker_generation text NOT NULL DEFAULT '',
                broker_seq bigint NOT NULL,
                event_id text NOT NULL UNIQUE,
                digest text NOT NULL,
                record_head text NOT NULL,
                body bytea NOT NULL,
                registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE(broker_generation,broker_seq)
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.ingress_conflicts (
                event_id text NOT NULL REFERENCES sentinelx_lab.events(event_id),
                original_digest text NOT NULL, submitted_digest text NOT NULL,
                observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                CHECK(original_digest <> submitted_digest),
                PRIMARY KEY(event_id,submitted_digest)
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.quarantine (
                broker_generation text NOT NULL DEFAULT '',
                broker_seq bigint NOT NULL,
                event_id text,
                digest text NOT NULL,
                reason text NOT NULL,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                PRIMARY KEY(broker_generation,broker_seq)
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.broker_binding (
                singleton boolean PRIMARY KEY CHECK(singleton), created text NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sentinelx_lab.broker_duplicates (
                broker_generation text NOT NULL DEFAULT '', broker_seq bigint NOT NULL,
                event_id text NOT NULL REFERENCES sentinelx_lab.events(event_id), PRIMARY KEY(broker_generation,broker_seq)
            );
            DO $migration$
            DECLARE prior_generation text;
            BEGIN
                IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='sentinelx_lab.events'::regclass
                    AND attname='broker_generation' AND NOT attisdropped) THEN
                    SELECT coalesce((SELECT created FROM sentinelx_lab.broker_binding), '') INTO prior_generation;
                    ALTER TABLE sentinelx_lab.events ADD COLUMN broker_generation text NOT NULL DEFAULT '';
                    ALTER TABLE sentinelx_lab.quarantine ADD COLUMN broker_generation text NOT NULL DEFAULT '';
                    ALTER TABLE sentinelx_lab.broker_duplicates ADD COLUMN broker_generation text NOT NULL DEFAULT '';
                    IF prior_generation <> '' THEN
                        UPDATE sentinelx_lab.events SET broker_generation=prior_generation;
                        UPDATE sentinelx_lab.quarantine SET broker_generation=prior_generation;
                        UPDATE sentinelx_lab.broker_duplicates SET broker_generation=prior_generation;
                    END IF;
                    ALTER TABLE sentinelx_lab.events DROP CONSTRAINT events_broker_seq_key,
                        ADD UNIQUE(broker_generation,broker_seq);
                    ALTER TABLE sentinelx_lab.quarantine DROP CONSTRAINT quarantine_pkey,
                        ADD PRIMARY KEY(broker_generation,broker_seq);
                    ALTER TABLE sentinelx_lab.broker_duplicates DROP CONSTRAINT broker_duplicates_pkey,
                        ADD PRIMARY KEY(broker_generation,broker_seq);
                END IF;
                IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='sentinelx_lab.events'::regclass
                    AND attname='replay_actor' AND NOT attisdropped) THEN
                    ALTER TABLE sentinelx_lab.events ADD COLUMN replay_actor text COLLATE "C",
                        ADD COLUMN replay_time text COLLATE "C";
                    UPDATE sentinelx_lab.events SET (replay_actor,replay_time)=(
                        SELECT actor,CASE WHEN actor IS NOT NULL THEN record->>'event_time' END
                        FROM (SELECT convert_from(events.body,'UTF8')::jsonb AS record) parsed
                        CROSS JOIN LATERAL (SELECT {{ReplayActor}} AS actor) identity
                    );
                END IF;
                IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='sentinelx_lab.events'::regclass
                    AND attname='is_source_health' AND NOT attisdropped) THEN
                    ALTER TABLE sentinelx_lab.events ADD COLUMN is_source_health boolean NOT NULL DEFAULT false;
                    UPDATE sentinelx_lab.events SET is_source_health=true
                    WHERE convert_from(body,'UTF8')::jsonb->>'type'='source.health';
                END IF;
                IF NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid='sentinelx_lab.events'::regclass
                    AND attname='registered_at' AND NOT attisdropped) THEN
                    ALTER TABLE sentinelx_lab.events ADD COLUMN registered_at timestamptz NOT NULL DEFAULT clock_timestamp();
                END IF;
                IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='sentinelx_lab.stream_state'::regclass
                    AND conname='stream_state_last_sequence_check' AND pg_get_constraintdef(oid) ~ '(^|[^0-9])10000([^0-9]|$)') THEN
                    ALTER TABLE sentinelx_lab.stream_state DROP CONSTRAINT stream_state_last_sequence_check;
                    ALTER TABLE sentinelx_lab.stream_state ADD CHECK (last_sequence BETWEEN 0 AND {{LabBatch.MaxStreamSequence}});
                END IF;
                IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='sentinelx_lab.events'::regclass
                    AND conname='events_seq_check' AND pg_get_constraintdef(oid) ~ '(^|[^0-9])10000([^0-9]|$)') THEN
                    ALTER TABLE sentinelx_lab.events DROP CONSTRAINT events_seq_check;
                    ALTER TABLE sentinelx_lab.events ADD CHECK (seq BETWEEN 1 AND {{LabBatch.MaxStreamSequence}});
                END IF;
            END $migration$;
            CREATE INDEX IF NOT EXISTS events_replay_actor_time ON sentinelx_lab.events(replay_actor,replay_time,seq)
            WHERE replay_actor IS NOT NULL;
            CREATE INDEX IF NOT EXISTS events_source_health ON sentinelx_lab.events(seq) WHERE is_source_health;
            INSERT INTO sentinelx_lab.stream_state (singleton,enrollment,last_sequence,head)
            VALUES (true,@enrollment,0,@genesis) ON CONFLICT (singleton) DO NOTHING;
            """, token, ("enrollment", enrollment), ("genesis", genesis));
        if ((string?)await Scalar(connection, tx, "SELECT enrollment FROM sentinelx_lab.stream_state", token) != enrollment)
            throw new InvalidDataException("Worker database belongs to another fixture enrollment.");
        await tx.CommitAsync(token);
    }

    internal async Task<(IReadOnlyList<string> Results, long CommitReturnedUs, RegistrationTiming Timing)> RegisterBatch(
        string generation, IReadOnlyList<RegistrationInput> batch,
        CancellationToken token)
    {
        var openStart = LabTiming.WorkerStamp(profileWorker);
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, token);
        await Execute(connection, tx, "SET LOCAL synchronous_commit = 'on'", token);
        var stateStart = LabTiming.WorkerStamp(profileWorker);
        long last;
        string head;
        await using (var state = Command(connection, tx, """
            SELECT enrollment,last_sequence,head FROM sentinelx_lab.stream_state WHERE singleton FOR UPDATE
            """))
        await using (var reader = await state.ExecuteReaderAsync(token))
        {
            if (!await reader.ReadAsync(token) || reader.GetString(0) != enrollment)
                throw new InvalidDataException("Worker stream enrollment changed.");
            last = reader.GetInt64(1);
            head = reader.GetString(2);
        }
        var bindingStart = LabTiming.WorkerStamp(profileWorker);
        // Resume holds the same state-row lock. A separate Read Committed statement
        // observes a binding committed while this worker was waiting for the lock.
        if (trackBrokerTrims && (string?)await Scalar(connection, tx,
                "SELECT created FROM sentinelx_lab.broker_binding WHERE singleton", token) != generation)
            throw new InvalidDataException("The worker broker generation no longer matches the durable binding.");

        var writeStart = LabTiming.WorkerStamp(profileWorker);
        long insertTicks = 0;
        long finalBatchTicks = 0;
        var initial = last;
        ChannelPosition? lastChannel = null;
        var results = new List<string>(batch.Count);
        var pending = new List<(long BrokerSequence, EventInput Event)>(Math.Min(insertRows, batch.Count));

        async Task FlushEvents()
        {
            if (pending.Count == 0)
                return;
            var started = LabTiming.Start();
            var insertStart = LabTiming.WorkerStamp(profileWorker);
            await InsertEvents(connection, tx, generation, pending, token);
            insertTicks += LabTiming.WorkerStamp(profileWorker) - insertStart;
            LabTiming.Record("postgres_insert", pending[^1].Event.Sequence, LabTiming.Milliseconds(started));
            pending.Clear();
        }

        foreach (var (brokerSeq, item, digest) in batch)
        {
            // Keep the last group available to send with the checkpoint update.
            if (pending.Count == insertRows)
                await FlushEvents();
            if (item is null)
            {
                results.Add(await Quarantine(connection, tx, generation, brokerSeq, null, digest, "invalid-envelope", token));
                continue;
            }
            if (item.Sequence <= last)
            {
                // Duplicate checks must see rows accepted earlier in this same transaction.
                await FlushEvents();
                results.Add(await RegisterRepeated(connection, tx, generation, brokerSeq, item, token));
                continue;
            }
            if (item.Sequence > last + 1)
            {
                results.Add("waiting-for-predecessor");
                continue;
            }
            if (item.Previous != head)
            {
                results.Add(await Quarantine(connection, tx, generation, brokerSeq, item.Id, digest, "chain-mismatch", token));
                continue;
            }
            if (item.ChannelEpoch is not null)
            {
                if (last > 0 && lastChannel is null)
                    lastChannel = ChannelPosition.Read((byte[]?)await Scalar(connection, tx,
                        "SELECT body FROM sentinelx_lab.events WHERE seq=@seq", token, ("seq", last))
                        ?? throw new InvalidDataException("Worker stream has no last committed record."));
                if (!item.FollowsChannel(streamId, lastChannel))
                {
                    results.Add(await Quarantine(connection, tx, generation, brokerSeq, item.Id, digest, "source-epoch-mismatch", token));
                    continue;
                }
            }
            pending.Add((brokerSeq, item));
            last = item.Sequence;
            head = item.Head;
            lastChannel = item.Channel;
            results.Add("registered");
        }
        if (pending.Count > 0)
        {
            var started = LabTiming.Start();
            var finalStart = LabTiming.WorkerStamp(profileWorker);
            await InsertEventsAndAdvanceHead(connection, tx, generation, pending, last, head, token);
            finalBatchTicks = LabTiming.WorkerStamp(profileWorker) - finalStart;
            LabTiming.Record("postgres_registration_final_batch", last, LabTiming.Milliseconds(started));
        }
        else if (last > initial)
            await Execute(connection, tx, AdvanceRegistrationHead +
                (notifyLive ? $"; NOTIFY {RegistrationChannel}" : ""),
                token, ("seq", last), ("head", head));
        var commitStart = LabTiming.WorkerStamp(profileWorker);
        await tx.CommitAsync(token);
        var commitReturnedUs = LabTiming.CaptureCommitReturn(profileWorker);
        var timing = new RegistrationTiming(stateStart - openStart, bindingStart - stateStart, writeStart - bindingStart,
            commitStart - writeStart, insertTicks, finalBatchTicks, LabTiming.WorkerStamp(profileWorker) - commitStart);
        return (results, commitReturnedUs, timing);
    }

    private async Task<string> RegisterRepeated(NpgsqlConnection connection, NpgsqlTransaction tx, string generation,
        long brokerSeq, EventInput item, CancellationToken token)
    {
        var known = (string?)await Scalar(connection, tx, "SELECT digest FROM sentinelx_lab.events WHERE event_id=@id",
            token, ("id", item.Id));
        if (known != item.Digest)
            return await Quarantine(connection, tx, generation, brokerSeq, item.Id, item.Digest, "event-id-conflict", token);
        if (trackBrokerTrims)
            await Execute(connection, tx, """
                INSERT INTO sentinelx_lab.broker_duplicates(broker_generation,broker_seq,event_id)
                SELECT @generation,@broker,@event WHERE NOT EXISTS
                    (SELECT 1 FROM sentinelx_lab.events WHERE broker_generation=@generation AND broker_seq=@broker)
                ON CONFLICT DO NOTHING
                """, token, ("generation", generation), ("broker", brokerSeq), ("event", item.Id));
        return "duplicate";
    }

    private static async Task InsertEvents(NpgsqlConnection connection, NpgsqlTransaction tx, string generation,
        IReadOnlyList<(long BrokerSequence, EventInput Event)> pending, CancellationToken token)
    {
        await using var command = Command(connection, tx, InsertRegistrationEvents);
        BindRegistrationEvents(command.Parameters, generation, pending);
        if (await command.ExecuteNonQueryAsync(token) != pending.Count)
            throw new InvalidDataException("PostgreSQL did not insert the verified registration group.");
    }

    private async Task InsertEventsAndAdvanceHead(NpgsqlConnection connection, NpgsqlTransaction tx, string generation,
        IReadOnlyList<(long BrokerSequence, EventInput Event)> pending, long last, string head, CancellationToken token)
    {
        await using var batch = new NpgsqlBatch(connection, tx) { Timeout = connection.CommandTimeout };
        var insert = new NpgsqlBatchCommand(InsertRegistrationEvents);
        BindRegistrationEvents(insert.Parameters, generation, pending);
        batch.BatchCommands.Add(insert);
        var advance = new NpgsqlBatchCommand(AdvanceRegistrationHead);
        BindParameters(advance.Parameters, [("seq", last), ("head", head)]);
        batch.BatchCommands.Add(advance);
        if (notifyLive)
            batch.BatchCommands.Add(new NpgsqlBatchCommand($"NOTIFY {RegistrationChannel}"));
        await batch.ExecuteNonQueryAsync(token);
        if (insert.RecordsAffected != pending.Count || advance.RecordsAffected != 1)
            throw new InvalidDataException("PostgreSQL did not persist the verified registration group and head.");
    }

    private static void BindRegistrationEvents(NpgsqlParameterCollection parameters, string generation,
        IReadOnlyList<(long BrokerSequence, EventInput Event)> pending)
    {
        BindParameters(parameters, [("generation", generation), ("seqs", pending.Select(item => item.Event.Sequence).ToArray()),
            ("brokers", pending.Select(item => item.BrokerSequence).ToArray()), ("ids", pending.Select(item => item.Event.Id).ToArray()),
            ("digests", pending.Select(item => item.Event.Digest).ToArray()), ("heads", pending.Select(item => item.Event.Head).ToArray()),
            ("actors", pending.Select(item => item.Event.ReplayActor).ToArray()),
            ("times", pending.Select(item => item.Event.ReplayActor is null ? null : item.Event.EventTime).ToArray()),
            ("health", pending.Select(item => item.Event.IsSourceHealth).ToArray())]);
        parameters.AddWithValue("bodies", NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Bytea,
            pending.Select(item => item.Event.Bytes).ToArray());
    }

    internal async Task<GraphSnapshot> ReadGraph(string agent, long? asOf, CancellationToken token)
    {
        var snapshot = await ReadSnapshot(asOf, includeRecords: false, token);
        return ProcessGraph.Build(agent, snapshot.Sequence, snapshot.Observations, dataClass);
    }

    internal async Task<RegisteredSnapshot> ReadSnapshot(long? asOf, bool includeRecords, CancellationToken token,
        long first = 1, long contextWindow = 0)
    {
        await using var connection = await database.OpenConnectionAsync(token);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, token);
        await Execute(connection, tx, "SET TRANSACTION READ ONLY", token);
        long last;
        await using (var state = Command(connection, tx, "SELECT enrollment,last_sequence FROM sentinelx_lab.stream_state WHERE singleton=true"))
        await using (var row = await state.ExecuteReaderAsync(token))
        {
            if (!await row.ReadAsync(token) || row.GetString(0) != enrollment)
                throw new InvalidDataException("Graph database belongs to another fixture enrollment.");
            last = row.GetInt64(1);
        }

        var sequence = asOf ?? last;
        if (first < 1 || sequence < 0 || sequence > last || sequence < first - 1 || sequence - first + 1 > 10_000)
            throw new ArgumentOutOfRangeException(nameof(asOf), "Requested graph sequence is beyond the committed stream.");

        var observations = new List<GraphObservation>();
        var records = new List<byte[]>();
        long recordBytes = 0;
        await using (var query = Command(connection, tx, $$"""
            WITH registered AS (
                SELECT seq, event_id, body, convert_from(body,'UTF8')::jsonb AS record
                FROM sentinelx_lab.events WHERE seq BETWEEN @first AND @sequence
            )
            {{ObservationProjection}}
            """, ("first", first), ("sequence", sequence), ("raw", includeRecords)))
        await using (var row = await query.ExecuteReaderAsync(token))
        {
            while (await row.ReadAsync(token))
            {
                if (row.GetInt64(0) != observations.Count + first)
                    throw new InvalidDataException("Registered graph input contains a sequence gap.");
                observations.Add(ReadObservation(row));
                if (includeRecords)
                {
                    var body = row.GetFieldValue<byte[]>(14);
                    recordBytes += body.Length + 1;
                    if (recordBytes > SnapshotByteLimit)
                        throw new SnapshotSizeException();
                    records.Add(body);
                }
            }
        }
        if (observations.Count != sequence - first + 1)
            throw new InvalidDataException("Registered graph input ends before its checkpoint.");
        if (contextWindow > 0 && first > 1)
        {
            var context = await ReadReplayContext(connection, tx, first, contextWindow, recordBytes, observations, token);
            observations.InsertRange(0, context.Observations);
            records.InsertRange(0, context.Records);
        }
        await tx.CommitAsync(token);
        return new RegisteredSnapshot(sequence, observations, records);
    }

    private static async Task<(List<GraphObservation> Observations, List<byte[]> Records)> ReadReplayContext(
        NpgsqlConnection connection, NpgsqlTransaction tx,
        long first, long window, long recordBytes, IReadOnlyList<GraphObservation> requested, CancellationToken token)
    {
        const int maximumContext = 10_000;
        var actors = requested.Where(item => item.SourceGuid is not null && item.Pid.HasValue &&
                item.Boot != UnknownReplayBoot && item.Type is "process.start" or "process.exit" or "file.create" or "network.connect")
            .GroupBy(item => FormattableString.Invariant($"{item.Boot}/{item.SourceGuid}/{item.Pid}"), StringComparer.Ordinal)
            .Select(group => (Actor: group.Key, From: ReplayTime(group.Min(item => item.At) - window),
                Through: ReplayTime(group.Max(item => item.At) + window))).ToArray();
        var observations = new List<GraphObservation>();
        var records = new List<byte[]>();
        if (actors.Length == 0)
            return (observations, records);

        // Canonical UTC timestamps sort by 100 ns ticks under the index's C collation.
        await using var query = Command(connection, tx, $$"""
            WITH candidates AS MATERIALIZED (
                SELECT e.seq,e.event_id,e.body
                FROM unnest(@actors::text[], @lower::text[], @upper::text[]) bounds(actor,low,high)
                JOIN sentinelx_lab.events e ON e.replay_actor=bounds.actor
                    AND e.replay_time BETWEEN bounds.low AND bounds.high
                WHERE e.seq<@first AND e.replay_actor IS NOT NULL
                LIMIT @limit
            ), registered AS (
                SELECT seq,event_id,body,convert_from(body,'UTF8')::jsonb AS record FROM candidates
            )
            {{ObservationProjection}}
            """, ("actors", actors.Select(item => item.Actor).ToArray()), ("lower", actors.Select(item => item.From).ToArray()),
            ("upper", actors.Select(item => item.Through).ToArray()), ("first", first), ("limit", maximumContext + 1), ("raw", true));
        await using var row = await query.ExecuteReaderAsync(token);
        while (await row.ReadAsync(token))
        {
            var body = row.GetFieldValue<byte[]>(14);
            recordBytes += body.Length + 1;
            if (records.Count == maximumContext || recordBytes > SnapshotByteLimit)
                throw new InvalidDataException("Replay context exceeds 10,000 records or the combined 24 MiB limit. Use a smaller range.");
            observations.Add(ReadObservation(row));
            records.Add(body);
        }
        return (observations, records);
    }

    private static string ReplayTime(long ticks) =>
        new DateTime(Math.Clamp(ticks, 0, DateTime.MaxValue.Ticks), DateTimeKind.Utc).ToString("O", CultureInfo.InvariantCulture);

    private static GraphObservation ReadObservation(NpgsqlDataReader row) =>
        new(row.GetInt64(0), row.GetString(1), row.GetString(2), row.GetString(3), Ticks(row.GetString(4)),
            row.IsDBNull(5) ? null : row.GetInt64(5), row.IsDBNull(6) ? null : Ticks(row.GetString(6)),
            row.IsDBNull(7) ? null : row.GetInt64(7), row.IsDBNull(8) ? null : Ticks(row.GetString(8)),
            Text(row, 9), Text(row, 10), Text(row, 11), Text(row, 12), Text(row, 13), Text(row, 15), Text(row, 16));

    private static long Ticks(string timestamp) => LabBatch.TryParseTimestamp(timestamp, out var time) ? time.UtcTicks :
        throw new InvalidDataException("Stored graph timestamp has an invalid format.");

    private static string? Text(NpgsqlDataReader row, int index) => row.IsDBNull(index) ? null : row.GetString(index);

    private static async Task<string> Quarantine(NpgsqlConnection connection, NpgsqlTransaction tx,
        string generation, long brokerSeq, string? id, string digest, string reason, CancellationToken token)
    {
        var stored = (string?)await Scalar(connection, tx,
            "SELECT digest FROM sentinelx_lab.quarantine WHERE broker_generation=@generation AND broker_seq=@seq",
            token, ("generation", generation), ("seq", brokerSeq));
        if (stored is not null)
        {
            if (stored != digest)
                throw new InvalidDataException("A broker sequence was reused with different bytes.");
            return "quarantine-duplicate";
        }
        var count = Convert.ToInt64(await Scalar(connection, tx, "SELECT count(*) FROM sentinelx_lab.quarantine", token),
            CultureInfo.InvariantCulture);
        if (count >= 1024)
            throw new InvalidOperationException("Worker quarantine is full. The message remains unacknowledged.");

        await Execute(connection, tx, """
            INSERT INTO sentinelx_lab.quarantine (broker_generation,broker_seq,event_id,digest,reason)
            VALUES (@generation,@seq,@id,@digest,@reason)
            """, token, ("generation", generation), ("seq", brokerSeq), ("id", (object?)id ?? DBNull.Value),
            ("digest", digest), ("reason", reason));
        return $"quarantined:{reason}";
    }

    private static NpgsqlCommand Command(NpgsqlConnection connection, NpgsqlTransaction? tx, string sql,
        params (string Key, object Value)[] parameters)
    {
        var cmd = new NpgsqlCommand(sql, connection, tx);
        BindParameters(cmd.Parameters, parameters);
        return cmd;
    }

    private static void BindParameters(NpgsqlParameterCollection target, (string Key, object Value)[] parameters)
    {
        foreach (var (key, value) in parameters)
        {
            if (value is DBNull)
                target.Add(key, NpgsqlTypes.NpgsqlDbType.Text).Value = value;
            else
                target.AddWithValue(key, value);
        }
    }

    private static async Task<int> Execute(NpgsqlConnection connection, NpgsqlTransaction tx, string sql,
        CancellationToken token, params (string, object)[] parameters)
    {
        await using var cmd = Command(connection, tx, sql, parameters);
        return await cmd.ExecuteNonQueryAsync(token);
    }

    private static async Task<object?> Scalar(NpgsqlConnection connection, NpgsqlTransaction? tx, string sql,
        CancellationToken token, params (string, object)[] parameters)
    {
        await using var cmd = Command(connection, tx, sql, parameters);
        return await cmd.ExecuteScalarAsync(token);
    }

    public ValueTask DisposeAsync() => database.DisposeAsync();
}
