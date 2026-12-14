using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.Json;
using SentinelX.LabTransport;

namespace SentinelX.Agent;

internal sealed record SpoolState(string Workspace, string Agent, string Stream, string Boot,
    string Head, string? CorpusHash, long Position, long PendingBytes, long MaxPendingBytes);
internal sealed record SysmonCursor(long RecordId, string Digest, string? Bookmark);
internal sealed record SysmonEpoch(string Id, long FixtureSkipThrough);
internal sealed record SysmonRecovery(string PreviousEpoch, string ChannelEpoch, long PreviousRecordId, long GapSequence, long Sequence);

internal sealed class Spool : IDisposable
{
    internal const long DefaultBudget = 32 * 1024 * 1024;
    internal const long MaximumBudget = 2L * 1024 * 1024 * 1024;
    internal const long DiskReserve = 1024L * 1024 * 1024;
    private readonly DriveInfo drive;
    private readonly SqliteConnection connection;

    internal Spool(string path, long? createBudget = null)
    {
        drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(path))!);
        connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = Path.GetFullPath(path),
            Mode = createBudget.HasValue ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadWrite,
            DefaultTimeout = 5,
            Pooling = false
        }.ToString());

        try
        {
            connection.Open();
            Execute("PRAGMA busy_timeout=1000");
            Initialize(createBudget);
            if (Scalar("PRAGMA journal_mode") as string != "wal" &&
                !string.Equals(Scalar("PRAGMA journal_mode=WAL") as string, "wal", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("SQLite WAL mode is unavailable.");
            Execute("PRAGMA synchronous=FULL");
            if (Convert.ToInt32(Scalar("SELECT count(*) FROM sqlite_schema WHERE name IN ('queued_confirmed','collection_health')")) != 2)
            {
                using var upgrade = connection.BeginTransaction(deferred: false);
                Execute("""
                    CREATE INDEX IF NOT EXISTS queued_confirmed ON queued(seq) WHERE acked_at IS NOT NULL;
                    CREATE TABLE IF NOT EXISTS collection_health(
                        id INTEGER PRIMARY KEY CHECK(id=1), last_ms INTEGER, observed_gaps INTEGER NOT NULL
                    ) STRICT;
                    INSERT OR IGNORE INTO collection_health VALUES (1,NULL,0)
                    """, upgrade);
                upgrade.Commit();
            }
            if (Convert.ToInt64(Scalar("PRAGMA synchronous")) != 2)
                throw new InvalidOperationException("SQLite FULL synchronization is unavailable.");
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private void Initialize(long? createBudget)
    {
        using var transaction = connection.BeginTransaction(deferred: createBudget is null);
        var app = Convert.ToInt64(Scalar("PRAGMA application_id", transaction));
        var version = Convert.ToInt64(Scalar("PRAGMA user_version", transaction));
        if (app == 0x53584c51 && version == 1)
        {
            if (createBudget is not null && ReadState(transaction).MaxPendingBytes != createBudget.Value)
                throw new InvalidOperationException("This spool already exists with a different pending budget.");
            transaction.Commit();
            return;
        }
        if (createBudget is null || app != 0 || version != 0 ||
            Convert.ToInt64(Scalar("SELECT count(*) FROM sqlite_schema", transaction)) != 0)
            throw new InvalidDataException("The file is not an empty database or a supported SentinelX spool.");

        var workspace = Guid.NewGuid().ToString("D");
        var agent = Guid.NewGuid().ToString("D");
        var stream = Guid.NewGuid().ToString("D");
        var boot = Guid.NewGuid().ToString("D");
        var genesis = EventRecord.NewGenesis(agent, stream);
        Execute("""
            PRAGMA application_id=0x53584c51;
            PRAGMA user_version=1;
            CREATE TABLE state (
              id INTEGER PRIMARY KEY CHECK(id = 1),
              workspace TEXT NOT NULL, agent TEXT NOT NULL, stream TEXT NOT NULL, boot TEXT NOT NULL,
              genesis BLOB NOT NULL, head TEXT NOT NULL, corpus_hash TEXT,
              position INTEGER NOT NULL CHECK(position >= 0),
              pending_bytes INTEGER NOT NULL CHECK(pending_bytes >= 0),
              max_pending_bytes INTEGER NOT NULL CHECK(max_pending_bytes > 0)
            ) STRICT;
            CREATE TABLE queued (
              seq INTEGER PRIMARY KEY,
              event_id TEXT NOT NULL UNIQUE,
              digest TEXT NOT NULL,
              sealed BLOB,
              acked_at TEXT,
              CHECK((sealed IS NULL) = (acked_at IS NOT NULL))
            ) STRICT;
            CREATE INDEX queued_pending ON queued(seq) WHERE acked_at IS NULL;
            INSERT INTO state VALUES (1, $workspace, $agent, $stream, $boot, $genesis, $head, NULL, 0, 0, $budget);
            """, transaction, ("$workspace", workspace), ("$agent", agent), ("$stream", stream), ("$boot", boot),
            ("$genesis", genesis), ("$head", EventRecord.GenesisHead(genesis)), ("$budget", createBudget.Value));
        transaction.Commit();
    }

    internal SpoolState ReadState(SqliteTransaction? transaction = null)
    {
        using var command = Command("""
            SELECT workspace, agent, stream, boot, head, corpus_hash, position, pending_bytes, max_pending_bytes
            FROM state WHERE id=1
            """, transaction);
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            throw new InvalidDataException("Spool state is missing.");
        return new SpoolState(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
            reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetString(5),
            reader.GetInt64(6), reader.GetInt64(7), reader.GetInt64(8));
    }

    internal AgentHeartbeat Heartbeat()
    {
        using var tx = connection.BeginTransaction(deferred: true);
        var state = ReadState(tx);
        var source = (long)Scalar("SELECT count(*) FROM sqlite_schema WHERE name='sysmon_health'", tx)! == 0
            ? "unknown" : (string?)Scalar("SELECT state FROM sysmon_health WHERE id=1", tx) ?? "unknown";
        var last = Scalar("SELECT last_ms FROM collection_health WHERE id=1", tx);
        var gaps = (long)Scalar("SELECT observed_gaps FROM collection_health WHERE id=1", tx)!;
        return new AgentHeartbeat(state.Agent, state.Stream, state.Position, state.PendingBytes, state.MaxPendingBytes,
            last as long?, source.Split('/')[0], gaps, drive.AvailableFreeSpace < DiskReserve || state.PendingBytes >= state.MaxPendingBytes);
    }

    internal object Storage()
    {
        var state = ReadState();
        var free = drive.AvailableFreeSpace;
        var ratio = (double)state.PendingBytes / state.MaxPendingBytes;
        var wal = new FileInfo(connection.DataSource + "-wal");
        return new
        {
            pending_bytes = state.PendingBytes, max_pending_bytes = state.MaxPendingBytes,
            pending_records = Convert.ToInt64(Scalar("SELECT count(*) FROM queued WHERE acked_at IS NULL")),
            database_bytes = new FileInfo(connection.DataSource).Length, wal_bytes = wal.Exists ? wal.Length : 0,
            available_bytes = free, status = free < DiskReserve || ratio >= 1 ? "storage-critical" :
                ratio >= 0.9 ? "high" : ratio >= 0.7 ? "warning" : "normal"
        };
    }

    internal int Import(FixtureReplay replay, int rate = 0, int? until = null)
    {
        var corpusHash = LabBatch.Digest(replay.Bytes);
        var initial = ReadState();
        CheckCorpus(initial, corpusHash);
        if (initial.Position > replay.Events.Count)
            throw new InvalidDataException("Saved bookmark is outside the corpus.");
        var imported = 0;
        var stop = until ?? replay.Events.Count;
        if (stop > replay.Events.Count || stop < initial.Position)
            throw new InvalidDataException("Requested replay boundary is outside the remaining corpus.");
        var clock = System.Diagnostics.Stopwatch.StartNew();
        for (var index = (int)initial.Position; index < stop; index++)
        {
            if (rate > 0)
            {
                var delay = TimeSpan.FromSeconds((index - initial.Position + 1) / (double)rate) - clock.Elapsed;
                if (delay > TimeSpan.Zero)
                    Thread.Sleep(delay);
            }
            if (Append(replay.Events[index], index + 1, corpusHash))
                imported++;
        }
        return imported;
    }

    private bool Append(FixtureEvent item, int position, string corpusHash)
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = ReadState(transaction);
        CheckCorpus(state, corpusHash);
        if (state.Position >= position)
            return false;
        if (state.Position + 1 != position)
            throw new InvalidDataException("Fixture bookmark would skip input.");

        StoreRecord(state, EventRecord.Create(state, item, position), corpusHash, transaction);
        RecordCollection(transaction);
        transaction.Commit();
        return true;
    }

    internal (SysmonCursor? Cursor, byte[] FileIdentityKey, SysmonEpoch Epoch) OpenSysmon(string binding)
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = ReadState(transaction);
        CheckCorpus(state, binding);
        Execute("""
            CREATE TABLE IF NOT EXISTS sysmon_cursor (
                id INTEGER PRIMARY KEY CHECK(id=1), record_id INTEGER NOT NULL CHECK(record_id > 0),
                digest TEXT NOT NULL, bookmark TEXT
            ) STRICT;
            CREATE TABLE IF NOT EXISTS sysmon_key (
                id INTEGER PRIMARY KEY CHECK(id=1), sealed BLOB NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS sysmon_health (
                id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS sysmon_boot (
                id INTEGER PRIMARY KEY CHECK(id=1), boot TEXT NOT NULL
            ) STRICT;
            CREATE TABLE IF NOT EXISTS sysmon_epoch (
                id INTEGER PRIMARY KEY CHECK(id=1), epoch TEXT NOT NULL, fixture_skip INTEGER NOT NULL
            ) STRICT;
            """, transaction);
        var keyScope = "sysmon-file-key/" + state.Stream;
        var protectedKey = (byte[]?)Scalar("SELECT sealed FROM sysmon_key WHERE id=1", transaction);
        if (protectedKey is null)
        {
            var generated = RandomNumberGenerator.GetBytes(32);
            try
            {
                protectedKey = RecordProtection.Seal(keyScope, generated);
                Execute("INSERT INTO sysmon_key VALUES (1,$key)", transaction, ("$key", protectedKey));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(generated);
            }
        }
        var cursor = ReadSysmonCursor(transaction);
        var epoch = ReadSysmonEpoch(state.Stream, transaction);
        transaction.Commit();
        return (cursor, RecordProtection.Open(keyScope, protectedKey), epoch);
    }

    private SysmonEpoch ReadSysmonEpoch(string stream, SqliteTransaction transaction)
    {
        using var command = Command("SELECT epoch,fixture_skip FROM sysmon_epoch WHERE id=1", transaction);
        using var reader = command.ExecuteReader();
        return reader.Read() ? new SysmonEpoch(reader.GetString(0), reader.GetInt64(1)) : new SysmonEpoch(stream, 0);
    }

    internal SysmonRecovery RecoverSysmon(long gapSequence)
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = ReadState(transaction);
        if (state.CorpusHash is not { } binding ||
            binding.Split(':') is not ["sysmon", "sysmon-channel" or "sysmon-xml-fixture", _, _] ||
            state.Position != gapSequence ||
            (string?)Scalar("SELECT state FROM sysmon_health WHERE id=1", transaction) != "source-gap/bookmark-lost" ||
            ReadSysmonCursor(transaction) is not { } cursor)
            throw new InvalidDataException("Recovery requires the current bookmark-loss sequence in a Sysmon channel or fixture spool.");
        var mode = binding.Split(':')[1];
        Execute("""
            CREATE TABLE IF NOT EXISTS sysmon_epoch (
                id INTEGER PRIMARY KEY CHECK(id=1), epoch TEXT NOT NULL, fixture_skip INTEGER NOT NULL
            ) STRICT;
            """, transaction);
        var previous = ReadSysmonEpoch(state.Stream, transaction);
        var epoch = Guid.NewGuid().ToString("D");
        var recovery = new SysmonRecovery(previous.Id, epoch, cursor.RecordId, gapSequence, gapSequence + 1);
        StoreRecord(state, EventRecord.CreateSysmonHealth(state, mode, epoch, "source-gap", "operator-resume", recovery),
            binding, transaction);
        Execute("""
            INSERT INTO sysmon_epoch VALUES (1,$epoch,$skip)
            ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,fixture_skip=excluded.fixture_skip;
            DELETE FROM sysmon_cursor WHERE id=1;
            UPDATE sysmon_health SET state='source-gap/operator-resume' WHERE id=1;
            """, transaction, ("$epoch", epoch), ("$skip", mode == "sysmon-xml-fixture" ? cursor.RecordId : 0));
        transaction.Commit();
        return recovery;
    }

    private SysmonCursor? ReadSysmonCursor(SqliteTransaction transaction)
    {
        using var command = Command("SELECT record_id, digest, bookmark FROM sysmon_cursor WHERE id=1", transaction);
        using var reader = command.ExecuteReader();
        return reader.Read()
            ? new SysmonCursor(reader.GetInt64(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2))
            : null;
    }

    internal (SysmonCursor Cursor, bool HealthQueued) AppendSysmon(ProjectedSysmon next, SysmonCursor? previous,
        string binding, string boot, string mode, string epoch)
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = ReadState(transaction);
        CheckCorpus(state, binding);
        if (ReadSysmonEpoch(state.Stream, transaction).Id != epoch || ReadSysmonCursor(transaction) != previous ||
            next.RecordId <= (previous?.RecordId ?? 0))
            throw new InvalidDataException("Sysmon cursor moved or records arrived out of order.");
        var healthQueued = false;
        if (next.Unsupported)
            healthQueued = StoreSysmonHealth(state, binding, mode, epoch, "unsupported", "event-shape", transaction);
        else if (next.Observation is { } item)
        {
            StoreRecord(state, EventRecord.CreateSysmon(state, item, boot, mode, epoch), binding, transaction);
            RecordCollection(transaction);
            Execute("""
                INSERT INTO sysmon_boot VALUES (1,$boot)
                ON CONFLICT(id) DO UPDATE SET boot=excluded.boot
                """, transaction, ("$boot", boot));
        }
        else
        {
            Execute("UPDATE state SET corpus_hash=$corpus WHERE id=1", transaction, ("$corpus", binding));
        }
        Execute("""
            INSERT INTO sysmon_cursor VALUES (1,$record,$digest,$bookmark)
            ON CONFLICT(id) DO UPDATE SET record_id=excluded.record_id,digest=excluded.digest,bookmark=excluded.bookmark
            """, transaction, ("$record", next.RecordId), ("$digest", next.SourceDigest),
            ("$bookmark", (object?)next.Bookmark ?? DBNull.Value));
        transaction.Commit();
        return (new SysmonCursor(next.RecordId, next.SourceDigest, next.Bookmark), healthQueued);
    }

    internal string ReadSysmonBoot()
    {
        var exists = Convert.ToInt32(Scalar("SELECT count(*) FROM sqlite_schema WHERE name='sysmon_boot'")) == 1;
        return exists ? (string?)Scalar("SELECT boot FROM sysmon_boot WHERE id=1") ?? BootTimeline.Unknown : BootTimeline.Unknown;
    }

    internal bool RecordSysmonHealth(SysmonCursor? cursor, string binding, string mode, string epoch, string status, string reason)
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = ReadState(transaction);
        CheckCorpus(state, binding);
        if (ReadSysmonEpoch(state.Stream, transaction).Id != epoch || ReadSysmonCursor(transaction) != cursor)
            throw new InvalidDataException("Sysmon cursor changed before recording source state.");
        var queued = StoreSysmonHealth(state, binding, mode, epoch, status, reason, transaction);
        if (status == "available")
            RecordCollection(transaction);
        if (queued && reason == "bookmark-lost")
            Execute("UPDATE collection_health SET observed_gaps=observed_gaps+1 WHERE id=1", transaction);
        transaction.Commit();
        return queued;
    }

    private void RecordCollection(SqliteTransaction transaction) =>
        Execute("UPDATE collection_health SET last_ms=$stamp WHERE id=1", transaction,
            ("$stamp", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));

    private bool StoreSysmonHealth(SpoolState state, string binding, string mode, string epoch, string status, string reason, SqliteTransaction transaction)
    {
        var key = $"{status}/{reason}";
        if ((string?)Scalar("SELECT state FROM sysmon_health WHERE id=1", transaction) == key)
            return false;
        StoreRecord(state, EventRecord.CreateSysmonHealth(state, mode, epoch, status, reason), binding, transaction);
        Execute("""
            INSERT INTO sysmon_health VALUES (1,$state)
            ON CONFLICT(id) DO UPDATE SET state=excluded.state
            """, transaction, ("$state", key));
        return true;
    }

    private void StoreRecord(SpoolState state, EventRecord record, string binding, SqliteTransaction transaction)
    {
        if (drive.AvailableFreeSpace < DiskReserve)
            throw new IOException("storage-critical: less than 1 GiB free. Collection paused before advancing the bookmark.");
        var position = state.Position + 1;
        if (position > LabBatch.MaxStreamSequence)
            throw new InvalidOperationException("The lab stream exhausted its sequence range.");
        var digest = LabBatch.Digest(record.Bytes);
        var sealedBytes = RecordProtection.Seal(record.Id, record.Bytes);
        if (state.PendingBytes + sealedBytes.Length > state.MaxPendingBytes)
            throw new InvalidOperationException($"Pending budget reached at spool position {position}. Earlier committed records remain queued.");

        Execute("INSERT INTO queued (seq,event_id,digest,sealed) VALUES ($seq,$id,$digest,$sealed)",
            transaction, ("$seq", position), ("$id", record.Id), ("$digest", digest), ("$sealed", sealedBytes));
        Execute("""
            UPDATE state SET position=$position, head=$head, corpus_hash=$corpus,
            pending_bytes=pending_bytes+$size WHERE id=1
            """, transaction, ("$position", position), ("$head", record.Head), ("$corpus", binding), ("$size", sealedBytes.Length));
    }

    internal IReadOnlyList<LabEvent> Peek()
    {
        using var command = Command("""
            SELECT event_id,digest,sealed FROM queued WHERE acked_at IS NULL ORDER BY seq LIMIT $limit
            """, null, ("$limit", LabBatch.MaxEvents));
        using var reader = command.ExecuteReader();
        var items = new List<LabEvent>();
        var bytes = 0;
        while (reader.Read())
        {
            var id = reader.GetString(0);
            var digest = reader.GetString(1);
            var payload = RecordProtection.Open(id, (byte[])reader.GetValue(2));
            if (LabBatch.Digest(payload) != digest)
                throw new InvalidDataException("Queued record digest mismatch.");
            bytes += payload.Length + 1;
            if (bytes > LabBatch.MaxBytes)
                break;
            items.Add(new LabEvent(id, digest, payload));
        }
        return items;
    }

    internal RecoverySpoolProof ProveRecovery(long checkpoint, string checkpointHead)
    {
        using var tx = connection.BeginTransaction(deferred: true);
        var state = ReadState(tx);
        if (state.CorpusHash is not { } binding ||
            !(LabBatch.IsDigest(binding) || binding.StartsWith("sysmon:sysmon-xml-fixture:", StringComparison.Ordinal)))
            throw new InvalidDataException("Recovery proof requires a synthetic spool.");
        if (!LabBatch.IsDigest(checkpointHead) || checkpoint is < 1 or > LabBatch.MaxStreamSequence ||
            checkpoint > state.Position || state.Position - checkpoint > 100_000)
            throw new InvalidDataException("Recovery checkpoint is outside the supported spool range.");
        using var query = Command("""
            SELECT seq,event_id,digest,sealed FROM queued WHERE seq>$checkpoint
            ORDER BY seq
            """, tx, ("$checkpoint", checkpoint));
        using var rows = query.ExecuteReader();
        var sequence = checkpoint;
        var head = checkpointHead;
        while (rows.Read())
        {
            if (rows.GetInt64(0) != ++sequence || rows.IsDBNull(3))
                throw new InvalidDataException("The spool cannot replay a complete suffix after the checkpoint.");
            var id = rows.GetString(1);
            var payload = RecordProtection.Open(id, (byte[])rows.GetValue(3));
            using var json = LabBatch.ReadStrict(payload);
            var record = json.RootElement;
            if (record.GetProperty("event_id").GetString() != id || LabBatch.Digest(payload) != rows.GetString(2) ||
                record.GetProperty("previous_hash").GetString() != head)
                throw new InvalidDataException("A queued record cannot extend the recovery checkpoint.");
            head = record.GetProperty("record_hash").GetString()!;
        }
        if (sequence != state.Position || head != state.Head)
            throw new InvalidDataException("The spool cannot replay a complete suffix after the checkpoint.");
        return new RecoverySpoolProof(state.Workspace, state.Agent, state.Stream, checkpoint, checkpointHead, sequence, head);
    }

    internal IReadOnlyList<LabReceiptQuery> PeekCommitKeys()
    {
        using var command = Command("""
            SELECT event_id,digest FROM queued WHERE acked_at IS NULL ORDER BY seq LIMIT $limit
            """, null, ("$limit", LabBatch.MaxEvents));
        using var reader = command.ExecuteReader();
        var keys = new List<LabReceiptQuery>();
        while (reader.Read())
            keys.Add(new LabReceiptQuery(reader.GetString(0), reader.GetString(1)));
        return keys;
    }

    internal bool Acknowledge(string id, string digest)
    {
        if (!LabBatch.IsDigest(ReadState().CorpusHash))
            throw new InvalidOperationException("Manual acknowledgments are restricted to the synthetic fixture spool.");
        return ApplyReceipts([new LabReceipt(id, digest, LabBatch.Committed)]) == 1;
    }

    internal int ApplyReceipts(IReadOnlyList<LabReceipt> receipts)
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        var time = DateTimeOffset.UtcNow.ToString("O");
        var applied = 0;
        foreach (var receipt in receipts)
        {
            if (!LabBatch.IsCommitted(receipt.Status))
                throw new InvalidDataException("Only a committed receipt can release a queued record.");
            if (ApplyReceipt(receipt.EventId, receipt.Digest, time, transaction))
                applied++;
        }
        if (applied > 0)
            Execute("""
                DELETE FROM queued WHERE acked_at IS NOT NULL AND seq <= (
                    SELECT seq FROM queued WHERE acked_at IS NOT NULL ORDER BY seq DESC LIMIT 1 OFFSET 1024
                )
                """, transaction);
        transaction.Commit();
        return applied;
    }

    private bool ApplyReceipt(string id, string digest, string time, SqliteTransaction transaction)
    {
        using var command = Command("SELECT digest,length(sealed) FROM queued WHERE event_id=$id", transaction, ("$id", id));
        int sealedSize;
        using (var reader = command.ExecuteReader())
        {
            if (!reader.Read() || reader.GetString(0) != digest)
                throw new InvalidDataException("Receipt does not identify a queued record with that digest.");
            if (reader.IsDBNull(1))
                return false;
            sealedSize = reader.GetInt32(1);
        }

        Execute("UPDATE queued SET sealed=NULL, acked_at=$time WHERE event_id=$id", transaction,
            ("$time", time), ("$id", id));
        Execute("UPDATE state SET pending_bytes=pending_bytes-$size WHERE id=1", transaction, ("$size", sealedSize));
        return true;
    }

    internal byte[] ReadGenesis() =>
        (byte[])(Scalar("SELECT genesis FROM state WHERE id=1") ?? throw new InvalidDataException("Spool genesis is missing."));

    private static void CheckCorpus(SpoolState state, string corpusHash)
    {
        if (state.CorpusHash is not null && state.CorpusHash != corpusHash)
            throw new InvalidDataException("Input source or scope differs from the one bound to this spool.");
    }

    private SqliteCommand Command(string sql, SqliteTransaction? transaction = null,
        params (string Name, object Value)[] arguments)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        command.Transaction = transaction;
        foreach (var (name, value) in arguments)
            command.Parameters.AddWithValue(name, value);
        return command;
    }

    private void Execute(string sql, SqliteTransaction? transaction = null, params (string Name, object Value)[] arguments)
    {
        using var command = Command(sql, transaction, arguments);
        command.ExecuteNonQuery();
    }

    private object? Scalar(string sql, SqliteTransaction? transaction = null)
    {
        using var command = Command(sql, transaction);
        return command.ExecuteScalar();
    }

    public void Dispose() => connection.Dispose();
}
