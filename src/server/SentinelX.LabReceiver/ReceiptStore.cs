using Microsoft.Data.Sqlite;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed class ReceiptStore
{
    private const int ApplicationId = 0x53584c52;
    private readonly string connectionString;
    private readonly string genesisHead;
    private readonly string enrollment;
    private readonly string streamId;

    internal ReceiptStore(LabSettings settings)
    {
        genesisHead = settings.GenesisHead;
        enrollment = settings.Enrollment;
        streamId = settings.StreamId;
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.GetFullPath(settings.Database ?? throw new InvalidDataException("SQLite path required.")),
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
            DefaultTimeout = 3
        }.ToString();
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder(connectionString)
        {
            Mode = SqliteOpenMode.ReadWriteCreate
        }.ToString());
        db.Open();
        using (var tx = db.BeginTransaction(deferred: false))
        {
            var appId = Convert.ToInt64(Scalar(db, tx, "PRAGMA application_id"));
            var version = Convert.ToInt64(Scalar(db, tx, "PRAGMA user_version"));
            if (appId == 0 && version == 0 && Convert.ToInt64(Scalar(db, tx, "SELECT count(*) FROM sqlite_schema")) == 0)
            {
                using var cmd = db.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText =
                    """
                    PRAGMA application_id=0x53584c52;
                    PRAGMA user_version=1;
                    CREATE TABLE enrollment (key TEXT NOT NULL) STRICT;
                    INSERT INTO enrollment VALUES ($enrollment);
                    CREATE TABLE received (
                        seq INTEGER PRIMARY KEY CHECK(seq BETWEEN 1 AND 10000),
                        event_id TEXT NOT NULL UNIQUE, digest TEXT NOT NULL,
                        record_head TEXT NOT NULL, body BLOB NOT NULL
                    ) STRICT;
                    """;
                cmd.Parameters.AddWithValue("$enrollment", enrollment);
                cmd.ExecuteNonQuery();
            }
            else if (appId != ApplicationId || version != 1 ||
                     Scalar(db, tx, "SELECT key FROM enrollment") as string != enrollment)
                throw new InvalidDataException("Receiver DB is not bound to this fixture enrollment.");
            tx.Commit();
        }
        if (Scalar(db, null, "PRAGMA journal_mode=WAL") as string != "wal")
            throw new InvalidOperationException("Receiver WAL mode unavailable.");
    }

    internal LabReceiptBatch Accept(IReadOnlyList<EventInput> events)
    {
        using var db = new SqliteConnection(connectionString);
        db.Open();
        if (Convert.ToInt64(Scalar(db, null, "PRAGMA application_id")) != ApplicationId ||
            Scalar(db, null, "PRAGMA journal_mode") as string != "wal")
            throw new InvalidDataException("Receiver database changed while running.");
        _ = Scalar(db, null, "PRAGMA synchronous=FULL");
        if (Convert.ToInt64(Scalar(db, null, "PRAGMA synchronous")) != 2)
            throw new InvalidOperationException("Receiver FULL synchronization unavailable.");

        using var tx = db.BeginTransaction(deferred: false);
        if (Scalar(db, tx, "SELECT key FROM enrollment") as string != enrollment)
            throw new InvalidOperationException("Receiver enrollment changed while running.");
        var last = Convert.ToInt64(Scalar(db, tx, "SELECT COALESCE(max(seq),0) FROM received"));
        var head = last == 0 ? genesisHead :
            (string?)Scalar(db, tx, "SELECT record_head FROM received WHERE seq=$seq", ("$seq", last));
        ChannelPosition? lastChannel = null;
        var receipts = new List<LabReceipt>(events.Count);
        foreach (var item in events)
        {
            if (item.Sequence <= last)
            {
                var old = (string?)Scalar(db, tx, "SELECT digest FROM received WHERE event_id=$id", ("$id", item.Id));
                if (old != item.Digest)
                    throw new ConflictException("Previously stored event ID has different content.");
                receipts.Add(new LabReceipt(item.Id, item.Digest, LabBatch.Duplicate));
                continue;
            }
            if (item.Sequence != last + 1 || item.Previous != head)
                throw new ConflictException("The batch does not extend the stored event chain.");
            if (item.ChannelEpoch is not null)
            {
                if (last > 0 && lastChannel is null)
                    lastChannel = ChannelPosition.Read((byte[]?)Scalar(db, tx,
                        "SELECT body FROM received WHERE seq=$seq", ("$seq", last))
                        ?? throw new InvalidDataException("Receiver stream has no last committed record."));
                if (!item.FollowsChannel(streamId, lastChannel))
                    throw new ConflictException("The source epoch does not extend the stored channel history.");
            }

            using var command = db.CreateCommand();
            command.Transaction = tx;
            command.CommandText = "INSERT INTO received VALUES ($seq,$id,$digest,$head,$body)";
            command.Parameters.AddWithValue("$seq", item.Sequence);
            command.Parameters.AddWithValue("$id", item.Id);
            command.Parameters.AddWithValue("$digest", item.Digest);
            command.Parameters.AddWithValue("$head", item.Head);
            command.Parameters.AddWithValue("$body", item.Bytes);
            command.ExecuteNonQuery();
            head = item.Head;
            last = item.Sequence;
            lastChannel = item.Channel;
            receipts.Add(new LabReceipt(item.Id, item.Digest, LabBatch.Committed));
        }
        tx.Commit();
        return new LabReceiptBatch(receipts);
    }

    internal LabReceiptBatch ReadCommits(IReadOnlyList<LabReceiptQuery> requested)
    {
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder(connectionString) { Mode = SqliteOpenMode.ReadOnly }.ToString());
        db.Open();
        using var tx = db.BeginTransaction(deferred: true);
        if (Convert.ToInt32(Scalar(db, tx, "PRAGMA application_id")) != ApplicationId ||
            Scalar(db, tx, "SELECT key FROM enrollment") as string != enrollment)
            throw new InvalidOperationException("Receiver enrollment changed while running.");
        var receipts = new List<LabReceipt>(requested.Count);
        foreach (var query in requested)
        {
            var digest = Scalar(db, tx, "SELECT digest FROM received WHERE event_id=$id", ("$id", query.EventId)) as string;
            var status = digest is null ? LabBatch.PendingCommit : digest == query.Digest ? LabBatch.Duplicate : LabBatch.Conflict;
            receipts.Add(new LabReceipt(query.EventId, query.Digest, status));
        }
        return new LabReceiptBatch(receipts);
    }

    private static object? Scalar(SqliteConnection connection, SqliteTransaction? transaction, string sql,
        params (string Name, object Value)[] parameters)
    {
        using var cmd = connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
            cmd.Parameters.AddWithValue(name, value);
        return cmd.ExecuteScalar();
    }
}

internal sealed class ConflictException(string message) : Exception(message);
