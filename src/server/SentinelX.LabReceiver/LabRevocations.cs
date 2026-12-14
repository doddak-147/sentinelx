using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelX.LabTransport;

namespace SentinelX.LabReceiver;

internal sealed class LabRevocations(string file, string enrollment, string originalFingerprint)
{
    private const int ApplicationId = 0x53585256;
    private readonly string path = Path.GetFullPath(file);

    internal static async Task<int> Run(string settingsPath, string action, string? input, string? overlap)
    {
        try
        {
            var settings = await LabSettings.Load(settingsPath);
            if (settings.RevocationDatabase is null)
                throw new InvalidDataException("Configure a dedicated revocation database first.");
            var ledger = new LabRevocations(settings.RevocationDatabase, settings.Enrollment, settings.ClientFingerprint);
            if (action == "revocations-digest")
            {
                Console.WriteLine(JsonSerializer.Serialize(new { state_sha256 = ledger.RestoreDigest() }));
                return 0;
            }
            if (settings.RestoreGate is not null)
                throw new InvalidDataException("The recovery listener uses a pinned revocation snapshot.");
            if (action == "revocations-init")
                ledger.Initialize();
            else if (action == "revoke-lab")
                ledger.Revoke(input ?? settings.ClientFingerprint);
            else
            {
                if (!int.TryParse(overlap, NumberStyles.None, CultureInfo.InvariantCulture, out var minutes) ||
                    minutes is < 1 or > 60)
                    throw new ArgumentException("Certificate overlap must be 1 to 60 minutes.");
                using var file = File.OpenRead(input!);
                using var leaf = X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(
                    await LabBatch.ReadBoundedAsync(file, 16 * 1024, CancellationToken.None)));
                using var root = X509Certificate2.CreateFromPem(File.ReadAllText(settings.RootCertificate));
                if (!settings.ValidClientCertificate(leaf, root))
                    throw new InvalidDataException("Renewal requires a current enrolled-agent clientAuth certificate.");
                var fingerprint = LabBatch.Digest(leaf.RawData);
                var through = ledger.Stage(fingerprint, TimeSpan.FromMinutes(minutes));
                Console.WriteLine(JsonSerializer.Serialize(new { status = "staged", fingerprint, overlap_through_utc = through }));
                return 0;
            }
            Console.WriteLine(JsonSerializer.Serialize(new { status = action == "revocations-init" ? "initialized" : "revoked" }));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or SqliteException or JsonException or
            ArgumentException or CryptographicException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Revocation operation failed ({error.GetType().Name}).");
            return 1;
        }
    }

    private void Initialize()
    {
        // Re-initializing a ledger must not clear revoked identities.
        using (File.Open(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
        using var db = Open(SqliteOpenMode.ReadWrite);
        using var tx = db.BeginTransaction(deferred: false);
        using var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = """
            PRAGMA application_id=0x53585256;
            PRAGMA user_version=1;
            CREATE TABLE identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), enrollment TEXT NOT NULL) STRICT;
            CREATE TABLE revoked (fingerprint TEXT PRIMARY KEY, revoked_at TEXT NOT NULL) STRICT;
            INSERT INTO identity VALUES (1,$enrollment);
            """;
        command.Parameters.AddWithValue("$enrollment", enrollment);
        command.ExecuteNonQuery();
        Upgrade(db, tx);
        tx.Commit();
    }

    private void Revoke(string fingerprint)
    {
        if (!LabBatch.IsDigest(fingerprint))
            throw new ArgumentException("Invalid certificate fingerprint.");
        using var db = Open(SqliteOpenMode.ReadWrite);
        using var tx = db.BeginTransaction(deferred: false);
        if (CheckIdentity(db, tx) == 1)
            Upgrade(db, tx);
        using var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = """
            SELECT 1 FROM agent_certs WHERE fingerprint=$fingerprint;
            """;
        command.Parameters.AddWithValue("$fingerprint", fingerprint);
        if (command.ExecuteScalar() is null)
            throw new InvalidDataException("Certificate has no registration in this ledger.");
        command.CommandText = "INSERT INTO revoked VALUES($fingerprint,$time) ON CONFLICT(fingerprint) DO NOTHING;";
        command.Parameters.AddWithValue("$time", Stamp(DateTime.UtcNow));
        command.ExecuteNonQuery();
        tx.Commit();
    }

    private string Stage(string fingerprint, TimeSpan overlap)
    {
        using var db = Open(SqliteOpenMode.ReadWrite);
        using var tx = db.BeginTransaction(deferred: false);
        if (CheckIdentity(db, tx) == 1)
            Upgrade(db, tx);
        var now = DateTime.UtcNow;
        using var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = """
            SELECT 1 FROM agent_certs c WHERE (c.fingerprint=$next OR
                (c.overlap_until>$now AND NOT EXISTS (SELECT 1 FROM revoked r WHERE r.fingerprint=c.fingerprint)))
            UNION ALL SELECT 1 FROM revoked WHERE fingerprint=$next LIMIT 1;
            """;
        command.Parameters.AddWithValue("$next", fingerprint);
        command.Parameters.AddWithValue("$now", Stamp(now));
        if (command.ExecuteScalar() is not null)
            throw new InvalidDataException("A renewal overlaps another live predecessor or reuses a prior certificate.");
        var through = Stamp(now + overlap);
        command.CommandText = """
            UPDATE agent_certs SET overlap_until=$through WHERE overlap_until IS NULL;
            INSERT INTO agent_certs(fingerprint,overlap_until) VALUES($next,NULL);
            """;
        command.Parameters.AddWithValue("$through", through);
        command.ExecuteNonQuery();
        tx.Commit();
        return through;
    }

    internal bool Allows(string fingerprint, string? pinnedState = null)
    {
        try
        {
            using var db = Open(SqliteOpenMode.ReadOnly);
            using var tx = db.BeginTransaction(deferred: true);
            var version = CheckIdentity(db, tx);
            if (pinnedState is not null && (version != 2 || SnapshotDigest(db, tx) != pinnedState))
                return false;
            using var command = db.CreateCommand();
            command.Transaction = tx;
            command.CommandText = version == 1
                ? "SELECT 1 WHERE $fingerprint=$original AND NOT EXISTS (SELECT 1 FROM revoked WHERE fingerprint=$fingerprint)"
                : """
                    SELECT 1 FROM agent_certs c WHERE c.fingerprint=$fingerprint AND
                    (c.overlap_until IS NULL OR c.overlap_until>$now)
                    AND NOT EXISTS (SELECT 1 FROM revoked r WHERE r.fingerprint=c.fingerprint)
                    """;
            command.Parameters.AddWithValue("$fingerprint", fingerprint);
            if (version == 1)
                command.Parameters.AddWithValue("$original", originalFingerprint);
            else
                command.Parameters.AddWithValue("$now", Stamp(DateTime.UtcNow));
            var allowed = command.ExecuteScalar() is not null;
            tx.Commit();
            return allowed;
        }
        catch (Exception error) when (error is IOException or SqliteException or InvalidDataException or
            InvalidOperationException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static object? Scalar(SqliteConnection db, SqliteTransaction tx, string sql)
    {
        using var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    internal string RestoreDigest()
    {
        using var db = Open(SqliteOpenMode.ReadOnly);
        using var tx = db.BeginTransaction(deferred: true);
        if (CheckIdentity(db, tx) != 2)
            throw new InvalidDataException("Restore requires an upgraded revocation ledger.");
        return SnapshotDigest(db, tx);
    }

    private string SnapshotDigest(SqliteConnection db, SqliteTransaction tx)
    {
        if (Convert.ToInt64(Scalar(db, tx, """
            SELECT EXISTS (SELECT 1 FROM revoked r WHERE NOT EXISTS (SELECT 1 FROM agent_certs c WHERE c.fingerprint=r.fingerprint))
            """), CultureInfo.InvariantCulture) != 0)
            throw new InvalidDataException("A revoked certificate is missing its enrollment record.");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("SX/REVOCATION-STATE/v1\0"u8);
        hash.AppendData(LabBatch.Canonical(new { enrollment, originalFingerprint }));
        using var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = """
            SELECT c.fingerprint,c.overlap_until,r.revoked_at
            FROM agent_certs c LEFT JOIN revoked r ON r.fingerprint=c.fingerprint ORDER BY c.fingerprint
            LIMIT 4097
            """;
        using var rows = command.ExecuteReader();
        var count = 0;
        while (rows.Read())
        {
            if (++count > 4096)
                throw new InvalidDataException("The recovery ledger exceeds its verification budget.");
            var fingerprint = rows.GetString(0);
            if (!LabBatch.IsDigest(fingerprint))
                throw new InvalidDataException("The recovery ledger contains an invalid certificate identifier.");
            hash.AppendData(LabBatch.Canonical(new
            {
                fingerprint,
                overlap = rows.IsDBNull(1) ? null : rows.GetString(1),
                revoked = rows.IsDBNull(2) ? null : rows.GetString(2)
            }));
        }
        if (count == 0)
            throw new InvalidDataException("The recovery ledger is empty.");
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private long CheckIdentity(SqliteConnection db, SqliteTransaction tx)
    {
        var version = Convert.ToInt64(Scalar(db, tx, "PRAGMA user_version"));
        if (Convert.ToInt64(Scalar(db, tx, "PRAGMA application_id")) != ApplicationId ||
            version is not (1 or 2) ||
            (string?)Scalar(db, tx, "SELECT enrollment FROM identity WHERE singleton=1") != enrollment ||
            (version == 2 &&
                (string?)Scalar(db, tx, "SELECT initial_fingerprint FROM identity WHERE singleton=1") != originalFingerprint))
            throw new InvalidDataException("Revocation ledger does not belong to this enrollment.");
        return version;
    }

    private void Upgrade(SqliteConnection db, SqliteTransaction tx)
    {
        using var command = db.CreateCommand();
        command.Transaction = tx;
        command.CommandText = """
            ALTER TABLE identity ADD COLUMN initial_fingerprint TEXT NOT NULL DEFAULT '';
            UPDATE identity SET initial_fingerprint=$original WHERE singleton=1;
            CREATE TABLE agent_certs (fingerprint TEXT PRIMARY KEY, overlap_until TEXT) STRICT;
            CREATE UNIQUE INDEX one_current_cert ON agent_certs((1)) WHERE overlap_until IS NULL;
            INSERT INTO agent_certs VALUES($original,NULL);
            PRAGMA user_version=2;
            """;
        command.Parameters.AddWithValue("$original", originalFingerprint);
        command.ExecuteNonQuery();
    }

    private static string Stamp(DateTime time) => time.ToString("O", CultureInfo.InvariantCulture);

    private SqliteConnection Open(SqliteOpenMode mode)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = mode, DefaultTimeout = 2, Pooling = false
        }.ToString());
        try
        {
            db.Open();
            if (mode == SqliteOpenMode.ReadWrite)
            {
                using var pragma = db.CreateCommand();
                pragma.CommandText = "PRAGMA synchronous=FULL";
                pragma.ExecuteNonQuery();
            }
            return db;
        }
        catch
        {
            db.Dispose();
            throw;
        }
    }
}
