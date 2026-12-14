"""End-to-end checks through the Windows CLI against a temporary SQLite spool."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "lab/fixtures/windows-observe.jsonl"


def canonical(value):
    # These fixture records have ASCII keys, strings and safe integers.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def check_chain(state, raw):
    schema = json.loads((ROOT / "contracts/events/envelope.v1.schema.json").read_bytes())
    validator = Draft202012Validator(schema)
    head = sha256(b"SX/GENESIS/v1\0" + canonical(state["genesis"])).digest()
    ids = []
    for seq, line in enumerate(raw, start=1):
        item = json.loads(line)
        validator.validate(item)
        assert line == canonical(item)
        event_id = item["event_id"]
        assert event_id == f'{state["agent_id"]}/{state["stream_id"]}/{seq}'
        ids.append(event_id)
        assert item.pop("previous_hash") == head.hex()
        expected = item.pop("record_hash")
        head = sha256(b"SX/RECORD/v1\0" + head + sha256(canonical(item)).digest()).digest()
        assert expected == head.hex()
    assert len(set(ids)) == len(raw)
    assert state["chain_head"] == head.hex()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dotnet", type=Path)
    parser.add_argument("assembly", type=Path)
    args = parser.parse_args()
    command = [str(args.dotnet.resolve(strict=True)), str(args.assembly.resolve(strict=True))]

    def run(*arguments, accepted=True):
        result = subprocess.run([*command, *map(str, arguments)], capture_output=True, timeout=50)
        if (result.returncode == 0) != accepted:
            raise AssertionError(f"{arguments[0]} returned {result.returncode}: {result.stderr!r}")
        return result.stdout

    with TemporaryDirectory(prefix="sx-spool-") as work:
        folder = Path(work)
        db = folder / "spool.db"
        run("init", db)
        assert json.loads(run("replay", db, FIXTURE)) == {"imported": 4, "bookmark": 4}
        initial = json.loads(run("status", db))
        events = run("peek", db).splitlines()
        assert len(events) == 4
        check_chain(initial, events)
        assert json.loads(run("replay", db, FIXTURE)) == {"imported": 0, "bookmark": 4}
        assert events == run("peek", db).splitlines()
        assert b"SentinelX.Fixture.exe" not in db.read_bytes()
        modified = folder / "modified.jsonl"
        modified.write_bytes(FIXTURE.read_bytes().replace(b"4102", b"4103"))
        run("replay", db, modified, accepted=False)
        bad = folder / "invalid.jsonl"
        bad.write_bytes(FIXTURE.read_bytes().replace(b'"pid":4102', b'"pid":4102,"pid":4103', 1))
        run("replay", db, bad, accepted=False)
        assert json.loads(run("status", db)) == initial
        print("replay_restart=canonical_ids_and_bytes_preserved")

        first = json.loads(events[0])
        digest = sha256(events[0]).hexdigest()
        run("ack-fixture", db, first["event_id"], "0" * 64, accepted=False)
        assert json.loads(run("ack-fixture", db, first["event_id"], digest)) == {"acknowledged": True}
        assert json.loads(run("ack-fixture", db, first["event_id"], digest)) == {"acknowledged": False}
        acknowledged = json.loads(run("status", db))
        assert 0 < acknowledged["pending_bytes"] < initial["pending_bytes"]
        assert acknowledged["chain_head"] == initial["chain_head"]
        assert run("peek", db).splitlines() == events[1:]
        with closing(sqlite3.connect(db)) as connection, connection:
            sealed = bytearray(connection.execute("SELECT sealed FROM queued WHERE seq=2").fetchone()[0])
            sealed[-1] ^= 1
            connection.execute("UPDATE queued SET sealed=? WHERE seq=2", (sealed,))
        run("peek", db, accepted=False)
        print("ack_and_encryption=wrong_digest_and_corrupted_ciphertext_rejected")

        rollback = folder / "rollback.db"
        run("init", rollback)
        with closing(sqlite3.connect(rollback)) as connection, connection:
            connection.execute("""CREATE TRIGGER probe_abort BEFORE UPDATE OF position ON state
                                  WHEN new.position = 2 BEGIN SELECT RAISE(ABORT,'probe'); END""")
        run("replay", rollback, FIXTURE, accepted=False)
        assert json.loads(run("status", rollback))["bookmark"] == 1
        assert len(run("peek", rollback).splitlines()) == 1
        with closing(sqlite3.connect(rollback)) as connection, connection:
            connection.execute("DROP TRIGGER probe_abort")
        assert json.loads(run("replay", rollback, FIXTURE)) == {"imported": 3, "bookmark": 4}
        check_chain(json.loads(run("status", rollback)), run("peek", rollback).splitlines())
        limited = folder / "limited.db"
        run("init", limited, 1)
        run("replay", limited, FIXTURE, accepted=False)
        assert json.loads(run("status", limited))["bookmark"] == 0 and not run("peek", limited)
        print("transactions=bookmark_and_payload_rollback_together")

        interrupted = folder / "interrupted.db"
        large = folder / "larger.jsonl"
        large.write_bytes(FIXTURE.read_bytes().rstrip() + b"\n")
        large.write_bytes(large.read_bytes() * 128)
        run("init", interrupted)
        worker = subprocess.Popen([*command, "replay", str(interrupted), str(large)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            with closing(sqlite3.connect(interrupted)) as connection:
                until = time.monotonic() + 10
                while time.monotonic() < until and worker.poll() is None:
                    observed = connection.execute("SELECT position FROM state").fetchone()[0]
                    if 2 <= observed < 512:
                        worker.kill()
                        worker.wait(timeout=5)
                        break
                    time.sleep(0.005)
                else:
                    raise AssertionError("did not observe a partial replay before termination")
        finally:
            if worker.poll() is None:
                worker.kill()
                worker.wait(timeout=5)
        saved = json.loads(run("status", interrupted))["bookmark"]
        assert 2 <= saved < 512
        assert json.loads(run("replay", interrupted, large)) == {"imported": 512 - saved, "bookmark": 512}
        with closing(sqlite3.connect(interrupted)) as connection:
            assert connection.execute("SELECT count(*), min(seq), max(seq) FROM queued").fetchone() == (512, 1, 512)
            assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        print(f"process_kill=bookmark_{saved}_resumed_to_512_without_duplicate_sequence")

        competing = folder / "competing.db"
        run("init", competing)
        with subprocess.Popen([*command, "replay", str(competing), str(FIXTURE)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as worker:
            other = json.loads(run("replay", competing, FIXTURE))
            output, errors = worker.communicate(timeout=10)
            assert worker.returncode == 0, errors
            assert json.loads(output)["imported"] + other["imported"] == 4
        assert len(run("peek", competing).splitlines()) == 4
        unrelated = folder / "unrelated.db"
        with closing(sqlite3.connect(unrelated)) as connection, connection:
            connection.execute("CREATE TABLE own_data (item TEXT)")
        original = unrelated.read_bytes()
        run("init", unrelated, accepted=False)
        assert unrelated.read_bytes() == original
        print("ownership_and_concurrency=foreign_db_untouched_same_fixture_stored_once")


if __name__ == "__main__":
    main()
