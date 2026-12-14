"""Real encrypted spool and mTLS recovery. --full runs the ten-minute P04 outage."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from check_jetstream_ingest import free_port, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, receiver


def scenario(paths, root, dsn, sql, full):
    dotnet, agent, server, nats = paths
    spool, corpus = root / "queue.db", root / "input.jsonl"
    count, extra = (60_000, 3000) if full else (1200, 200)
    corpus.write_bytes(((ROOT / "lab/fixtures/windows-observe.jsonl").read_bytes().rstrip() + b"\n")
                       * ((count + extra) // 4))
    state = json.loads(run([dotnet, agent, "init", spool, 2**31]).stdout)
    ca, cert, _, client, _, _ = certificates(root, state["agent_id"])
    port, tls = free_port(), free_port()
    config = root / "nats.conf"
    config.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "broker").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    settings = root / "receiver.json"
    enrollment = {
        "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
        "port": tls, "commitStatusDsn": str(dsn), "jetStreamRetainUntilTrim": True, "jetStreamEpoch": uuid4().hex,
    }
    capture = [dotnet, agent, "replay", spool, corpus, "--rate", 100, "--until"]
    sender = [dotnet, agent, "drain-lab", spool, f"https://127.0.0.1:{tls}/", ca, *client[:2], 1500 if full else 90]
    output = root / "sender.log"

    def storage():
        return json.loads(run([dotnet, agent, "storage", spool]).stdout)

    def complete(job, log):
        assert job.poll() in (None, 0), log.read_text(errors="replace")
        return job.poll() == 0

    began = time.monotonic()
    with process([*capture, count], root / "capture.log") as writer:
        wait_until(lambda: storage()["pending_records"] > 0, "initial offline event")
        with process(sender, output, env=dict(os.environ, SENTINELX_LAB_TIMINGS="1")) as drain:
            while writer.poll() is None:
                assert drain.poll() is None, output.read_text(errors="replace")
                assert time.monotonic() - began < (750 if full else 30)
                time.sleep(1 if full else 0.1)
            assert writer.returncode == 0, (root / "capture.log").read_text(errors="replace")
            offline = storage()
            assert offline["pending_records"] == count and offline["pending_bytes"] < 2**31
            assert offline["database_bytes"] + offline["wal_bytes"] < 2**31
            with closing(sqlite3.connect(spool)) as db:
                digests = [row[0] for row in db.execute("SELECT digest FROM queued ORDER BY seq")]
            outage = time.monotonic() - began
            print(json.dumps(dict(outage_seconds=round(outage, 2), offline=offline)), flush=True)
            recovered = time.monotonic()
            with process([nats, "-c", config], root / "broker.log", "Server is ready"), \
                    receiver([str(dotnet), str(server)], root, enrollment), \
                    process([dotnet, server, "worker", settings, dsn], root / "worker.log", "worker-ready") as worker, \
                    process([*capture, count + extra], root / "new.log") as fresh:
                next_trim = 4500
                while not complete(drain, output):
                    assert worker.poll() is None and time.monotonic() - recovered < 600
                    current = int(sql("SELECT last_sequence FROM sentinelx_lab.stream_state;"))
                    if current >= next_trim:
                        result = json.loads(run([dotnet, server, "broker-trim", settings, dsn, "--apply"]).stdout)
                        next_trim += result["purged"]
                    time.sleep(0.4)
                assert fresh.wait(timeout=45) == 0, (root / "new.log").read_text(errors="replace")
                if storage()["pending_records"]:
                    run(sender, timeout=90)
                elapsed = time.monotonic() - recovered
                assert elapsed < 600
                final = json.loads(run([dotnet, agent, "status", spool]).stdout)
                assert final["pending_bytes"] == 0 and final["bookmark"] == count + extra
                assert sql("SELECT last_sequence,head FROM sentinelx_lab.stream_state;") == f"{count+extra}|{final['chain_head']}"
                assert sql("SELECT count(*),count(DISTINCT event_id),count(*) FILTER (WHERE seq<>broker_seq) "
                           "FROM sentinelx_lab.events;") == f"{count+extra}|{count+extra}|0"
                assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "0"
                for offset in range(0, count, 2000):
                    actual = sql(f"SELECT digest FROM sentinelx_lab.events WHERE seq>{offset} "
                                 f"AND seq<={min(count,offset+2000)} ORDER BY seq;").splitlines()
                    assert actual == digests[offset:offset + 2000]
                with closing(sqlite3.connect(spool)) as db:
                    assert db.execute("SELECT count(*) FROM queued").fetchone()[0] <= 1024
                sent = json.loads(output.read_text())
                assert sent["retries"] > 0
                print(json.dumps(dict(registered=count+extra, offline_verified=count, new_events=extra,
                                      retries=sent["retries"], recovery_seconds=round(elapsed, 2),
                                      head_verified=True, pending_bytes=0, quarantine=0, reordered=0)), flush=True)


def main():
    parser = argparse.ArgumentParser()
    for name in ("dotnet", "agent", "server", "nats", "pg"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    paths = [path.resolve(strict=True) for path in (args.dotnet, args.agent, args.server, args.nats)]
    with TemporaryDirectory(prefix="sx-outage-") as directory:
        root = Path(directory)
        with postgres(args.pg.resolve(strict=True), root) as (dsn, sql):
            scenario(paths, root, dsn, sql, args.full)


if __name__ == "__main__":
    main()
