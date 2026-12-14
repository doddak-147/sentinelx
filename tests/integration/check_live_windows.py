"""Exercise signed live windows through mTLS, durable registration and the result feed."""
import argparse
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

from check_detection_evidence import signing_identity
from check_jetstream_ingest import free_port, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, receiver, request


def scenario(dotnet, agent, server, nats, root, dsn, sql):
    spool = root / "capture.db"
    state = json.loads(run([dotnet, agent, "init", spool]).stdout)

    def event(kind, pid, time, **fields):
        return dict(type=kind, pid=pid, event_time=f"2026-12-07T01:00:{time}Z", **fields)

    child = "2026-12-07T01:00:01.2000000Z"
    parent = "2026-12-07T01:00:00.5000000Z"
    events = [
        event("process.start", 200, "01.2000000", parent_pid=100, parent_created_at=parent),
        event("file.create", 200, "02.0000000", created_at=child),
        event("process.start", 100, "00.5000000"),
        event("process.start", 200, "02.1000000"),
        event("process.start", 300, "03.0000000"),
        event("process.exit", 200, "01.6000000", created_at=child),
    ]
    events.append(dict(events[-1], event_time="2099-01-01T00:00:00.0000000Z"))
    events.append(event("process.start", 301, "04.0000000"))
    corpus = root / "fixture.jsonl"
    corpus.write_text("".join(json.dumps(item) + "\n" for item in events), encoding="utf-8")
    run([dotnet, agent, "replay", spool, corpus])
    records = run([dotnet, agent, "peek", spool]).stdout.splitlines()
    assert len(records) == 8

    pack = root / "rules"
    copytree(ROOT / "contracts/rules/lab-extended", pack)
    key, trusted = signing_identity(root, "window_rules")
    run([dotnet, server, "rule-sign", pack, key])
    ca, cert, _, client, _, _ = certificates(root, state["agent_id"])
    port = free_port()
    config = root / "nats.conf"
    config.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "broker").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    settings = root / "receiver.json"
    enrollment = {
        "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
        "trustedRuleKey": str(trusted),
    }
    live = [dotnet, server, "live", settings, dsn, pack]
    feed = [dotnet, server, "live-results", settings, dsn, pack]

    def read(after=0):
        return json.loads(run([*feed, after]).stdout)

    def page_has(checkpoint, minimum):
        report = read()
        return report["checkpoint"] == checkpoint and len(report["results"]) >= minimum

    with process([nats, "-c", config], root / "broker.log", "Server is ready"), \
            receiver([str(dotnet), str(server)], root, enrollment) as endpoint, \
            process([dotnet, server, "worker", settings, dsn], root / "worker.log", "worker-ready"):
        assert request(endpoint, ca, client, records[:5])[0] == 200
        wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "5", "first five registrations")
        with process(live, root / "live.log", "live-ready"):
            try:
                wait_until(lambda: page_has(5, 4), "idle watermark and initial findings")
            except AssertionError as err:
                raise AssertionError((read(), (root / "live.log").read_text(errors="replace"))) from err
        before = read()
        assert before["sealed_through"] == "2026-12-07T01:00:03.0000000Z"
        expected = [("SX-R30", [3, 1, 4]), ("SX-R30", [1, 4, 5]),
                    ("SX-R31", [3, 4, 5]), ("SX-R32", [3, 2])]

        def evidence(page):
            return sorted((item["result"]["rule"], [hit["sequence"] for hit in item["result"]["evidence"]])
                          for item in page["results"] if item["kind"] == "finding")

        assert evidence(before) == sorted(expected), before
        assert request(endpoint, ca, client, records[5:])[0] == 200
        wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "8", "three more registrations")
        sql("""
            CREATE FUNCTION sentinelx_lab.block_window() RETURNS trigger LANGUAGE plpgsql AS
            $$ BEGIN RAISE EXCEPTION 'simulated state write failure'; END; $$;
            CREATE TRIGGER block_window BEFORE UPDATE ON sentinelx_lab.window_state
            FOR EACH ROW EXECUTE FUNCTION sentinelx_lab.block_window();
            """)
        run([*live, "--once"], accepted=False)
        assert read() == before
        sql("DROP TRIGGER block_window ON sentinelx_lab.window_state;")
        with process(live, root / "live-restart.log", "live-ready"):
            wait_until(lambda: page_has(8, 8), "late reviews and finding after restart")
        delta = read(before["next_cursor"])
        assert [(item["sequence"], item["result"]["reason"]) for item in delta["results"] if item["kind"] == "review"] == [
            (6, "past-watermark"), (7, "future-event-time")]
        assert evidence(delta) == [("SX-R30", [4, 5, 8]), ("SX-R31", [4, 5, 8])]
        run([*live, "--once"])
        assert read(delta["next_cursor"])["results"] == []
        signature = pack / "pack.sig"
        signature.write_bytes(signature.read_bytes()[:-1])
        run([*live, "--once"], accepted=False)
        run(feed, accepted=False)
    print("live_windows=signed_reordered_ancestor_count_distinct_watermark_late_future_rollback_resume_cursor")


def main():
    parser = argparse.ArgumentParser()
    for name in ("dotnet", "agent", "server", "nats", "pg"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-windows-") as directory:
        root = Path(directory)
        paths = (args.dotnet, args.agent, args.server, args.nats)
        with postgres(args.pg.resolve(strict=True), root) as (dsn, sql):
            scenario(*(path.resolve(strict=True) for path in paths), root, dsn, sql)


if __name__ == "__main__":
    main()
