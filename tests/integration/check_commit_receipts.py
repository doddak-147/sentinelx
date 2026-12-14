"""Recover an actual encrypted agent spool after replacing the local broker's store."""

import argparse
import asyncio
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from nats.js.errors import NotFoundError

from check_jetstream_ingest import chained, free_port, inspect_jetstream, next_event, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, receiver, request


def scenario(dotnet, agent, server, nats, root, dsn, sql):
    spool, settings = root / "spool.db", root / "receiver.json"
    state = json.loads(run([dotnet, agent, "init", spool]).stdout)
    run([dotnet, agent, "replay", spool, ROOT / "lab/fixtures/windows-observe.jsonl"])
    events = run([dotnet, agent, "peek", spool]).stdout.splitlines()
    assert len(events) == 4
    ca, cert, _, client, _, _ = certificates(root, state["agent_id"])
    port = free_port()
    enrollment = {
        "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
        "commitStatusDsn": str(dsn),
    }
    worker = [dotnet, server, "worker", settings, dsn]
    stream = "SX_LAB_" + state["stream_id"].replace("-", "")

    def server_config(name):
        config = root / f"{name}.conf"
        directory = (root / name).as_posix()
        config.write_text(f'listen: "127.0.0.1:{port}"\n'
                          f'jetstream {{ store_dir: "{directory}"\n'
                          "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
        return [nats, "-c", config]

    def agent_send(endpoint):
        return json.loads(run([dotnet, agent, "send-lab", spool, endpoint, ca, *client[:2]]).stdout)

    def pending():
        return run([dotnet, agent, "peek", spool]).stdout.splitlines()

    with ExitStack() as active:
        original = active.enter_context(process(server_config("original"), root / "original.log", "Server is ready"))
        endpoint = active.enter_context(receiver([str(dotnet), str(server)], root, enrollment))
        assert agent_send(endpoint) == {"submitted": 4, "confirmed": 0, "duplicate": 0, "broker_pending": 4}
        assert pending() == events
        assert b'"result":"registered","ack":false' in run([*worker, "--commit-one-without-ack"]).stdout
        assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "1"
        assert agent_send(endpoint) == {"submitted": 4, "confirmed": 1, "duplicate": 1, "broker_pending": 3}
        assert pending() == events[1:]
        assert asyncio.run(inspect_jetstream(port, stream, consumer=True)) == 0
        original.terminate()
        original.wait(timeout=5)

        # Model a fixture database from before broker generations were stored.
        sql("""
            ALTER TABLE sentinelx_lab.events DROP COLUMN broker_generation;
            ALTER TABLE sentinelx_lab.events ADD UNIQUE(broker_seq);
            ALTER TABLE sentinelx_lab.quarantine DROP COLUMN broker_generation;
            ALTER TABLE sentinelx_lab.quarantine ADD PRIMARY KEY(broker_seq);
            ALTER TABLE sentinelx_lab.broker_duplicates DROP COLUMN broker_generation;
            ALTER TABLE sentinelx_lab.broker_duplicates ADD PRIMARY KEY(broker_seq);
        """)

        # Keep the exact receiver process and endpoint alive while starting the empty broker.
        with process(server_config("replacement"), root / "replacement.log", "Server is ready") as replacement:
            try:
                asyncio.run(inspect_jetstream(port, stream))
            except NotFoundError:
                pass
            else:
                raise AssertionError("Replacement broker unexpectedly had a stream.")
            changed = json.loads(events[0])
            changed["process"]["pid"] += 1
            conflict, _ = chained(changed, changed["previous_hash"])
            sql("""
                CREATE FUNCTION sentinelx_lab.block_audit() RETURNS trigger LANGUAGE plpgsql
                AS $$ BEGIN RAISE EXCEPTION 'simulated audit failure'; END; $$;
                CREATE TRIGGER block_audit BEFORE INSERT ON sentinelx_lab.ingress_conflicts
                FOR EACH ROW EXECUTE FUNCTION sentinelx_lab.block_audit();
            """)
            assert request(endpoint, ca, client, [conflict])[0] == 503
            assert sql("SELECT count(*) FROM sentinelx_lab.ingress_conflicts;") == "0"
            sql("DROP TRIGGER block_audit ON sentinelx_lab.ingress_conflicts;")
            code, body = request(endpoint, ca, client, [conflict])
            assert code == 200 and json.loads(body)["receipts"][0]["status"] == "registration-conflict"
            assert request(endpoint, ca, client, [conflict])[0] == 200
            assert sql("SELECT original_digest,submitted_digest FROM sentinelx_lab.ingress_conflicts;") == \
                f"{sha256(events[0]).hexdigest()}|{sha256(conflict).hexdigest()}"
            assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "1"

            def republished():
                result = subprocess.run([*map(str, [dotnet, agent, "send-lab", spool, endpoint, ca, *client[:2]])],
                                        capture_output=True, timeout=20)
                if result.returncode != 0:
                    assert pending() == events[1:]
                    return False
                assert json.loads(result.stdout) == {"submitted": 3, "confirmed": 0, "duplicate": 0, "broker_pending": 3}
                return True

            wait_until(republished, "same receiver republished to an empty broker", timeout=12)
            assert asyncio.run(inspect_jetstream(port, stream)) == 3
            assert pending() == events[1:]
            with process(worker, root / "replacement-worker.log", "worker-ready") as healthy:
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "4",
                           "recovered records committed")
                assert agent_send(endpoint) == {"submitted": 3, "confirmed": 3, "duplicate": 3}
                assert pending() == []
                assert sql("SELECT count(*) || ':' || count(DISTINCT broker_generation) "
                           "|| ':' || count(DISTINCT broker_seq) FROM sentinelx_lab.events;") == "4:2:3"
                assert sql("SELECT broker_generation FROM sentinelx_lab.events WHERE seq=1;") == ""
                assert sql("SELECT string_agg(encode(body,'hex'), ',' ORDER BY seq) FROM sentinelx_lab.events;") == \
                    ",".join(event.hex() for event in events)
                replacement.terminate()
                replacement.wait(timeout=5)
                with process(server_config("third"), root / "third.log", "Server is ready"):
                    fifth, head = next_event(events[-1], 5, json.loads(events[-1])["record_hash"])
                    wait_until(lambda: request(endpoint, ca, client, [fifth])[0] == 200, "same receiver accepted record five")
                    wait_until(lambda: sql("SELECT last_sequence||':'||head FROM sentinelx_lab.stream_state;") == f"5:{head}",
                               "same worker committed to the new broker generation")
                    assert healthy.poll() is None
                    assert sql("SELECT count(*)||':'||count(DISTINCT broker_generation) FROM sentinelx_lab.events;") == "5:3"
    print("commit_receipts=broker_only_retained_commit_without_ack_released_legacy_migrated_generation_loss_replayed_4_exact_records")
    print("broker_reconnect=same_receiver_republished_same_worker_rebound_and_committed_next_generation")


def main():
    parser = argparse.ArgumentParser()
    for argument in ("dotnet", "agent", "receiver", "nats_server", "postgres_bin"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-commit-") as directory:
        root = Path(directory)
        with postgres(args.postgres_bin.resolve(strict=True), root) as (dsn, sql):
            paths = tuple(path.resolve(strict=True) for path in (args.dotnet, args.agent, args.receiver, args.nats_server))
            scenario(*paths, root, dsn, sql)


if __name__ == "__main__":
    main()
