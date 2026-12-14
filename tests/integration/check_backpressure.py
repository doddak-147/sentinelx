"""Verify per-enrollment backpressure with delayed publish receipts and a paused worker."""
import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from check_jetstream_ingest import free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import ROOT, ROUTE, certificates, client_tls, receiver

sys.path.insert(0, str(ROOT / "tools"))
from benchmark_live import synthetic_records


def post(endpoint, root, client, batch):
    target = urlsplit(endpoint)
    with closing(HTTPSConnection(target.hostname, target.port, context=client_tls(root, client), timeout=9)) as conn:
        conn.request("POST", ROUTE, b"\n".join(batch) + b"\n", {"Content-Type": "application/x-ndjson"})
        with conn.getresponse() as reply:
            return reply.status, dict(reply.getheaders()), reply.read()


def scenario(dotnet, agent, server, nats, pg, root, control):
    port = free_port()
    broker = root / "nats.conf"
    broker.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 256MB\n}\n", encoding="utf-8")
    with ExitStack() as resources:
        resources.enter_context(process([nats, "-c", broker], root / "broker.log", "Server is ready"))
        devices = []
        for label in ("a", "b"):
            folder = root / label
            folder.mkdir()
            dsn, sql = resources.enter_context(postgres(pg, folder))
            state = json.loads(run([dotnet, agent, "init", folder / "spool.db"]).stdout)
            ca, cert, _, client, _, _ = certificates(folder, state["agent_id"])
            settings = {
                "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
                "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
                "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
                "captureMode": "sysmon-xml-fixture", "commitStatusDsn": str(dsn),
            }
            if not control:
                settings["jetStreamMaxUncommitted"] = 4 if label == "a" else 16
            worker = [dotnet, server, "worker", folder / "receiver.json", dsn]
            events = list(synthetic_records(state, 8))
            stream = "SX_LAB_" + state["stream_id"].replace("-", "")
            devices.append((folder, sql, ca, client, settings, worker, events, stream))
        (a, a_sql, a_ca, a_client, a_config, a_worker, a_events, a_stream), (
            b, b_sql, b_ca, b_client, b_config, b_worker, b_events, b_stream
        ) = devices
        binaries = [str(dotnet), str(server)]
        delayed = () if control else ("--delay-puback", "2", "3500")
        timings = dict(os.environ, SENTINELX_LAB_TIMINGS="1")

        def broker_at(stream, consumer=False):
            return asyncio.run(inspect_jetstream(port, stream, consumer=consumer))

        def registered(sql):
            return int(sql("SELECT last_sequence FROM sentinelx_lab.stream_state;"))

        with receiver(binaries, b, b_config) as b_endpoint:
            resources.enter_context(process(b_worker, b / "worker.log", "worker-ready", env=timings))
            if not control:
                b_live = [*binaries, "live", b / "receiver.json", b_worker[-1],
                          ROOT / "contracts/rules/sysmon-lab-sequence.v1.json"]
                resources.enter_context(process(b_live, b / "live.log", "live-ready"))
            with receiver(binaries, a, a_config, lab_timings=True, arguments=delayed) as a_endpoint:
                with process(a_worker, a / "bootstrap.log", "worker-ready"):
                    pass
                if control:
                    assert post(a_endpoint, a_ca, a_client, a_events)[0] == 200
                    assert broker_at(a_stream) == 8 and registered(a_sql) == 0
                    print("backpressure_control=8_broker_accepted_without_any_commit_against_comparison_limit_4")
                    return

                with ThreadPoolExecutor(1) as pool:
                    blocked = pool.submit(post, a_endpoint, a_ca, a_client, a_events)
                    wait_until(lambda: "SX_PUBACK_DELAY 2" in (a / "receiver.log").read_text(errors="replace"),
                               "injected delay before first publication receipt")
                    assert post(b_endpoint, b_ca, b_client, b_events[:3])[0] == 200
                    wait_until(lambda: registered(b_sql) == 3, "B committed during A delay")
                    wait_until(lambda: b_sql("SELECT count(*) FROM sentinelx_lab.live_findings;") == "1",
                               "B detection committed during A delay")
                    assert not blocked.done(), "A's delayed request completed before the isolation check"
                    status, headers, _ = blocked.result()
                assert (status, headers["Retry-After"], headers["X-SentinelX-Backpressure"]) == (429, "1", "uncommitted-limit")
                assert broker_at(a_stream) == 4 and registered(a_sql) == 0
                wait_until(lambda: broker_at(b_stream, consumer=True) == 3, "B consumer ACK")
                assert "SX_PUBLISHED 1 4 " in (a / "receiver.log").read_text(errors="replace")

            with receiver(binaries, a, a_config, lab_timings=True) as a_endpoint:
                assert post(a_endpoint, a_ca, a_client, a_events[4:])[0] == 429
                assert post(a_endpoint, a_ca, a_client, a_events)[0] == 429
                assert broker_at(a_stream) == 4 and registered(a_sql) == 0
                assert post(b_endpoint, b_ca, b_client, b_events[3:])[0] == 200

                with process(a_worker, a / "worker.log", "worker-ready", env=timings):
                    wait_until(lambda: registered(a_sql) == 4, "A committed prefix")
                    status, _, body = post(a_endpoint, a_ca, a_client, a_events)
                    assert status == 200, (status, body)
                    receipts = json.loads(body)["receipts"]
                    assert [item["status"] for item in receipts] == ["committed-duplicate"] * 4 + ["broker-accepted"] * 4
                    wait_until(lambda: registered(a_sql) == 8 and registered(b_sql) == 8, "both streams drained")
                    wait_until(lambda: broker_at(a_stream, consumer=True) == broker_at(b_stream, consumer=True) == 8,
                               "both consumer ACK floors advanced")
                    wait_until(lambda: b_sql("SELECT checkpoint FROM sentinelx_lab.live_state;") == "8",
                               "B analysis completed")
                    assert b_sql("SELECT count(*) FROM sentinelx_lab.live_findings;") == "2"
                    for sql, events in ((a_sql, a_events), (b_sql, b_events)):
                        assert sql("SELECT count(*),count(DISTINCT event_id),count(*) FILTER (WHERE seq<>broker_seq)"
                                   " FROM sentinelx_lab.events;") == "8|8|0"
                        assert sql("SELECT head FROM sentinelx_lab.stream_state;") == json.loads(events[-1])["record_hash"]
                        assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "0"
                    for folder in (a, b):
                        wait_until(lambda: "SX_TIMING consumer_ack 8 " in
                                   (folder / "worker.log").read_text(errors="replace"), "ACK trace written")
                        log = (folder / "worker.log").read_text(errors="replace")
                        assert "SX_COMMITTED " in log and "SX_TIMING consumer_ack 8 " in log
        print("backpressure=delayed_a_limit_4_429_b_detected_restart_blocked_retry_8_each_acks_heads_and_no_duplicates")


def main():
    parser = argparse.ArgumentParser()
    for name in ("dotnet", "agent", "server", "nats", "pg"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--control", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-backpressure-") as folder:
        paths = args.dotnet, args.agent, args.server, args.nats, args.pg
        scenario(*(path.resolve(strict=True) for path in paths), Path(folder), args.control)


if __name__ == "__main__":
    main()
