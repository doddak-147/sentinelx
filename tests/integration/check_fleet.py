"""Two independently enrolled mTLS endpoints, one broker and separate registration databases."""
import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from check_jetstream_ingest import free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, request, request_payload

sys.path.insert(0, str(ROOT / "tools"))
from benchmark_live import synthetic_records


def scenario(dotnet, agent, server, nats, pg, root):
    with ExitStack() as scope:
        port = free_port()
        config = root / "broker.conf"
        config.write_text(f'listen: "127.0.0.1:{port}"\n'
                          f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
                          "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
        scope.enter_context(process([nats, "-c", config], root / "nats.log", "Server is ready"))
        entries, streams, databases, identities = [], [], [], []
        for index in range(2):
            folder = root / str(index)
            folder.mkdir()
            dsn, sql = scope.enter_context(postgres(pg, folder))
            databases.append(sql)
            state = json.loads(run([dotnet, agent, "init", folder / "spool.db"]).stdout)
            ca, cert, _, client, _, _ = certificates(folder, state["agent_id"])
            settings = folder / "receiver.json"
            tls = free_port()
            settings.write_text(json.dumps({
                "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
                "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
                "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
                "captureMode": "sysmon-xml-fixture", "commitStatusDsn": str(dsn), "port": tls,
                "jetStreamMaxMessages": 3 if index == 0 else 1000,
                "jetStreamPublishWindow": 4 if index == 0 else 128,
                "postgresRegistrationBatch": 16 if index == 0 else 128,
                "postgresInsertRows": 32 if index == 0 else 128,
            }), encoding="utf-8")
            entries.append(dict(settings=str(settings), workerDsn=str(dsn),
                                liveRule=str(ROOT / "contracts/rules/sysmon-lab-sequence.v1.json")))
            streams.append(list(synthetic_records(state, 600)))
            identities.append((f"https://127.0.0.1:{tls}/", ca, client, folder / "spool.db"))
        manifest = root / "fleet.json"
        command = [dotnet, server, "fleet", manifest]
        manifest.write_text(json.dumps(entries[:1] * 2))
        run(command, accepted=False)
        manifest.write_text(json.dumps(entries))
        log = root / "fleet.log"
        fleet = scope.enter_context(process(command, log, "worker-ready"))
        wait_until(lambda: log.read_text(errors="replace").count("live-ready") >= 2 and
                   log.read_text(errors="replace").count("https://127.0.0.1:") >= 2, "both pipelines", timeout=30)

        b_stream_id = json.loads(streams[1][0])["stream_id"]

        def b_reports():
            for line in log.read_text(errors="replace").splitlines():
                if line.startswith('{"type":"fleet-health"') and line.endswith("}"):
                    report = json.loads(line)
                    if report["stream"] == b_stream_id:
                        yield report

        wait_until(lambda: any(item["registered_through"] == 0 and
                               item["publication_confirmed"] is None and
                               item["database_commit"]["advanced_at"] is None and
                               (item["consumer_ack"] or {}).get("broker_sequence") == 0 and
                               item["consumer_ack"]["advance_observed_at"] is None
                               for item in b_reports()), "observed the initial broker ACK position")

        def send(index, start, end):
            return request(*identities[index][:3], streams[index][start:end])[0]

        assert request(*identities[1][:3], streams[0][:1])[0] == 403
        endpoint, ca, client, spool = identities[1]
        assert request_payload(endpoint, ca, client, "/agent/v1/heartbeat", "application/json", b"{}")[0] == 400
        run([dotnet, agent, "heartbeat-lab", identities[0][3], endpoint, ca, *client[:2]], accepted=False)
        pulse = run([dotnet, agent, "heartbeat-lab", spool, endpoint, ca, *client[:2]])
        assert json.loads(pulse.stdout)["heartbeat"] == "accepted"
        assert send(0, 0, 3) == 200
        with ThreadPoolExecutor(3) as pool:
            blocked = pool.submit(send, 0, 3, 6)
            later = pool.submit(send, 1, 60, 120)
            assert send(1, 0, 60) == 200
            assert later.result() == 200 and blocked.result() == 503
        for start in range(120, 600, 120):
            assert send(1, start, start + 120) == 200
        for index, count in enumerate((3, 600)):
            sql = databases[index]
            wait_until(lambda: sql("SELECT checkpoint FROM sentinelx_lab.live_state;") == str(count), "independent R09")
            assert sql("SELECT count(*),count(*) FILTER (WHERE seq<>broker_seq) FROM sentinelx_lab.events;") == f"{count}|0"
            assert sql("SELECT count(*) FROM sentinelx_lab.live_findings;") == str(count // 3)
            assert sql("SELECT head FROM sentinelx_lab.stream_state;") == json.loads(streams[index][count - 1])["record_hash"]
        other = json.loads(streams[1][0])
        stream = "SX_LAB_" + other["stream_id"].replace("-", "")
        subject = f'sx.lab.v1.events.{other["workspace_id"]}.{other["stream_id"]}'
        # A record for another enrollment cannot reuse validation from that enrollment.
        assert asyncio.run(inspect_jetstream(port, stream, publish=(subject, streams[0][0]))) == 601
        wait_until(lambda: databases[1]("SELECT count(*) FROM sentinelx_lab.quarantine WHERE reason='invalid-envelope';") == "1",
                   "broker record without matching validation quarantined")
        assert databases[1]("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "600"

        def health_ready():
            return any(item["heartbeat"] == "recent" and item["registered_through"] == 600 and
                       item["analysis_lag"] == 0 and item["broker_unacknowledged"] == 0 and
                       item["certificate_status"] == "expiring" and item["agent_report"]["source_status"] == "unknown" and
                       item["reused_validations"] > 0 and item["full_validations"] >= 1 and
                       item["last_registration_batch_ms"] >= 0 and item["last_analysis_batch_ms"] >= 0
                       for item in b_reports())
        wait_until(health_ready, "authenticated heartbeat and committed fleet metrics")

        def frontier_ready():
            for report in b_reports():
                published = report["publication_confirmed"]
                committed = report["database_commit"]
                ack = report["consumer_ack"]
                if (published and committed and ack and published["agent_sequence"] == published["broker_sequence"] == 600
                        and committed["agent_sequence"] == 600 and ack["broker_sequence"] == 601
                        and published["broker_generation"] == ack["broker_generation"]
                        and published["advanced_at"] and committed["advanced_at"]
                        and ack["consumer_created"] and ack["advance_observed_at"]):
                    return report
            return None

        wait_until(frontier_ready, "publish and commit 600 with generation-scoped broker ACK 601")
        first = frontier_ready()

        def stable_next_sample():
            for item in b_reports():
                if item["observed_at"] <= first["observed_at"]:
                    continue
                if item["registered_through"] != 600 or (item["consumer_ack"] or {}).get("broker_sequence") != 601:
                    continue
                assert item["publication_confirmed"] == first["publication_confirmed"]
                assert item["database_commit"]["advanced_at"] == first["database_commit"]["advanced_at"]
                assert item["consumer_ack"]["advance_observed_at"] == first["consumer_ack"]["advance_observed_at"]
                return True
            return False

        wait_until(stable_next_sample, "unchanged frontiers keep their advance timestamps")
        before_lock = max(report["observed_at"] for report in b_reports())
        with ThreadPoolExecutor(max_workers=1) as pool:
            blocked = pool.submit(databases[1], "BEGIN; LOCK TABLE sentinelx_lab.stream_state IN ACCESS EXCLUSIVE MODE; "
                                  "SELECT pg_sleep(9); ROLLBACK;")
            wait_until(lambda: any(report["observed_at"] > before_lock and report["database_probe"]["status"] == "timeout" and
                                   report["registered_through"] is None and report["broker_probe"]["status"] == "ok" and
                                   (report["consumer_ack"] or {}).get("broker_sequence") == 601
                                   for report in b_reports()), "timed-out PostgreSQL probe leaves the broker ACK visible")
            blocked.result()
        wait_until(lambda: list(b_reports())[-1]["database_probe"]["status"] == "ok", "database probe recovered after the lock")
        assert fleet.poll() is None
        print("fleet=ordered_isolated_1_and_200_findings_validated_records_reused_cross_enrollment_broker_record_quarantined")
        print("fleet_progress=publication_600_commit_600_ack_601_generation_and_advance_times")
        print("fleet_probes=database_timeout_broker_ok_and_ack_601_database_recovered")


def main():
    parser = argparse.ArgumentParser()
    for option in ("dotnet", "agent", "server", "nats", "pg"):
        parser.add_argument(option, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-fleet-") as directory:
        scenario(*(path.resolve(strict=True) for path in vars(args).values()), Path(directory))


if __name__ == "__main__":
    main()
