"""Exercise R09 checkpoints, reordered arrivals, rechecks, and database rollback."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
import json
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from check_jetstream_ingest import free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import ROOT, ROUTE, certificates, client_tls, receiver, request, submit_payload
from check_sysmon_capture import A, B, DIRECTORY, IMAGE, MISSING, xml_event


def scenario(dotnet, agent, server, nats, root, dsn, sql):
    spool, inputs, policy = (root / name for name in ("spool.db", "events.xml.lines", "scope.json"))
    settings, config = (root / name for name in ("receiver.json", "nats.conf"))
    rules = ROOT / "contracts/rules/sysmon-lab-sequence.v1.json"
    boot_count = 66
    clock = datetime.now(timezone.utc) - timedelta(seconds=14_000)
    corrected_actor = "00000000-0000-4000-8000-00000000000d"
    restored_actor = "00000000-0000-4000-8000-00000000000e"
    trace = [
        (1, A, 0), (11, A, 1), (3, B, 2), (3, A, 3), (3, A, 4),
        (3, MISSING, 20), (11, MISSING, 16), (1, MISSING, 15), (5, MISSING, 17),
        (3, A, 65), (11, A, 5),
        (1, corrected_actor, 70), (11, corrected_actor, 71), (3, corrected_actor, 80),
        (3, corrected_actor, 74), (5, corrected_actor, 76), (5, corrected_actor, 74),
        (1, restored_actor, 85), (11, restored_actor, 86), (3, restored_actor, 95),
        (5, restored_actor, 90), (3, restored_actor, 88),
    ]
    new_boots = [(index + 1) * 200 for index in range(boot_count)]
    for boot_start in new_boots:
        offsets = (0, 1, 120) if boot_start == new_boots[0] else (0, 1, 2)
        trace.extend((code, A, boot_start + step) for code, step in zip((1, 11, 3), offsets, strict=True))
    trace.append((3, A, 201))
    inputs.write_text("\n".join(xml_event(101 + index, code, guid,
                                           UtcTime=(clock + timedelta(seconds=second)).strftime("%Y-%m-%d %H:%M:%S.%f") + "0")
                                for index, (code, guid, second) in enumerate(trace)), encoding="utf-8")
    policy.write_text(json.dumps({
        "fixture_image": IMAGE, "fixture_file_root": DIRECTORY, "sink_port": 18080,
        "boot_id": "00000000-0000-4000-8000-000000000001", "classify_fixture_as_user_writable": True,
        "fixture_reboots_utc": [(clock + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
                                for offset in new_boots],
    }), encoding="utf-8")
    state = json.loads(run([dotnet, agent, "init", spool]).stdout)
    run([dotnet, agent, "sysmon-xml-fixture", spool, policy, inputs])
    events = run([dotnet, agent, "peek", spool]).stdout.splitlines()

    port = free_port()
    config.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    root_ca, cert, _, client, _, _ = certificates(root, state["agent_id"])
    enrolled = {
        "database": None, "rootCertificate": root_ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
        "captureMode": "sysmon-xml-fixture",
        "commitStatusDsn": str(dsn),
    }
    worker = [dotnet, server, "worker", settings, dsn]
    live = [dotnet, server, "live", settings, dsn, rules]

    def checkpoint():
        return sql("SELECT checkpoint FROM sentinelx_lab.live_state;")

    def hit_count():
        return sql("SELECT count(*) FROM sentinelx_lab.live_findings;")

    def listener():
        return sql("SELECT pid FROM pg_stat_activity WHERE application_name='sentinelx_live_listener';")

    def evidence(finding_id):
        return sql(f"SELECT status||':'||(finding#>>'{{evidence,2,sequence}}') "
                   f"FROM sentinelx_lab.live_findings WHERE id='{finding_id}';")

    def revision_log(finding_id):
        return sql(f"""
            SELECT string_agg(revised_by_seq||':'||reason||':'||previous_status||':'
                ||(previous_finding#>>'{{evidence,2,sequence}}')||'>'||current_status||':'
                ||(current_finding#>>'{{evidence,2,sequence}}'), ',' ORDER BY revised_by_seq)
            FROM sentinelx_lab.live_finding_history WHERE id='{finding_id}';
        """)

    def wait_for_parked(sequence):
        def parked():
            return f"SX_TIMING ingress_wait {sequence} " in (root / "receiver.log").read_text(errors="replace")
        wait_until(parked, f"ingress waiting before sequence {sequence}")

    def broker_count():
        return asyncio.run(inspect_jetstream(port, "SX_LAB_" + state["stream_id"].replace("-", "")))

    with process([nats, "-c", config], root / "nats.log", "Server is ready"):
        with ExitStack() as servers:
            first_receiver = servers.enter_context(ExitStack())
            receive = [str(dotnet), str(server)]
            endpoint = first_receiver.enter_context(receiver(receive, root, enrolled, lab_timings=True))
            with process(worker, root / "worker.log", "worker-ready"):
                def publish(first, last):
                    status, body = request(endpoint, root_ca, client, events[first:last])
                    assert status == 200 and len(json.loads(body)["receipts"]) == last - first
                    wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == str(last),
                               f"{last} registered events")

                with ThreadPoolExecutor(1) as background:
                    future = background.submit(request, endpoint, root_ca, client, events[1:2])
                    wait_for_parked(2)
                    assert broker_count() == 0
                    first_receiver.close()
                    assert future.result()[0] in (None, 408, 503)
                    endpoint = servers.enter_context(receiver(receive, root, enrolled, lab_timings=True))
                    future = background.submit(request, endpoint, root_ca, client, events[1:2])
                    wait_for_parked(2)
                    assert request(endpoint, root_ca, client, events[0:1])[0] == 200
                    assert future.result()[0] == 200
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "2", "ordered retries registered")
                assert sql("SELECT count(*) FROM sentinelx_lab.events WHERE broker_seq<>seq;") == "0"
                assert json.loads(run([*live, "--once"]).stdout) == {
                    "checkpoint": 2, "processed": 2, "findings": 0, "review_items": 0,
                }
                address = urlsplit(endpoint)
                context = client_tls(root_ca, client)
                with ExitStack() as connections:
                    ready = [connections.enter_context(closing(HTTPSConnection(
                        address.hostname, address.port, context=context, timeout=5))) for _ in range(9)]
                    for connection in ready:
                        connection.connect()
                    with ThreadPoolExecutor(9) as background:
                        pending = [background.submit(submit_payload, connection, ROUTE, "application/x-ndjson",
                                                     events[3] + b"\n") for connection in ready]
                        statuses = [future.result()[0] for future in pending]
                assert statuses.count(429) == 1 and statuses.count(503) == 8, statuses
                assert broker_count() == 2
                # A slow prefix refresh must not extend the one-second gap budget to the SQL timeout.
                with ThreadPoolExecutor(2) as background:
                    delayed = background.submit(request, endpoint, root_ca, client, events[5:6])
                    wait_for_parked(6)
                    held = background.submit(sql, "BEGIN; LOCK TABLE sentinelx_lab.stream_state IN ACCESS EXCLUSIVE MODE; "
                                                  "SELECT pg_sleep(3); ROLLBACK;")
                    wait_until(lambda: sql("SELECT count(*) FROM pg_locks WHERE relation='sentinelx_lab.stream_state'::regclass "
                                           "AND mode='AccessExclusiveLock' AND granted;") == "1", "prefix locked")
                    began = time.monotonic()
                    assert delayed.result(timeout=2)[0] == 503
                    assert time.monotonic() - began < 2 and not held.done()
                    held.result()
                assert broker_count() == 2
                with ThreadPoolExecutor(1) as background:
                    future = background.submit(request, endpoint, root_ca, client, [events[2], events[4]])
                    wait_for_parked(5)
                    assert request(endpoint, root_ca, client, events[3:4])[0] == 200
                    assert future.result()[0] == 200
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "5", "split batch registered")
                assert sql("SELECT head FROM sentinelx_lab.stream_state;") == json.loads(events[4])["record_hash"]
                assert sql("SELECT count(*) FROM sentinelx_lab.events WHERE broker_seq<>seq;") == "0"
                sql("""
                    CREATE FUNCTION sentinelx_lab.stop_live_commit() RETURNS trigger LANGUAGE plpgsql
                    AS $$ BEGIN RAISE EXCEPTION 'simulated checkpoint failure'; END; $$;
                    CREATE TRIGGER stop_checkpoint BEFORE UPDATE ON sentinelx_lab.live_state
                    FOR EACH ROW EXECUTE FUNCTION sentinelx_lab.stop_live_commit();
                """)
                assert b"P0001" in run([*live, "--once"], accepted=False).stderr
                assert checkpoint() == "2" and hit_count() == "0"
                sql("DROP TRIGGER stop_checkpoint ON sentinelx_lab.live_state;")
                assert json.loads(run([*live, "--once"]).stdout)["findings"] == 1
                assert checkpoint() == "5" and hit_count() == "1"
                assert json.loads(run([*live, "--once"]).stdout)["processed"] == 0
                first = sql("SELECT id FROM sentinelx_lab.live_findings;")
                sql("""
                    DROP TABLE sentinelx_lab.live_finding_history;
                    ALTER TABLE sentinelx_lab.live_findings DROP COLUMN review_reason;
                """)
                assert json.loads(run([*live, "--once"]).stdout)["processed"] == 0
                assert evidence(first) == "detected:4" and revision_log(first) == ""

                with process(live, root / "live.log", "live-ready"):
                    wait_until(listener, "live LISTEN session")
                    old_listener = listener()
                    publish(5, 8)
                    wait_until(lambda: checkpoint() == "8", "reordered pattern analyzed")
                    assert hit_count() == "2"
                    assert sql("SELECT pg_terminate_backend(" + old_listener + ");") == "t"
                    publish(8, 11)
                    wait_until(lambda: checkpoint() == "11", "late records analyzed")
                    wait_until(lambda: (current := listener()) and current != old_listener, "renewed LISTEN session")
                    assert hit_count() == "2"

                publish(11, 14)
                assert json.loads(run([*live, "--once"]).stdout)["findings"] == 1
                original = sql("SELECT id FROM sentinelx_lab.live_findings WHERE triggering_seq=14;")
                assert original
                publish(14, 15)
                assert json.loads(run([*live, "--once"]).stdout)["findings"] == 0
                assert evidence(original) == "detected:14"
                publish(15, 16)
                sql("""
                    CREATE TRIGGER stop_checkpoint BEFORE UPDATE ON sentinelx_lab.live_state
                    FOR EACH ROW EXECUTE FUNCTION sentinelx_lab.stop_live_commit();
                """)
                assert b"P0001" in run([*live, "--once"], accepted=False).stderr
                assert checkpoint() == "15" and evidence(original) == "detected:14"
                assert revision_log(original) == ""
                assert sql("SELECT count(*) FROM sentinelx_lab.live_review WHERE seq=16;") == "0"
                sql("DROP TRIGGER stop_checkpoint ON sentinelx_lab.live_state;")
                assert json.loads(run([*live, "--once"]).stdout)["findings"] == 0
                current = evidence(original)
                assert current == "detected:15", f"stale connection remained the current live evidence: {current}"
                assert revision_log(original) == "16:conflicting-process-exit:detected:14>detected:15"
                publish(16, 17)
                assert json.loads(run([*live, "--once"]).stdout)["review_items"] == 0
                assert evidence(original) == "detected:15"
                assert revision_log(original) == "16:conflicting-process-exit:detected:14>detected:15"

                publish(17, 20)
                assert json.loads(run([*live, "--once"]).stdout)["findings"] == 1
                restored = sql("SELECT id FROM sentinelx_lab.live_findings WHERE triggering_seq=20;")
                publish(20, 21)
                assert json.loads(run([*live, "--once"]).stdout)["review_items"] == 1
                assert evidence(restored) == "needs-review:20"
                publish(21, 22)
                assert json.loads(run([*live, "--once"]).stdout)["findings"] == 0
                assert evidence(restored) == "detected:22"
                assert revision_log(restored) == (
                    "21:conflicting-process-exit:detected:20>needs-review:20,"
                    "22:replacement-evidence:needs-review:20>detected:22"
                )

                history = [dotnet, server, "live-history", settings, dsn, rules, original]
                output = json.loads(run(history).stdout)
                assert output["current"]["finding"]["evidence"][-1]["sequence"] == 15
                assert output["revisions"][0]["previous"]["evidence"][-1]["sequence"] == 14
                assert output["revisions"][0]["trigger_sequence"] == 16
                assert json.loads(run([*history, "16"]).stdout)["revisions"] == []
                run([*history[:-1], "0" * 64], accepted=False)
                replay = [dotnet, server, "live-replay", settings, dsn, rules, "12"]
                historical = json.loads(run([*replay, "14"]).stdout)
                corrected = json.loads(run([*replay, "16"]).stdout)
                assert historical["comparison"][0]["live"]["finding"]["evidence"][-1]["sequence"] == 14
                assert corrected["comparison"][0]["live"]["finding"]["evidence"][-1]["sequence"] == 15
                assert corrected["comparison"][0]["status"] == "same-evidence"
                assert historical["report_id"] != corrected["report_id"]
                replay_bounds = replay[:-1]
                bounded = json.loads(run([*replay_bounds, "13", "16"]).stdout)
                assert bounded["context_event_count"] == 1
                assert [item["status"] for item in bounded["comparison"]] == ["same-evidence"]
                assert [hit["sequence"] for hit in bounded["report"]["alerts"][0]["evidence"]] == [12, 13, 15]
                revision = json.loads(run([*replay_bounds, "15", "16"]).stdout)
                assert len(revision["comparison"]) == 1
                comparison = revision["comparison"][0]
                assert comparison["status"] == "same-evidence"
                assert comparison["live"]["finding"]["id"] == original
                assert comparison["live"]["triggering_sequence"] == 14
                assert comparison["live"]["latest_revision_in_range"] == {
                    "trigger_sequence": 16, "reason": "conflicting-process-exit",
                }
                assert [hit["sequence"] for hit in revision["report"]["alerts"][0]["evidence"]] == [12, 13, 15]
                before_revision = json.loads(run([*replay_bounds, "15", "15"]).stdout)
                assert [item["status"] for item in before_revision["comparison"]] == ["replay-only"]
                revision_only = json.loads(run([*replay_bounds, "16", "16"]).stdout)
                assert [item["status"] for item in revision_only["comparison"]] == ["live-only"]
                assert revision_only["report"]["alerts"] == []
                reordered = json.loads(run([*replay_bounds, "8", "8"]).stdout)
                assert reordered["context_event_count"] == 2
                assert [item["status"] for item in reordered["comparison"]] == ["same-evidence"]
                assert [hit["sequence"] for hit in reordered["report"]["alerts"][0]["evidence"]] == [8, 7, 6]
                connection = json.loads(run([*replay_bounds, "5", "5"]).stdout)
                assert connection["context_event_count"] == 3
                assert [[hit["sequence"] for hit in alert["evidence"]] for alert in connection["report"]["alerts"]] == [[1, 2, 5]]
                run([*replay, "23"], accepted=False)
                assert checkpoint() == "22" and hit_count() == "4"

                newest = 22 + boot_count * 3
                with process(live, root / "live-boots.log", "live-ready"):
                    publish(22, newest)
                    wait_until(lambda: checkpoint() == str(newest), "all new boots analyzed")
                    assert hit_count() == str(4 + boot_count)
                    assert sql("SELECT count(*) FROM sentinelx_lab.live_retired_boots;") == str(boot_count)
                boundary = json.loads(run([*replay_bounds, "25", "25"]).stdout)
                assert boundary["context_event_count"] == 2
                assert [item["status"] for item in boundary["comparison"]] == ["same-evidence"]
                assert [hit["sequence"] for hit in boundary["report"]["alerts"][0]["evidence"]] == [23, 24, 25]
            muted = root / "mute-registration.json"
            muted.write_text(json.dumps(dict(enrolled, liveCommitWakeups=False)), encoding="utf-8")
            with process([dotnet, server, "worker", muted, dsn], root / "worker-mute.log", "worker-ready"):
                with process(live, root / "live-fallback.log", "live-ready"):
                    wait_until(listener, "listener before muted registration")
                    publish(newest, len(events))
                    wait_until(lambda: checkpoint() == str(len(events)), "registered event recovered by polling without NOTIFY")
                    assert sql(f"SELECT reason FROM sentinelx_lab.live_review WHERE seq={newest + 1};") == "retired-boot"

    assert sql(f"SELECT status FROM sentinelx_lab.live_findings WHERE id='{first}';") == "detected"
    assert sql("SELECT string_agg(seq||':'||reason, ',' ORDER BY seq) FROM sentinelx_lab.live_review;") == (
        f"9:conflicting-process-exit,11:late,16:conflicting-process-exit,21:conflicting-process-exit,{newest + 1}:retired-boot"
    )
    assert sql("SELECT count(*) FROM sentinelx_lab.live_findings WHERE status='needs-review';") == "1"
    assert json.loads(run([*live, "--once"]).stdout)["processed"] == 0
    sql("""
        ALTER TABLE sentinelx_lab.events DROP CONSTRAINT events_seq_check;
        ALTER TABLE sentinelx_lab.events ADD CHECK(seq BETWEEN 1 AND 10000);
        ALTER TABLE sentinelx_lab.stream_state DROP CONSTRAINT stream_state_last_sequence_check;
        ALTER TABLE sentinelx_lab.stream_state ADD CHECK(last_sequence BETWEEN 0 AND 10000);
    """)
    assert json.loads(run([*live, "--once"]).stdout)["processed"] == 0
    sql("BEGIN; UPDATE sentinelx_lab.stream_state SET last_sequence=10001; ROLLBACK;")
    assert checkpoint() == str(len(events)) and hit_count() == str(4 + boot_count)
    assert sql("SELECT count(*) FROM sentinelx_lab.live_finding_history;") == "4"
    sql("ALTER TABLE sentinelx_lab.events DROP COLUMN replay_actor, DROP COLUMN replay_time;")
    with process([nats, "-c", config], root / "nats-migration.log", "Server is ready"):
        with process(worker, root / "worker-migration.log", "worker-ready"):
            migrated = json.loads(run([*replay_bounds, "13", "16"]).stdout)
            assert migrated == {**bounded, "live_checkpoint": len(events)}
    print("live=checkpoint_rollback_restart_no_duplicate_reordered_match_late_review_and_legacy_migration")
    print("live_revisions=valid_evidence_retained_until_exit_replacement_restore_same_time_and_atomic_audit")
    print("live_long_run=66_new_boots_retired_event_rejected_after_restart; live_reports=bounded_history_and_indexed_replay_context")
    print("live_wakeup=listener_reconnected_and_muted_registration_processed_by_durable_polling")
    print("ordered_ingress=reversed_requests_receiver_restart_waiter_limit_gap_timeout_split_batch_and_original_r09_evidence")


def main():
    parser = argparse.ArgumentParser()
    for argument in ("dotnet", "agent", "receiver", "nats_server", "postgres_bin"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-live-") as directory:
        root = Path(directory)
        with postgres(args.postgres_bin.resolve(strict=True), root) as (dsn, sql):
            scenario(*(path.resolve(strict=True) for path in (args.dotnet, args.agent, args.receiver, args.nats_server)),
                     root, dsn, sql)


if __name__ == "__main__":
    main()
