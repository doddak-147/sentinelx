"""Restore local synthetic PostgreSQL evidence and the latest enrollment ledger."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from hashlib import sha256
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import urlsplit
from uuid import uuid4

from check_detection_evidence import signing_identity
from check_jetstream_ingest import free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, client_tls, receiver, request, request_payload, submit_payload


def pg_cli(bin_path, dsn, name):
    settings = dict(part.split("=", 1) for part in dsn.read_text(encoding="ascii").split(";"))
    program = bin_path / (name + (".exe" if os.name == "nt" else ""))
    command = [program, "--host", settings["Host"], "--port", settings["Port"], "--username", settings["Username"],
               "--dbname", settings["Database"]]
    return command, dict(os.environ, PGPASSWORD=settings["Password"])


def pg_archive(bin_path, dsn, mode, archive):
    dump = mode == "dump"
    command, env = pg_cli(bin_path, dsn, "pg_dump" if dump else "pg_restore")
    operation = ["--format=custom", "--file", archive] if dump else ["--single-transaction", archive]
    return run([*command, "--no-owner", "--no-acl", *operation], env=env, timeout=45)


@contextmanager
def gate_transition(pg, dsn, sql):
    command, env = pg_cli(pg, dsn, "psql")
    with subprocess.Popen([*map(str, command), "-X", "-q", "-w", "-v", "ON_ERROR_STOP=1"],
                          env=dict(env, PGAPPNAME="sentinelx_fixture_resume_gate"),
                          stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as gate:
        try:
            gate.stdin.write(b"BEGIN; SELECT created FROM sentinelx_lab.broker_binding WHERE singleton FOR UPDATE;\n")
            gate.stdin.flush()
            wait_until(lambda: sql("SELECT exists(SELECT FROM pg_stat_activity WHERE "
                                   "application_name='sentinelx_fixture_resume_gate' AND state='idle in transaction');") == "t",
                       "fixture holds the binding row")
            yield
        finally:
            if gate.poll() is None:
                gate.stdin.write(b"ROLLBACK;\n")
                gate.stdin.close()
                try:
                    gate.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gate.kill()
                    gate.wait(timeout=5)


def copy_ledger(source, destination):
    assert not destination.exists()
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as ledger, \
            closing(sqlite3.connect(destination)) as snapshot:
        ledger.backup(snapshot)


def ledger_state(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        return [connection.execute(query).fetchall() for query in (
            "SELECT enrollment,initial_fingerprint FROM identity",
            "SELECT fingerprint,overlap_until FROM agent_certs ORDER BY fingerprint",
            "SELECT fingerprint,revoked_at FROM revoked ORDER BY fingerprint",
        )]


def scenario(dotnet, agent, server, nats, pg, verifier, root):
    source, backup, destination = (root / part for part in ("source", "backup", "destination"))
    for folder in (source, backup, destination):
        folder.mkdir()
    original_ledger = source / "revoked.db"
    spool = source / "spool.db"
    identity = json.loads(run([dotnet, agent, "init", spool]).stdout)
    fixture = source / "recovery.jsonl"
    original = (ROOT / "lab/fixtures/windows-detection.jsonl").read_bytes().splitlines()
    fixture.write_bytes(b"\n".join(original + original[-3:]) + b"\n")
    replay = [dotnet, agent, "replay", spool, fixture, "--rate", "5000", "--until"]
    run([*replay, len(original)])
    events = run([dotnet, agent, "peek", spool]).stdout.splitlines()
    head = json.loads(events[-1])["record_hash"]
    ca, server_cert, _, previous, renewed, _ = certificates(source, identity["agent_id"])
    port = free_port()
    broker = source / "nats.conf"
    broker.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(source / "jetstream").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    server_command = [str(dotnet), str(server)]
    custody_key, custody_public = signing_identity(root, "checkpoint")
    export_key, export_public = signing_identity(root, "export")
    custody = source / "custody"
    custody.mkdir()
    archive = backup / "events.dump"
    settings_file = source / "receiver.json"
    with postgres(pg, source) as (dsn, sql):
        settings = {
            "database": None, "rootCertificate": ca, "serverCertificate": server_cert[0], "serverKey": server_cert[1],
            "clientFingerprint": previous[2], "workspaceId": identity["workspace_id"], "agentId": identity["agent_id"],
            "streamId": identity["stream_id"], "genesisHead": identity["genesis_head"], "jetStreamPort": port,
            "commitStatusDsn": str(dsn), "revocationDatabase": str(original_ledger),
            "jetStreamRetainUntilTrim": True, "jetStreamEpoch": uuid4().hex,
        }
        settings_file.write_text(json.dumps(settings), encoding="utf-8")
        run([*server_command, "revocations-init", settings_file])
        checkpoint_command = [*server_command, "checkpoint", settings_file, dsn, custody_key, custody]
        with process([nats, "-c", broker], source / "broker.log", "Server is ready"):
            with receiver(server_command, source, settings) as endpoint:
                with process([*server_command, "worker", settings_file, dsn], source / "worker.log", "worker-ready"):
                    assert request(endpoint, ca, previous, events[:12])[0] == 200
                    wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "12",
                               "older checkpoint committed")
                    earlier = json.loads(run(checkpoint_command).stdout)
                    assert request(endpoint, ca, previous, events[12:])[0] == 200
                    wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == str(len(events)),
                               "last source event committed")
                    released = json.loads(run([dotnet, agent, "send-lab", spool, endpoint, ca, *previous[:2],
                                                "--commits-only"]).stdout)
                    assert released["confirmed"] == len(events)
            checkpoint = json.loads(run(checkpoint_command).stdout)
            assert checkpoint["head_sha256"] == head and checkpoint["last_sequence"] == len(events)
            checkpoint_hash = sha256((custody / checkpoint["file"]).read_bytes()).hexdigest()
            backup_start = time.perf_counter()
            pg_archive(pg, dsn, "dump", archive)
            shutil.copytree(custody, backup / "custody")
            copy_ledger(original_ledger, backup / "ledger-at-db-backup.db")
            backup_seconds = time.perf_counter() - backup_start
            archive_hash = sha256(archive.read_bytes()).hexdigest()
            run([*server_command, "stage-lab-renewal", settings_file, renewed[0], "10"])
            run([*server_command, "revoke-lab", settings_file, previous[2]])
            latest_state = ledger_state(original_ledger)
            assert len(latest_state[2]) == 1 and latest_state[2][0][0] == previous[2]
            ledger_hash = json.loads(run([*server_command, "revocations-digest", settings_file]).stdout)["state_sha256"]
            copy_ledger(original_ledger, backup / "ledger-after-revocation.db")
    run([*replay, len(original) + 3])
    pending = run([dotnet, agent, "peek", spool]).stdout.splitlines()
    assert len(pending) == 3
    proof = destination / "spool-proof.json"
    proof.write_bytes(run([dotnet, agent, "prove-recovery", spool, len(events), head]).stdout)
    gap_spool = source / "spool-with-released-suffix.db"
    copy_ledger(spool, gap_spool)
    run([dotnet, agent, "ack-fixture", gap_spool, json.loads(pending[0])["event_id"], sha256(pending[0]).hexdigest()])
    absent = run([dotnet, agent, "prove-recovery", gap_spool, len(events), head], accepted=False)
    assert not absent.stdout and b"complete suffix" in absent.stderr

    # Keep the receiver offline until the restored chain and the newer ledger have been verified.
    restore_start = time.perf_counter()
    with postgres(pg, destination) as (dsn, sql):
        assert sql("SELECT to_regclass('sentinelx_lab.events') IS NULL;") == "t"
        assert sha256(archive.read_bytes()).hexdigest() == archive_hash
        pg_archive(pg, dsn, "restore", archive)
        restored_ledger = destination / "revoked.db"
        assert ledger_state(backup / "ledger-at-db-backup.db") != latest_state
        copy_ledger(backup / "ledger-after-revocation.db", restored_ledger)
        assert ledger_state(restored_ledger) == latest_state
        assert sql("SELECT last_sequence||':'||head FROM sentinelx_lab.stream_state;") == f"{len(events)}:{head}"
        assert sql("SELECT encode(body,'hex') FROM sentinelx_lab.events ORDER BY seq;").splitlines() == [
            event.hex() for event in events]
        assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "0"

        restored_custody = destination / "custody"
        shutil.copytree(backup / "custody", restored_custody)
        restored = dict(settings, commitStatusDsn=str(dsn), revocationDatabase=str(restored_ledger),
                        jetStreamPort=free_port())
        restored["restoreGate"] = {
            "checkpoint": str(restored_custody / checkpoint["file"]),
            "custodyKey": str(custody_public), "checkpointSha256": checkpoint_hash, "ledgerSha256": ledger_hash,
        }
        restored_settings = destination / "receiver.json"
        restored_settings.write_text(json.dumps(restored), encoding="utf-8")
        bundle = destination / "evidence"
        run([*server_command, "export", restored_settings, dsn, ROOT / "contracts/rules/lab-sequence.v1.json",
             export_key, bundle, "00000000-0000-0000-0000-000000000001"])
        evidence = json.loads(run([verifier, bundle, export_public, identity["genesis_head"], "--checkpoints",
                                  restored_custody, custody_public]).stdout)
        assert evidence["completeness"] == "trusted-checkpoint-matched" and evidence["events"] == len(events)
        restore_seconds = time.perf_counter() - restore_start

        def reject(options, reason=None, path=restored_settings):
            path.write_text(json.dumps(options), encoding="utf-8")
            result = run([*server_command, path], accepted=False)
            assert b"https://" not in result.stdout
            if reason is not None:
                assert reason in result.stderr, result.stderr

        stale = backup / "ledger-at-db-backup.db"
        reject(dict(restored, revocationDatabase=str(stale)), b"revocation state")
        reject(dict(restored, revocationDatabase=str(destination / "missing-ledger.db")))
        old_checkpoint = restored_custody / earlier["file"]
        reject(dict(restored, restoreGate=dict(restored["restoreGate"], checkpoint=str(old_checkpoint))),
               b"trusted snapshot")
        reject(dict(restored, restoreGate=dict(restored["restoreGate"], checkpoint=str(old_checkpoint),
                                               checkpointSha256=sha256(old_checkpoint.read_bytes()).hexdigest())),
               b"database head")
        reject(dict(restored, restoreGate=dict(restored["restoreGate"], custodyKey=str(export_public))),
               b"signature is invalid")
        sql("UPDATE sentinelx_lab.events SET body=(SELECT body FROM sentinelx_lab.events WHERE seq=2) WHERE seq=1;")
        reject(restored, b"restored event bytes")
        sql(f"UPDATE sentinelx_lab.events SET body=decode('{events[0].hex()}','hex') WHERE seq=1;")

        keys = [{"event_id": json.loads(event)["event_id"], "sha256": sha256(event).hexdigest()} for event in events]
        resumed = time.perf_counter()
        with receiver(server_command, destination, restored) as endpoint:
            body = json.dumps({"events": keys}).encode()
            assert request_payload(endpoint, ca, previous, "/agent/v1/events:commits", "application/json", body)[0] is None
            status, response = request_payload(endpoint, ca, renewed, "/agent/v1/events:commits", "application/json", body)
            assert status == 200
            assert [receipt["status"] for receipt in json.loads(response)["receipts"]] == ["committed-duplicate"] * len(events)
            assert request(endpoint, ca, renewed, [events[-1]])[0] == 503
            restore_seconds += time.perf_counter() - resumed
            stale_swap = restored_ledger.with_name("stale-swap.db")
            copy_ledger(stale, stale_swap)
            stale_swap.replace(restored_ledger)
            assert request_payload(endpoint, ca, previous, "/agent/v1/events:commits", "application/json", body)[0] is None
            assert request_payload(endpoint, ca, renewed, "/agent/v1/events:commits", "application/json", body)[0] is None

        restored_ledger.unlink()
        copy_ledger(backup / "ledger-after-revocation.db", restored_ledger)
        old_dir, next_dir, early_dir = (destination / part for part in ("old", "next", "early"))
        for folder in (old_dir, next_dir, early_dir):
            folder.mkdir()
        old = {key: value for key, value in restored.items() if key != "restoreGate"}
        old["jetStreamPort"] = port
        next_port = free_port()
        next_settings = dict(old, jetStreamPort=next_port, jetStreamEpoch=uuid4().hex)
        next_file = next_dir / "receiver.json"
        next_file.write_text(json.dumps(next_settings), encoding="utf-8")
        next_config = next_dir / "nats.conf"
        next_config.write_text(broker.read_text(encoding="utf-8").replace(f":{port}", f":{next_port}")
                               .replace((source / "jetstream").as_posix(), (next_dir / "jetstream").as_posix()),
                               encoding="utf-8")
        cutover = [*server_command, "restore-resume", restored_settings, next_file, proof]
        binding = sql("SELECT created FROM sentinelx_lab.broker_binding;")
        assert json.loads(run(cutover).stdout)["status"] == "planned"
        assert sql("SELECT created FROM sentinelx_lab.broker_binding;") == binding
        with process([nats, "-c", broker], old_dir / "broker.log", "Server is ready"), \
                receiver(server_command, old_dir, old, lab_timings=True) as previous_endpoint, \
                process([nats, "-c", next_config], next_dir / "broker.log", "Server is ready"), \
                receiver(server_command, early_dir, next_settings) as early_endpoint:
            rejected = run([*cutover[:-1], destination / "missing-proof.json", "--apply"], accepted=False)
            assert rejected.returncode != 0 and sql("SELECT created FROM sentinelx_lab.broker_binding;") == binding
            old_worker = [*server_command, "worker", old_dir / "receiver.json", dsn]
            old_stream = "SX_LAB_" + identity["stream_id"].replace("-", "") + "_" + old["jetStreamEpoch"]
            commit_route = "/agent/v1/events:commits"
            address = urlsplit(previous_endpoint)

            def old_floor():
                return asyncio.run(inspect_jetstream(port, old_stream, consumer=True))

            def waits_on(query):
                return sql("SELECT exists(SELECT FROM pg_stat_activity WHERE usename='sentinelx_worker' "
                           f"AND wait_event_type='Lock' AND query LIKE '%{query}%');") == "t"

            with closing(HTTPSConnection(address.hostname, address.port, context=client_tls(ca, renewed),
                                         timeout=5)) as keepalive, \
                    process(old_worker, old_dir / "in-flight-worker.log", "worker-ready") as inflight, \
                    ThreadPoolExecutor(max_workers=1) as pool:
                assert submit_payload(keepalive, commit_route, "application/json", body)[0] == 200
                original_socket = keepalive.sock
                assert original_socket is not None
                wait_until(lambda: old_floor() == len(events), "old epoch finished the approved prefix")
                with gate_transition(pg, dsn, sql):
                    promotion = pool.submit(run, [*cutover, "--apply"])
                    wait_until(lambda: waits_on("broker_binding WHERE singleton FOR UPDATE"),
                               "transition holds stream state and waits for the binding")
                    assert request(previous_endpoint, ca, renewed, pending[:1])[0] == 200
                    wait_until(lambda: waits_on("stream_state WHERE singleton FOR UPDATE"),
                               "in-flight registration waits for the transition")
                assert json.loads(promotion.result().stdout)["status"] == "applied"
                assert inflight.wait(timeout=8) == 1
                assert "Worker operation failed (InvalidDataException)" in (old_dir / "in-flight-worker.log").read_text()
                assert old_floor() == len(events)
                assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == str(len(events))
                assert keepalive.sock is original_socket
                diagnostic = {}
                assert submit_payload(keepalive, commit_route, "application/json", body,
                                      retry_headers=diagnostic) == (503, b"")
                assert diagnostic["lab_failure"] == "restore-approval-changed" and keepalive.sock is None
            assert request_payload(previous_endpoint, ca, renewed, commit_route, "application/json", body) == (503, b"")
            assert request_payload(early_endpoint, ca, renewed, commit_route, "application/json", body) == (503, b"")
            assert request(early_endpoint, ca, renewed, pending[:1]) == (503, b"")
            print("restore_transition_race=queued_old_registration_rejected_without_commit_or_ack")
            print("resume_receiver=keepalive_new_connection_and_early_next_epoch_require_restart_after_approval")
            assert json.loads(run([*cutover, "--apply"]).stdout)["status"] == "already-applied"
            assert sql("SELECT count(*) FROM sentinelx_lab.broker_resume;") == "1"
            assert sql("SELECT ledger_sha256 FROM sentinelx_lab.broker_resume;") == ledger_hash
            assert sql("SELECT created FROM sentinelx_lab.broker_binding;") != binding
            assert request(previous_endpoint, ca, renewed, pending)[0] == 503
            run([*server_command, "worker", old_dir / "receiver.json", dsn], accepted=False)
            run([*server_command, "broker-trim", old_dir / "receiver.json", dsn, "--apply"], accepted=False)
            reject(old, b"receiver epoch does not match", old_dir / "receiver.json")
            reject(dict(next_settings, revocationDatabase=str(stale)), b"approved revocation snapshot", next_file)
            sql("UPDATE sentinelx_lab.broker_resume SET ledger_sha256=NULL;")
            reject(next_settings, b"approved revocation snapshot", next_file)
            legacy_settings = dict(next_settings, legacyResumeLedgerSha256=ledger_hash)
            with receiver(server_command, next_dir, legacy_settings) as legacy_endpoint:
                assert request_payload(legacy_endpoint, ca, renewed, commit_route, "application/json", body)[0] == 200
                next_file.write_text(json.dumps(next_settings), encoding="utf-8")
                assert json.loads(run([*cutover, "--apply"]).stdout)["status"] == "already-applied"
                assert request_payload(legacy_endpoint, ca, renewed, commit_route, "application/json", body) == (503, b"")
            assert sql("SELECT ledger_sha256 FROM sentinelx_lab.broker_resume;") == ledger_hash
            with receiver(server_command, next_dir, next_settings) as live_endpoint:
                assert request(live_endpoint, ca, previous, pending[:1])[0] is None
                assert request_payload(live_endpoint, ca, renewed, commit_route, "application/json", body)[0] == 200
                with process([*server_command, "worker", next_file, dsn], next_dir / "worker.log", "worker-ready"):
                    send = [dotnet, agent, "send-lab", spool, live_endpoint, ca, *renewed[:2]]
                    run(send)
                    wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "18",
                               "queued suffix committed in the new broker epoch")
                    run([*send, "--commits-only"])
                    assert not run([dotnet, agent, "peek", spool]).stdout
                copy_ledger(stale, stale_swap)
                stale_swap.replace(restored_ledger)
                assert request(live_endpoint, ca, previous, pending[:1])[0] is None
                assert request(live_endpoint, ca, renewed, pending[:1])[0] is None
        assert sql("SELECT encode(body,'hex') FROM sentinelx_lab.events ORDER BY seq;").splitlines() == [
            event.hex() for event in events + pending]
        assert sql("SELECT count(DISTINCT broker_generation) FROM sentinelx_lab.events;") == "2"
        assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "0"
    print("restore_resume=missing_suffix_rejected_old_epoch_fenced_one_cutover_three_exact_records_replayed")
    print("resume_ledger=stale_start_rejected_legacy_pin_verified_runtime_swap_rejected")
    print(json.dumps(dict(backup_restore="gated_listener_exact_chain_pinned_checkpoint_and_current_ledger",
                          restored_events=len(events), archive_bytes=archive.stat().st_size,
                          backup_seconds=round(backup_seconds, 3), restore_verified_seconds=round(restore_seconds, 3))))


def main():
    parser = argparse.ArgumentParser()
    for name in ("dotnet", "agent", "server", "nats", "pg", "verifier"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-backup-restore-") as folder:
        scenario(*(path.resolve(strict=True) for path in vars(args).values()), Path(folder))


if __name__ == "__main__":
    main()
