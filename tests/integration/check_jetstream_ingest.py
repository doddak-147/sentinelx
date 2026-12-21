"""Run mTLS ingress, JetStream and the PostgreSQL worker with isolated loopback fixtures."""

import argparse
import asyncio
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

import nats

from check_lab_transport import ROOT, canonical, certificates, receiver, request


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_until(action, description, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if action():
            return
        time.sleep(0.1)
    raise AssertionError(f"Timed out waiting for {description}")


@contextmanager
def process(command, log, ready=None, stop=None, env=None):
    with log.open("wb") as output:
        job = subprocess.Popen([*map(str, command)], stdout=output, stderr=subprocess.STDOUT, env=env)
    try:
        if ready:
            def check_ready():
                text = log.read_text(encoding="utf-8", errors="replace")
                if job.poll() is not None:
                    raise AssertionError(f"process exited at startup: {text}")
                return ready in text

            wait_until(check_ready, ready)
        yield job
    finally:
        if job.poll() is None and stop:
            stop()
        if job.poll() is None and not stop:
            job.terminate()
        try:
            job.wait(timeout=8)
        except subprocess.TimeoutExpired:
            job.kill()
            job.wait(timeout=5)


def run(command, *, data=None, env=None, accepted=True, timeout=20):
    result = subprocess.run([*map(str, command)], input=data, env=env, capture_output=True, timeout=timeout)
    if (result.returncode == 0) != accepted:
        raise AssertionError(f"{Path(command[0]).name} returned {result.returncode}: {result.stderr.decode(errors='replace')}")
    return result


@contextmanager
def postgres(bin_path, root, *, max_connections=12, track_wal_io=False):
    def binary(name):
        return bin_path / (name + (".exe" if os.name == "nt" else ""))

    port = free_port()
    data = root / "pgdata"
    password_path = root / "bootstrap.key"
    bootstrap_secret = secrets.token_urlsafe(24)
    worker_secret = secrets.token_urlsafe(24)
    password_path.write_text(bootstrap_secret + "\n", encoding="ascii")
    run([binary("initdb"), "-D", data, "-U", "sandbox_bootstrap",
         "--locale=C", "--encoding=UTF8", "--auth=scram-sha-256", "--pwfile", password_path], timeout=45)
    password_path.unlink()

    def psql(sql, database="sentinelx_fixture"):
        env = dict(os.environ, PGPASSWORD=bootstrap_secret)
        return run([binary("psql"), "-X", "-A", "-t", "-h", "127.0.0.1", "-p", port,
                    "-U", "sandbox_bootstrap", "-d", database, "-v", "ON_ERROR_STOP=1"],
                   data=sql.encode(), env=env, timeout=10).stdout.decode().strip()

    timing = ["-c", "track_wal_io_timing=on"] if track_wal_io else []
    with process([binary("postgres"), "-D", data, "-h", "127.0.0.1", "-p", port,
                  "-c", "fsync=on", "-c", "synchronous_commit=on", "-c", f"max_connections={max_connections}", *timing],
                 root / "postgres.log", "database system is ready to accept connections",
                 stop=lambda: run([binary("pg_ctl"), "-D", data, "-m", "fast", "-w", "stop"])):
        psql(f"CREATE ROLE sentinelx_worker LOGIN PASSWORD '{worker_secret}';", "postgres")
        psql("CREATE DATABASE sentinelx_fixture OWNER sentinelx_worker;", "postgres")
        dsn = root / "worker.key"
        dsn.write_text(f"Host=127.0.0.1;Port={port};Database=sentinelx_fixture;Username=sentinelx_worker;"
                       f"Password={worker_secret};SSL Mode=Disable", encoding="ascii")
        yield dsn, psql


async def inspect_jetstream(port, stream, *, consumer=False, publish=None, expected_max_ack_pending=None):
    client = await nats.connect(f"nats://127.0.0.1:{port}", connect_timeout=2, allow_reconnect=False)
    try:
        js = client.jetstream()
        if publish:
            subject, data = publish
            return (await js.publish(subject, data, timeout=2)).seq
        if consumer:
            consumers = await js.consumers_info(stream)
            assert len(consumers) == 1
            if expected_max_ack_pending is not None:
                assert consumers[0].config.max_ack_pending == expected_max_ack_pending
            return consumers[0].ack_floor.stream_seq
        return (await js.stream_info(stream)).state.messages
    finally:
        await client.close()


def chained(record, previous):
    record.pop("previous_hash", None)
    record.pop("record_hash", None)
    head = sha256(b"SX/RECORD/v1\0" + bytes.fromhex(previous) + sha256(canonical(record)).digest()).hexdigest()
    record.update(previous_hash=previous, record_hash=head)
    return canonical(record), head


def next_event(template, seq, previous):
    record = json.loads(template)
    record["agent_seq"] = str(seq)
    record["source"]["record_id"] = str(seq)
    record["event_id"] = f'{record["agent_id"]}/{record["stream_id"]}/{seq}'
    return chained(record, previous)


def scenario(args, root, dsn_path, sql):
    dotnet, agent, receiver_path, nats_server = (path.resolve(strict=True) for path in args)
    spool, setup = root / "spool.db", root / "receiver.json"
    broker_config = root / "nats.conf"
    broker_port = free_port()
    broker_config.write_text(
        f'listen: "127.0.0.1:{broker_port}"\n'
        f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
        "sync_interval: always\nmax_file_store: 96MB\nmax_memory_store: 8MB\n}\n",
        encoding="utf-8",
    )
    run([nats_server, "-t", "-c", broker_config])

    def agent_cli(*command, accepted=True):
        return run([dotnet, agent, *command], accepted=accepted).stdout

    state = json.loads(agent_cli("init", spool))
    agent_cli("replay", spool, ROOT / "lab/fixtures/windows-observe.jsonl")
    events = agent_cli("peek", spool).splitlines()
    root_ca, server, _, client, _, _ = certificates(root, state["agent_id"])
    config = {
        "database": None, "rootCertificate": root_ca, "serverCertificate": server[0], "serverKey": server[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": broker_port,
        "postgresInsertRows": 4,
    }
    stream = "SX_LAB_" + state["stream_id"].replace("-", "")
    subject = f'sx.lab.v1.events.{state["workspace_id"]}.{state["stream_id"]}'
    worker = [dotnet, receiver_path, "worker", setup, dsn_path]
    broker = [nats_server, "-c", broker_config]

    def broker_info(**kwargs):
        return asyncio.run(inspect_jetstream(broker_port, stream, **kwargs))

    # Bootstrap both stream and worker tables. Stop the broker before the first upload.
    with process(broker, root / "nats-initial.log", "Server is ready") as first:
        with receiver([str(dotnet), str(receiver_path)], root, config) as endpoint:
            with process(worker, root / "worker-bootstrap.log", "worker-ready"):
                pass
            first.terminate()
            first.wait(timeout=5)
            agent_cli("send-lab", spool, endpoint, root_ca, *client[:2], accepted=False)
            assert agent_cli("peek", spool).splitlines() == events
            assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "0"
    print("no_puback=4 fixture records retained in the agent queue")

    with process(broker, root / "nats-publish.log", "Server is ready") as before_restart:
        with receiver([str(dotnet), str(receiver_path)], root, config, arguments=("--lose-puback", 2)) as endpoint:
            agent_cli("send-lab", spool, endpoint, root_ca, *client[:2], accepted=False)
            assert agent_cli("peek", spool).splitlines() == events
            wait_until(lambda: broker_info() == 4, "all four frames in the broker after middle PubAck loss")
            assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "0"
            before_restart.terminate()
            before_restart.wait(timeout=5)
            with process(broker, root / "nats-publish-retry.log", "Server is ready"):
                assert json.loads(agent_cli("send-lab", spool, endpoint, root_ca, *client[:2])) == {
                    "submitted": 4, "confirmed": 0, "duplicate": 0, "broker_pending": 4,
                }
                assert broker_info() == 4
    print("puback_window=middle_reply_lost_four_ordered_durable_events_after_reconnect_and_retry")

    with process(broker, root / "nats-recovered.log", "Server is ready"):
        assert broker_info() == 4
        print("puback_boundary=4 file-backed events recovered; worker database was still empty")

        sql("""
          CREATE FUNCTION sentinelx_lab.probe_commit_error() RETURNS trigger LANGUAGE plpgsql
          AS $$ BEGIN
            IF NEW.last_sequence<>4 THEN RAISE EXCEPTION 'expected a four-record batch' USING ERRCODE='23514'; END IF;
            RAISE EXCEPTION 'simulated transaction failure';
          END; $$;
          CREATE TRIGGER probe_stop_commit BEFORE UPDATE OF last_sequence ON sentinelx_lab.stream_state
          FOR EACH ROW EXECUTE FUNCTION sentinelx_lab.probe_commit_error();
        """)
        failure = run(worker, accepted=False)
        assert b"P0001" in failure.stderr, failure.stderr
        assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "0"
        assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "0"
        assert broker_info(consumer=True) == 0
        print("rollback_boundary=failing PostgreSQL transaction left no event row or broker acknowledgment")
        time.sleep(3.2)  # Let the entire failed batch pass the consumer's three-second ACK deadline.
        sql("""
          CREATE OR REPLACE FUNCTION sentinelx_lab.probe_commit_error() RETURNS trigger LANGUAGE plpgsql
          AS $$ BEGIN PERFORM pg_sleep(5); RETURN NEW; END; $$;
        """)
        with process(worker, root / "worker-killed-before-commit.log", "worker-ready") as interrupted:
            wait_until(lambda: sql("""
                SELECT count(*) FROM pg_stat_activity WHERE usename='sentinelx_worker' AND wait_event='PgSleep'
                AND query LIKE 'UPDATE sentinelx_lab.stream_state SET last_sequence%';
                """) == "1", "worker blocked at the final update before commit")
            interrupted.terminate()
            interrupted.wait(timeout=5)
        sql("DROP TRIGGER probe_stop_commit ON sentinelx_lab.stream_state; DROP FUNCTION sentinelx_lab.probe_commit_error();")
        assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "0"
        assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "0"
        assert broker_info(consumer=True) == 0
        print("precommit_process_exit=blocked_worker_killed_old_checkpoint_and_zero_broker_acks")
        time.sleep(3.2)

        partial = run([*worker, "--commit-batch-with-one-ack"])
        assert partial.stdout.count(b'"result":"registered","ack":false') == 3, partial.stdout
        assert b'"sequence":1,"result":"registered","ack":true' in partial.stdout
        assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "4"
        assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "4"
        assert sql("SELECT head FROM sentinelx_lab.stream_state;") == json.loads(events[-1])["record_hash"]
        assert sql("SELECT count(*) FROM sentinelx_lab.events WHERE seq<>broker_seq;") == "0"
        assert broker_info(consumer=True) == 1
        time.sleep(3.2)

        log = root / "worker-recovered.log"
        with process(worker, log, "worker-ready") as healthy:
            wait_until(lambda: broker_info(consumer=True) == 4, "four committed and acknowledged events")
            assert b'"sequence":4,"result":"duplicate","ack":true' in log.read_bytes()
            assert sql("SELECT count(*) || '/' || count(DISTINCT event_id) FROM sentinelx_lab.events;") == "4/4"
            assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "4"
            print("ack_loss_boundary=four_record_commit_three_acks_lost_three_duplicates_on_restart_four_unique_and_head_preserved")

            with receiver([str(dotnet), str(receiver_path)], root, dict(config, commitStatusDsn=str(dsn_path))) as endpoint:
                assert json.loads(agent_cli("send-lab", spool, endpoint, root_ca, *client[:2])) == {
                    "submitted": 4, "confirmed": 4, "duplicate": 4,
                }
                assert agent_cli("peek", spool) == b""
                assert broker_info() == 4
            with receiver([str(dotnet), str(receiver_path)], root, config) as endpoint:
                changed = json.loads(events[0])
                previous = changed["previous_hash"]
                changed["process"]["pid"] += 1
                conflict, _ = chained(changed, previous)
                status, reply = request(endpoint, root_ca, client, [conflict])
                assert status == 200, (status, reply)
                assert json.loads(reply)["receipts"][0]["status"] == "broker-accepted"
                status, reply = request(endpoint, root_ca, client, [conflict])
                assert status == 200, (status, reply)
                assert json.loads(reply)["receipts"][0]["status"] == "broker-duplicate"
            assert broker_info(publish=(subject, b"malformed synthetic fixture")) == 6
            wait_until(lambda: broker_info(consumer=True) == 6, "two durably quarantined messages")
            assert healthy.poll() is None
            assert sql("SELECT string_agg(reason, ',' ORDER BY broker_seq) FROM sentinelx_lab.quarantine;") == \
                "event-id-conflict,invalid-envelope"
            assert sql("SELECT digest FROM sentinelx_lab.events WHERE seq=1;") == sha256(events[0]).hexdigest()
            assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "4"
            print("quarantine_boundary=changed event ID payload and malformed input quarantined, original rows preserved")

            fifth, head = next_event(events[0], 5, json.loads(events[-1])["record_hash"])
            sixth, _ = next_event(events[0], 6, head)
            with receiver([str(dotnet), str(receiver_path)], root, config) as endpoint:
                assert request(endpoint, root_ca, client, [sixth])[0] == 200
                wait_until(lambda: b'"sequence":7,"result":"waiting-for-predecessor","ack":false' in log.read_bytes(),
                           "unacknowledged gap")
                assert broker_info(consumer=True) == 6
                assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "4"
                assert request(endpoint, root_ca, client, [fifth])[0] == 200
                wait_until(lambda: broker_info(consumer=True) == 8, "predecessor and redelivered successor")
                assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "6"
            print("gap_recovery=successor waited without ACK, then registered after its predecessor")

        seventh, head = next_event(events[0], 7, json.loads(sixth)["record_hash"])
        assert broker_info(publish=(subject, seventh)) == 9
        assert broker_info(publish=(subject, seventh)) == 10
        grouped = run([*worker, "--commit-batch-with-one-ack"]).stdout
        assert b'"sequence":9,"result":"registered","ack":true' in grouped
        assert b'"sequence":10,"result":"duplicate","ack":false' in grouped
        assert sql("SELECT head FROM sentinelx_lab.stream_state;") == head
        assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "7"
        assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "2"
        with process(worker, root / "worker-repeat.log", "worker-ready"):
            wait_until(lambda: broker_info(consumer=True) == 10, "same-batch duplicate acknowledged after retry")
        print("bulk_insert=duplicate_in_same_registration_batch_resolved_after_flushing_verified_rows")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dotnet", type=Path)
    parser.add_argument("agent", type=Path)
    parser.add_argument("receiver", type=Path)
    parser.add_argument("nats_server", type=Path)
    parser.add_argument("postgres_bin", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-central-") as temp:
        root = Path(temp)
        with postgres(args.postgres_bin.resolve(strict=True), root) as (dsn_path, sql):
            scenario((args.dotnet, args.agent, args.receiver, args.nats_server), root, dsn_path, sql)


if __name__ == "__main__":
    main()
