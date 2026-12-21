"""Verify receipt replay after PubAck loss, worker interruption and consumer replacement."""
import argparse
import asyncio
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import nats as nats_client

from check_backpressure import post, synthetic_records
from check_jetstream_ingest import free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import certificates, receiver, request_payload


async def replace_consumer(port, stream):
    client = await nats_client.connect(f"nats://127.0.0.1:{port}", connect_timeout=2, allow_reconnect=False)
    try:
        js = client.jetstream()
        consumer, = await js.consumers_info(stream)
        async def creation():
            response = await client.request(f"$JS.API.CONSUMER.INFO.{stream}.{consumer.name}", timeout=2)
            return json.loads(response.data)["created"]

        before = await creation()
        assert await js.delete_consumer(stream, consumer.name)
        replacement = await js.add_consumer(stream, config=consumer.config)
        assert await creation() != before and replacement.ack_floor.stream_seq == 0
    finally:
        await client.close()


def scenario(dotnet, agent, server, nats, root, dsn, sql):
    state = json.loads(run([dotnet, agent, "init", root / "identity.db"]).stdout)
    ca, server_identity, _, client, _, _ = certificates(root, state["agent_id"])
    records = list(synthetic_records(state, 13))
    events, ninth = records[:8], records[8]
    epoch = uuid4().hex
    broker_port = free_port()
    broker_file = root / "broker.conf"
    broker_file.write_text(f'listen: "127.0.0.1:{broker_port}"\n'
                           f'jetstream {{ store_dir: "{(root / "stream").as_posix()}"\n'
                           "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    broker = [nats, "-c", broker_file]
    server_command = [str(dotnet), str(server)]
    settings = {
        "database": None, "rootCertificate": ca, "serverCertificate": server_identity[0], "serverKey": server_identity[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": broker_port,
        "captureMode": "sysmon-xml-fixture", "commitStatusDsn": str(dsn),
        "jetStreamRetainUntilTrim": True, "jetStreamMaxUncommitted": 4, "jetStreamPublishWindow": 4, "jetStreamEpoch": epoch,
    }
    stream = "SX_LAB_" + state["stream_id"].replace("-", "") + "_" + epoch
    worker = [dotnet, server, "worker", root / "receiver.json", dsn]

    def broker_at(consumer=False):
        return asyncio.run(inspect_jetstream(broker_port, stream, consumer=consumer))

    def committed():
        return int(sql("SELECT last_sequence FROM sentinelx_lab.stream_state;"))

    with process(broker, root / "before-broker.log", "Server is ready"):
        with receiver(server_command, root, settings, lab_timings=True, arguments=("--lose-puback", "2")) as endpoint:
            with process(worker, root / "bootstrap-worker.log", "worker-ready"):
                pass
            generation = sql("SELECT created FROM sentinelx_lab.broker_binding;")
            assert generation and generation != "NULL"
            code, headers, payload = post(endpoint, ca, client, events)
            assert code == 503 and headers["X-SentinelX-Lab-Failure"] == "broker-puback-unconfirmed" and not payload
            wait_until(lambda: broker_at() == 4, "four original broker records stored despite lost reply")
            assert committed() == 0 and broker_at(consumer=True) == 0

    with process(broker, root / "restarted-broker.log", "Server is ready"):
        with receiver(server_command, root, settings) as endpoint:
            assert broker_at() == 4 and committed() == 0
            code, headers, _ = post(endpoint, ca, client, events)
            assert (code, headers["Retry-After"], headers["X-SentinelX-Backpressure"]) == (429, "1", "uncommitted-limit")
            assert broker_at() == 4 and broker_at(consumer=True) == 0

            # A fresh worker commits the first four, confirms one and exits.
            run([*worker, "--commit-batch-with-one-ack"], timeout=20)
            assert committed() == 4 and broker_at(consumer=True) == 1
            code, _, payload = post(endpoint, ca, client, events)
            assert code == 200
            assert [item["status"] for item in json.loads(payload)["receipts"]] == [
                "committed-duplicate"] * 4 + ["broker-accepted"] * 4

            with process(worker, root / "restarted-worker.log", "worker-ready"):
                wait_until(lambda: committed() == 8 and broker_at(consumer=True) == 8,
                           "all eight registered and cumulatively acknowledged")
                assert broker_at() == 8
                assert sql("SELECT created FROM sentinelx_lab.broker_binding;") == generation
                assert sql("SELECT DISTINCT broker_generation FROM sentinelx_lab.events;") == generation
                assert sql("SELECT count(*),count(DISTINCT event_id),count(*) FILTER (WHERE seq<>broker_seq)"
                           " FROM sentinelx_lab.events;") == "8|8|0"
                assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "0"
                assert sql("SELECT head FROM sentinelx_lab.stream_state;") == json.loads(events[-1])["record_hash"]
                assert sql("SELECT encode(body,'hex') FROM sentinelx_lab.events ORDER BY seq;").splitlines() == [
                    event.hex() for event in events]
                keys = [{"event_id": json.loads(event)["event_id"], "sha256": sha256(event).hexdigest()}
                        for event in events]
                code, response = request_payload(endpoint, ca, client, "/agent/v1/events:commits", "application/json",
                                                 json.dumps({"events": keys}).encode())
                assert code == 200
                assert [item["status"] for item in json.loads(response)["receipts"]] == ["committed-duplicate"] * 8
            assert post(endpoint, ca, client, [ninth])[0] == 200
            delayed = root / "consumer-after-commit.log"
            with process([*worker, "--delay-ack-after-commit"], delayed, "SX_ACK_AFTER_COMMIT_WAIT") as job:
                assert committed() == 9 and broker_at(consumer=True) == 8
                asyncio.run(replace_consumer(broker_port, stream))
                assert job.wait(timeout=8) == 1, delayed.read_text(errors="replace")
                assert "Worker operation failed (InvalidOperationException)" in delayed.read_text(errors="replace")
                assert broker_at(consumer=True) == 0
            with process(worker, root / "replacement-consumer.log", "worker-ready"):
                wait_until(lambda: broker_at(consumer=True) == 9, "replacement consumer acknowledged only after replay")
            assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "9"
            assert sql("SELECT head FROM sentinelx_lab.stream_state;") == json.loads(ninth)["record_hash"]
        settings.update(jetStreamPrefetch=True, postgresRegistrationBatch=1)
        with receiver(server_command, root, settings) as endpoint:
            assert post(endpoint, ca, client, records[9:11])[0] == 200
            with process([*worker, "--pause-after-prefetch"], root / "prefetch-interruption.log",
                         "SX_BUFFERED_BEFORE_REGISTRATION") as job:
                assert committed() == 10 and broker_at(consumer=True) == 10
                job.kill()
            assert committed() == 10 and broker_at(consumer=True) == 10
            with process(worker, root / "prefetch-restart.log", "worker-ready"):
                wait_until(lambda: committed() == 11 and broker_at(consumer=True) == 11,
                           "uncommitted buffered record replayed after worker interruption")

            assert post(endpoint, ca, client, records[11:13])[0] == 200
            buffered = root / "prefetch-consumer-replacement.log"
            with process([*worker, "--pause-after-prefetch"], buffered, "SX_BUFFERED_BEFORE_REGISTRATION") as job:
                assert committed() == 12 and broker_at(consumer=True) == 12
                asyncio.run(replace_consumer(broker_port, stream))
                assert job.wait(timeout=9) == 1, buffered.read_text(errors="replace")
                assert "Worker operation failed (InvalidOperationException)" in buffered.read_text(errors="replace")
                assert committed() == 12 and broker_at(consumer=True) == 0
            with process(worker, root / "prefetch-replacement-restart.log", "worker-ready"):
                wait_until(lambda: committed() == 13 and broker_at(consumer=True) == 13,
                           "replacement consumer replayed the durable prefix and buffered record")
            assert sql("SELECT encode(body,'hex') FROM sentinelx_lab.events ORDER BY seq;").splitlines() == [
                event.hex() for event in records]
            assert sql("SELECT count(*),count(DISTINCT event_id),count(*) FILTER (WHERE seq<>broker_seq)"
                       " FROM sentinelx_lab.events;") == "13|13|0"
            assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "0"
            assert sql("SELECT head FROM sentinelx_lab.stream_state;") == json.loads(records[-1])["record_hash"]
    print("receipt_restart=stored_4_commit_0_ack_0_restart_429_partial_ack_1_final_8_exact_bodies_head_and_consumer_floor")
    print("consumer_replacement=committed_9_old_ack_refused_new_floor_0_then_verified_replay_to_9")
    print("prefetch_recovery=kill_at_10_replay_11_replace_at_12_fence_buffer_then_exact_replay_to_13")


def main():
    parser = argparse.ArgumentParser()
    for name in ("dotnet", "agent", "server", "nats", "pg"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    paths = args.dotnet, args.agent, args.server, args.nats
    with TemporaryDirectory(prefix="sx-receipt-restart-") as folder:
        root = Path(folder)
        with postgres(args.pg.resolve(strict=True), root) as (dsn, sql):
            scenario(*(path.resolve(strict=True) for path in paths), root, dsn, sql)


if __name__ == "__main__":
    main()
