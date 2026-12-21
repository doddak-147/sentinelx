"""Fill a small retained JetStream and trim only the ACKed, committed prefix."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import nats as nats_client
from nats.js.errors import NotFoundError

from check_backpressure import post
from check_jetstream_ingest import free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, receiver, request, request_payload


async def replace_stream(port, stream):
    client = await nats_client.connect(f"nats://127.0.0.1:{port}", connect_timeout=2, allow_reconnect=False)
    try:
        js = client.jetstream()
        async def creation():
            response = await client.request(f"$JS.API.STREAM.INFO.{stream}", timeout=2)
            return json.loads(response.data)["created"]

        original = await js.stream_info(stream)
        before = await creation()
        assert await js.delete_stream(stream)
        replacement = await js.add_stream(config=original.config)
        assert await creation() != before and replacement.state.messages == 0
    finally:
        await client.close()


def scenario(dotnet, agent, server, nats, root, dsn, sql):
    spool = root / "spool.db"
    settings, config = root / "receiver.json", root / "nats.conf"
    state = json.loads(run([dotnet, agent, "init", spool]).stdout)
    fixture = root / "five-events.jsonl"
    samples = (ROOT / "lab/fixtures/windows-observe.jsonl").read_bytes().splitlines()
    fixture.write_bytes(b"\n".join([*samples, samples[-1], samples[-1]]) + b"\n")
    run([dotnet, agent, "replay", spool, fixture, "--rate", "5000", "--until", "5"])
    *events, fifth = run([dotnet, agent, "peek", spool]).stdout.splitlines()
    head = json.loads(fifth)["record_hash"]
    port = free_port()
    config.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    ca, cert, _, client, unregistered, _ = certificates(root, state["agent_id"])
    epoch = uuid4().hex
    enrollment = {
        "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
        "jetStreamMaxMessages": 4, "jetStreamRetainUntilTrim": True, "commitStatusDsn": str(dsn), "jetStreamEpoch": epoch,
    }
    worker = [dotnet, server, "worker", settings, dsn]
    stream = "SX_LAB_" + state["stream_id"].replace("-", "") + "_" + epoch
    subject = f'sx.lab.v1.events.{state["workspace_id"]}.{state["stream_id"]}.{epoch}'

    def trim(*flags):
        return json.loads(run([dotnet, server, "broker-trim", settings, dsn, *flags]).stdout)

    def broker(**kwargs):
        return asyncio.run(inspect_jetstream(port, stream, **kwargs))

    def agent_send(endpoint, *flags, accepted=True):
        result = run([dotnet, agent, "send-lab", spool, endpoint, ca, *client[:2], *flags], accepted=accepted)
        return json.loads(result.stdout)

    def check_receipts(endpoint, identity, queries):
        return request_payload(endpoint, ca, identity, "/agent/v1/events:commits", "application/json",
                               json.dumps({"events": queries}).encode())

    def pending():
        return run([dotnet, agent, "peek", spool]).stdout.splitlines()

    legacy = root / "legacy.json"
    legacy.write_text(json.dumps({key: value for key, value in enrollment.items() if key != "jetStreamEpoch"}), encoding="utf-8")
    refused = run([dotnet, server, "broker-trim", legacy, dsn, "--apply"], accepted=False)
    assert b"generation-specific stream name" in refused.stderr

    with process([nats, "-c", config], root / "nats.log", "Server is ready"):
        with receiver([str(dotnet), str(server)], root, enrollment) as endpoint:
            with process(worker, root / "bind.log", "worker-ready"):
                pass
            first = agent_send(endpoint, accepted=False)
            assert first["confirmed"] == 0 and first["not_committed"] == 5 and broker() == 4
            assert pending() == [*events, fifth]
            status, _ = request(endpoint, ca, client, [fifth])
            assert status == 503 and broker() == 4
            run([*worker, "--commit-one-without-ack"])
            assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "1"
            assert trim("--apply")["purged"] == 0 and broker() == 4

            with process(worker, root / "register.log", "worker-ready"):
                wait_until(lambda: broker(consumer=True) == 4, "initial four records ACKed")
                still_full = agent_send(endpoint, accepted=False)
                assert still_full == {"submitted": 5, "confirmed": 4, "duplicate": 4, "not_committed": 1}
                assert broker() == 4 and pending() == [fifth]
                assert agent_send(endpoint, "--commits-only") == {
                    "submitted": 1, "confirmed": 0, "duplicate": 0, "not_committed": 1,
                }
                key = {"event_id": json.loads(events[0])["event_id"], "sha256": sha256(events[0]).hexdigest()}
                assert check_receipts(endpoint, unregistered, [key])[0] is None
                assert check_receipts(endpoint, client, [key, key])[0] == 400
                outside = dict(key, event_id=key["event_id"].replace(state["stream_id"], "0" * 36))
                assert check_receipts(endpoint, client, [outside])[0] == 400
                conflict = dict(key, sha256="0" * 64)
                status, body = check_receipts(endpoint, client, [conflict])
                assert status == 200 and json.loads(body)["receipts"] == [dict(conflict, status="registration-conflict")]
                dry = trim()
                assert dry["committed_through"] == 4 and dry["purged"] == 0 and broker() == 4
                assert trim("--apply")["purged"] == 4 and broker() == 0
                assert agent_send(endpoint)["broker_pending"] == 1
                wait_until(lambda: broker(consumer=True) == 5, "retried record registered")
                assert sql("SELECT last_sequence||':'||head FROM sentinelx_lab.stream_state;") == f"5:{head}"
                assert broker(publish=(subject, events[0])) == 6
                wait_until(lambda: broker(consumer=True) == 6, "duplicate ACKed")
                assert sql("SELECT count(*) FROM sentinelx_lab.broker_duplicates;") == "1"
                # Simulate an ACK floor with a missing database proof. Trimming stops at the verified record.
                sql("DELETE FROM sentinelx_lab.broker_duplicates WHERE broker_seq=6;")
                assert trim("--apply")["purged"] == 1 and broker() == 1
                assert trim("--apply")["purged"] == 0 and broker() == 1
                assert sql("SELECT count(*) FROM sentinelx_lab.events;") == "5"
    assert pending() == [fifth]
    with receiver([str(dotnet), str(server)], root, enrollment, lab_timings=True,
                  arguments=("--delay-puback", "6", "2500")) as endpoint:
        assert agent_send(endpoint, "--commits-only") == {"submitted": 1, "confirmed": 1, "duplicate": 1}
        assert pending() == []
        with process([nats, "-c", config], root / "nats-returned.log", "Server is ready") as restored:
            run([dotnet, agent, "replay", spool, fixture, "--rate", "5000", "--until", "6"])
            sixth, = pending()
            assert (json.loads(sixth)["agent_seq"], json.loads(sixth)["previous_hash"]) == ("6", head)
            with ThreadPoolExecutor(max_workers=1) as executor:
                sent = executor.submit(post, endpoint, ca, client, [sixth])
                wait_until(lambda: "SX_PUBACK_DELAY 6" in (root / "receiver.log").read_text(encoding="utf-8"),
                           "sixth event persisted while confirmation was still pending")
                assert broker() == 2
                asyncio.run(replace_stream(port, stream))
                status, headers, _ = sent.result(timeout=6)
                assert status == 503 and headers["X-SentinelX-Lab-Failure"] == "broker-generation"
            for _ in range(2):
                assert request(endpoint, ca, client, [sixth])[0] == 503
                assert broker() == 0
            assert agent_send(endpoint, accepted=False)["not_committed"] == 1
            assert pending() == [sixth]
            assert sql("SELECT last_sequence||':'||head FROM sentinelx_lab.stream_state;") == f"5:{head}"
            restored.terminate()
            restored.wait(timeout=5)
        empty = root / "empty.conf"
        empty.write_text(config.read_text(encoding="utf-8").replace((root / "jetstream").as_posix(),
                                                                    (root / "unbound").as_posix()), encoding="utf-8")
        with process([nats, "-c", empty], root / "unbound.log", "Server is ready"):
            for _ in range(2):
                status, _ = request(endpoint, ca, client, [sixth])
                assert status in (408, 503)
            try:
                broker()
            except NotFoundError:
                pass
            else:
                raise AssertionError("The retained receiver initialized an unbound broker.")
            assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "5"
    with process([nats, "-c", empty], root / "cold-empty.log", "Server is ready"):
        with receiver([str(dotnet), str(server)], root, enrollment) as endpoint:
            receipt_keys = [{"event_id": json.loads(fifth)["event_id"], "sha256": sha256(fifth).hexdigest()}]
            status, body = check_receipts(endpoint, client, receipt_keys)
            assert status == 200 and json.loads(body)["receipts"][0]["status"] == "committed-duplicate"
            status, headers, _ = post(endpoint, ca, client, [sixth])
            assert status == 503 and "X-SentinelX-Lab-Failure" not in headers
            try:
                broker()
            except NotFoundError:
                pass
            else:
                raise AssertionError("The cold receiver created an unbound replacement stream.")
            assert pending() == [sixth]
            assert sql("SELECT last_sequence||':'||head FROM sentinelx_lab.stream_state;") == f"5:{head}"
    print("broker_trim=503_on_saturation_unacked_preserved_committed_prefix_trimmed_retry_5_of_5_unproven_ack_preserved")
    print("commit_lookup=503_fallback_released_4_of_5_broker_down_restart_resolved_last_and_later_publish_recovered")
    print("broker_trim_generation=retained_receiver_refused_empty_replacement")
    print("broker_live_replacement=same_connection_inflight_503_repeat_no_publish_db_head_and_spool_preserved")
    print("broker_cold_replacement=durable_binding_rejected_new_publish_and_preserved_commit_lookup_and_queue")


def main():
    parser = argparse.ArgumentParser()
    for argument in ("dotnet", "agent", "receiver", "nats_server", "postgres_bin"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-trim-") as directory:
        root = Path(directory)
        with postgres(args.postgres_bin.resolve(strict=True), root) as (dsn, sql):
            scenario(*(path.resolve(strict=True) for path in (args.dotnet, args.agent, args.receiver, args.nats_server)),
                     root, dsn, sql)


if __name__ == "__main__":
    main()
