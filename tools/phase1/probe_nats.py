"""Run a broker process restart test against an isolated temporary JetStream."""

import argparse
import asyncio
from hashlib import sha256
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory

import nats
from nats.js.api import DiscardPolicy, StorageType, StreamConfig


async def start(exe, config, log, port):
    with log.open("wb") as output:
        proc = subprocess.Popen([str(exe), "-c", str(config)], stdout=output, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(log.read_text(errors="replace"))
            if b"Server is ready" in log.read_bytes():
                client = await nats.connect(
                    f"nats://127.0.0.1:{port}", connect_timeout=1, allow_reconnect=False,
                    max_reconnect_attempts=0,
                )
                return proc, client
            await asyncio.sleep(0.05)
        raise TimeoutError("JetStream startup exceeded five seconds")
    except BaseException:
        await stop(proc)
        raise


async def stop(proc, client=None):
    try:
        if client is not None:
            await client.close()
    finally:
        if proc.poll() is None:
            proc.kill()
        await asyncio.to_thread(proc.wait, 5)


def msg_id(payload):
    return f"fixture-id:{sha256(payload).hexdigest()}"


async def probe(exe):
    with TemporaryDirectory(prefix="sx-nats-") as directory:
        root = Path(directory)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        config = root / "probe.conf"
        store = (root / "jetstream").as_posix()
        config.write_text(
            f'listen: "127.0.0.1:{port}"\n'
            f'jetstream {{ store_dir: "{store}"\n sync_interval: always\n'
            'max_file_store: 64MB\n max_memory_store: 8MB\n }\n',
            encoding="utf-8",
        )
        subprocess.run([str(exe), "-t", "-c", str(config)], check=True, timeout=10)

        subject = "sx.phase1.fixture"
        proc, client = await start(exe, config, root / "first.log", port)
        try:
            js = client.jetstream()
            await js.add_stream(StreamConfig(name="SX_PHASE1", subjects=[subject],
                                             storage=StorageType.FILE, discard=DiscardPolicy.NEW,
                                             max_bytes=1024 * 1024, duplicate_window=600))
            first = await js.publish(subject, b"one", headers={"Nats-Msg-Id": "fixture-id"})
            collision = await js.publish(subject, b"two", headers={"Nats-Msg-Id": "fixture-id"})
            if not collision.duplicate or collision.seq != first.seq:
                raise AssertionError("same message ID did not demonstrate collision masking")
            one = await js.publish(subject, b"one", headers={"Nats-Msg-Id": msg_id(b"one")})
            repeat = await js.publish(subject, b"one", headers={"Nats-Msg-Id": msg_id(b"one")})
            two = await js.publish(subject, b"two", headers={"Nats-Msg-Id": msg_id(b"two")})
            if not repeat.duplicate or repeat.seq != one.seq or two.seq == one.seq:
                raise AssertionError("payload-bound deduplication did not preserve the conflicting input")
        finally:
            await stop(proc, client)

        proc, client = await start(exe, config, root / "second.log", port)
        try:
            js = client.jetstream()
            contents = [(await js.get_msg("SX_PHASE1", seq=item.seq)).data for item in (first, one, two)]
            if contents != [b"one", b"one", b"two"]:
                raise AssertionError("acknowledged data did not survive broker process restart")
            print("jetstream_sync_interval=always")
            print("event_id_only_collision=masked_by_broker")
            print("payload_bound_dedup=identical_retry_deduplicated_conflicting_bytes_retained")
            print("broker_process_restart=3 acknowledged records recovered")
        finally:
            await stop(proc, client)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("nats_server", type=Path)
    asyncio.run(probe(parser.parse_args().nats_server.resolve(strict=True)))
