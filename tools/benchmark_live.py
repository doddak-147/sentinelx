"""Baseline of a local, single-stream Sysmon-shaped mTLS to live-detection pipeline."""

import argparse
import asyncio
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from itertools import islice
import json
import math
import os
from pathlib import Path
import platform
from stat import S_ISREG
from queue import SimpleQueue
import sys
from tempfile import TemporaryDirectory
from threading import Lock
import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "integration"))
from check_jetstream_ingest import chained, free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import ROOT, ROUTE, certificates, client_tls, receiver, request, submit_payload


def synthetic_records(state, count, base=None):
    head = state["genesis_head"]
    base = base if base is not None else datetime.now(timezone.utc) - timedelta(seconds=count + 120)
    actions = [
        ("process.start", 1, 5, {"image_origin": "user-writable"}),
        ("file.create", 11, 2, {"scope": "approved-lab", "file_id": "load-fixture"}),
        ("network.connect", 3, 5, {"scope": "lab-sink", "transport": "tcp", "port": 18080}),
    ]
    for number in range(count):
        group, step = divmod(number, len(actions))
        at = base + timedelta(seconds=group, milliseconds=step * 100)
        stamp = at.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        kind, code, version, payload = actions[step]
        seq = str(number + 1)
        actor = {"pid": group + 1000, "source_guid": str(UUID(int=group + 1)), "image_basename": "SentinelX.Fixture.exe"}
        if step == 0:
            actor["created_at"] = stamp
        record = {
            "schema_version": 1, "event_id": f'{state["agent_id"]}/{state["stream_id"]}/{seq}',
            "agent_id": state["agent_id"], "stream_id": state["stream_id"], "workspace_id": state["workspace_id"],
            "agent_seq": seq, "boot_id": state["boot_id"], "event_time": stamp, "observed_at": stamp,
            "source": {"kind": "sysmon", "provider": "Microsoft-Windows-Sysmon",
                       "channel": "Microsoft-Windows-Sysmon/Operational", "channel_epoch": state["stream_id"],
                       "record_id": seq, "event_code": code, "event_version": version, "capture_mode": "sysmon-xml-fixture"},
            "type": kind, "process": actor, "quality": {"identity": "source-confirmed", "loss": "unknown", "clock": "uncertain"},
            "data_class": "synthetic", "collection_policy_version": "sysmon-lab-v1", "payload": payload,
        }
        encoded, head = chained(record, head)
        yield encoded


def read_timings(path):
    with path.open(encoding="utf-8") as log:
        for line in log:
            if line.startswith("SX_TIMING ") and line.endswith("\n"):
                _, phase, sequence, elapsed = line.split()
                yield phase, int(sequence), float(elapsed)


def percentiles(values):
    ordered = sorted(values)
    return {"samples": len(ordered), "p50_ms": round(ordered[math.ceil(len(ordered) * 0.5) - 1], 3),
            "p95_ms": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 3),
            "p99_ms": round(ordered[math.ceil(len(ordered) * 0.99) - 1], 3), "max_ms": round(ordered[-1], 3)}


def attach_timings(report, samples, worker_log, live_log):
    traces = [*read_timings(worker_log), *read_timings(live_log)]
    first = 1
    for stage, http in zip(report["stages"], samples, strict=True):
        phases = dict(http)
        for phase, sequence, elapsed in traces:
            if first <= sequence <= stage["checkpoint"]:
                phases.setdefault(phase, []).append(elapsed)
        if not report["puback_recovery"]:
            assert len(phases.get("consumer_ack", [])) == stage["events"], stage["checkpoint"]
        assert phases.get("postgres_commit_batch"), stage["checkpoint"]
        assert phases.get("r09_analysis_commit"), stage["checkpoint"]
        stage["timings"] = {phase: percentiles(values) for phase, values in phases.items()}
        print(json.dumps({"checkpoint": stage["checkpoint"], "timings": stage["timings"]}), flush=True)
        first = stage["checkpoint"] + 1


class ReusedConnections:
    def __init__(self, endpoint, root, identity, count):
        address = urlsplit(endpoint)
        context = client_tls(root, identity)
        self.connections = [HTTPSConnection(address.hostname, address.port, context=context, timeout=5) for _ in range(count)]
        self.available = SimpleQueue()
        for connection in self.connections:
            self.available.put(connection)
        self.lock = Lock()
        self.requests = self.reused = 0

    def preconnect(self):
        for connection in self.connections:
            connection.connect()
        return len(self.connections)

    def submit(self, batch, sample, retry_headers=None):
        connection = self.available.get()
        try:
            with self.lock:
                self.requests += 1
                self.reused += int(connection.sock is not None)
            try:
                return submit_payload(connection, ROUTE, "application/x-ndjson", b"\n".join(batch) + b"\n",
                                      sample=sample, retry_headers=retry_headers)
            except TimeoutError:
                # The server can commit after the client stops waiting. Reopen HTTP
                # and let the caller retry the identical batch with receipt checks.
                connection.close()
                return 408, b"HTTP client timeout"
        finally:
            self.available.put(connection)

    def close(self):
        for connection in self.connections:
            connection.close()


def read_ranges(path, boundary):
    with path.open(encoding="utf-8") as log:
        for line in log:
            if line.startswith(f"SX_{boundary} ") and line.endswith("\n"):
                _, first, last, stamp = line.split()
                yield int(first), int(last), int(stamp)


def range_times(ranges, maximum):
    times = [0] * (maximum + 1)
    previous = 0
    for first, last, stamp in sorted(ranges):
        assert first == previous + 1 and last >= first
        times[first:last + 1] = [stamp] * (last - first + 1)
        previous = last
    assert previous == maximum
    return times


def attach_timeline(report, receiver_log, worker_log, live_log, sql):
    maximum = report["stages"][-1]["checkpoint"]
    committed = range_times(read_ranges(worker_log, "COMMITTED"), maximum)
    analyzed = range_times(read_ranges(live_log, "ANALYZED"), maximum)
    received = [0] * (maximum + 1)
    for first, last, stamp in read_ranges(receiver_log, "RECEIVED"):
        assert 1 <= first <= last <= maximum
        for sequence in range(first, last + 1):
            if not received[sequence]:
                received[sequence] = stamp
    assert all(received[1:])
    dispatched = [0] * (maximum + 1)
    scheduled = [0] * (maximum + 1)
    for stage in report["stages"]:
        for item in stage["timeline"]:
            first, last = item["first_sequence"], item["last_sequence"]
            dispatched[first:last+1] = [item["dispatched_at_ms"]] * (last - first + 1)
            scheduled[first:last+1] = [item["scheduled_at_ms"]] * (last - first + 1)
    alerts = [tuple(map(int, line.split("|"))) for line in sql("""
        SELECT triggering_seq,(finding#>>'{evidence,0,sequence}')::bigint
        FROM sentinelx_lab.live_findings ORDER BY triggering_seq;
        """).splitlines()]
    for stage in report["stages"]:
        timeline = stage["timeline"]
        for item in timeline:
            item["first_received_at_ms"] = received[item["first_sequence"]]
            item["committed_at_ms"] = committed[item["last_sequence"]]
            item["analyzed_at_ms"] = analyzed[item["last_sequence"]]
        first, stop = timeline[0]["first_sequence"], stage["checkpoint"]
        matched = [(trigger, start) for trigger, start in alerts if first <= trigger <= stop]
        assert len(matched) == stage["alerts"]
        ingestion = [committed[seq] - dispatched[seq] for seq in range(first, stop + 1)]
        detection = [analyzed[trigger] - dispatched[start] for trigger, start in matched]
        analysis = [analyzed[trigger] - committed[trigger] for trigger, _ in matched]
        transit = [received[seq] - dispatched[seq] for seq in range(first, stop + 1)]
        central = [analyzed[trigger] - received[trigger] for trigger, _ in matched]
        registration = [committed[seq] - received[seq] for seq in range(first, stop + 1)]
        assert min(central) >= 0 and min(registration) >= 0
        assert min(ingestion) >= 0 and min(detection) >= 0
        stage["end_to_end"] = {
            "dispatch_to_receiver": percentiles([max(0, value) for value in transit]),
            "receiver_observation_inversions": sum(value < 0 for value in transit),
            "receiver_to_db_commit": percentiles(registration),
            "trigger_received_to_alert_commit": percentiles(central),
            "dispatch_to_db_commit": percentiles(ingestion),
            "first_evidence_dispatch_to_alert_commit": percentiles(detection),
            "trigger_db_commit_to_alert_commit": percentiles([max(0, elapsed) for elapsed in analysis]),
            "commit_observation_inversions": sum(elapsed < 0 for elapsed in analysis),
        }
        if "target_seconds" in stage:
            stage["end_to_end"].update(
                scheduled_to_dispatch_per_batch=percentiles([item["dispatched_at_ms"] - item["scheduled_at_ms"]
                                                             for item in timeline]),
                scheduled_to_db_commit=percentiles([committed[seq] - scheduled[seq] for seq in range(first, stop + 1)]),
                first_evidence_scheduled_to_alert_commit=percentiles([analyzed[trigger] - scheduled[start]
                                                                     for trigger, start in matched]))
        print(json.dumps({"checkpoint": stop, "end_to_end": stage["end_to_end"]}), flush=True)
        if "target_seconds" not in stage:
            continue
        deadline = stage["started_at_ms"] + stage["target_seconds"] * 1000
        stage["dispatched_in_target_window"] = sum(item["events"] for item in timeline if item["dispatched_at_ms"] <= deadline)
        stage["committed_in_target_window"] = sum(stamp <= deadline for stamp in committed[first:stop + 1])
        print(json.dumps({key: stage[key] for key in ("target_eps", "dispatched_in_target_window",
                         "accepted_in_target_window", "committed_in_target_window")}), flush=True)


def baseline(args, root, dsn, sql, publish_window):
    dotnet, agent, server, nats = (path.resolve(strict=True) for path in (args.dotnet, args.agent, args.receiver, args.nats))
    state = json.loads(run([dotnet, agent, "init", root / "identity.db"]).stdout)
    root_ca, cert, _, client, _, _ = certificates(root, state["agent_id"])
    port = free_port()
    config = root / "nats.conf"
    config.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    setup = {
        "database": None, "rootCertificate": root_ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
        "captureMode": "sysmon-xml-fixture",
        "postgresRegistrationBatch": args.registration_batch,
        "jetStreamRetainUntilTrim": bool(args.rates),
        "liveCommitWakeups": not args.poll_only,
        "postgresInsertRows": args.insert_rows,
    }
    settings = root / "receiver.json"
    if args.publish_window is not None:
        setup["jetStreamPublishWindow"] = args.publish_window
    if args.end_to_end or args.rates:
        setup["commitStatusDsn"] = str(dsn)
        setup["jetStreamOrderedIngress"] = args.ordered_ingress
    if args.rates:
        setup["jetStreamEpoch"] = uuid4().hex
    report = {"mode": "synthetic-local-paced" if args.rates else "synthetic-local-baseline", "os": platform.platform(),
              "publish_window": publish_window, "registration_batch": args.registration_batch,
              "live_commit_wakeups": not args.poll_only, "insert_rows": args.insert_rows,
              "http_clients": args.clients, "ordered_ingress": args.ordered_ingress, "puback_recovery": False, "stages": []}
    worker_log, live_log = root / "worker.log", root / "live.log"
    worker_env = dict(os.environ, SENTINELX_LAB_TIMINGS="1") if args.stage_timings or args.end_to_end else None
    samples = []
    events = synthetic_records(state, sum(args.stages))
    stream = "SX_LAB_" + state["stream_id"].replace("-", "")
    if args.rates:
        stream += "_" + setup["jetStreamEpoch"]

    def trim():
        return json.loads(run([dotnet, server, "broker-trim", settings, dsn, "--apply"]).stdout)["purged"]

    def ack_floor():
        return asyncio.run(inspect_jetstream(port, stream, consumer=True))

    def storage_bytes():
        total = 0
        for path in (root / "jetstream").rglob("*"):
            try:
                entry = path.stat()
            except FileNotFoundError:
                # JetStream replaces temporary consumer state files during a sample.
                continue
            if S_ISREG(entry.st_mode):
                total += entry.st_size
        return total
    with ExitStack() as brokers:
        broker = brokers.enter_context(process([nats, "-c", config], root / "nats.log", "Server is ready"))
        fault = ("--lose-puback", "2") if args.recovery_probe else ()
        with receiver([str(dotnet), str(server)], root, setup, lab_timings=args.stage_timings or args.end_to_end, arguments=fault) as endpoint:
            clients = ReusedConnections(endpoint, root_ca, client, args.clients) if args.clients else None
            if clients is not None:
                brokers.callback(clients.close)
            def submit(batch, sample):
                return clients.submit(batch, sample) if clients else request(endpoint, root_ca, client, batch, sample=sample)

            with process([dotnet, server, "worker", settings, dsn], worker_log, "worker-ready", env=worker_env):
                rule = ROOT / "contracts/rules/sysmon-lab-sequence.v1.json"
                with process([dotnet, server, "live", settings, dsn, rule], live_log, "live-ready", env=worker_env):
                    def send(batch, sample):
                        nonlocal broker
                        reply = submit(batch, sample)
                        if not args.recovery_probe or report["puback_recovery"]:
                            return reply
                        assert reply[0] == 503
                        wait_until(lambda: asyncio.run(inspect_jetstream(port, stream)) == min(publish_window, len(batch)),
                                   "durable first publish window after losing the second PubAck")
                        broker.terminate()
                        broker.wait(timeout=5)
                        broker = brokers.enter_context(process([nats, "-c", config], root / "nats-restart.log", "Server is ready"))

                        def retry():
                            nonlocal reply
                            reply = submit(batch, sample)
                            assert reply[0] in (200, 408, 503), reply
                            return reply[0] == 200

                        wait_until(retry, "same receiver retry after the broker restart", timeout=20)
                        report["puback_recovery"] = True
                        return reply

                    report["stages"], samples = exercise_stages(args, events, send, sql, trim, ack_floor, storage_bytes)
                    start = report["stages"][-1]["checkpoint"]
                    if clients is not None:
                        report["http_requests"] = clients.requests
                        report["http_reused_requests"] = clients.reused
                    if args.end_to_end:
                        wait_until(lambda: any(last == start for _, last, _ in read_ranges(worker_log, "COMMITTED")), "last timed DB commit")
                        wait_until(lambda: any(last == start for _, last, _ in read_ranges(live_log, "ANALYZED")), "last timed analysis commit")
                    if args.stage_timings:
                        wait_until(lambda: any(phase == "consumer_ack" and sequence == start
                                               for phase, sequence, _ in read_timings(worker_log)),
                                   "last timed consumer ACK")
                        wait_until(lambda: any(phase == "r09_analysis_commit" and sequence == start
                                               for phase, sequence, _ in read_timings(live_log)),
                                   "last timed analysis commit")
    if args.stage_timings:
        attach_timings(report, samples, worker_log, live_log)
    if args.end_to_end:
        attach_timeline(report, root / "receiver.log", worker_log, live_log, sql)
    return report


def exercise_stages(args, events, send, sql, trim, ack_floor, storage_bytes):
    stages, samples = [], []
    start, trimmed = 0, 0
    trim_lock = Lock()
    trim_stride = 4000
    next_trim = trim_stride
    batch_size = args.request_batch or (32 // args.clients if args.clients > 1 and not args.ordered_ingress else 120 if args.rates else 60)

    def apply_trim():
        nonlocal trimmed
        with trim_lock:
            trimmed += trim()

    for index, count in enumerate(args.stages):
        rate = args.rates[index] if args.rates else None
        stop = start + count
        began, epoch_ms = time.perf_counter(), time.time_ns() // 1_000_000
        target_end = epoch_ms + args.seconds * 1000
        peak, peak_store = 0, 0
        accepted_in_window, retries = 0, 0
        trimmed_before = trimmed
        timings, timeline = {}, []

        def upload(batch, first, end, due):
            sample = {} if args.stage_timings else None
            elapsed = 0
            dispatched = time.perf_counter()
            deadline = dispatched + 30
            while True:
                status, body = send(batch, sample)
                if not (rate or args.ordered_ingress) or status not in (408, 429, 503) or time.perf_counter() >= deadline:
                    break
                if rate and status == 503:
                    apply_trim()
                elapsed += 1
                time.sleep(0.1)
            assert status == 200 and len(json.loads(body)["receipts"]) == len(batch), (status, body)
            accepted = time.perf_counter()
            trace = {"first_sequence": first, "last_sequence": end, "events": len(batch),
                     "scheduled_at_ms": epoch_ms + round((due - began) * 1000),
                     "dispatched_at_ms": epoch_ms + round((dispatched - began) * 1000),
                     "accepted_at_ms": epoch_ms + round((accepted - began) * 1000)}
            return end, sample, trace, elapsed, batch[-1]

        for end, sample, trace, retried, last_event in dispatch_stage(args, events, start, stop, batch_size, began, rate, upload):
            retries += retried
            if rate and trace["accepted_at_ms"] <= target_end:
                accepted_in_window += trace["events"]
            if args.end_to_end:
                timeline.append(trace)
            if sample is not None:
                assert set(sample) == {"tcp_tls_connect", "http_request", "request_auth",
                                       "decode_validate", "commit_lookup", "jetstream_publish",
                                       "publish_gate", "publish_enqueue", "publish_ack", "publish_generation"}, sample
                for phase, elapsed_ms in sample.items():
                    timings.setdefault(phase, []).append(elapsed_ms)
            stride = 600 if rate else 120
            if (end - start) // stride != (trace["first_sequence"] - 1 - start) // stride or end == stop:
                # Later concurrent batches may already have committed.
                peak = max(peak, end - int(sql("SELECT checkpoint FROM sentinelx_lab.live_state;")))
                if rate:
                    peak_store = max(peak_store, storage_bytes())
            if rate and end >= next_trim:
                peak_store = max(peak_store, storage_bytes())
                apply_trim()
                next_trim += trim_stride
        expected_head = json.loads(last_event)["record_hash"]
        submitted = time.perf_counter()
        wait_until(lambda: sql("SELECT checkpoint FROM sentinelx_lab.live_state;") == str(stop),
                   f"{stop} events analyzed", timeout=120)
        finished = time.perf_counter()
        result = summarize_stage(sql, start, stop, expected_head, allow_reorder=args.clients > 1 and not args.ordered_ingress)
        result.update(events=count, checkpoint=stop, events_per_second=round(count / (finished - began), 1),
                      sampled_peak_backlog=peak, drain_seconds=round(finished - submitted, 3),
                      database_bytes=int(sql("SELECT pg_database_size(current_database());")),
                      broker_store_bytes=storage_bytes(), http_batch_size=batch_size)
        if rate:
            wait_until(lambda: ack_floor() == stop, "consumer ACK floor at the submitted prefix", timeout=45)
            apply_trim()
            result.update(target_eps=rate, target_seconds=args.seconds, accepted_in_target_window=accepted_in_window,
                          accepted_eps=round(count / max(args.seconds, submitted - began), 1), submitted=count,
                          unprocessed=count - result["registered"], broker_ack_floor=stop,
                          broker_records_trimmed=trimmed - trimmed_before, peak_broker_store_bytes=peak_store,
                          publish_retries=retries)
        if args.end_to_end:
            result.update(started_at_ms=epoch_ms, timeline=timeline)
        stages.append(result)
        samples.append(timings)
        print(json.dumps({key: value for key, value in result.items() if key != "timeline"}), flush=True)
        start = stop
    return stages, samples


def dispatch_stage(args, events, start, stop, batch_size, began, rate, upload):
    with ExitStack() as scope:
        pool = scope.enter_context(ThreadPoolExecutor(args.clients)) if args.clients > 1 else None
        pending = deque()
        for position in range(start, stop, batch_size):
            if pool is not None and len(pending) == args.clients:
                yield pending.popleft().result()
            end = min(position + batch_size, stop)
            batch = list(islice(events, end - position))
            assert len(batch) == end - position
            due = began + (position - start) / rate if rate else began
            if (pause := due - time.perf_counter()) > 0:
                time.sleep(pause)
            if pool is None or (args.recovery_probe and position == 0):
                yield upload(batch, position + 1, end, due)
            else:
                pending.append(pool.submit(upload, batch, position + 1, end, due))
        while pending:
            yield pending.popleft().result()


def summarize_stage(sql, first_exclusive, stop, expected_head, *, allow_reorder):
    p95, p99, findings, wrong = sql(f"""
        WITH timings AS (
            SELECT e.seq, f.finding, 1000 * extract(epoch FROM (f.detected_at - e.registered_at)) AS ms
            FROM sentinelx_lab.live_findings f JOIN sentinelx_lab.events e ON e.seq=f.triggering_seq
            WHERE f.triggering_seq>{first_exclusive} AND f.triggering_seq<={stop}
        )
        SELECT round(percentile_cont(0.95) WITHIN GROUP (ORDER BY ms)::numeric,2),
            round(percentile_cont(0.99) WITHIN GROUP (ORDER BY ms)::numeric,2),count(*),
            count(*) FILTER (WHERE (finding#>>'{{evidence,0,sequence}}')::bigint IS DISTINCT FROM seq-2 OR
                (finding#>>'{{evidence,1,sequence}}')::bigint IS DISTINCT FROM seq-1 OR
                (finding#>>'{{evidence,2,sequence}}')::bigint IS DISTINCT FROM seq)
        FROM timings;
    """).split("|")
    registered, distinct, reordered = map(int, sql(f"""
        SELECT count(*),count(DISTINCT event_id),count(*) FILTER(WHERE broker_seq<>seq)
        FROM sentinelx_lab.events WHERE seq>{first_exclusive} AND seq<={stop};
    """).split("|"))
    quarantined = int(sql("SELECT count(*) FROM sentinelx_lab.quarantine;"))
    assert registered == distinct == stop - first_exclusive and (allow_reorder or reordered == 0)
    assert int(findings) == registered // 3 and wrong == "0"
    assert sql("SELECT head FROM sentinelx_lab.stream_state;") == expected_head
    assert sql("SELECT count(*) FROM sentinelx_lab.live_review;") == "0" and quarantined == 0
    return {"registered": registered, "quarantined": quarantined, "alerts": int(findings), "broker_reordered": reordered,
            "p95_registered_to_alert_ms": float(p95), "p99_registered_to_alert_ms": float(p99)}


def main():
    parser = argparse.ArgumentParser()
    for name in ("dotnet", "agent", "receiver", "nats", "postgres_bin"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--stages", nargs="+", type=int, default=[120, 480, 1200, 8400])
    parser.add_argument("--rates", nargs="+", type=int)
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--publish-window", type=int, help="PubAck window, defaults to four with ordered ingress and eight otherwise")
    parser.add_argument("--registration-batch", type=int, default=16)
    parser.add_argument("--stage-timings", action="store_true")
    parser.add_argument("--recovery-probe", action="store_true")
    parser.add_argument("--poll-only", action="store_true")
    parser.add_argument("--clients", type=int, default=0, help="Concurrent reusable mTLS connections per lab stream")
    parser.add_argument("--request-batch", type=int, help="Events per request")
    parser.add_argument("--insert-rows", type=int, default=32)
    parser.add_argument("--end-to-end", action="store_true")
    parser.add_argument("--unordered-ingress", action="store_true", help="Control for the concurrent ordered-ingress benchmark")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    args.end_to_end = args.end_to_end or bool(args.clients) or args.unordered_ingress or bool(args.rates)
    args.ordered_ingress = args.end_to_end and not args.unordered_ingress
    publish_window = args.publish_window if args.publish_window is not None else (4 if args.ordered_ingress else 8)
    if not all(1 <= value <= 32 for value in (publish_window, args.registration_batch, args.insert_rows)):
        parser.error("publish window, registration batch and insert rows must be from 1 to 32")
    if not 0 <= args.clients <= 8 or (args.request_batch is not None and not 1 <= args.request_batch <= 500):
        parser.error("use zero to eight reusable clients and one to 500 events per request")
    if args.clients > 1 and not args.ordered_ingress and args.request_batch and args.clients * args.request_batch > 32:
        parser.error("concurrent requests must fit the consumer's 32 unacknowledged-message slots")
    if args.rates:
        if args.seconds < 1 or any(not 1 <= rate <= 5000 for rate in args.rates):
            parser.error("rates must be from 1 to 5,000 EPS with a positive duration")
        args.stages = [rate * args.seconds for rate in args.rates]
    limit = 60_000 if args.rates else 15_000
    if any(value < 3 or value % 3 for value in args.stages) or sum(args.stages) > limit:
        parser.error(f"stages must be positive multiples of three totaling at most {limit:,}")
    if args.recovery_probe and (publish_window < 3 or (args.request_batch is not None and args.request_batch < 3)):
        parser.error("losing a middle PubAck requires both a publish window and an HTTP batch of at least three")
    with TemporaryDirectory(prefix="sx-baseline-") as directory:
        root = Path(directory)
        with postgres(args.postgres_bin.resolve(strict=True), root) as (dsn, sql):
            report = baseline(args, root, dsn, sql, publish_window)
    if args.report:
        with args.report.open("x", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)


if __name__ == "__main__":
    main()
