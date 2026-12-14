"""Run a paced 5,000 EPS synthetic R09 profile against isolated lab enrollments."""
import argparse
import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import file_digest, sha256
from itertools import chain, islice
import json
import math
import os
from pathlib import Path
import platform
import secrets
import shutil
from tempfile import TemporaryDirectory
import time
from uuid import NAMESPACE_URL, uuid4, uuid5

from benchmark_live import ROOT, ReusedConnections, percentiles, synthetic_records
from check_jetstream_ingest import free_port, inspect_jetstream, postgres, process, run, wait_until
from check_lab_transport import canonical, certificates
import mixed_profile


def prepare(root, index, size, config):
    folder = root / str(index)
    folder.mkdir()
    reproduction = f"sentinelx/synthetic/{config.fixture_seed}/{index}" if config.fixture_seed is not None else None
    ids = {f"{key}_id": str(uuid4() if reproduction is None else uuid5(NAMESPACE_URL, f"{reproduction}/{key}"))
           for key in ("workspace", "agent", "stream", "boot")}
    genesis = {key: ids[key] for key in ("agent_id", "stream_id")}
    genesis["nonce"] = secrets.token_hex(32) if reproduction is None else sha256(f"{reproduction}/genesis".encode()).hexdigest()
    ids["genesis_head"] = sha256(b"SX/GENESIS/v1\0" + canonical(genesis)).hexdigest()
    ca, cert, _, client, _, _ = certificates(folder, ids["agent_id"])
    settings = folder / "receiver.json"
    settings.write_text(json.dumps({
        "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": ids["workspace_id"], "agentId": ids["agent_id"],
        "streamId": ids["stream_id"], "genesisHead": ids["genesis_head"], "captureMode": "sysmon-xml-fixture",
        "jetStreamRetainUntilTrim": True, "jetStreamEpoch": uuid4().hex, "jetStreamPublishWindow": config.publish_window,
        "postgresRegistrationBatch": config.registration_batch,
        "postgresInsertRows": config.registration_batch,
        "jetStreamMaxUncommitted": config.max_uncommitted,
    }), encoding="utf-8")
    with (folder / "payload.jsonl").open("wb") as corpus:
        base = None if reproduction is None else datetime(2026, 1, 1, tzinfo=timezone.utc)
        source = mixed_profile.records if config.mixed_rules else synthetic_records
        corpus.writelines(item + b"\n" for item in source(ids, size, base))
    return ids, settings, ca, client


def enroll(index, broker_port, bootstrap_dsn, sql, prepared, live_rule):
    ids, settings, ca, client = prepared
    db_name = f"sentinelx_load_{index}"
    role = f"sentinelx_load_worker_{index}"
    password = secrets.token_urlsafe(24)
    sql(f"CREATE ROLE {role} LOGIN PASSWORD '{password}';", "postgres")
    sql(f"CREATE DATABASE {db_name} OWNER {role};", "postgres")
    dsn = settings.with_name("worker.key")
    prefix = bootstrap_dsn.read_text(encoding="ascii").split(";Database=", 1)[0]
    dsn.write_text(f"{prefix};Database={db_name};Username={role};Password={password};SSL Mode=Disable", encoding="ascii")
    port = free_port()
    options = json.loads(settings.read_bytes())
    options.update(jetStreamPort=broker_port, port=port, commitStatusDsn=str(dsn))
    settings.write_text(json.dumps(options), encoding="utf-8")
    connection = ReusedConnections(f"https://127.0.0.1:{port}/", ca, client, 1)
    entry = dict(settings=str(settings), workerDsn=str(dsn), liveRule=str(live_rule))
    return ids, db_name, entry, connection


@dataclass
class Submission:
    accepted: int = 0
    started: int = 0
    retries: int = 0
    backpressure: int = 0
    head: str = ""
    http_stages: dict = field(default_factory=dict)
    retry_statuses: Counter = field(default_factory=Counter)
    schedule_delay: Counter = field(default_factory=Counter)
    send_to_accept: Counter = field(default_factory=Counter)
    attempt_latency: dict = field(default_factory=dict)
    attempt_timeline: list = field(default_factory=list)
    omitted_attempts: int = 0
    timeline: list = field(default_factory=list)


def submit(worker, size, began, rate, args, source):
    ids, _, entry, connection = worker
    corpus = (line.removesuffix(b"\n") for line in source)
    outcome = Submission()
    next_trim = 9000
    for offset in range(0, size, args.request_batch):
        batch = list(islice(corpus, args.request_batch))
        assert len(batch) == min(args.request_batch, size - offset)
        due = began + offset / rate
        if (pause := due - time.perf_counter()) > 0:
            time.sleep(pause)
        started = time.perf_counter()
        deadline = started + 45
        attempts = 0
        outcome.schedule_delay[round((started - due) * 1000)] += 1
        if started <= began + args.seconds:
            outcome.started += len(batch)
        while True:
            attempts += 1
            sample = {} if args.stage_timings else None
            retry_headers = {}
            attempt_start = time.perf_counter()
            status, body = connection.submit(batch, sample, retry_headers)
            attempt_end = time.perf_counter()
            label = str(status) if status is not None else "no-response"
            outcome.attempt_latency.setdefault(label, Counter())[round((attempt_end - attempt_start) * 1000)] += 1
            attempt = None
            if args.timeline:
                if len(outcome.attempt_timeline) < 10_000:
                    attempt = dict(phase="attempt", stream=ids["stream_id"], first=offset + 1,
                                   last=offset + len(batch), attempt=attempts, status=status,
                                   started_ms=round((attempt_start - began) * 1000, 3),
                                   finished_ms=round((attempt_end - began) * 1000, 3))
                    outcome.attempt_timeline.append(attempt)
                else:
                    outcome.omitted_attempts += 1
            if status == 200:
                accepted = attempt_end
                if sample is not None:
                    for name, elapsed in sample.items():
                        outcome.http_stages.setdefault(name, []).append(elapsed)
                receipts = json.loads(body)["receipts"]
                assert len(receipts) == len(batch)
                for index, (record, receipt) in enumerate(zip(batch, receipts, strict=True), offset + 1):
                    assert receipt["event_id"] == f'{ids["agent_id"]}/{ids["stream_id"]}/{index}'
                    assert receipt["sha256"] == sha256(record).hexdigest()
                    assert receipt["status"] in ("broker-accepted", "broker-duplicate", "committed", "committed-duplicate")
                break
            retry_after = retry_headers.get("retry_after", "")
            pause = 0.1
            if len(retry_after) <= 6 and retry_after.isascii() and retry_after.isdecimal():
                pause = max(pause, int(retry_after))
            if status not in (None, 408, 429, 503) or time.perf_counter() + pause >= deadline:
                raise RuntimeError(f"registration {ids['stream_id']} could not submit sequence {offset + 1}: HTTP {status}")
            outcome.retries += 1
            outcome.retry_statuses[label] += 1
            if status == 429 and retry_headers.get("backpressure") == "uncommitted-limit":
                outcome.backpressure += 1
            time.sleep(pause)
            if attempt is not None:
                attempt["retry_wait_ms"] = round((time.perf_counter() - attempt_end) * 1000, 3)
                commit_through = retry_headers.get("commit_through", "")
                next_candidate = retry_headers.get("next_sequence", "")
                if commit_through.isdecimal() and next_candidate.isdecimal():
                    committed = int(commit_through)
                    next_sequence = int(next_candidate)
                    attempt.update(commit_through=committed, next_sequence=next_sequence,
                                   distance_from_commit=next_sequence - committed)
        if accepted <= began + args.seconds:
            outcome.accepted += len(batch)
        outcome.send_to_accept[round((accepted - started) * 1000)] += 1
        end = offset + len(batch)
        if args.timeline:
            outcome.timeline.append(dict(phase="request", stream=ids["stream_id"], first=offset + 1, last=end,
                                         scheduled_ms=round((due - began) * 1000, 3),
                                         started_ms=round((started - began) * 1000, 3),
                                         accepted_ms=round((accepted - began) * 1000, 3), attempts=attempts))
        # A Sysmon fixture partition below the configured message limit fits the
        # broker byte quota. Keep maintenance out of those measurement windows.
        if size > 15_000 and end >= next_trim and end < size:
            result = run([args.dotnet, args.receiver, "broker-trim", entry["settings"], entry["workerDsn"], "--apply"])
            next_trim += max(250, json.loads(result.stdout)["purged"])
    outcome.head = json.loads(batch[-1])["record_hash"]
    return outcome


def quantiles(histogram):
    count = sum(histogram.values())
    targets = iter((("p50_ms", .50), ("p95_ms", .95), ("p99_ms", .99)))
    key, fraction = next(targets)
    result = {"samples": count, "max_ms": max(histogram)}
    through = 0
    for delay, amount in sorted(histogram.items()):
        through += amount
        while through >= math.ceil(count * fraction):
            result[key] = delay
            target = next(targets, None)
            if target is None:
                return result
            key, fraction = target
    raise AssertionError("incomplete latency histogram")


def measure(logs, sizes, streams, began_ms, limit_ms, batch, rate, timeline, mixed, findings):
    registered = dict.fromkeys(streams, 0)
    analyzed = dict.fromkeys(streams, 0)
    committed_in_window = 0
    last_commit = last_analysis = began_ms
    histogram = Counter()
    maximum_window = 0

    def record_latency(sequence, stamp):
        due_ms = began_ms + round((sequence - 1) // batch * batch / rate * 1000)
        histogram[stamp - due_ms] += 1

    with ExitStack() as scope:
        logs = [scope.enter_context(path.open(encoding="utf-8", errors="replace")) for path in logs]
        lines = (line for log in logs for line in log)
        for line in lines:
            if mixed and line.startswith("SX_FLEET_WINDOW "):
                _, stream, stamp, rows, anchors = line.rstrip("\r\n").split(" ", 4)
                stamp = int(stamp)
                maximum_window = max(maximum_window, int(rows))
                last_analysis = max(last_analysis, stamp)
                if anchors:
                    for sequence in map(int, anchors.split(",")):
                        record_latency(sequence, stamp)
                continue
            if not line.startswith(("SX_FLEET_COMMITTED ", "SX_FLEET_ANALYZED ")):
                continue
            label, stream, start, end, stamp = line.split()
            first, last, stamp = int(start), int(end), int(stamp)
            if timeline is not None:
                phase = "db_commit" if label == "SX_FLEET_COMMITTED" else "analysis_commit"
                timeline.write(json.dumps(dict(phase=phase, stream=stream, first=first, last=last,
                                               observed_ms=stamp - began_ms)) + "\n")
            if label == "SX_FLEET_COMMITTED":
                assert first == registered[stream] + 1
                registered[stream] = last
                last_commit = max(last_commit, stamp)
                if stamp <= limit_ms:
                    committed_in_window += last - first + 1
            else:
                assert first == analyzed[stream] + 1
                analyzed[stream] = last
                last_analysis = max(last_analysis, stamp)
                if not mixed:
                    for seq in range(first + (-first % 3), last + 1, 3):
                        record_latency(seq, stamp)
    assert list(registered.values()) == list(analyzed.values()) == sizes
    assert sum(histogram.values()) == findings and min(histogram) >= 0
    report = dict(committed_in_target=committed_in_window, final_registration_ms=last_commit - began_ms,
                  final_analysis_ms=last_analysis - began_ms)
    if mixed:
        assert 0 < maximum_window <= 8192
        report.update(scheduled_batch_to_finding_commit=quantiles(histogram), max_window_rows_per_stream=maximum_window)
    else:
        report["scheduled_batch_to_r09_commit"] = quantiles(histogram)
    return report


def start_broker(resources, nats, root, label):
    port = free_port()
    broker_config = root / f"nats-{label}.conf"
    store = root / f"jetstream-{label}"
    broker_config.write_text(f'listen: "127.0.0.1:{port}"\n'
                             f'jetstream {{ store_dir: "{store.as_posix()}"\n'
                             "sync_interval: always\nmax_file_store: 2GB\n}\n", encoding="utf-8")
    resources.enter_context(process([nats, "-c", broker_config], root / f"broker-{label}.log", "Server is ready"))
    return port


def wal_snapshot(sql):
    return json.loads(sql("SELECT row_to_json(sample) FROM (SELECT wal_bytes,wal_write,wal_sync,"
                          "wal_write_time,wal_sync_time,stats_reset,current_setting('wal_sync_method') AS sync_method"
                          " FROM pg_stat_wal) sample;", "postgres"))


def disk_samples(log, report, finish, drive):
    start = report["started_unix_ms"]
    with log.open(encoding="ascii", errors="replace") as handle:
        samples = [json.loads(line) for line in handle if line.startswith("{") and line.endswith("\n")]
    samples = [item for item in samples if start <= item["start_unix_ms"] and item["end_unix_ms"] <= start + finish]
    return {"scope": "physical-disk-shared-by-workload-and-host", "drive": drive, "samples": samples}


def scenario(args, root, sizes, prepared):
    with ExitStack() as resources:
        rule_path = ROOT / "contracts/rules/sysmon-lab-sequence.v1.json"
        rule_hash = None
        if args.mixed_rules:
            rule_path = root / "mixed-rules"
            rule_hash = mixed_profile.rules(rule_path)
        bootstrap_dsn, sql = resources.enter_context(postgres(args.postgres_bin, root,
                                                                max_connections=12 * args.partitions,
                                                                track_wal_io=args.wal_io))
        broker_ports = [start_broker(resources, args.nats, root, index) for index in range(args.brokers)]
        workers = []
        for index, item in enumerate(prepared):
            worker = enroll(index, broker_ports[index % args.brokers], bootstrap_dsn, sql, item, rule_path)
            resources.callback(worker[3].close)
            workers.append(worker)
        inputs = [resources.enter_context(item[1].with_name("payload.jsonl").open("rb")) for item in prepared]
        environment = dict(os.environ, SENTINELX_LAB_RANGE_TIMINGS="1")
        environment.pop("SENTINELX_LAB_TIMINGS", None)
        environment["SENTINELX_LAB_HTTP_TIMINGS"] = "1" if args.stage_timings else "0"
        fleet_logs = []
        for index in range(args.fleets):
            manifest = root / f"fleet-{index}.json"
            entries = [worker[2] for worker in workers[index::args.fleets]]
            manifest.write_text(json.dumps(entries), encoding="utf-8")
            log = root / f"fleet-{index}.log"
            fleet = resources.enter_context(process([args.dotnet, args.receiver, "fleet", manifest], log, env=environment))
            fleet_logs.append((fleet, log, len(entries)))

        def ready():
            for job, log, members in fleet_logs:
                text = log.read_text(encoding="utf-8", errors="replace")
                assert job.poll() is None, text[-2000:]
                if text.count("live-ready") < members or text.count("https://127.0.0.1:") < members:
                    return False
            return True

        wait_until(ready, "all enrollment pipelines", timeout=60)
        wal_before = wal_snapshot(sql) if args.wal_io else None
        base = time.perf_counter() + 1
        began_ms = time.time_ns() // 1_000_000 + 1000
        with ThreadPoolExecutor(max_workers=args.partitions) as pool:
            jobs = [pool.submit(submit, worker, size, base, args.rate / args.partitions, args, source)
                    for worker, size, source in zip(workers, sizes, inputs, strict=True)]
            try:
                outcomes = [job.result() for job in jobs]
            except RuntimeError:
                progress = {}
                reasons = Counter()
                for _, log, _ in fleet_logs:
                    with log.open(encoding="utf-8", errors="replace") as lines:
                        for line in lines:
                            if line.startswith("SX_FLEET_COMMITTED ") and line.endswith("\n"):
                                _, stream, _, through, _ = line.split()
                                progress[stream] = int(through)
                            elif line.startswith('{"sequence":') and line.endswith("}\n"):
                                item = json.loads(line)
                                reasons[item["result"]] += 1
                print(json.dumps(dict(registered_by_stream=progress, worker_outcomes=reasons)), flush=True)
                raise

        def validate(worker, size, outcome, port):
            ids, db_name, _, _ = worker
            options = json.loads(Path(worker[2]["settings"]).read_bytes())
            stream = "SX_LAB_" + ids["stream_id"].replace("-", "") + "_" + options["jetStreamEpoch"]
            if args.mixed_rules:
                wait_until(lambda: sql("SELECT checkpoint FROM sentinelx_lab.window_state WHERE high_tick=sealed_tick;",
                                       db_name) == str(size), f"all {size} events finalized at {db_name}", timeout=90)
            else:
                wait_until(lambda: sql("SELECT checkpoint FROM sentinelx_lab.live_state;", db_name) == str(size),
                           f"all {size} events at {db_name}", timeout=90)
            wait_until(lambda: asyncio.run(inspect_jetstream(port, stream, consumer=True)) == size,
                       f"confirmed broker prefix at {db_name}", timeout=30)
            assert sql("SELECT last_sequence,head FROM sentinelx_lab.stream_state;", db_name) == f"{size}|{outcome.head}"
            assert sql("SELECT count(*),count(DISTINCT event_id),count(*) FILTER (WHERE seq<>broker_seq)"
                       " FROM sentinelx_lab.events;", db_name) == f"{size}|{size}|0"
            assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;", db_name) == "0"
            if args.mixed_rules:
                matched = mixed_profile.verify(sql, db_name, size)
            else:
                assert sql("SELECT count(*),count(DISTINCT triggering_seq)"
                           " FROM sentinelx_lab.live_findings;", db_name) == f"{size // 3}|{size // 3}"
                matched = Counter({"SX-R09": size // 3})
            return int(sql("SELECT pg_database_size(current_database());", db_name)), matched

        with ThreadPoolExecutor(max_workers=min(4, args.partitions)) as pool:
            validated = list(pool.map(validate, workers, sizes, outcomes,
                                      (broker_ports[index % args.brokers] for index in range(args.partitions))))
        pg_bytes = sum(size for size, _ in validated)
        by_rule = Counter()
        for _, matched in validated:
            by_rule.update(matched)
        findings = sum(by_rule.values())
        timeline = resources.enter_context(args.timeline.open("x", encoding="utf-8")) if args.timeline else None
        if timeline is not None:
            for outcome in outcomes:
                for sample in chain(outcome.timeline, outcome.attempt_timeline):
                    timeline.write(json.dumps(sample) + "\n")
        report = measure([log for _, log, _ in fleet_logs], sizes, [worker[0]["stream_id"] for worker in workers], began_ms,
                          began_ms + args.seconds * 1000, args.request_batch, args.rate / args.partitions, timeline,
                          args.mixed_rules, findings)
        # Allocation cycles through the partitions. A rate which is not divisible by three
        # is short by up to two events because each R09 fixture has three records.
        started = sum(item.started for item in outcomes)
        report.update(profile="isolated-loopback-mixed" if args.mixed_rules else "isolated-loopback-r09",
                       os=platform.platform(), started_unix_ms=began_ms,
                       target_eps=args.rate, seconds=args.seconds,
                      partitions=args.partitions, request_batch=args.request_batch, publish_window=args.publish_window,
                      registration_batch=args.registration_batch, scheduled=sum(sizes), registered=sum(sizes),
                       findings=findings, quarantine=0, duplicate_ids=0, sequence_mismatches=0,
                       started_in_target=started, unsent_in_target=sum(sizes) - started,
                       accepted_in_target=sum(item.accepted for item in outcomes), retries=sum(item.retries for item in outcomes),
                      database_bytes=pg_bytes, processed_eps=round(sum(sizes) * 1000 / report["final_analysis_ms"], 1),
                       brokers=args.brokers, fleets=args.fleets,
                      max_uncommitted_per_stream=args.max_uncommitted)
        retries_by_status = Counter()
        scheduled_to_send = Counter()
        send_to_accept = Counter()
        attempt_latency = {}
        for outcome in outcomes:
            retries_by_status.update(outcome.retry_statuses)
            scheduled_to_send.update(outcome.schedule_delay)
            send_to_accept.update(outcome.send_to_accept)
            for status, histogram in outcome.attempt_latency.items():
                attempt_latency.setdefault(status, Counter()).update(histogram)
        report["http_attempt_latency_by_status"] = {status: quantiles(histogram)
                                                    for status, histogram in sorted(attempt_latency.items())}
        if args.timeline:
            report["attempt_timeline_omitted"] = sum(outcome.omitted_attempts for outcome in outcomes)
        report["scheduled_to_request_start"] = quantiles(scheduled_to_send)
        report["request_start_to_response"] = quantiles(send_to_accept)
        report["retry_statuses"] = dict(sorted(retries_by_status.items()))
        report["backpressure_responses"] = sum(outcome.backpressure for outcome in outcomes)
        latency = report["scheduled_batch_to_finding_commit" if args.mixed_rules else "scheduled_batch_to_r09_commit"]
        report["rate_and_latency_pass"] = (report["committed_in_target"] == sum(sizes) and
                                           latency["p95_ms"] <= 2000 and latency["p99_ms"] <= 5000)
        if args.mixed_rules:
            report.update(findings_by_rule=dict(sorted(by_rule.items())), rule_pack_sha256=rule_hash, reviews=0)
        if args.stage_timings:
            totals = {}
            for outcome in outcomes:
                for name, elapsed in outcome.http_stages.items():
                    totals.setdefault(name, []).extend(elapsed)
            assert set(totals) == {"tcp_tls_connect", "http_request", "request_auth",
                                   "decode_validate", "commit_lookup", "jetstream_publish",
                                    "publish_gate", "publish_enqueue", "publish_ack", "publish_generation"}
            report["http_stages"] = {name: percentiles(elapsed) for name, elapsed in totals.items()}
        if wal_before is not None:
            time.sleep(1)
            wal_after = wal_snapshot(sql)
            assert wal_before.pop("stats_reset") == wal_after.pop("stats_reset")
            sync_method = wal_before.pop("sync_method")
            assert sync_method == wal_after.pop("sync_method")
            report["postgres_wal"] = {key: round(value - wal_before[key], 3) for key, value in wal_after.items()}
            report["postgres_wal"]["sync_method"] = sync_method
        return report


def compare_broker_publication(args, root):
    # Each side uses fresh stores and the exact same prepared JSONL bytes.
    with ExitStack() as resources:
        ports = [start_broker(resources, args.nats, root, f"publication-{index}") for index in range(args.brokers)]
        members = []
        for index in range(args.partitions):
            folder = root / str(index)
            settings = json.loads((folder / "receiver.json").read_bytes())
            settings.update(jetStreamPort=ports[index % args.brokers], commitStatusDsn=None,
                            jetStreamMaxUncommitted=None)
            path = folder / "publication.json"
            path.write_text(json.dumps(settings), encoding="utf-8")
            members.append(dict(settings=str(path), corpus=str(folder / "payload.jsonl")))
        manifest = root / "publication-plan.json"
        manifest.write_text(json.dumps(dict(rate=args.rate, seconds=args.seconds, requestBatch=args.request_batch,
                                           members=members)), encoding="utf-8")
        env = dict(os.environ, SENTINELX_LAB_HTTP_TIMINGS="1", SENTINELX_LAB_TIMINGS="0")
        result = json.loads(run([args.dotnet, args.receiver, "broker-only-benchmark", manifest],
                                env=env, timeout=270).stdout)
        return result


def main():
    parser = argparse.ArgumentParser()
    for key in ("dotnet", "receiver", "nats", "postgres_bin"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--rate", type=int, default=5000)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--partitions", type=int, default=16)
    parser.add_argument("--brokers", type=int, default=1)
    parser.add_argument("--fleets", type=int, default=1)
    parser.add_argument("--request-batch", type=int, default=60)
    parser.add_argument("--publish-window", type=int, default=32)
    parser.add_argument("--registration-batch", type=int, default=32)
    parser.add_argument("--max-uncommitted", type=int, default=1024)
    parser.add_argument("--stage-timings", action="store_true")
    parser.add_argument("--compare-broker-only", action="store_true")
    parser.add_argument("--broker-only-first", action="store_true", help="Reverse the paired comparison order")
    parser.add_argument("--disk-io", action="store_true", help="Collect Windows physical disk and PostgreSQL WAL timing")
    parser.add_argument("--disk-samples", action="store_true", help="Enable only the Windows physical disk sampler")
    parser.add_argument("--wal-io", action="store_true", help="Enable only PostgreSQL WAL I/O timing")
    parser.add_argument("--fixture-seed", type=int, help="Reproduce the synthetic event bytes across runs")
    parser.add_argument("--mixed-rules", action="store_true", help="Evaluate four rules against a mixed synthetic Sysmon corpus")
    parser.add_argument("--timeline", type=Path, help="Write synthetic per-request and commit range timings as JSONL")
    parser.add_argument("--require-pass", action="store_true", help="Exit 2 after writing the report if the full path missed its criteria")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    args.disk_samples |= args.disk_io
    args.wal_io |= args.disk_io
    if not (1 <= args.partitions <= 16 and 1 <= args.seconds <= 1800 and 1 <= args.rate <= 5000 and
            args.rate * args.seconds >= args.partitions * 3 and 3 <= args.request_batch <= 240 and
            1 <= args.brokers <= min(4, args.partitions) and 1 <= args.fleets <= min(4, args.partitions) and
            1 <= args.publish_window <= 128 and 1 <= args.registration_batch <= 128 and
            1 <= args.max_uncommitted <= 4096):
        parser.error("invalid partition, rate, duration or batch size")
    if args.compare_broker_only and (args.seconds > 60 or args.rate * args.seconds > 150_000 or
                                    ((args.rate * args.seconds // 3 + args.partitions - 1) // args.partitions) * 3 > 15_000):
        parser.error("broker-only comparison needs at most 60 seconds, 150,000 events, and 15,000 events per partition")
    if args.broker_only_first and not args.compare_broker_only:
        parser.error("--broker-only-first requires --compare-broker-only")
    if args.mixed_rules and (args.rate * args.seconds > 150_000 or args.rate * args.seconds < args.partitions * 18):
        parser.error("--mixed-rules needs at least one six-process group per partition and at most 150,000 events")
    if args.disk_samples and os.name != "nt":
        parser.error("physical disk sampling needs Windows counters")
    if args.timeline and args.rate * args.seconds > 150_000:
        parser.error("--timeline supports up to 150,000 events")
    for name in ("dotnet", "receiver", "nats", "postgres_bin"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    outputs = [path.resolve() for path in (args.report, args.timeline) if path]
    if len(set(outputs)) != len(outputs) or any(path.exists() for path in outputs):
        parser.error("--report and --timeline must name distinct new files")
    with ExitStack() as resources:
        directory = resources.enter_context(TemporaryDirectory(prefix="sx-load-fleet-"))
        if shutil.disk_usage(directory).free < max(2 * 1024**3, args.rate * args.seconds * 5000):
            parser.error("insufficient temporary disk space for this profile")
        root = Path(directory)
        groups, remaining = divmod(args.rate * args.seconds // 3, args.partitions)
        sizes = [3 * (groups + int(index < remaining)) for index in range(args.partitions)]
        generation_start = time.perf_counter()
        prepared = [prepare(root, index, size, args) for index, size in enumerate(sizes)]
        generation_seconds = time.perf_counter() - generation_start
        corpus = sha256()
        for _, settings, *_ in prepared:
            with settings.with_name("payload.jsonl").open("rb") as source:
                corpus.update(file_digest(source, "sha256").digest())
        if args.disk_samples:
            disk_log = root / "disk.jsonl"
            resources.enter_context(process(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                                             Path(__file__).with_name("benchmark_disk_windows.ps1"), root.drive],
                                            disk_log, "disk-ready"))
        direct = compare_broker_publication(args, root) if args.broker_only_first else None
        result = scenario(args, root, sizes, prepared)
        if args.compare_broker_only:
            if direct is None:
                direct = compare_broker_publication(args, root)
            assert direct["stored"] == result["registered"]
            assert direct["target_eps"] == result["target_eps"] and direct["partitions"] == result["partitions"]
            result["broker_only"] = direct
            result["comparison_order"] = ["broker_only", "pipeline"] if args.broker_only_first else ["pipeline", "broker_only"]
        if args.disk_samples:
            result["disk_io"] = disk_samples(disk_log, result, result["final_analysis_ms"], root.drive)
            if direct is not None:
                direct["disk_io"] = disk_samples(disk_log, direct, direct["final_publish_ms"], root.drive)
        result["fixture_generation_seconds"] = round(generation_seconds, 3)
        result["corpus_sha256"] = corpus.hexdigest()
        result["measurements"] = dict(disk_samples=args.disk_samples, wal_io=args.wal_io)
    print(json.dumps(result, indent=2))
    if args.report:
        with args.report.open("x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
    return 2 if args.require_pass and not result["rate_and_latency_pass"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
