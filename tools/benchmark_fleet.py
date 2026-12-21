"""Measure paced synthetic Sysmon traffic through isolated lab enrollments."""
import argparse
import asyncio
from array import array
from bisect import bisect_left
from collections import Counter, deque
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
    options = {
        "database": None, "rootCertificate": ca, "serverCertificate": cert[0], "serverKey": cert[1],
        "clientFingerprint": client[2], "workspaceId": ids["workspace_id"], "agentId": ids["agent_id"],
        "streamId": ids["stream_id"], "genesisHead": ids["genesis_head"], "captureMode": "sysmon-xml-fixture",
        "jetStreamRetainUntilTrim": True, "jetStreamEpoch": uuid4().hex, "jetStreamPublishWindow": config.publish_window,
        "postgresRegistrationBatch": config.registration_batch,
        "postgresInsertRows": config.postgres_insert_rows,
        "jetStreamMaxUncommitted": config.max_uncommitted,
        "jetStreamPrefetch": config.consumer_prefetch,
    }
    if config.consumer_max_ack_pending is not None:
        options["jetStreamMaxAckPending"] = config.consumer_max_ack_pending
    settings.write_text(json.dumps(options), encoding="utf-8")
    with (folder / "payload.jsonl").open("wb") as corpus:
        base = None if reproduction is None else datetime(2026, 1, 1, tzinfo=timezone.utc)
        source = mixed_profile.records if config.window_profile else synthetic_records
        corpus.writelines(item + b"\n" for item in source(ids, size, base))
    return ids, settings, ca, client


def enroll(index, broker_port, bootstrap_dsn, sql, prepared, live_rule, window_engine, sender_inflight):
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
    connection = ReusedConnections(f"https://127.0.0.1:{port}/", ca, client, sender_inflight)
    entry = dict(settings=str(settings), workerDsn=str(dsn),
                 liveRule=str(live_rule) if live_rule is not None else None, windowEngine=window_engine)
    return ids, db_name, entry, connection


@dataclass(frozen=True, slots=True)
class RequestSchedule:
    boundaries: array
    rate: float
    start_offset_us: int = 0

    @property
    def count(self):
        return len(self.boundaries) - 1

    def index_for(self, sequence):
        return bisect_left(self.boundaries, sequence, lo=1) - 1

    def event_due_us(self, sequence):
        return self.start_offset_us + round((sequence - 1) * 1_000_000 / self.rate)

    def due_us(self, index):
        return self.event_due_us(self.boundaries[index] + 1)


def request_schedule(size, batch, rate, start_offset_us=0, *, balance_tail=False, split_start=False):
    boundaries = array("I", range(0, size, batch))
    boundaries.append(size)
    if balance_tail and len(boundaries) > 2:
        boundaries[-2] = (boundaries[-3] + size + 1) // 2
    if split_start and len(boundaries) > 2:
        width, remainder = divmod(boundaries[2], 3)
        boundaries[1:2] = array("I", (width + min(1, remainder), 2 * width + min(2, remainder)))
    return RequestSchedule(boundaries, rate, start_offset_us)


@dataclass
class Submission:
    schedule: RequestSchedule
    accepted: int = 0
    started: int = 0
    retries: int = 0
    backpressure: int = 0
    head: str = ""
    http_stages: dict = field(default_factory=dict)
    retry_statuses: Counter = field(default_factory=Counter)
    unavailable_by_reason: Counter = field(default_factory=Counter)
    schedule_delay: Counter = field(default_factory=Counter)
    send_to_accept: Counter = field(default_factory=Counter)
    attempt_latency: dict = field(default_factory=dict)
    attempt_timeline: list = field(default_factory=list)
    omitted_attempts: int = 0
    timeline: list = field(default_factory=list)
    deadline_states: bytearray = field(default_factory=bytearray)
    request_started_us: list = field(default_factory=list)
    request_accepted_us: list = field(default_factory=list)


def sender_offsets_us(partitions, stagger_ms):
    return [stagger_ms * 1000 * index // max(1, partitions - 1) for index in range(partitions)]


def submit(worker, schedule, began, args, source, senders=None):
    ids, _, entry, connection = worker
    corpus = (line.removesuffix(b"\n") for line in source)
    outcome = Submission(schedule)
    boundaries = schedule.boundaries
    size = boundaries[-1]

    def send(offset, batch, due_us, outcome):
        due = began + due_us / 1_000_000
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
            reason = None
            if status == 503:
                reason = retry_headers.get("lab_failure")
                if reason not in {"restore-read-only", "restore-approval-changed", "commit-store-unconfigured", "sequence-wait", "local-store",
                                  "database", "broker-generation", "receiver-state", "broker-puback-unconfirmed",
                                  "broker-timeout", "broker"}:
                    reason = "unclassified"
                outcome.unavailable_by_reason[reason] += 1
            attempt = None
            if args.timeline:
                if len(outcome.attempt_timeline) < 10_000:
                    attempt = dict(phase="attempt", stream=ids["stream_id"], first=offset + 1,
                                   last=offset + len(batch), attempt=attempts, status=status,
                                   started_ms=round((attempt_start - began) * 1000, 3),
                                   finished_ms=round((attempt_end - began) * 1000, 3))
                    outcome.attempt_timeline.append(attempt)
                    if reason is not None:
                        attempt["failure_reason"] = reason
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
                raise RuntimeError(f"registration {ids['stream_id']} could not submit sequence {offset + 1}: "
                                   f"HTTP {status}, 503 reasons: {dict(outcome.unavailable_by_reason)}")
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
        outcome.deadline_states.append(2 if accepted <= began + args.seconds else int(started <= began + args.seconds))
        outcome.send_to_accept[round((accepted - started) * 1000)] += 1
        end = offset + len(batch)
        if args.window_profile and not args.registration_only:
            outcome.request_started_us.append(round((started - began) * 1_000_000))
            outcome.request_accepted_us.append(round((accepted - began) * 1_000_000))
        if args.timeline:
            outcome.timeline.append(dict(phase="request", stream=ids["stream_id"], first=offset + 1, last=end,
                                         scheduled_ms=due_us / 1000,
                                         started_ms=round((started - began) * 1000, 3),
                                         accepted_ms=round((accepted - began) * 1000, 3), attempts=attempts))
        return outcome

    pending = deque()

    def collect():
        sent = pending.popleft().result()
        outcome.started += sent.started
        outcome.accepted += sent.accepted
        outcome.retries += sent.retries
        outcome.backpressure += sent.backpressure
        outcome.retry_statuses.update(sent.retry_statuses)
        outcome.unavailable_by_reason.update(sent.unavailable_by_reason)
        outcome.schedule_delay.update(sent.schedule_delay)
        outcome.send_to_accept.update(sent.send_to_accept)
        for name, values in sent.http_stages.items():
            outcome.http_stages.setdefault(name, []).extend(values)
        for status, histogram in sent.attempt_latency.items():
            outcome.attempt_latency.setdefault(status, Counter()).update(histogram)
        outcome.deadline_states.extend(sent.deadline_states)
        outcome.request_started_us.extend(sent.request_started_us)
        outcome.request_accepted_us.extend(sent.request_accepted_us)
        outcome.timeline.extend(sent.timeline)
        remaining = 10_000 - len(outcome.attempt_timeline)
        outcome.attempt_timeline.extend(sent.attempt_timeline[:remaining])
        outcome.omitted_attempts += sent.omitted_attempts + max(0, len(sent.attempt_timeline) - remaining)

    next_trim = 9000
    for index in range(schedule.count):
        if len(pending) == args.sender_inflight:
            collect()
        offset, end = boundaries[index], boundaries[index + 1]
        batch = list(islice(corpus, end - offset))
        assert len(batch) == end - offset
        due_us = schedule.due_us(index)
        if (pause := began + due_us / 1_000_000 - time.perf_counter()) > 0:
            time.sleep(pause)
        if senders is None:
            send(offset, batch, due_us, outcome)
        else:
            pending.append(senders.submit(send, offset, batch, due_us, Submission(schedule)))
        # A Sysmon fixture partition below the configured message limit fits the
        # broker byte quota. Keep maintenance out of those measurement windows.
        if size > 15_000 and end >= next_trim and end < size:
            while pending:
                collect()
            result = run([args.dotnet, args.receiver, "broker-trim", entry["settings"], entry["workerDsn"], "--apply"])
            next_trim += max(250, json.loads(result.stdout)["purged"])
    while pending:
        collect()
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


def request_schedule_intervals(submissions, duration_us):
    intervals = {}
    for submission in submissions.values():
        schedule = submission.schedule
        starts = submission.request_started_us
        accepts = submission.request_accepted_us
        assert len(starts) == len(accepts) == schedule.count
        for index, (start_us, accepted_us) in enumerate(zip(starts, accepts, strict=True)):
            due_us = schedule.due_us(index)
            interval = due_us // 10_000_000
            starts_ms, responses_ms = intervals.setdefault(interval, ([], []))
            starts_ms.append((start_us - due_us) / 1000)
            responses_ms.append((accepted_us - start_us) / 1000)
    return [dict(scheduled_from_ms=interval * 10_000,
                 scheduled_until_ms=min((interval + 1) * 10_000, duration_us / 1000),
                 scheduled_to_request_start=percentiles(starts),
                 request_start_to_http_200=percentiles(responses),
                 requests_started_over_one_second_late=sum(delay > 1000 for delay in starts))
            for interval, (starts, responses) in sorted(intervals.items())]


def finding_latency_breakdown(anchors, registration_returns, submissions, began_us):
    rows = []
    nominal_latencies = []
    for stream, sequence, detected_us in anchors:
        submission = submissions[stream]
        schedule = submission.schedule
        index = schedule.index_for(sequence)
        request_start_us = submission.request_started_us[index]
        registered_us = registration_returns[stream][sequence]
        assert registered_us, (stream, sequence)
        batch_due_us = schedule.due_us(index)
        nominal_due_us = schedule.event_due_us(sequence)
        registered_us -= began_us
        detected_us -= began_us
        rows.append((detected_us - batch_due_us, request_start_us - batch_due_us,
                     registered_us - request_start_us, detected_us - registered_us))
        nominal_latencies.append((detected_us - nominal_due_us) / 1000)

    tail = sorted(rows, reverse=True)[:math.ceil(len(rows) * .05)]
    stages = ("scheduled_batch_to_request_start", "request_start_to_registration_commit_return",
              "registration_commit_return_to_finding_commit_return")
    durations = [list(value / 1000 for value in column) for column in zip(*rows)]
    tail_medians = [sorted(column)[(len(tail) - 1) // 2] / 1000 for column in zip(*tail)]
    return dict(
        scheduled_event_to_finding_commit=dict(percentiles(nominal_latencies), min_ms=min(nominal_latencies),
                                                before_nominal_due=sum(value < 0 for value in nominal_latencies)),
        finding_latency_breakdown=dict(
            stages={name: percentiles(values) for name, values in zip(stages, durations[1:], strict=True)},
            slowest_five_percent=dict(samples=len(tail), scheduled_batch_to_finding_commit_p50_ms=tail_medians[0],
                                      stage_p50_ms=dict(zip(stages, tail_medians[1:], strict=True))),
            registration_response_observed_after_finding=sum(row[3] < 0 for row in rows),
            min_registration_return_to_finding_return_ms=min(durations[3])))


def measure(logs, sizes, submissions, began_us, limit_us, timeline, windows, findings):
    streams = list(submissions)
    registered = dict.fromkeys(streams, 0)
    analyzed = dict.fromkeys(streams, 0)
    committed_in_window = 0
    pending = {stream: Counter(not_started=0, waiting_for_http_200=0, http_200_waiting_for_db=0)
               for stream in streams}
    last_commit = last_analysis = began_us
    final_batch = None
    late_batches = []
    late_registration_traces = {}
    histogram = Counter()
    registration_log_delay = Counter()
    analysis_log_delay = Counter()
    window_log_delay = Counter()
    worker_stages = {}
    worker_events = Counter()
    ack_samples = []
    ack_sample_batches = 0
    puback_samples = []
    puback_groups = []
    previous_ack_us = {}
    maximum_window = 0
    registration_returns = {stream: [0] * (size + 1) for stream, size in zip(streams, sizes, strict=True)} if windows else {}
    finding_anchors = []

    def record_latency(stream, sequence, completed):
        schedule = submissions[stream].schedule
        due_us = began_us + schedule.due_us(schedule.index_for(sequence))
        histogram[(completed - due_us) / 1000] += 1

    with ExitStack() as scope:
        logs = [scope.enter_context(path.open(encoding="utf-8", errors="replace")) for path in logs]
        lines = (line for log in logs for line in log)
        for line in lines:
            if line.startswith("SX_FLEET_PUBACK_SAMPLE "):
                _, stream, sample_began, values = line.split()
                observations = []
                for value in values.split(","):
                    sequence, enqueue, observed = value.split(":")
                    sequence, enqueue, observed = int(sequence), float(enqueue), float(observed)
                    assert sequence > 0 and 0 <= enqueue <= observed
                    observations.append(dict(sequence=sequence, enqueue_ms=enqueue, observed_ms=observed))
                assert stream in registered
                samples = [round(item["observed_ms"] - item["enqueue_ms"], 3) for item in observations]
                summary = percentiles(samples)
                observed_times = [item["observed_ms"] for item in observations]
                span = round(max(observed_times) - min(observed_times), 3)
                puback_samples.extend(samples)
                puback_groups.append((summary["p50_ms"], summary["p95_ms"], span))
                if timeline is not None:
                    timeline.write(json.dumps(dict(phase="puback_sample", stream=stream,
                                                   group_started_ms=(int(sample_began) - began_us) / 1000,
                                                   message_latency=summary, response_observation_span_ms=span,
                                                   observations=observations)) + "\n")
                continue
            if line.startswith("SX_FLEET_ACK_SAMPLE "):
                _, stream, first, last, values = line.split()
                first, last = int(first), int(last)
                samples = list(map(float, values.split(",")))
                assert stream in registered and first > 0 and last > 0 and min(samples) >= 0
                ack_samples.extend(samples)
                ack_sample_batches += 1
                if timeline is not None:
                    timeline.write(json.dumps(dict(phase="ack_message_sample", stream=stream, first_broker_sequence=first,
                                                   last_broker_sequence=last, **percentiles(samples))) + "\n")
                continue
            if line.startswith("SX_FLEET_STAGE "):
                _, stream, worker, events, *fields = line.split()
                values = dict(field.split("=", 1) for field in fields)
                batch_trace = values.pop("batch", None)
                timings = {key: float(value) for key, value in values.items()}
                trace = {}
                if batch_trace is not None:
                    first, last, pull, fetched, committed, acked = map(int, batch_trace.split(","))
                    assert worker == "registration" and first > 0 and last > 0 and committed > 0
                    trace = dict(first_broker_sequence=first, last_broker_sequence=last,
                                 pull_started_ms=(pull - began_us) / 1000, fetch_return_ms=(fetched - began_us) / 1000,
                                 commit_return_ms=(committed - began_us) / 1000, ack_completed_ms=(acked - began_us) / 1000)
                    if stream in previous_ack_us:
                        trace["previous_ack_to_pull_ms"] = (pull - previous_ack_us[stream]) / 1000
                    previous_ack_us[stream] = acked
                    if committed > limit_us:
                        late_registration_traces[stream, committed] = (first, last, fetched, timings)
                assert stream in registered and all(delay >= 0 for delay in timings.values())
                stages = worker_stages.setdefault(worker, {})
                worker_events[worker] += int(events)
                for phase, delay in timings.items():
                    stages.setdefault(phase, []).append(delay)
                if timeline is not None:
                    timeline.write(json.dumps(dict(phase="worker_stages", stream=stream, worker=worker,
                                                   events=int(events), durations_ms=timings, **trace)) + "\n")
                continue
            if windows and line.startswith("SX_FLEET_WINDOW "):
                _, stream, completed, logged, rows, anchors = line.rstrip("\r\n").split(" ", 5)
                completed, logged = int(completed), int(logged)
                maximum_window = max(maximum_window, int(rows))
                last_analysis = max(last_analysis, completed)
                window_log_delay[(logged - completed) / 1000] += 1
                finding_sequences = list(map(int, anchors.split(","))) if anchors else []
                for sequence in finding_sequences:
                    record_latency(stream, sequence, completed)
                    finding_anchors.append((stream, sequence, completed))
                if timeline is not None:
                    timeline.write(json.dumps(dict(phase="window_commit", stream=stream,
                                                   finding_sequences=finding_sequences,
                                                   commit_return_ms=(completed - began_us) / 1000,
                                                   observed_ms=(logged - began_us) / 1000)) + "\n")
                continue
            if not line.startswith(("SX_FLEET_COMMITTED ", "SX_FLEET_ANALYZED ")):
                continue
            label, stream, start, end, completed, logged = line.split()
            first, last, completed, logged = map(int, (start, end, completed, logged))
            delay = (logged - completed) / 1000
            if timeline is not None:
                phase = "db_commit" if label == "SX_FLEET_COMMITTED" else "analysis_commit"
                timeline.write(json.dumps(dict(phase=phase, stream=stream, first=first, last=last,
                                               commit_return_ms=(completed - began_us) / 1000,
                                               observed_ms=(logged - began_us) / 1000,
                                               log_delay_ms=delay)) + "\n")
            if label == "SX_FLEET_COMMITTED":
                assert first == registered[stream] + 1
                registered[stream] = last
                if windows:
                    registration_returns[stream][first:last + 1] = [completed] * (last - first + 1)
                registration_log_delay[delay] += 1
                if final_batch is None or completed > last_commit:
                    last_commit = completed
                    final_batch = dict(stream=stream, first=first, last=last, events=last - first + 1,
                                       commit_return_ms=(completed - began_us) / 1000,
                                       log_delay_ms=delay, over_deadline_ms=max(0, completed - limit_us) / 1000)
                if completed <= limit_us:
                    committed_in_window += last - first + 1
                else:
                    late_batches.append((stream, first, last, completed))
                    submission = submissions[stream]
                    schedule = submission.schedule
                    boundaries = schedule.boundaries
                    stages = ("not_started", "waiting_for_http_200", "http_200_waiting_for_db")
                    for request in range(schedule.index_for(first), schedule.index_for(last) + 1):
                        overlap = min(last, boundaries[request + 1]) - max(first - 1, boundaries[request])
                        pending[stream][stages[submission.deadline_states[request]]] += overlap
            else:
                assert first == analyzed[stream] + 1
                analyzed[stream] = last
                analysis_log_delay[delay] += 1
                last_analysis = max(last_analysis, completed)
                if not windows:
                    for seq in range(first + (-first % 3), last + 1, 3):
                        record_latency(stream, seq, completed)
    assert list(registered.values()) == sizes
    assert list(analyzed.values()) == (sizes if findings else [0] * len(sizes))
    assert sum(histogram.values()) == findings and min(histogram, default=0) >= 0
    pending_totals = Counter()
    for counts in pending.values():
        pending_totals.update(counts)
    assert pending_totals.total() == sum(sizes) - committed_in_window
    stream_deadlines = []
    for stream in sorted(streams, key=lambda stream: (-pending[stream].total(), stream)):
        submitted = submissions[stream]
        schedule = submitted.schedule
        boundaries = schedule.boundaries
        late = pending[stream].total()
        stream_deadlines.append(dict(stream=stream, scheduled=registered[stream],
                                     sender_offset_ms=schedule.start_offset_us / 1000,
                                     requests_scheduled=schedule.count,
                                     first_request_sizes=[boundaries[i + 1] - boundaries[i] for i in range(min(3, schedule.count))],
                                     last_request_sizes=[boundaries[i + 1] - boundaries[i] for i in range(max(0, schedule.count - 2), schedule.count)],
                                     last_scheduled_ms=schedule.due_us(schedule.count - 1) / 1000,
                                     started_in_target=submitted.started, accepted_in_target=submitted.accepted,
                                     committed_in_target=registered[stream] - late, committed_after_target=late,
                                     pending_at_deadline=dict(pending[stream]),
                                     retry_statuses=dict(sorted(submitted.retry_statuses.items())),
                                     http_503_by_reason=dict(sorted(submitted.unavailable_by_reason.items()))))
    report = dict(committed_in_target=committed_in_window, committed_after_target=sum(sizes) - committed_in_window,
                  registration_batches_after_target=len(late_batches), final_registration_batch=final_batch,
                  final_registration_ms=(last_commit - began_us) / 1000,
                  final_analysis_ms=(last_analysis - began_us) / 1000 if findings else None,
                  commit_time_basis="client-commit-return-utc-us",
                  db_commit_log_delay=quantiles(registration_log_delay),
                  pending_at_deadline=dict(pending_totals), stream_deadlines=stream_deadlines)
    if "registration" in worker_stages:
        late_details = []
        for stream, first, last, completed in late_batches:
            detail = dict(stream=stream, first=first, last=last, events=last - first + 1,
                          commit_return_ms=(completed - began_us) / 1000,
                          over_deadline_ms=(completed - limit_us) / 1000, db_durations_ms=None)
            registration_trace = late_registration_traces.get((stream, completed))
            if registration_trace is not None:
                trace_first, trace_last, fetched, timings = registration_trace
                if trace_first <= first and last <= trace_last:
                    detail.update(fetch_return_ms=(fetched - began_us) / 1000,
                                  deadline_margin_after_fetch_ms=(limit_us - fetched) / 1000,
                                  fetch_to_commit_return_ms=(completed - fetched) / 1000,
                                  db_durations_ms={name: elapsed for name, elapsed in timings.items() if name.startswith("db_")})
            late_details.append(detail)
        report["late_registration_batches"] = late_details
    if worker_stages:
        report["worker_stages"] = {worker: dict(
            events_profiled=worker_events[worker],
            stages={stage: dict(percentiles(samples), total_ms=round(sum(samples), 3))
                    for stage, samples in stages.items()})
            for worker, stages in worker_stages.items()}
    if ack_samples:
        report["ack_message_samples"] = dict(sampled_batches=ack_sample_batches, **percentiles(ack_samples))
    if puback_samples:
        group_p50, group_p95, spans = zip(*puback_groups, strict=True)
        report["puback_message_samples"] = dict(sampled_groups=len(puback_groups),
                                                message_latency=percentiles(puback_samples),
                                                group_p50=percentiles(group_p50),
                                                group_p95=percentiles(group_p95),
                                                response_observation_span=percentiles(spans))
    if findings:
        report["analysis_commit_log_delay"] = quantiles(analysis_log_delay)
    if windows:
        assert 0 < maximum_window <= 8192
        report.update(scheduled_batch_to_finding_commit=quantiles(histogram), max_window_rows_per_stream=maximum_window,
                      window_commit_log_delay=quantiles(window_log_delay))
        report.update(finding_latency_breakdown(finding_anchors, registration_returns, submissions, began_us))
        report["request_schedule_intervals"] = request_schedule_intervals(submissions, limit_us - began_us)
    elif findings:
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


def scenario(args, root, sizes, schedules, prepared):
    ack_pending = args.consumer_max_ack_pending or max(32, args.registration_batch)
    with ExitStack() as resources:
        rule_path = ROOT / "contracts/rules/sysmon-lab-sequence.v1.json"
        rule_hash = None
        analysis_enabled = not args.registration_only
        windows = analysis_enabled and args.window_profile is not None
        extended = args.window_profile == "mixed"
        if not analysis_enabled:
            rule_path = None
        elif windows:
            rule_path = root / "window-rules"
            rule_hash = mixed_profile.rules(rule_path, extended=extended)
        bootstrap_dsn, sql = resources.enter_context(postgres(args.postgres_bin, root,
                                                                max_connections=12 * args.partitions,
                                                                track_wal_io=args.wal_io))
        broker_ports = [start_broker(resources, args.nats, root, index) for index in range(args.brokers)]
        workers = []
        for index, item in enumerate(prepared):
            worker = enroll(index, broker_ports[index % args.brokers], bootstrap_dsn, sql, item, rule_path, windows,
                            args.sender_inflight)
            resources.callback(worker[3].close)
            workers.append(worker)
        inputs = [resources.enter_context(item[1].with_name("payload.jsonl").open("rb")) for item in prepared]
        environment = dict(os.environ, SENTINELX_LAB_RANGE_TIMINGS="1")
        environment.pop("SENTINELX_LAB_TIMINGS", None)
        environment["SENTINELX_LAB_HTTP_TIMINGS"] = "1" if args.stage_timings else "0"
        environment["SENTINELX_LAB_WORKER_TIMINGS"] = "1" if args.worker_timings else "0"
        environment["SENTINELX_LAB_ACK_SAMPLE_EVERY"] = str(args.ack_sample_every)
        environment["SENTINELX_LAB_PUBACK_SAMPLE_EVERY"] = str(args.puback_sample_every)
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
                if text.count("worker-ready") < members or text.count("https://127.0.0.1:") < members:
                    return False
                if analysis_enabled and text.count("live-ready") < members:
                    return False
            return True

        wait_until(ready, "all enrollment pipelines", timeout=60)
        wal_before = wal_snapshot(sql) if args.wal_io else None
        perf_before = time.perf_counter_ns()
        began_us = time.time_ns() // 1000 + 1_000_000
        perf_after = time.perf_counter_ns()
        base = (perf_before + perf_after) / 2_000_000_000 + 1
        with ExitStack() as scheduler:
            senders = (scheduler.enter_context(ThreadPoolExecutor(max_workers=2 * args.partitions))
                       if args.sender_inflight == 2 else None)
            pool = scheduler.enter_context(ThreadPoolExecutor(max_workers=args.partitions))
            preconnected = 0
            preconnect_ms = None
            preconnect_margin_ms = None
            if args.preconnect:
                connect_start = time.perf_counter()
                connections = (worker[3] for worker in workers)
                preconnected = sum(pool.map(ReusedConnections.preconnect, connections))
                connected = time.perf_counter()
                preconnect_ms = round((connected - connect_start) * 1000, 3)
                preconnect_margin_ms = round((base - connected) * 1000, 3)
            jobs = [pool.submit(submit, worker, schedule, base, args, source, senders)
                    for worker, schedule, source in zip(workers, schedules, inputs, strict=True)]
            try:
                outcomes = [job.result() for job in jobs]
            except RuntimeError:
                progress = {}
                reasons = Counter()
                for _, log, _ in fleet_logs:
                    with log.open(encoding="utf-8", errors="replace") as lines:
                        for line in lines:
                            if line.startswith("SX_FLEET_COMMITTED ") and line.endswith("\n"):
                                _, stream, _, through, _, _ = line.split()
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
            if windows:
                wait_until(lambda: sql("SELECT checkpoint FROM sentinelx_lab.window_state WHERE high_tick=sealed_tick;",
                                       db_name) == str(size), f"all {size} events finalized at {db_name}", timeout=90)
            elif analysis_enabled:
                wait_until(lambda: sql("SELECT checkpoint FROM sentinelx_lab.live_state;", db_name) == str(size),
                           f"all {size} events at {db_name}", timeout=90)
            wait_until(lambda: asyncio.run(inspect_jetstream(port, stream, consumer=True,
                                                            expected_max_ack_pending=ack_pending)) == size,
                       f"confirmed broker prefix at {db_name}", timeout=30)
            assert sql("SELECT last_sequence,head FROM sentinelx_lab.stream_state;", db_name) == f"{size}|{outcome.head}"
            assert sql("SELECT count(*),count(DISTINCT event_id),count(*) FILTER (WHERE seq<>broker_seq)"
                       " FROM sentinelx_lab.events;", db_name) == f"{size}|{size}|0"
            assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;", db_name) == "0"
            matched = Counter()
            if windows:
                matched = mixed_profile.verify(sql, db_name, size, extended=extended)
            elif analysis_enabled:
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
        submissions = {worker[0]["stream_id"]: outcome for worker, outcome in zip(workers, outcomes, strict=True)}
        report = measure([log for _, log, _ in fleet_logs], sizes, submissions, began_us,
                         began_us + args.seconds * 1_000_000, timeline, windows, findings)
        # Allocation cycles through the partitions. A rate which is not divisible by three
        # is short by up to two events because each R09 fixture has three records.
        started = sum(item.started for item in outcomes)
        profiles = {None: "isolated-loopback-r09", "r09": "isolated-loopback-window-r09", "mixed": "isolated-loopback-mixed"}
        engine = "window" if windows else "dedicated-r09"
        if not analysis_enabled:
            engine = "disabled"
        report.update(profile=profiles[args.window_profile], analysis_engine=engine,
                       os=platform.platform(), started_unix_ms=began_us // 1000, started_unix_us=began_us,
                       clock_sample_span_us=(perf_after - perf_before) / 1000,
                       target_eps=args.rate, seconds=args.seconds,
                       sender_stagger_ms=max(schedule.start_offset_us for schedule in schedules) / 1000,
                       sender_inflight=args.sender_inflight, consumer_prefetch=args.consumer_prefetch,
                       request_schedule=dict(balance_tail=args.balance_tail, split_start=args.split_start),
                       last_scheduled_ms=max(row["last_scheduled_ms"] for row in report["stream_deadlines"]),
                      partitions=args.partitions, request_batch=args.request_batch, publish_window=args.publish_window,
                      registration_batch=args.registration_batch, postgres_insert_rows=args.postgres_insert_rows,
                      consumer_max_ack_pending=ack_pending, scheduled=sum(sizes), registered=sum(sizes),
                       findings=findings, quarantine=0, duplicate_ids=0, sequence_mismatches=0,
                       started_in_target=started, unsent_in_target=sum(sizes) - started,
                       accepted_in_target=sum(item.accepted for item in outcomes), retries=sum(item.retries for item in outcomes),
                       database_bytes=pg_bytes,
                       processed_eps=round(sum(sizes) * 1000 / (report["final_analysis_ms"] or report["final_registration_ms"]), 1),
                       brokers=args.brokers, fleets=args.fleets,
                      max_uncommitted_per_stream=args.max_uncommitted)
        retries_by_status = Counter()
        scheduled_to_send = Counter()
        send_to_accept = Counter()
        attempt_latency = {}
        unavailable_by_reason = Counter()
        for outcome in outcomes:
            retries_by_status.update(outcome.retry_statuses)
            scheduled_to_send.update(outcome.schedule_delay)
            send_to_accept.update(outcome.send_to_accept)
            unavailable_by_reason.update(outcome.unavailable_by_reason)
            for status, histogram in outcome.attempt_latency.items():
                attempt_latency.setdefault(status, Counter()).update(histogram)
        report["http_attempt_latency_by_status"] = {status: quantiles(histogram)
                                                    for status, histogram in sorted(attempt_latency.items())}
        if args.timeline:
            report["attempt_timeline_omitted"] = sum(outcome.omitted_attempts for outcome in outcomes)
        report["scheduled_to_request_start"] = quantiles(scheduled_to_send)
        report["request_start_to_response"] = quantiles(send_to_accept)
        report["http_connections"] = dict(preconnected=preconnected, preconnect_ms=preconnect_ms,
                                          preconnect_margin_ms=preconnect_margin_ms,
                                          attempts=sum(worker[3].requests for worker in workers),
                                          attempts_on_open_socket=sum(worker[3].reused for worker in workers))
        report["retry_statuses"] = dict(sorted(retries_by_status.items()))
        assert sum(unavailable_by_reason.values()) == sum(attempt_latency.get("503", {}).values())
        report["http_503_by_reason"] = dict(sorted(unavailable_by_reason.items()))
        report["backpressure_responses"] = sum(outcome.backpressure for outcome in outcomes)
        report["registration_deadline_pass"] = report["committed_in_target"] == sum(sizes)
        report["rate_and_latency_pass"] = None
        if analysis_enabled:
            latency = report["scheduled_batch_to_finding_commit" if windows else "scheduled_batch_to_r09_commit"]
            report["rate_and_latency_pass"] = (report["registration_deadline_pass"] and
                                               latency["p95_ms"] <= 2000 and latency["p99_ms"] <= 5000)
        if args.worker_timings:
            assert set(report["worker_stages"]) == ({"registration", "window"} if windows else {"registration"})
        if windows:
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
    parser.add_argument("--balance-tail", action="store_true", help="Evenly divide the final two requests per stream")
    parser.add_argument("--split-start", action="store_true", help="Divide the first two requests per stream into three")
    parser.add_argument("--sender-stagger-ms", type=int, default=0,
                        help="Evenly spread sender start offsets from zero through this many milliseconds")
    parser.add_argument("--sender-inflight", type=int, choices=(1, 2), default=1,
                        help="Maximum concurrent HTTP requests per stream")
    parser.add_argument("--preconnect", action="store_true", help="Open mTLS sender connections before the first request")
    parser.add_argument("--publish-window", type=int, default=32)
    parser.add_argument("--registration-batch", type=int, default=32)
    parser.add_argument("--postgres-insert-rows", type=int, help="SQL insert chunk size, defaulting to --registration-batch")
    parser.add_argument("--consumer-max-ack-pending", type=int,
                        help="JetStream consumer ACK limit, defaulting to max(32, registration batch size)")
    parser.add_argument("--consumer-prefetch", action="store_true",
                        help="Allow one lookahead pull per synthetic consumer while confirming the committed batch")
    parser.add_argument("--max-uncommitted", type=int, default=1024)
    parser.add_argument("--stage-timings", action="store_true")
    parser.add_argument("--worker-timings", action="store_true", help="Profile registration and window stages per worker batch")
    parser.add_argument("--ack-sample-every", type=int, default=0,
                        help="With worker timings, sample each confirmed DoubleAck in every Nth registration batch")
    parser.add_argument("--puback-sample-every", type=int, default=0,
                        help="With stage timings, sample every Nth publication group and report confirmed replies")
    parser.add_argument("--registration-only", action="store_true", help="Use the selected corpus without starting analysis workers")
    parser.add_argument("--compare-broker-only", action="store_true")
    parser.add_argument("--broker-only-first", action="store_true", help="Reverse the paired comparison order")
    parser.add_argument("--disk-io", action="store_true", help="Collect Windows physical disk and PostgreSQL WAL timing")
    parser.add_argument("--disk-samples", action="store_true", help="Enable only the Windows physical disk sampler")
    parser.add_argument("--wal-io", action="store_true", help="Enable only PostgreSQL WAL I/O timing")
    parser.add_argument("--fixture-seed", type=int, help="Reproduce the synthetic event bytes across runs")
    window = parser.add_mutually_exclusive_group()
    window.add_argument("--mixed-rules", dest="window_profile", action="store_const", const="mixed",
                        help="Evaluate four rules against a mixed synthetic Sysmon corpus")
    window.add_argument("--window-r09", dest="window_profile", action="store_const", const="r09",
                        help="Evaluate only R09 with the window engine and mixed Sysmon workload")
    parser.add_argument("--timeline", type=Path, help="Write synthetic per-request and commit range timings as JSONL")
    parser.add_argument("--require-pass", action="store_true", help="Exit 2 if the selected processing path missed its criteria")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if not 0 <= args.ack_sample_every <= 1024 or (args.ack_sample_every and not args.worker_timings):
        parser.error("ACK sampling must be zero or 1..1024 with --worker-timings")
    if not 0 <= args.puback_sample_every <= 1024 or (args.puback_sample_every and not args.stage_timings):
        parser.error("PubAck sampling must be zero or 1..1024 with --stage-timings")
    args.disk_samples |= args.disk_io
    args.wal_io |= args.disk_io
    if args.postgres_insert_rows is None:
        args.postgres_insert_rows = args.registration_batch
    if not (1 <= args.partitions <= 16 and 1 <= args.seconds <= 1800 and 1 <= args.rate <= 5000 and
            args.rate * args.seconds >= args.partitions * 3 and 3 <= args.request_batch <= 240 and
            1 <= args.brokers <= min(4, args.partitions) and 1 <= args.fleets <= min(4, args.partitions) and
            1 <= args.publish_window <= 128 and 1 <= args.registration_batch <= 128 and
            1 <= args.postgres_insert_rows <= 128 and
            (args.consumer_max_ack_pending is None or 32 <= args.consumer_max_ack_pending <= 128) and
            1 <= args.max_uncommitted <= 4096):
        parser.error("invalid partition, rate, duration or batch size")
    if args.sender_stagger_ms < 0:
        parser.error("sender stagger must be nonnegative")
    if (args.sender_stagger_ms or args.sender_inflight != 1) and args.compare_broker_only:
        parser.error("the broker-only comparison requires one synchronous sender per stream with no stagger")
    if args.compare_broker_only and (args.balance_tail or args.split_start):
        parser.error("the broker-only sender uses fixed request batches")
    if args.compare_broker_only and (args.seconds > 60 or args.rate * args.seconds > 150_000 or
                                    ((args.rate * args.seconds // 3 + args.partitions - 1) // args.partitions) * 3 > 15_000):
        parser.error("broker-only comparison needs at most 60 seconds, 150,000 events, and 15,000 events per partition")
    if args.broker_only_first and not args.compare_broker_only:
        parser.error("--broker-only-first requires --compare-broker-only")
    if args.window_profile and (args.rate * args.seconds > 150_000 or args.rate * args.seconds < args.partitions * 18):
        parser.error("window profiles need at least one six-process group per partition and at most 150,000 events")
    if args.disk_samples and os.name != "nt":
        parser.error("physical disk sampling needs Windows counters")
    if args.timeline and args.rate * args.seconds > 150_000:
        parser.error("--timeline supports up to 150,000 events")
    for name in ("dotnet", "receiver", "nats", "postgres_bin"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    outputs = [path.resolve() for path in (args.report, args.timeline) if path]
    if len(set(outputs)) != len(outputs) or any(path.exists() for path in outputs):
        parser.error("--report and --timeline must name distinct new files")
    groups, remaining = divmod(args.rate * args.seconds // 3, args.partitions)
    sizes = [3 * (groups + int(index < remaining)) for index in range(args.partitions)]
    offsets = sender_offsets_us(args.partitions, args.sender_stagger_ms)
    schedules = [request_schedule(size, args.request_batch, args.rate / args.partitions, offset,
                                  balance_tail=args.balance_tail, split_start=args.split_start)
                 for size, offset in zip(sizes, offsets, strict=True)]
    if any(schedule.due_us(schedule.count - 1) >= args.seconds * 1_000_000 for schedule in schedules):
        parser.error("a request is scheduled at or after the end of the scheduling window")
    with ExitStack() as resources:
        directory = resources.enter_context(TemporaryDirectory(prefix="sx-load-fleet-"))
        if shutil.disk_usage(directory).free < max(2 * 1024**3, args.rate * args.seconds * 5000):
            parser.error("insufficient temporary disk space for this profile")
        root = Path(directory)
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
        result = scenario(args, root, sizes, schedules, prepared)
        if args.compare_broker_only:
            if direct is None:
                direct = compare_broker_publication(args, root)
            assert direct["stored"] == result["registered"]
            assert direct["target_eps"] == result["target_eps"] and direct["partitions"] == result["partitions"]
            result["broker_only"] = direct
            result["comparison_order"] = ["broker_only", "pipeline"] if args.broker_only_first else ["pipeline", "broker_only"]
        if args.disk_samples:
            result["disk_io"] = disk_samples(disk_log, result, result["final_analysis_ms"] or result["final_registration_ms"], root.drive)
            if direct is not None:
                direct["disk_io"] = disk_samples(disk_log, direct, direct["final_publish_ms"], root.drive)
        result["fixture_generation_seconds"] = round(generation_seconds, 3)
        result["corpus_sha256"] = corpus.hexdigest()
        result["measurements"] = dict(disk_samples=args.disk_samples, wal_io=args.wal_io, worker_timings=args.worker_timings,
                                      ack_sample_every=args.ack_sample_every, puback_sample_every=args.puback_sample_every)
    print(json.dumps(result, indent=2))
    if args.report:
        with args.report.open("x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2)
    passed = result["registration_deadline_pass"] if args.registration_only else result["rate_and_latency_pass"]
    return 2 if args.require_pass and not passed else 0


if __name__ == "__main__":
    raise SystemExit(main())
