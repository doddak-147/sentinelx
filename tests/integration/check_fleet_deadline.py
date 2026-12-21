"""Check the fleet deadline against commit returns, including delayed logs."""

from array import array
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from benchmark_fleet import RequestSchedule, Submission, measure, request_schedule, request_schedule_intervals, sender_offsets_us


def main():
    began_us = 1_000_000_000
    limit_us = began_us + 60_000_000
    with TemporaryDirectory(prefix="sx-fleet-deadline-") as folder:
        log = Path(folder) / "fleet.log"
        log.write_text(
            f"SX_FLEET_COMMITTED example 1 2 {limit_us} {limit_us + 2000}\n"
            f"SX_FLEET_COMMITTED example 3 9 {limit_us + 1} {limit_us + 3000}\n"
            f"SX_FLEET_ANALYZED example 1 9 {limit_us + 9000} {limit_us + 9200}\n"
            f"SX_FLEET_STAGE example registration 8 batch=2,9,{limit_us-3000},{limit_us-2000},{limit_us+1},{limit_us+4000}"
            " db_state_lock=0.200 db_insert=0.500 db_commit=1.200\n"
            "SX_FLEET_ACK_SAMPLE example 3 9 0.5,0.8,9.25\n"
            f"SX_FLEET_PUBACK_SAMPLE example {limit_us - 10_000} 3:0:10,4:1:2,9:2:3.5\n",
            encoding="utf-8",
        )
        timeline = io.StringIO()
        # The later request received HTTP 200 before the earlier request did.
        varied = RequestSchedule(array("I", [0, 3, 7, 9]), 50, 123_000)
        submission = Submission(varied, started=7, accepted=4, deadline_states=bytearray([1, 2, 0]))
        submission.retry_statuses.update({"429": 2, "503": 1})
        submission.unavailable_by_reason.update({"sequence-wait": 1})
        result = measure([log], [9], {"example": submission}, began_us, limit_us, timeline, False, 3)

        log.write_text(
            f"SX_FLEET_WINDOW example {began_us + 79_750} {began_us + 79_950} 6 1,3\n"
            f"SX_FLEET_COMMITTED example 1 3 {began_us + 80_000} {began_us + 80_100}\n"
            f"SX_FLEET_COMMITTED example 4 6 {began_us + 85_000} {began_us + 85_100}\n"
            f"SX_FLEET_WINDOW example {began_us + 90_000} {began_us + 90_200} 6 6\n"
            f"SX_FLEET_ANALYZED example 1 6 {began_us + 90_000} {began_us + 90_200}\n",
            encoding="utf-8",
        )
        split = Submission(request_schedule(6, 3, 50), started=6, accepted=6,
                           request_started_us=[1000, 61_000], request_accepted_us=[75_000, 89_000])
        combined = Submission(request_schedule(6, 6, 50), started=6, accepted=6,
                              request_started_us=[1000], request_accepted_us=[89_000])
        varied_window = Submission(RequestSchedule(array("I", [0, 2, 6]), 50), started=6, accepted=6,
                                   request_started_us=[1000, 41_000], request_accepted_us=[75_000, 89_000])
        split_report = measure([log], [6], {"example": split}, began_us, limit_us, None, True, 3)
        combined_report = measure([log], [6], {"example": combined}, began_us, limit_us, None, True, 3)
        varied_report = measure([log], [6], {"example": varied_window}, began_us, limit_us, None, True, 3)

    assert result["committed_in_target"] == 2
    assert result["committed_after_target"] == 7 and result["registration_batches_after_target"] == 1
    assert result["final_registration_batch"]["events"] == 7
    assert result["final_registration_batch"]["over_deadline_ms"] == 0.001
    late, = result["late_registration_batches"]
    assert (late["first"], late["last"], late["events"]) == (3, 9, 7)
    assert late["deadline_margin_after_fetch_ms"] == 2
    assert late["fetch_to_commit_return_ms"] == 2.001
    assert late["db_durations_ms"] == {"db_state_lock": 0.2, "db_insert": 0.5, "db_commit": 1.2}
    first = json.loads(timeline.getvalue().splitlines()[0])
    assert (first["commit_return_ms"], first["observed_ms"], first["log_delay_ms"]) == (60000, 60002, 2)
    stages = {"not_started": 2, "waiting_for_http_200": 1, "http_200_waiting_for_db": 4}
    assert result["pending_at_deadline"] == result["stream_deadlines"][0]["pending_at_deadline"] == stages
    assert result["stream_deadlines"][0]["retry_statuses"] == {"429": 2, "503": 1}
    assert result["stream_deadlines"][0]["http_503_by_reason"] == {"sequence-wait": 1}
    assert result["stream_deadlines"][0]["sender_offset_ms"] == 123
    assert result["stream_deadlines"][0]["last_scheduled_ms"] == 263
    assert result["stream_deadlines"][0]["first_request_sizes"] == [3, 4, 2]
    assert result["scheduled_batch_to_r09_commit"]["max_ms"] == 59_886
    assert result["ack_message_samples"] == dict(sampled_batches=1, samples=3, p50_ms=0.8,
                                                  p95_ms=9.25, p99_ms=9.25, max_ms=9.25)
    puback = result["puback_message_samples"]
    assert puback["sampled_groups"] == 1 and puback["message_latency"]["samples"] == 3
    assert puback["message_latency"]["p50_ms"] == 1.5 and puback["message_latency"]["p95_ms"] == 10
    assert puback["response_observation_span"]["max_ms"] == 8
    trace, = (row for row in map(json.loads, timeline.getvalue().splitlines()) if row["phase"] == "puback_sample")
    assert trace["group_started_ms"] == 59_990 and trace["observations"][1] == {
        "sequence": 4, "enqueue_ms": 1, "observed_ms": 2,
    }
    assert sender_offsets_us(16, 240) == list(range(0, 240_001, 16_000))
    staggered = request_schedule(7500, 120, 125, sender_offsets_us(16, 240)[-1])
    assert staggered.due_us(staggered.count - 1) == 59_760_000
    baseline = request_schedule(7500, 90, 125)
    tail = request_schedule(7500, 90, 125, balance_tail=True)
    start = request_schedule(7500, 90, 125, split_start=True)
    both = request_schedule(7500, 90, 125, balance_tail=True, split_start=True)
    assert baseline.count == tail.count == 84
    assert start.count == both.count == 85
    assert tail.boundaries[:-2] == baseline.boundaries[:-2]
    assert list(tail.boundaries[-3:]) == list(both.boundaries[-3:]) == [7380, 7440, 7500]
    assert list(start.boundaries[:5]) == list(both.boundaries[:5]) == [0, 60, 120, 180, 270]
    assert start.boundaries[3:] == baseline.boundaries[2:]
    assert tail.due_us(tail.count - 1) == 59_520_000
    assert baseline.due_us(baseline.count - 1) == start.due_us(start.count - 1) == 59_760_000
    assert [both.index_for(seq) for seq in (60, 61, 120, 121, 7440, 7441)] == [0, 1, 1, 2, 83, 84]
    nominal = split_report["scheduled_event_to_finding_commit"]
    assert nominal == combined_report["scheduled_event_to_finding_commit"]
    assert nominal == varied_report["scheduled_event_to_finding_commit"]
    assert (nominal["p50_ms"], nominal["p95_ms"], nominal["min_ms"], nominal["before_nominal_due"]) == (39.75, 79.75, -10, 1)
    assert split_report["scheduled_batch_to_finding_commit"]["p95_ms"] == 79.75
    assert combined_report["scheduled_batch_to_finding_commit"]["p95_ms"] == 90
    assert varied_report["scheduled_batch_to_finding_commit"]["p50_ms"] == 50
    breakdown = split_report["finding_latency_breakdown"]
    assert breakdown["registration_response_observed_after_finding"] == 2
    assert breakdown["min_registration_return_to_finding_return_ms"] == -0.25
    assert breakdown["slowest_five_percent"] == {
        "samples": 1, "scheduled_batch_to_finding_commit_p50_ms": 79.75,
        "stage_p50_ms": {"scheduled_batch_to_request_start": 1,
                         "request_start_to_registration_commit_return": 79,
                         "registration_commit_return_to_finding_commit_return": -0.25},
    }
    first_interval, = split_report["request_schedule_intervals"]
    assert first_interval["scheduled_to_request_start"]["samples"] == 2
    assert first_interval["request_start_to_http_200"]["p95_ms"] == 74
    across_boundary = Submission(request_schedule(6, 3, .3),
                                 request_started_us=[1_000_000, 11_000_001], request_accepted_us=[1_200_000, 11_200_001])
    first_interval, second_interval = request_schedule_intervals({"example": across_boundary}, 15_000_000)
    assert first_interval["requests_started_over_one_second_late"] == 0
    assert second_interval["requests_started_over_one_second_late"] == 1
    assert (second_interval["scheduled_from_ms"], second_interval["scheduled_until_ms"]) == (10_000, 15_000)
    print("fleet_deadline=exact_cutoff_late_ranges_out_of_order_http_ack_samples_and_per_stream_schedule")
    print("finding_latency=batch_independent_nominal_schedule_stage_tails_and_commit_return_inversions")
    print("startup_and_late_db=ten_second_schedule_buckets_strict_lateness_and_deadline_stage_join")
    print("variable_requests=split_head_balanced_tail_contiguous_ranges_actual_deadline_and_nominal_latency")
    print("puback_samples=independent_observation_order_and_sequence_keyed_elapsed_times")


if __name__ == "__main__":
    main()
