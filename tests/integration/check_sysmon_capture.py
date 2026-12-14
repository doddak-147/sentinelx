"""Verify Sysmon XML projection, transactional resume, and the loopback replay pipeline."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from xml.sax.saxutils import escape

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from check_jetstream_ingest import chained, free_port, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, receiver, request


IMAGE = r"C:\SentinelXLab\SentinelX.Fixture.exe"
DIRECTORY = r"C:\SentinelXLab\FixtureData"
A = "00000000-0000-4000-8000-00000000000a"
B = "00000000-0000-4000-8000-00000000000b"
MISSING = "00000000-0000-4000-8000-00000000000c"


def xml_event(record_id, code, actor, **overrides):
    version = {1: 5, 3: 5, 5: 3, 11: 2}[code]
    fields = {
        "ProcessGuid": "{" + actor + "}", "ProcessId": "4320", "Image": IMAGE,
        "UtcTime": f"2026-12-07 00:00:{record_id - 100:02d}.000", "User": "private-user",
        "CommandLine": "private-arguments", "SourceIp": "192.0.2.1",
    }
    if code == 11:
        fields["TargetFilename"] = DIRECTORY + r"\private-name.txt"
    if code == 3:
        fields.update(Protocol="tcp", Initiated="true", DestinationIp="127.0.0.1", DestinationPort="18080")
    fields.update(overrides)
    data = "".join(f'<Data Name="{name}">{escape(value)}</Data>' for name, value in fields.items())
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        '<Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>'
        f"<EventID>{code}</EventID><Version>{version}</Version><EventRecordID>{record_id}</EventRecordID>"
        f"<Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData>{data}</EventData></Event>"
    )


def capture(dotnet, agent, root):
    spool, policy, source = (root / filename for filename in ("spool.db", "policy.json", "events.xml.lines"))
    policy.write_text(json.dumps({
        "fixture_image": IMAGE, "fixture_file_root": DIRECTORY, "sink_port": 18080,
        "boot_id": "00000000-0000-4000-8000-000000000001", "classify_fixture_as_user_writable": True,
        "fixture_reboots_utc": ["2026-12-07T00:00:18.0000000Z"],
    }), encoding="utf-8")
    source.write_text("\n".join([
        xml_event(101, 1, A),
        xml_event(103, 11, A),
        xml_event(105, 11, A, TargetFilename=DIRECTORY + r"-other\secret.txt"),
        xml_event(107, 1, B),
        xml_event(108, 3, B),
        xml_event(109, 3, A, DestinationIp="192.0.2.2"),
        xml_event(110, 3, MISSING),
        xml_event(111, 11, A).replace("<Version>2</Version>", "<Version>99</Version>"),
        xml_event(113, 3, A),
        xml_event(115, 5, A),
        xml_event(117, 3, A),
        xml_event(119, 3, A),
    ]) + "\n", encoding="utf-8")

    def cli(*args, accepted=True):
        return run([dotnet, agent, *args], accepted=accepted)

    state = json.loads(cli("init", spool).stdout)
    read = ("sysmon-xml-fixture", spool, policy, source)
    first = json.loads(cli(*read, 1).stdout)
    assert (first["examined"], first["queued"], first["source_record_id"]) == (1, 1, 101)
    with closing(sqlite3.connect(spool)) as db:
        db.execute("""CREATE TRIGGER reject_cursor BEFORE UPDATE ON sysmon_cursor
                   BEGIN SELECT RAISE(ABORT, 'simulated cursor write failure'); END""")
        assert b"simulated cursor write failure" in cli(*read, 1, accepted=False).stderr
        assert db.execute("SELECT count(*) FROM queued").fetchone() == (2,)
        assert db.execute("SELECT record_id FROM sysmon_cursor").fetchone() == (101,)
        db.execute("DROP TRIGGER reject_cursor")
    restarted = json.loads(cli(*read).stdout)
    assert restarted == {
        "capture_mode": "sysmon-xml-fixture", "data_class": "synthetic", "examined": 11, "queued": 8,
        "out_of_scope": 2, "unsupported": 1, "source_record_id": 119, "spool_sequence": 11,
        "loss_status": "unknown", "health_queued": 1,
    }
    assert json.loads(cli(*read).stdout)["queued"] == 0
    status = json.loads(cli("status", spool).stdout)
    assert status["mode"] == "sysmon-xml-fixture" and status["bookmark"] == 12
    changed = root / "changed.xml.lines"
    changed.write_bytes(source.read_bytes() + b"\n")
    cli(*read[:-1], changed, accepted=False)
    with closing(sqlite3.connect(spool)) as db:
        db.execute("UPDATE sysmon_cursor SET digest=?", ("0" * 64,))
        db.commit()
        for _ in range(2):
            assert b"bookmark anchor is missing or changed" in cli(*read, accepted=False).stderr
        assert db.execute("SELECT record_id FROM sysmon_cursor").fetchone() == (119,)
        assert db.execute("SELECT count(*) FROM queued").fetchone() == (13,)
    raw = cli("peek", spool).stdout
    events = [json.loads(line) for line in raw.splitlines()]
    cli("ack-fixture", spool, events[0]["event_id"], sha256(raw.splitlines()[0]).hexdigest(), accepted=False)
    observed = [event for event in events if event["type"] != "source.health"]
    assert all(event["boot_id"] == observed[0]["boot_id"] for event in observed[:-1])
    assert observed[-1]["boot_id"] != observed[0]["boot_id"] and observed[-1]["boot_id"] == status["boot_id"]
    assert [int(event["source"]["record_id"]) for event in observed] == [101, 103, 107, 108, 110, 113, 115, 117, 119]
    assert [int(event["agent_seq"]) for event in events] == list(range(1, 14))
    assert all(event["data_class"] == "synthetic" for event in events)
    for private in ("private-name", "private-user", "private-arguments", "SentinelXLab", "192.0.2.", "127.0.0.1"):
        assert private.encode() not in raw
    cli("sysmon-recover", spool, 12, accepted=False)
    resumed = json.loads(cli("sysmon-recover", spool, 13).stdout)
    assert resumed["previous_epoch"] == state["stream_id"] and resumed["channel_epoch"] != state["stream_id"]
    assert resumed["previous_record_id"] == 119 and resumed["gap_sequence"] == 13 and resumed["sequence"] == 14
    cli("sysmon-recover", spool, 13, accepted=False)
    assert json.loads(cli(*read).stdout)["queued"] == 0
    records = [json.loads(line) for line in cli("peek", spool).stdout.splitlines()]
    assert all(item["source"]["channel_epoch"] == resumed["channel_epoch"] for item in records[13:])
    assert records[13]["previous_hash"] == records[12]["record_hash"]
    assert records[13]["payload"]["reason"] == "operator-resume"
    assert records[13]["payload"]["previous_record_id"] == "119"

    partial = root / "partial.db"
    cli("init", partial)
    cli("sysmon-xml-fixture", partial, policy, source, 1)
    with closing(sqlite3.connect(partial)) as db:
        db.execute("UPDATE sysmon_cursor SET digest=?", ("0" * 64,))
        db.commit()
    cli("sysmon-xml-fixture", partial, policy, source, accepted=False)
    transitioned = json.loads(cli("sysmon-recover", partial, 3).stdout)
    assert json.loads(cli("sysmon-xml-fixture", partial, policy, source).stdout)["queued"] == 8
    recovered = [json.loads(line) for line in cli("peek", partial).stdout.splitlines()]
    observations = [item for item in recovered if item["type"] != "source.health"]
    assert [int(item["source"]["record_id"]) for item in observations] == [101, 103, 107, 108, 110, 113, 115, 117, 119]
    assert all(item["source"]["channel_epoch"] == transitioned["channel_epoch"] for item in observations[1:])
    print("sysmon_projection=9_minimized_records_2_excluded_1_unsupported; sysmon_resume=atomic_rollback_gap_reported_once_boot_isolated")
    return spool, state, cli


def pipeline(dotnet, server, nats, verifier, root, dsn, sql, spool, state, cli):
    config = root / "nats.conf"
    port = free_port()
    config.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")
    root_ca, server_cert, _, client, _, _ = certificates(root, state["agent_id"])
    enrolled = {
        "database": None, "rootCertificate": root_ca, "serverCertificate": server_cert[0], "serverKey": server_cert[1],
        "clientFingerprint": client[2], "workspaceId": state["workspace_id"], "agentId": state["agent_id"],
        "streamId": state["stream_id"], "genesisHead": state["genesis_head"], "jetStreamPort": port,
    }
    settings = root / "receiver.json"
    rules = ROOT / "contracts/rules/sysmon-lab-sequence.v1.json"
    head = json.loads(cli("status", spool).stdout)["chain_head"]
    events = cli("peek", spool).stdout.splitlines()
    forged = json.loads(events[-1])
    forged["agent_seq"] = "16"
    forged["event_id"] = f'{state["agent_id"]}/{state["stream_id"]}/16'
    forged["source"]["channel_epoch"] = state["stream_id"]
    obsolete_epoch, _ = chained(forged, head)
    sqlite_profile = dict(enrolled, database=str(root / "receipts.db"), jetStreamPort=0, captureMode="sysmon-xml-fixture")
    with receiver([str(dotnet), str(server)], root, sqlite_profile) as endpoint:
        assert request(endpoint, root_ca, client, events)[0] == 200
        assert request(endpoint, root_ca, client, [obsolete_epoch])[0] == 409
    with process([nats, "-c", config], root / "nats.log", "Server is ready"):
        with receiver([str(dotnet), str(server)], root, enrolled) as endpoint:
            cli("send-lab", spool, endpoint, root_ca, *client[:2], accepted=False)
            assert len(cli("peek", spool).stdout.splitlines()) == 15
        enrolled["captureMode"] = "sysmon-xml-fixture"
        with receiver([str(dotnet), str(server)], root, dict(enrolled, commitStatusDsn=str(dsn))) as endpoint:
            with process([dotnet, server, "worker", settings, dsn], root / "worker.log", "worker-ready"):
                assert json.loads(cli("send-lab", spool, endpoint, root_ca, *client[:2]).stdout)["broker_pending"] == 15
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "15", "15 registered Sysmon records")
                assert sql("SELECT count(*) FROM sentinelx_lab.quarantine;") == "0"
                assert json.loads(cli("send-lab", spool, endpoint, root_ca, *client[:2]).stdout)["confirmed"] == 15
                assert request(endpoint, root_ca, client, [obsolete_epoch])[0] == 200
                wait_until(lambda: sql("SELECT reason FROM sentinelx_lab.quarantine;") == "source-epoch-mismatch",
                           "superseded source epoch quarantined")
                assert sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "15"
                response = request(endpoint, root_ca, client, [obsolete_epoch])
                assert response[0] == 200 and json.loads(response[1])["receipts"][0]["status"] == "quarantined"
    analyze = [dotnet, server, "analyze", settings, dsn, rules]
    missing = json.loads(run([*analyze, "3"]).stdout)
    assert missing["rules"][0]["status"] == "insufficient-coverage"
    assert missing["rules"][0]["missing_event_types"] == ["network.connect"]
    negative = json.loads(run([*analyze, "6"]).stdout)
    assert negative["alerts"] == []
    report_bytes = run(analyze).stdout
    assert run(analyze).stdout == report_bytes
    report = json.loads(report_bytes)
    assert report["data_class"] == report["graph"]["data_class"] == "synthetic"
    assert len(report["alerts"]) == 1
    evidence = report["alerts"][0]["evidence"]
    assert [item["sequence"] for item in evidence] == [1, 3, 8]
    assert all(item["process_confidence"] == "confirmed" for item in evidence)
    unresolved = {edge["sequence"]: edge["reason"] for edge in report["graph"]["unresolved"]}
    assert unresolved == {6: "missing-process-guid-observation", 10: "outside-process-lifetime",
                          11: "missing-process-guid-observation"}
    assert next(node for node in report["graph"]["nodes"] if node.get("exit_event_id"))["exit_event_id"].endswith("/9")
    assert [item["status"] for item in report["source_health"]] == [
        "available", "unsupported", "available", "source-gap", "source-gap", "available",
    ]
    assert report["source_health"][-2]["reason"] == "operator-resume"
    assert report["source_health"][-2]["gap_sequence"] == "13"
    assert report["source_health"][-2]["previous_epoch"] == state["stream_id"]
    live = [dotnet, server, "live", settings, dsn, rules, "--once"]
    assert json.loads(run(live).stdout)["checkpoint"] == 15
    replay = [dotnet, server, "live-replay", settings, dsn, rules]
    inherited = json.loads(run([*replay, "14", "14"]).stdout)["report"]
    assert inherited["rules"][0]["status"] == "insufficient-coverage"
    assert inherited["coverage"]["status"] == "partial"
    assert [(item["sequence"], item["reason"]) for item in inherited["coverage"]["history"]] == [
        (13, "bookmark-lost"), (14, "operator-resume"),
    ]
    recovered = json.loads(run([*replay, "15", "15"]).stdout)["report"]["coverage"]
    assert recovered["status"] == "partial"
    assert [(item["sequence"], item["reason"]) for item in recovered["history"]] == [
        (14, "operator-resume"), (15, "read-ok"),
    ]
    historical = json.loads(run([*replay, "12", "12"]).stdout)["report"]["coverage"]
    assert historical["last_sequence"] == 12 and all(item["sequence"] <= 12 for item in historical["history"])
    signer = ec.generate_private_key(ec.SECP256R1())
    key, public, bundle = root / "signer.pem", root / "verify.sec1", root / "bundle"
    key.write_bytes(signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    public.write_bytes(signer.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
    run([dotnet, server, "export", settings, dsn, rules, key, bundle, "00000000-0000-4000-8000-000000000001"])
    signed = json.loads(run([verifier, bundle, public, state["genesis_head"], head]).stdout)
    assert signed["events"] == 15 and signed["signature"] == "valid" and signed["completeness"] == "expected-head-matched"
    print("sysmon_pipeline=15_registered_1_match_epoch_transition_preserved_and_verified_evidence")
    print("sysmon_replay_coverage=prior_gap_and_recovery_preserved_without_future_health")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dotnet", type=Path)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--pipeline", nargs=4, type=Path, metavar=("RECEIVER", "NATS", "POSTGRES_BIN", "VERIFIER"))
    args = parser.parse_args()
    dotnet, agent = args.dotnet.resolve(strict=True), args.agent.resolve(strict=True)
    with TemporaryDirectory(prefix="sx-sysmon-") as directory:
        root = Path(directory)
        spool, state, cli = capture(dotnet, agent, root)
        if args.pipeline:
            server, nats, pg, verifier = [path.resolve(strict=True) for path in args.pipeline]
            with postgres(pg, root) as (dsn, sql):
                pipeline(dotnet, server, nats, verifier, root, dsn, sql, spool, state, cli)


if __name__ == "__main__":
    main()
