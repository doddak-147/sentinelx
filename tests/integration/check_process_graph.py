"""Check process attribution on a registered PostgreSQL event stream."""

import argparse
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from check_jetstream_ingest import free_port, postgres, process, run, wait_until
from check_lab_transport import ROOT, certificates, receiver
from check_detection_evidence import signing_identity


def check_rules(command, root, settings, dsn, corpus):
    key, public = signing_identity(root, "rules")
    _, wrong = signing_identity(root, "wrong-rules")
    pinned = root / "pinned.json"
    pinned.write_text(json.dumps(dict(settings, trustedRuleKey=str(public))))
    examples = ROOT / "contracts/rules/lab-extended"
    groups = []
    for version in (1, 2):
        folder = root / f"rules-{version}"
        folder.mkdir()
        groups.append(folder)
        for example in examples.glob("*.rule.json"):
            rule = json.loads(example.read_bytes())
            if version == 2:
                rule["version"] = "2.0.0"
                if rule["id"] == "SX-R30":
                    rule["match"]["at_least"] = 4
            (folder / example.name).write_text(json.dumps(rule), encoding="utf-8")
        run([*command, "rule-sign", folder, key])
        run([*command, "rule-verify", folder, public])
        run([*command, "rule-verify", folder, wrong], accepted=False)
    analyze = [*command, "analyze", pinned, dsn, groups[0]]
    result = json.loads(run(analyze).stdout)
    evidence = {rule["id"]: [[row["sequence"] for row in alert["evidence"]]
                              for alert in result["alerts"] if alert["rule"] == rule["id"]] for rule in result["rules"]}
    assert evidence["SX-R32"] == [[4, 2]]
    # Independent exhaustive model using integer 100-ns ticks and the original fixture, before normalization.
    starts = []
    for seq, raw in enumerate(corpus.read_bytes().splitlines(), 1):
        event = json.loads(raw)
        if event["type"] == "process.start":
            stamp = event["event_time"]
            tick = (int(stamp[11:13]) * 3600 + int(stamp[14:16]) * 60 + int(stamp[17:19])) * 10**7 + int(stamp[20:27])
            starts.append((tick, seq, event.get("boot_id"), event["pid"]))
    starts.sort()
    for name, distinct in (("SX-R30", False), ("SX-R31", True)):
        expected = []
        for index, (tick, _, boot, _) in enumerate(starts):
            recent = [(seq, pid) for at, seq, group, pid in starts[:index + 1] if group == boot and tick - at <= 12 * 10**7]
            if distinct:
                recent = sorted({pid: (seq, pid) for seq, pid in recent}.values(), key=recent.index)
            if len(recent) >= 3:
                expected.append([seq for seq, _ in recent[-3:]])
        assert expected == evidence[name]
    delta = json.loads(run([*command, "rule-compare", pinned, dsn, *groups]).stdout)
    assert delta["added"] and delta["removed"] and delta["retained"] == len(evidence["SX-R31"]) + 1
    # The same logical definition survives formatting changes. A valid threshold edit needs a new signature.
    count = groups[0] / "count.rule.json"
    original = json.loads(count.read_bytes())
    count.write_text(json.dumps(original, indent=2, sort_keys=True), encoding="utf-8")
    run([*command, "rule-verify", groups[0], public])
    changed = dict(original, match=dict(original["match"], at_least=4))
    count.write_text(json.dumps(changed), encoding="utf-8")
    run([*command, "rule-verify", groups[0], public], accepted=False)
    run(analyze, accepted=False)
    run([*command, "rule-compare", pinned, dsn, *groups], accepted=False)
    count.write_text(json.dumps(original), encoding="utf-8")
    run([*command, "rule-verify", groups[0], public])
    signature = groups[0] / "pack.sig"
    signature.write_bytes(signature.read_bytes()[:-1])
    run(analyze, accepted=False)
    print("rules=count_distinct_reference_match_verified_ancestor_signed_diff_wrong_key_edited_rule_truncated_rejected")


def scenario(args, root, dsn, sql, print_snapshot):
    dotnet, agent, server_path, nats = (path.resolve(strict=True) for path in args)
    spool = root / "spool.db"
    settings_path = root / "receiver.json"
    config_path = root / "nats.conf"
    port = free_port()
    config_path.write_text(
        f'listen: "127.0.0.1:{port}"\n'
        f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
        "sync_interval: always\nmax_file_store: 96MB\nmax_memory_store: 8MB\n}\n",
        encoding="utf-8",
    )

    def cli(*arguments, accepted=True):
        return run([dotnet, agent, *arguments], accepted=accepted).stdout

    def graph(checkpoint=None, *, connection=dsn, accepted=True):
        arguments = [dotnet, server_path, "graph", settings_path, connection]
        if checkpoint is not None:
            arguments.append(str(checkpoint))
        output = run(arguments, accepted=accepted).stdout
        return json.loads(output) if accepted else None

    def relation(snapshot, sequence):
        edges = {edge["sequence"]: edge for edge in snapshot["edges"]}
        unresolved = {edge["sequence"]: edge for edge in snapshot["unresolved"]}
        assert not set(edges).intersection(unresolved)
        return edges.get(sequence) or unresolved[sequence]

    def node(snapshot, identifier):
        return next(item for item in snapshot["nodes"] if item["id"] == identifier)

    status = json.loads(cli("init", spool))
    fixture = ROOT / "lab/fixtures/windows-process-graph.jsonl"
    invalid = root / "invalid.jsonl"
    invalid.write_text('{"type":"process.start","pid":200,"event_time":"2026-12-07T01:00:20.0000001Z",'
                       '"parent_created_at":"2026-12-07T01:00:10.0000001Z"}\n', encoding="utf-8")
    cli("replay", spool, invalid, accepted=False)
    assert json.loads(cli("status", spool))["bookmark"] == 0
    # Append distinct process nodes to exercise the public graph limit in the same registered stream.
    expanded = root / "expanded.jsonl"
    extra = [
        {"type": "process.start", "pid": pid, "event_time": "2026-12-07T02:00:00.0000000Z"}
        for pid in range(1000, 1205)
    ]
    expanded.write_bytes(fixture.read_bytes().rstrip() + b"\n"
                         + b"".join(json.dumps(record).encode() + b"\n" for record in extra))
    count = len(expanded.read_bytes().splitlines())
    assert count == 225
    assert json.loads(cli("replay", spool, expanded)) == {"imported": count, "bookmark": count}
    root_ca, server, _, client, _, _ = certificates(root, status["agent_id"])
    settings = {
        "database": None, "rootCertificate": root_ca, "serverCertificate": server[0], "serverKey": server[1],
        "clientFingerprint": client[2], "workspaceId": status["workspace_id"], "agentId": status["agent_id"],
        "streamId": status["stream_id"], "genesisHead": status["genesis_head"], "jetStreamPort": port,
    }
    with process([nats, "-c", config_path], root / "nats.log", "Server is ready"):
        with receiver([str(dotnet), str(server_path)], root, settings) as endpoint:
            worker = [dotnet, server_path, "worker", settings_path, dsn]
            with process(worker, root / "worker.log", "worker-ready"):
                result = cli("send-lab", spool, endpoint, root_ca, *client[:2])
                assert json.loads(result) == {"submitted": count, "confirmed": 0, "duplicate": 0, "broker_pending": count}
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == str(count),
                           "the committed graph fixture")

    assert graph(0)["nodes"] == []
    graph(count + 1, accepted=False)

    before_parent = graph(3)
    assert relation(before_parent, 1)["reason"] == "missing-creation-observation"
    after_parent = graph(4)
    parent = relation(after_parent, 1)
    assert parent["confidence"] == "confirmed"
    assert parent["actor_start_event_id"].endswith("/4")
    assert node(after_parent, parent["target_id"])["pid"] == 200
    assert node(after_parent, parent["actor_id"])["pid"] == 100
    print("late_parent=unresolved_at_3_confirmed_at_4_with_source_event")

    overlap = graph(11)
    assert relation(overlap, 10)["reason"] == "ambiguous-pid"
    assert relation(overlap, 10)["candidate_count"] == 2
    final = graph(20)
    first = relation(final, 2)
    second = relation(final, 7)
    third = relation(final, 11)
    assert [first["confidence"], second["confidence"], third["confidence"]] == ["confirmed", "inferred", "confirmed"]
    assert len({first["actor_id"], second["actor_id"], third["actor_id"]}) == 3
    assert relation(final, 3)["actor_id"] == first["actor_id"]
    assert relation(final, 8)["reason"] == "outside-process-lifetime"
    resolved = relation(final, 10)
    assert resolved["actor_id"] == third["actor_id"] and resolved["confidence"] == "inferred"
    assert node(final, second["actor_id"])["exit_event_id"].endswith("/12")
    assert node(final, first["actor_id"])["exited_at"] == "2026-12-07T01:00:23.0000005Z"
    print("pid_reuse=3_lifetimes_and_explicit_exit_with_unresolved_ambiguous_and_late_exit")

    assert relation(graph(13), 13)["reason"] == "no-active-lifetime"
    new_boot = relation(final, 13)
    assert new_boot["actor_id"] not in {first["actor_id"], second["actor_id"], third["actor_id"]}
    assert node(final, new_boot["actor_id"])["boot_id"] == "22222222-2222-4222-8222-222222222222"
    assert relation(final, 15)["confidence"] == "inferred"
    assert relation(final, 16)["confidence"] == "confirmed"
    assert relation(final, 17)["reason"] == "parent-not-observed-earlier"
    assert relation(final, 19)["reason"] == "unlinked-exit"
    assert relation(final, 20)["confidence"] == "confirmed"
    assert len(final["nodes"]) == 13 and len(final["edges"]) == 10 and len(final["unresolved"]) == 3
    assert graph(20) == final
    print("graph_evidence=boots_isolated_time_precision_preserved_10_edges_3_unresolved")

    limited = graph()
    visible = {item["id"] for item in limited["nodes"]}
    assert len(visible) == 200 and limited["omitted_nodes"] == 18
    assert all(edge["actor_id"] in visible and edge["target_id"] in visible for edge in limited["edges"])
    secret = secrets.token_urlsafe(24)
    sql(f"CREATE ROLE sentinelx_reader LOGIN PASSWORD '{secret}';"
        "GRANT USAGE ON SCHEMA sentinelx_lab TO sentinelx_reader;"
        "GRANT SELECT ON sentinelx_lab.stream_state, sentinelx_lab.events TO sentinelx_reader;")
    readonly = root / "reader.key"
    text = dsn.read_text(encoding="ascii").split(";Username=", 1)[0]
    readonly.write_text(f"{text};Username=sentinelx_reader;Password={secret};SSL Mode=Disable", encoding="ascii")
    assert graph(20, connection=readonly) == final
    print("read_only_projection=select_only_role_200_node_cap_and_deterministic_snapshot")
    check_rules([dotnet, server_path], root, settings, readonly, expanded)
    if print_snapshot:
        print(json.dumps(final, indent=2))


def main():
    parser = argparse.ArgumentParser()
    for argument in ("dotnet", "agent", "receiver", "nats_server", "postgres_bin"):
        parser.add_argument(argument, type=Path)
    parser.add_argument("--print-snapshot", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-graph-") as directory:
        root = Path(directory)
        with postgres(args.postgres_bin.resolve(strict=True), root) as (dsn, sql):
            scenario((args.dotnet, args.agent, args.receiver, args.nats_server), root, dsn, sql, args.print_snapshot)


if __name__ == "__main__":
    main()
