"""Verify the pipeline from a fixture replay through deterministic detection and independent evidence checking."""

import argparse
from base64 import urlsafe_b64encode
from hashlib import sha256
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from check_jetstream_ingest import chained, free_port, next_event, postgres, process, run, wait_until
from check_lab_transport import ROOT, canonical, certificates, receiver, request


def signing_identity(root, name):
    signer = ec.generate_private_key(ec.SECP256R1())
    key, public = root / f"{name}.key", root / f"{name}.sec1"
    key.write_bytes(signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    public.write_bytes(signer.public_key().public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint))
    return key, public


def sign(key_path, domain, payload):
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    r, s = decode_dss_signature(key.sign(domain + payload, ec.ECDSA(hashes.SHA256())))
    return urlsafe_b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).rstrip(b"=")


def write_checkpoint(path, key, checkpoint):
    signature = sign(key, b"SX/CHECKPOINT/v1\0", canonical(checkpoint))
    path.write_bytes(canonical({"checkpoint": checkpoint, "signature": signature.decode()}))


def check_higher_fork(full, verifier, trust, state, key, custody_key, custody, checkpoint, events):
    fork = full.parent / f"fork-{custody.name}"
    shutil.copytree(full, fork)
    manifest = json.loads((fork / "manifest.json").read_bytes())
    event_entry = next(item for item in manifest["objects"] if item["kind"] == "synthetic")
    changed = json.loads(events[14])
    changed["observed_at"] = "2026-01-01T00:00:00.0000000Z"
    branch, previous = chained(changed, json.loads(events[13])["record_hash"])
    extended, head = next_event(branch, 16, previous)
    ndjson = b"\n".join([*events[:14], branch, extended, b""])
    old = fork / "objects" / event_entry["sha256"]
    old.unlink()
    event_entry.update(sha256=sha256(ndjson).hexdigest(), size_bytes=len(ndjson))
    (fork / "objects" / event_entry["sha256"]).write_bytes(ndjson)
    manifest["stream"].update(head_sha256=head, last_seq="16")
    content = canonical(manifest)
    (fork / "manifest.json").write_bytes(content)
    (fork / "manifest.sig").write_bytes(sign(key, b"SX/MANIFEST/v1\0", content))
    signed = custody / "checkpoint-000000016.json"
    write_checkpoint(signed, custody_key, {**checkpoint, "last_seq": "16", "head_sha256": head})
    assert json.loads(run([verifier, fork, *trust]).stdout)["events"] == 16
    assert b"event chain diverges" in run([verifier, fork, *trust, "--checkpoint-state", state], accepted=False).stderr
    signed.unlink()


def check_chunked(bundle, verifier, trust, signer):
    args = [verifier, bundle, *trust]
    result = json.loads(run(args).stdout)
    assert result["completeness"] == "trusted-checkpoint-matched" and result["events"] == 10_200
    manifest_path, signature_path = bundle / "manifest.json", bundle / "manifest.sig"
    original, signature = manifest_path.read_bytes(), signature_path.read_bytes()
    manifest = json.loads(original)
    chunks = manifest["chunks"]
    assert manifest["format_version"] == 2
    assert [(item["first_seq"], item["last_seq"]) for item in chunks] == [
        ("1", "4096"), ("4097", "8192"), ("8193", "10200"),
    ]
    assert result["objects"] == len(chunks) + 1
    for malformed in ([chunks[1], chunks[0], chunks[2]], [chunks[0], chunks[0], chunks[2]]):
        content = canonical({**manifest, "chunks": malformed})
        manifest_path.write_bytes(content)
        signature_path.write_bytes(sign(signer, b"SX/MANIFEST/v2\0", content))
        run(args, accepted=False)
    manifest_path.write_bytes(original)
    signature_path.write_bytes(signature)

    middle = bundle / "objects" / chunks[1]["sha256"]
    moved = bundle.parent / "removed-chunk"
    middle.rename(moved)
    assert b"missing, extra, or duplicate" in run(args, accepted=False).stderr
    # Sign the incomplete list too so the verifier must reject its sequence gap.
    content = canonical({**manifest, "chunks": [chunks[0], chunks[2]]})
    manifest_path.write_bytes(content)
    signature_path.write_bytes(sign(signer, b"SX/MANIFEST/v2\0", content))
    assert b"invalid chunk sequence" in run(args, accepted=False).stderr
    moved.rename(middle)
    manifest_path.write_bytes(original)
    signature_path.write_bytes(signature)
    with middle.open("r+b") as file:
        first = file.read(1)
        file.seek(0)
        file.write(b"!")
    assert b"byte length or digest mismatch" in run(args, accepted=False).stderr
    with middle.open("r+b") as file:
        file.write(first)
    assert json.loads(run(args).stdout) == result
    print("chunked_evidence=10200_events_verified_with_latest_checkpoint_signed_gap_wrong_order_duplicate_and_tamper_rejected")


def scenario(args, root, dsn, sql):
    dotnet, agent, server_path, nats, verifier = (path.resolve(strict=True) for path in args)
    spool = root / "spool.db"
    settings = root / "receiver.json"
    config = root / "nats.conf"
    port = free_port()
    config.write_text(f'listen: "127.0.0.1:{port}"\n'
                      f'jetstream {{ store_dir: "{(root / "jetstream").as_posix()}"\n'
                      "sync_interval: always\nmax_file_store: 96MB\n}\n", encoding="utf-8")

    def cli(*args):
        return json.loads(run([dotnet, agent, *args]).stdout)

    s = cli("init", spool)
    cli("replay", spool, ROOT / "lab/fixtures/windows-detection.jsonl")
    head = cli("status", spool)["chain_head"]
    events = run([dotnet, agent, "peek", spool]).stdout.splitlines()
    custody = root / "custody"
    custody.mkdir()
    custody_key, custody_public = signing_identity(root, "checkpoint")
    checkpoint = [dotnet, server_path, "checkpoint", settings, dsn, custody_key, custody]
    root_ca, server, _, client, _, _ = certificates(root, s["agent_id"])
    enrollment = {
        "database": None, "rootCertificate": root_ca, "serverCertificate": server[0], "serverKey": server[1],
        "clientFingerprint": client[2], "workspaceId": s["workspace_id"], "agentId": s["agent_id"],
        "streamId": s["stream_id"], "genesisHead": s["genesis_head"], "jetStreamPort": port, "commitStatusDsn": str(dsn),
    }
    with process([nats, "-c", config], root / "nats.log", "Server is ready"):
        with receiver([str(dotnet), str(server_path)], root, enrollment) as endpoint:
            with process([dotnet, server_path, "worker", settings, dsn], root / "worker.log", "worker-ready"):
                run(checkpoint, accepted=False)
                assert list(custody.iterdir()) == []
                status, body = request(endpoint, root_ca, client, events[:12])
                assert status == 200 and len(json.loads(body)["receipts"]) == 12
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "12", "12 committed events")
                earlier = json.loads(run(checkpoint).stdout)
                assert earlier["last_sequence"] == 12 and earlier["head_sha256"] == json.loads(events[11])["record_hash"]
                submitted = cli("send-lab", spool, endpoint, root_ca, *client[:2])
                assert submitted["confirmed"] == 12 and submitted["broker_pending"] == 3
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "15", "15 committed events")
                assert cli("send-lab", spool, endpoint, root_ca, *client[:2])["confirmed"] == 3

    rules = root / "rules"
    rules.mkdir()
    source_rule = ROOT / "contracts/rules/lab-sequence.v1.json"
    shutil.copyfile(source_rule, rules / "r09.rule.json")
    auxiliary = {
        "schema_version": 1, "id": "SX-R21", "version": "1.0.0", "severity": "low", "required_sources": ["fixture"],
        "required_fields": [], "attack": [],
        "match": {"type": "network.connect", "where": {
            "op": "not", "conditions": [{"op": "eq", "field": "process.entity_id", "value": "absent"}]
        }},
    }
    (rules / "unknown.rule.json").write_text(json.dumps(auxiliary), encoding="utf-8")
    missing = dict(auxiliary, id="SX-R22", required_sources=["sysmon"])
    (rules / "missing.rule.json").write_text(json.dumps(missing), encoding="utf-8")
    analyze = [dotnet, server_path, "analyze", settings, dsn]
    report = run([*analyze, rules]).stdout
    assert run([*analyze, rules]).stdout == report
    parsed = json.loads(report)
    main = [item for item in parsed["alerts"] if item["rule"] == "SX-R09"]
    assert [[entry["sequence"] for entry in alert["evidence"]] for alert in main] == [[1, 3, 2], [10, 11, 12]]
    assert len({alert["id"] for alert in main}) == 2
    outcome = {rule["id"]: rule for rule in parsed["rules"]}
    assert outcome["SX-R09"]["unknown_events"] == 1
    assert outcome["SX-R21"]["unknown_events"] == 1
    assert outcome["SX-R22"]["missing_sources"] == ["sysmon"]
    assert outcome["SX-R22"]["status"] == "insufficient-coverage"
    broken = root / "bad-rule.json"
    bad = dict(auxiliary, match={"type": "network.connect",
                                "where": {"op": "eq", "field": "payload.port", "value": "8080"}})
    broken.write_text(json.dumps(bad), encoding="utf-8")
    run([*analyze, broken], accepted=False)
    print("detection=2_sequence_matches_boundary_distinct_actor_missing_source_and_unknown_checked")

    key, pub = signing_identity(root, "evidence")
    creator = "00000000-0000-4000-8000-000000000001"
    full, prefix = root / "full", root / "prefix"
    export = [dotnet, server_path, "export", settings, dsn, rules, key]
    signed = json.loads(run([*export, full, creator]).stdout)
    manifest = json.loads((full / "manifest.json").read_bytes())
    assert manifest["rule_pack_sha256"] == parsed["rule_pack_sha256"]
    unanchored = json.loads(run([verifier, full, pub, s["genesis_head"]]).stdout)
    assert unanchored["completeness"] == "external-anchor-unproven"
    verified = json.loads(run([verifier, full, pub, s["genesis_head"], head]).stdout)
    assert verified["events"] == 15 and verified["objects"] == 3
    assert verified["manifest_sha256"] == signed["manifest_sha256"]
    assert verified["completeness"] == "expected-head-matched"
    run([*export, prefix, creator, "12"])
    assert json.loads(run([verifier, prefix, pub, s["genesis_head"]]).stdout)["events"] == 12
    run([verifier, prefix, pub, s["genesis_head"], head], accepted=False)
    trust = [pub, s["genesis_head"], "--checkpoints", custody, custody_public]
    state = root / "verifier-state"
    state_file = state / "state.json"
    run([verifier, "init-checkpoint-state", state])
    run([verifier, "init-checkpoint-state", state], accepted=False)
    pinned = [*trust, "--checkpoint-state", state]
    assert json.loads(run([verifier, prefix, *trust]).stdout)["completeness"] == "trusted-checkpoint-matched"
    assert json.loads(run([verifier, prefix, *pinned]).stdout)["completeness"] == "trusted-checkpoint-state-matched"
    state12 = state_file.read_bytes()
    run([verifier, full, *trust], accepted=False)
    latest = json.loads(run(checkpoint).stdout)
    assert latest["last_sequence"] == 15 and latest["head_sha256"] == head
    latest_path = custody / latest["file"]
    original = latest_path.read_bytes()
    run(checkpoint, accepted=False)
    assert latest_path.read_bytes() == original
    assert len(list(custody.iterdir())) == 2
    assert json.loads(run([verifier, full, *trust]).stdout)["completeness"] == "trusted-checkpoint-matched"
    extra = full / "objects" / "temporary"
    extra.write_bytes(b"extra")
    run([verifier, full, *pinned], accepted=False)
    assert state_file.read_bytes() == state12
    extra.unlink()
    assert json.loads(run([verifier, full, *pinned]).stdout)["completeness"] == "trusted-checkpoint-state-matched"
    state15 = state_file.read_bytes()
    assert json.loads(state15)["remembered"]["last_seq"] == "15"
    archived = root / "saved-latest-checkpoint"
    latest_path.rename(archived)
    assert json.loads(run([verifier, prefix, *trust]).stdout)["events"] == 12
    assert b"checkpoint rollback" in run([verifier, prefix, *pinned], accepted=False).stderr
    archived.rename(latest_path)
    latest_claim = json.loads(original)["checkpoint"]
    write_checkpoint(latest_path, custody_key, {**latest_claim, "head_sha256": "0" * 64})
    assert b"checkpoint conflicts" in run([verifier, full, *pinned], accepted=False).stderr
    latest_path.write_bytes(original)
    check_higher_fork(full, verifier, trust, state, key, custody_key, custody, latest_claim, events)
    assert state_file.read_bytes() == state15
    archived_state = root / "saved-state"
    state_file.rename(archived_state)
    run([verifier, full, *pinned], accepted=False)
    archived_state.rename(state_file)
    stale = run([verifier, prefix, *trust], accepted=False)
    assert b"latest trusted checkpoint does not match" in stale.stderr
    run([verifier, full, *trust[:-1], pub], accepted=False)
    latest_path.write_bytes(original.replace(head.encode(), b"0" * 64))
    run([verifier, full, *trust], accepted=False)
    latest_path.write_bytes(original)
    renamed = custody / "checkpoint-000000016.json"
    latest_path.rename(renamed)
    run([verifier, full, *trust], accepted=False)
    renamed.rename(latest_path)
    wrong_pub = root / "wrong.sec1"
    wrong_pub.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
    run([verifier, full, *trust[:-1], wrong_pub], accepted=False)
    run([verifier, full, wrong_pub, s["genesis_head"], head], accepted=False)
    run([verifier, full, pub, "0" * 64, head], accepted=False)
    object_path = full / "objects" / next(o["sha256"] for o in manifest["objects"] if o["kind"] == "synthetic")
    data = object_path.read_bytes()
    lines = data.splitlines(keepends=True)
    object_path.write_bytes(b"".join([lines[1], lines[0], *lines[2:]]))
    run([verifier, full, pub, s["genesis_head"], head], accepted=False)
    object_path.write_bytes(data[:-1])
    run([verifier, full, pub, s["genesis_head"], head], accepted=False)
    object_path.write_bytes(data)
    (full / "objects" / "extra").write_text("extra", encoding="utf-8")
    run([verifier, full, pub, s["genesis_head"], head], accepted=False)
    (full / "objects" / "extra").unlink()
    print("evidence=15_events_signed_and_verified_wrong_key_wrong_genesis_reorder_truncation_extra_and_wrong_head_rejected")
    print("checkpoint=committed_12_and_15_signed_separately_latest_selected_stale_prefix_tampering_and_overwrite_rejected")
    print("checkpoint_state=12_to_15_advanced_only_after_verification_rollback_same_sequence_conflict_higher_fork_and_missing_state_rejected")

    successor_key, successor_public = signing_identity(root, "successor")
    next_custody = root / "successor-custody"
    next_custody.mkdir()
    next_checkpoint = [dotnet, server_path, "checkpoint", settings, dsn, successor_key, next_custody]
    assert json.loads(run(next_checkpoint).stdout)["last_sequence"] == 15
    proof = root / "transition.json"
    transition = [dotnet, server_path, "checkpoint-key-transition", settings, dsn, custody_key, successor_key, proof]
    record = json.loads(run(transition).stdout)
    assert record["last_sequence"] == 15 and record["head_sha256"] == head
    run(transition, accepted=False)
    next_trust = [pub, s["genesis_head"], "--checkpoints", next_custody, successor_public]
    next_pinned = [*next_trust, "--checkpoint-state", state]
    switch = [*next_pinned, "--key-transition", proof, custody_public]
    assert b"requires a signed transition" in run([verifier, full, *next_pinned], accepted=False).stderr
    assert state_file.read_bytes() == state15
    proof_original = proof.read_bytes()
    proof.write_bytes(proof_original.replace(head.encode(), b"0" * 64))
    run([verifier, full, *switch], accepted=False)
    proof.write_bytes(proof_original)
    run([verifier, full, *switch[:-1], wrong_pub], accepted=False)
    stale_transition = {**json.loads(proof_original)["transition"], "last_seq": "12",
                        "head_sha256": earlier["head_sha256"]}
    stale_bytes = canonical(stale_transition)
    domain = b"SX/CHECKPOINT-KEY/v1\0"
    proof.write_bytes(canonical({"transition": stale_transition,
                                 "old_signature": sign(custody_key, domain, stale_bytes).decode(),
                                 "new_signature": sign(successor_key, domain, stale_bytes).decode()}))
    assert b"does not match the remembered checkpoint" in run([verifier, full, *switch], accepted=False).stderr
    proof.write_bytes(proof_original)
    assert state_file.read_bytes() == state15
    assert json.loads(run([verifier, full, *switch]).stdout)["completeness"] == "trusted-checkpoint-state-matched"
    assert json.loads(state_file.read_bytes())["remembered"]["enrollment"]["checkpoint_key_sha256"] == record["new_key_sha256"]
    assert json.loads(run([verifier, full, *switch]).stdout)["events"] == 15
    run([verifier, full, *pinned], accepted=False)
    archived_new = root / "saved-new-latest"
    next_15 = next_custody / "checkpoint-000000015.json"
    next_15.rename(archived_new)
    next_12 = next_custody / "checkpoint-000000012.json"
    write_checkpoint(next_12, successor_key, json.loads((custody / earlier["file"]).read_bytes())["checkpoint"])
    assert b"checkpoint rollback" in run([verifier, prefix, *next_pinned], accepted=False).stderr
    next_12.unlink()
    archived_new.rename(next_15)
    check_higher_fork(full, verifier, next_trust, state, key, successor_key, next_custody, latest_claim, events)
    print("checkpoint_rotation=dual_signatures_bound_to_remembered_head_rollback_old_key_unsigned_switch_and_new_key_fork_rejected")

    tail = head
    with process([nats, "-c", config], root / "nats-large.log", "Server is ready"):
        with receiver([str(dotnet), str(server_path)], root, enrollment) as endpoint:
            with process([dotnet, server_path, "worker", settings, dsn], root / "worker-large.log", "worker-ready"):
                for start in range(16, 10_201, 60):
                    batch = []
                    for sequence in range(start, min(start + 60, 10_201)):
                        event, tail = next_event(events[0], sequence, tail)
                        batch.append(event)
                    status, body = request(endpoint, root_ca, client, batch)
                    assert status == 200 and len(json.loads(body)["receipts"]) == len(batch)
                wait_until(lambda: sql("SELECT last_sequence FROM sentinelx_lab.stream_state;") == "10200",
                           "10,200 committed events", timeout=120)
    large = root / "chunked"
    assert json.loads(run(next_checkpoint).stdout)["head_sha256"] == tail
    assert json.loads(run([*export, large, creator], timeout=120).stdout)["last_sequence"] == 10_200
    check_chunked(large, verifier, next_trust, key)
    assert json.loads(run([verifier, large, *next_pinned]).stdout)["completeness"] == "trusted-checkpoint-state-matched"
    assert json.loads(state_file.read_bytes())["remembered"]["last_seq"] == "10200"
    return parsed


def main():
    parser = argparse.ArgumentParser()
    for argument in ("dotnet", "agent", "receiver", "nats_server", "postgres_bin", "verifier"):
        parser.add_argument(argument, type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sx-evidence-") as directory:
        root = Path(directory)
        with postgres(args.postgres_bin.resolve(strict=True), root) as (dsn, sql):
            report = scenario((args.dotnet, args.agent, args.receiver, args.nats_server, args.verifier), root, dsn, sql)
    if args.report:
        with args.report.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)


if __name__ == "__main__":
    main()
