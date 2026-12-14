"""Contract checks and two-way signature vectors for the Phase 1 tools."""

import argparse
from copy import deepcopy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[2]
ID_A = "00000000-0000-4000-8000-000000000001"
ID_B = "00000000-0000-4000-8000-000000000002"
TIME = "2026-12-07T01:00:00.1234567Z"
UINT64_LIMIT = (1 << 64) - 1


def read_json(raw):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate key: {key}")
            result[key] = value
        return result

    def safe_integer(raw_number):
        number = int(raw_number)
        if abs(number) > (1 << 53) - 1:
            raise ValueError("unsafe JSON integer")
        return number

    def reject_number(_):
        raise ValueError("expected an integer or decimal string")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_int=safe_integer, parse_float=reject_number,
                      parse_constant=reject_number)


def validator(relative_path):
    schema = read_json((ROOT / "contracts" / relative_path).read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def check_uint64(value):
    if int(value) > UINT64_LIMIT:
        raise ValueError("sequence exceeds uint64")


def check_time(value):
    # The schema checks the fixed seven fractional digits. Verify the calendar as well.
    datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")


def event_checks(event):
    check_uint64(event["agent_seq"])
    if event["event_id"] != f'{event["agent_id"]}/{event["stream_id"]}/{event["agent_seq"]}':
        raise ValueError("event identity components do not agree")
    for value in (event["event_time"], event["observed_at"]):
        check_time(value)
    if "record_id" in event["source"]:
        check_uint64(event["source"]["record_id"])
    if "created_at" in event.get("process", {}):
        check_time(event["process"]["created_at"])
    if event["source"]["kind"] == "fixture" and event["data_class"] != "synthetic":
        raise ValueError("fixture cannot claim an observed data class")


def rule_checks(rule):
    match = rule["match"]
    steps = match.get("sequence", [match.get("count", match.get("event", match))])
    if "group_by" in match and not {"agent_id", "boot_id"} <= set(match["group_by"]):
        raise ValueError("a window must group by agent and boot")

    numeric_fields = {"process.pid", "payload.port"}
    payload_fields = {
        "process.start": {"payload.image_origin"},
        "process.exit": {"payload.image_origin"},
        "file.create": {"payload.scope"},
        "file.modify": {"payload.scope"},
        "network.connect": {"payload.scope", "payload.port"},
        "registry.change": {"payload.target_class", "payload.operation"},
        "source.health": {"payload.status"},
    }
    nodes = 0

    def check_condition(condition, event_type, depth):
        nonlocal nodes
        nodes += 1
        if nodes > 128 or depth > 12:
            raise ValueError("rule exceeds AST budget")
        if "field" not in condition:
            for child in condition["conditions"]:
                check_condition(child, event_type, depth + 1)
            return
        field = condition["field"]
        if field.startswith("payload.") and field not in payload_fields[event_type]:
            raise ValueError(f"field {field} is unavailable on {event_type}")
        values = condition.get("values", [condition["value"]] if "value" in condition else [])
        expected_type = int if field in numeric_fields else str
        if any(type(value) is not expected_type for value in values):
            raise ValueError(f"invalid value type for {field}")

    for step in steps:
        check_condition(step["where"], step["type"], 1)
    if "ancestor" in match:
        check_condition(match["ancestor"], "process.start", 1)
    distinct = match.get("distinct_by", "")
    if distinct.startswith("payload.") and distinct not in payload_fields[match["count"]["type"]]:
        raise ValueError("distinct field unavailable for this event type")


def manifest_checks(manifest):
    check_time(manifest["created_at"])
    stream = manifest["stream"]
    for field in ("first_seq", "last_seq"):
        check_uint64(stream[field])
    if int(stream["first_seq"]) > int(stream["last_seq"]):
        raise ValueError("invalid evidence range")
    hashes = [item["sha256"] for item in manifest["objects"]]
    if hashes != sorted(set(hashes)):
        raise ValueError("objects must be sorted by unique digest")
    if sum(item["size_bytes"] for item in manifest["objects"]) > 1 << 30:
        raise ValueError("evidence exceeds size budget")


def run_contracts():
    event_schema = validator("events/envelope.v1.schema.json")
    rule_schema = validator("rules/rule.v1.schema.json")
    manifest_schema = validator("evidence/manifest.v1.schema.json")
    checkpoint_schema = validator("evidence/checkpoint.v1.schema.json")
    transition_schema = validator("evidence/checkpoint-key-transition.v1.schema.json")
    event = {
        "schema_version": 1, "event_id": f"{ID_A}/{ID_B}/1", "workspace_id": ID_B,
        "agent_id": ID_A, "stream_id": ID_B, "agent_seq": "1", "boot_id": ID_A,
        "event_time": TIME, "observed_at": TIME,
        "source": {"kind": "fixture", "provider": "SentinelX", "event_code": 1, "event_version": 1},
        "type": "process.start", "process": {"pid": 42, "image_basename": "SentinelX.Fixture.exe"},
        "quality": {"identity": "unknown", "loss": "unknown", "clock": "estimated"},
        "data_class": "synthetic", "collection_policy_version": "lab-v1",
        "payload": {"image_origin": "approved-lab"}, "previous_hash": "0" * 64, "record_hash": "1" * 64,
    }
    rule = read_json((ROOT / "contracts/rules/lab-sequence.v1.json").read_bytes())
    examples = ROOT / "contracts/rules/lab-extended"
    manifest = {
        "format_version": 1, "workspace_id": ID_A, "case_id": ID_B, "creator_id": ID_A, "created_at": TIME,
        "stream": {"agent_id": ID_A, "stream_id": ID_B, "first_seq": "1", "last_seq": "2", "head_sha256": "0" * 64},
        "anchor": {"kind": "absent"}, "policy_sha256": "1" * 64, "rule_pack_sha256": "2" * 64,
        "objects": [{"sha256": "3" * 64, "size_bytes": 42, "kind": "synthetic"}],
    }
    checkpoint = {"checkpoint": {
        "format_version": 1, "workspace_id": ID_A, "agent_id": ID_A, "stream_id": ID_B,
        "genesis_sha256": "0" * 64, "last_seq": "100000000", "head_sha256": "1" * 64,
    }, "signature": "A" * 86}
    transition = {"transition": {**checkpoint["checkpoint"], "old_key_sha256": "2" * 64, "new_key_sha256": "3" * 64},
                  "old_signature": "A" * 86, "new_signature": "B" * 86}

    checks = 0
    for schema, check, valid, mutations in (
        (event_schema, event_checks, event, [
            lambda value: value["payload"].update(command_line="sensitive fixture"),
            lambda value: value["process"].update(image_basename="C:/file.exe"),
            lambda value: value.update(event_id=f"{ID_A}/{ID_B}/2"),
            lambda value: value.update(event_id=f"{ID_A}/{ID_B}/18446744073709551616", agent_seq="18446744073709551616"),
            lambda value: value.update(event_time="2026-99-31T01:00:00.1234567Z"),
            lambda value: value["source"].update(kind="sysmon"),
            lambda value: value.update(data_class="approved-device"),
        ]),
        (rule_schema, rule_checks, rule, [
            lambda value: value["match"].update(within_seconds=601),
            lambda value: value["match"].update(group_by=["agent_id", "process.entity_id"]),
            lambda value: value["match"]["sequence"][0]["where"].update(value=42),
            lambda value: value["match"]["sequence"][0]["where"].update(field="payload.port"),
            lambda value: value["match"]["sequence"][0]["where"].update(op="execute"),
        ]),
        (rule_schema, rule_checks, read_json((examples / "count.rule.json").read_bytes()), [
            lambda value: value["match"].update(at_least=1),
            lambda value: value["match"].update(at_least=33),
            lambda value: value["match"].update(group_by=["agent_id", "process.entity_id"]),
        ]),
        (rule_schema, rule_checks, read_json((examples / "distinct.rule.json").read_bytes()), [
            lambda value: value["match"].update(distinct_by="payload.port"),
            lambda value: value["match"].update(distinct_by="agent_id"),
        ]),
        (rule_schema, rule_checks, read_json((examples / "ancestor.rule.json").read_bytes()), [
            lambda value: value["match"].update(max_depth=9),
            lambda value: value["match"]["ancestor"].update(field="payload.port"),
            lambda value: value["match"]["ancestor"].update(value="100"),
        ]),
        (manifest_schema, manifest_checks, manifest, [
            lambda value: value["objects"][0].update(path="../../outside"),
            lambda value: value["objects"].append(value["objects"][0]),
            lambda value: value["stream"].update(first_seq="3"),
            lambda value: value.update(anchor={"kind": "trusted"}),
        ]),
        (checkpoint_schema, lambda _: None, checkpoint, [
            lambda value: value["checkpoint"].update(last_seq="100000001"),
            lambda value: value["checkpoint"].update(last_seq="01"),
            lambda value: value["checkpoint"].pop("stream_id"),
            lambda value: value.update(signature="A" * 86 + "="),
        ]),
        (transition_schema, lambda _: None, transition, [
            lambda value: value["transition"].update(last_seq="0"),
            lambda value: value["transition"].pop("new_key_sha256"),
            lambda value: value.pop("old_signature"),
        ]),
    ):
        schema.validate(valid)
        check(valid)
        checks += 1
        for mutate in mutations:
            invalid = deepcopy(valid)
            mutate(invalid)
            try:
                schema.validate(invalid)
                check(invalid)
            except (ValidationError, ValueError):
                checks += 1
            else:
                raise AssertionError(f"{schema.schema['$id']} accepted an invalid contract")

    for invalid in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1.5}', b'{"a":9007199254740992}'):
        try:
            read_json(invalid)
        except ValueError:
            checks += 1
        else:
            raise AssertionError("invalid JSON accepted")
    print(f"contract_checks={checks}")
    return manifest


def run_vectors(dotnet, assembly, rust, manifest):
    csharp = [str(dotnet), str(assembly)]
    rust = [str(rust)]

    def run(command, *arguments, accepted=True):
        result = subprocess.run([*command, *map(str, arguments)], capture_output=True, timeout=15)
        if (result.returncode == 0) != accepted:
            raise AssertionError(f"{command[0]} {arguments[0]} returned {result.returncode}: {result.stderr!r}")

    with TemporaryDirectory(prefix="sx-vectors-") as path:
        folder = Path(path)
        raw, canonical, other = (folder / name for name in ("input.json", "csharp.json", "rust.json"))
        marker = '{"\\ufb33":1, "\\ud83d\\ude00": 2, "\\u20ac": {}, "\\u000d": "CR", "1": "A"}'
        golden = ('{"\\r":"CR","1":"A","€":{},"😀":2,"דּ":1}').encode("utf-8")
        raw.write_text(marker, encoding="utf-8")
        for tool, output in ((csharp, canonical), (rust, other)):
            run(tool, "jcs", raw, output)
            if output.read_bytes() != golden:
                raise AssertionError("JCS Unicode key ordering differs from the golden vector")
        print("jcs_unicode=both-match-golden")

        raw.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        run(csharp, "jcs", raw, canonical)
        run(rust, "jcs", raw, other)
        if canonical.read_bytes() != other.read_bytes():
            raise AssertionError("JCS manifest bytes differ")
        print(f"manifest_sha256={hashlib.sha256(canonical.read_bytes()).hexdigest()}")

        pub, sig = folder / "public.sec1", folder / "signature.p1363"
        modified = folder / "modified.json"
        modified.write_bytes(canonical.read_bytes().replace(b'"size_bytes":42', b'"size_bytes":43'))
        if modified.read_bytes() == canonical.read_bytes():
            raise AssertionError("tamper fixture was not changed")
        for signer, verifier in ((csharp, rust), (rust, csharp)):
            run(signer, "sign-vector", canonical, pub, sig)
            if sig.stat().st_size != 64:
                raise AssertionError("unexpected P1363 signature length")
            run(verifier, "verify-vector", canonical, pub, sig)
            run(verifier, "verify-vector", modified, pub, sig, accepted=False)
            sig.write_bytes(sig.read_bytes()[:-1])
            run(verifier, "verify-vector", canonical, pub, sig, accepted=False)
        raw.write_bytes(b'{"a":1,"a":2}')
        run(csharp, "jcs", raw, canonical, accepted=False)
        raw.write_bytes(b'{"a":"\\ud800"}')
        run(csharp, "jcs", raw, canonical, accepted=False)
        print("p1363_cross_language=2 accepted_valid / 4 rejected_tamper_or_length")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dotnet", type=Path)
    parser.add_argument("--assembly", type=Path)
    parser.add_argument("--rust", type=Path)
    args = parser.parse_args()
    manifest = run_contracts()
    if args.dotnet or args.assembly or args.rust:
        if not all((args.dotnet, args.assembly, args.rust)):
            parser.error("provide all three paths to run the interoperability vectors")
        run_vectors(args.dotnet, args.assembly, args.rust, manifest)


if __name__ == "__main__":
    main()
