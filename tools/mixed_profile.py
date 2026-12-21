"""Deterministic synthetic Sysmon workload and independent findings oracle."""

from collections import Counter
from hashlib import sha256
import json
from uuid import UUID, uuid5

from benchmark_live import ROOT, synthetic_records
from check_jetstream_ingest import chained
from check_lab_transport import canonical


def records(identity, count, base):
    head = identity["genesis_head"]
    parent = None
    for index, raw in enumerate(synthetic_records(identity, count, base)):
        event = json.loads(raw)
        group, step = divmod(index, 3)
        block, member = divmod(group, 6)
        event["boot_id"] = str(uuid5(UUID(identity["boot_id"]), str(block)))
        process = event["process"]
        process["image_basename"] = "Fixture" + "AABCCA"[member] + ".exe"
        if step == 0:
            if member:
                process.update(parent_pid=parent["pid"], parent_source_guid=parent["source_guid"],
                               parent_created_at=parent["created_at"])
            parent = process
        encoded, head = chained(event, head)
        yield encoded


def rules(folder, *, extended):
    folder.mkdir()
    source = ROOT / "contracts/rules"
    definitions = [json.loads((source / "sysmon-lab-sequence.v1.json").read_bytes())]
    kinds = ("count", "distinct", "ancestor") if extended else ()
    for kind in kinds:
        rule = json.loads((source / "lab-extended" / f"{kind}.rule.json").read_bytes())
        rule["required_sources"] = ["sysmon"]
        rule["version"] = "1.1.0"
        if kind == "distinct":
            rule["match"]["distinct_by"] = "process.image_basename"
        if kind == "ancestor":
            rule["match"]["ancestor"] = {"op": "eq", "field": "payload.image_origin", "value": "user-writable"}
        definitions.append(rule)
    for rule in definitions:
        (folder / f'{rule["id"]}.rule.json').write_bytes(canonical(rule))
    return sha256(canonical(sorted(definitions, key=lambda rule: rule["id"]))).hexdigest()


def expected(count, *, extended):
    distinct = {3: (1, 2, 3), 4: (1, 2, 4), 5: (2, 4, 5)}
    expected = set()
    for group in range(count // 3):
        block, member = divmod(group, 6)
        first = group * 3 + 1
        expected.add(("SX-R09", first + 2, (first, first + 1, first + 2)))
        if not extended:
            continue
        if member > 0:
            expected.add(("SX-R32", first + 1, (first - 3, first + 1)))
        if member >= 2:
            expected.add(("SX-R30", first, (first - 6, first - 3, first)))
        if member in distinct:
            evidence = tuple((block * 6 + offset) * 3 + 1 for offset in distinct[member])
            expected.add(("SX-R31", first, evidence))
    return expected


def verify(sql, database, size, *, extended):
    actual = sql("""
        SELECT body->>'rule',seq,
            (SELECT string_agg(entry->>'sequence',',' ORDER BY ordinal)
             FROM jsonb_array_elements(body->'evidence') WITH ORDINALITY AS evidence(entry,ordinal))
        FROM sentinelx_lab.window_output WHERE kind='finding';
        """, database).splitlines()
    findings = set()
    for line in actual:
        rule, seq, evidence = line.split("|")
        findings.add((rule, int(seq), tuple(map(int, evidence.split(",")))))
    required = expected(size, extended=extended)
    assert len(actual) == len(findings) and findings == required, (
        f"{database}: {len(required - findings)} missing, {len(findings - required)} unexpected, "
        f"{len(actual) - len(findings)} duplicate findings"
    )
    assert sql("SELECT count(*) FROM sentinelx_lab.window_output WHERE kind='review';", database) == "0"
    return Counter(rule for rule, _, _ in findings)
