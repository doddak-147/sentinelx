"""Verify the Windows allowlist, signed baseline and read-only file comparison."""

import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from check_jetstream_ingest import run


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dotnet", type=Path)
    parser.add_argument("agent", type=Path)
    args = parser.parse_args()
    command = [args.dotnet.resolve(strict=True), args.agent.resolve(strict=True)]

    def call(*args, accepted=True):
        stdout = run([*command, *args], accepted=accepted).stdout
        return json.loads(stdout) if accepted else None

    with TemporaryDirectory(prefix="sx-integrity-") as temporary:
        parent = Path(temporary).resolve(strict=True)
        approved = parent / "observed"
        approved.mkdir()
        allowlist, signer, public, baseline = (
            parent / name for name in ("allowlist.json", "signer.key", "public.sec1", "baseline.json")
        )
        key = ec.generate_private_key(ec.SECP256R1())
        signer.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        public.write_bytes(key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
        for name in ("stable.txt", "updated.txt", "removed.txt", "linked.txt"):
            (approved / name).write_bytes(b"hello")
        allowlist.write_text(json.dumps(["stable.txt", "updated.txt", "removed.txt", "added.txt", "linked.txt"]),
                             encoding="utf-8")
        assert call("integrity-baseline", approved, allowlist, signer, baseline)["files"] == 5
        assert call("integrity-check", approved, baseline, public)["verdict"] == "pass"
        (approved / "updated.txt").write_bytes(b"world")
        (approved / "removed.txt").unlink()
        (approved / "added.txt").write_bytes(b"added")
        (approved / "linked.txt").unlink()
        exterior = parent / "exterior.txt"
        exterior.write_bytes(b"must not read this as an allowlisted file")
        os.link(exterior, approved / "linked.txt")
        report = call("integrity-check", approved, baseline, public)
        records = {record["path"]: record for record in report["records"]}
        assert report["verdict"] == "fail"
        assert records["stable.txt"]["status"] == "unchanged"
        assert "content" in records["updated.txt"]["differences"]
        assert records["removed.txt"]["status"] == "deleted" and records["added.txt"]["status"] == "created"
        assert records["linked.txt"]["status"] == "unknown" and records["linked.txt"]["observed"] == "unsupported-identity"
        assert exterior.read_bytes() == b"must not read this as an allowlisted file"
        assert json.loads(baseline.read_bytes())["baseline"]["samples"]
        other = parent / "other"
        other.mkdir()
        call("integrity-check", other, baseline, public, accepted=False)
        altered = json.loads(baseline.read_bytes())
        altered["baseline"]["samples"][0]["status"] = "present"
        (parent / "altered.json").write_text(json.dumps(altered), encoding="utf-8")
        call("integrity-check", approved, parent / "altered.json", public, accepted=False)
        allowlist.write_text('["../exterior.txt"]', encoding="utf-8")
        call("integrity-baseline", approved, allowlist, signer, parent / "bad-baseline.json", accepted=False)
        assert not (parent / "bad-baseline.json").exists()
        print("integrity=pass_then_modified_created_deleted_and_hardlink_unknown_signed_scope_and_traversal_validated")


if __name__ == "__main__":
    main()
