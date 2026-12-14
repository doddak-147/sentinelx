"""Generate a local CycloneDX SBOM from SentinelX lockfiles and .NET build manifests."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
PROJECTS = (
    "src/server/SentinelX.LabReceiver/bin/Release/net10.0/SentinelX.LabReceiver.deps.json",
    "src/windows/SentinelX.Agent.Cli/bin/Release/net10.0-windows/SentinelX.Agent.Cli.deps.json",
    "tools/phase1/dotnet/bin/Release/net10.0/Phase1.deps.json",
    "tools/sysmon-lab/bin/Release/net10.0-windows/SentinelX.Fixture.deps.json",
)
LOCKFILES = (
    "src/console/package-lock.json",
    "src/console/package.json",
    "tools/phase1/rust/Cargo.lock",
    "tools/phase1/rust/Cargo.toml",
    "tools/phase1/requirements.txt",
    "tests/integration/requirements-jetstream.txt",
    "src/server/SentinelX.LabReceiver/packages.lock.json",
    "src/windows/SentinelX.Agent.Cli/packages.lock.json",
    "src/shared/SentinelX.LabTransport/packages.lock.json",
    "tools/phase1/dotnet/packages.lock.json",
    "tools/sysmon-lab/packages.lock.json",
)


def create(syft, output):
    with TemporaryDirectory(prefix="sx-sbom-") as temporary:
        stage = Path(temporary).resolve()
        inventory = stage / "SentinelX"
        for relative in PROJECTS + LOCKFILES:
            target = inventory / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target)
        report = subprocess.run([syft, "scan", "dir:SentinelX", "-o", "cyclonedx-json", "--quiet"],
                                cwd=stage, env=dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE="false"),
                                check=True, capture_output=True, timeout=120)
        bom = json.loads(report.stdout)
        for component in bom["components"]:
            for evidence in component.get("properties", []):
                if evidence["name"].startswith("syft:location:") and evidence["name"].endswith(":path"):
                    location = Path(evidence["value"])
                    if location.is_absolute():
                        evidence["value"] = location.resolve().relative_to(inventory).as_posix()
        if inventory.as_posix() in json.dumps(bom):
            raise ValueError("SBOM still contains an absolute staging path")
    if bom["bomFormat"] != "CycloneDX":
        raise ValueError("Unexpected SBOM output format")
    packages = {item["purl"].split(":", 1)[1].split("/", 1)[0] for item in bom["components"] if item.get("purl")}
    if not {"cargo", "npm", "nuget", "pypi"} <= packages:
        raise ValueError(f"Missing a required dependency ecosystem in {packages}")
    with output.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(bom, handle, indent=2)
        handle.write("\n")
    print(f'{bom["bomFormat"]} {bom["specVersion"]}: {len(bom["components"])} components, {", ".join(sorted(packages))}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("syft", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    create(args.syft.resolve(strict=True), args.output.resolve())


if __name__ == "__main__":
    main()
