"""Build SentinelX and run the complete Windows fixture suite against local dependencies."""

import argparse
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    for option in ("dotnet", "rust-release", "nats-server", "postgres-bin"):
        parser.add_argument("--" + option, required=True, type=Path)
    parser.add_argument("--browser", default="chrome")
    parser.add_argument("--full-outage", action="store_true", help="Run the ten-minute P04 outage in place of the short test")
    args = parser.parse_args()
    dotnet, rust, nats, postgres = (
        path.resolve(strict=True) for path in (args.dotnet, args.rust_release, args.nats_server, args.postgres_bin)
    )
    app = ROOT / "src"
    agent = app / "windows/SentinelX.Agent.Cli"
    receiver = app / "server/SentinelX.LabReceiver"
    vectors = ROOT / "tools/phase1/dotnet"
    agent_dll = agent / "bin/Release/net10.0-windows/SentinelX.Agent.Cli.dll"
    receiver_dll = receiver / "bin/Release/net10.0/SentinelX.LabReceiver.dll"
    vectors_dll = vectors / "bin/Release/net10.0/Phase1.dll"
    tests = ROOT / "tests/integration"
    env = dict(os.environ, DOTNET_GENERATE_ASPNET_CERTIFICATE="false", DOTNET_CLI_TELEMETRY_OPTOUT="true",
               SENTINELX_BROWSER_CHANNEL=args.browser)

    def run(label, *command, cwd=ROOT):
        print(label, flush=True)
        subprocess.run([*map(str, command)], check=True, cwd=cwd, env=env)

    for project in (vectors / "Phase1.csproj", ROOT / "tools/sysmon-lab/SentinelX.SysmonFixture.csproj",
                    agent / "SentinelX.Agent.Cli.csproj", receiver / "SentinelX.LabReceiver.csproj"):
        run(f"Restoring {project.stem}", dotnet, "restore", project, "--locked-mode")
        run(f"Building {project.stem}", dotnet, "build", project, "-c", "Release", "--no-restore", "--nologo")

    run("Contracts and cross-language signatures", sys.executable, ROOT / "tools/phase1/check_contracts.py",
        "--dotnet", dotnet, "--assembly", vectors_dll, "--rust", rust / "sentinelx-phase1-vectors.exe")
    run("SQLite replay and crash recovery", sys.executable, tests / "check_replay_spool.py", dotnet, agent_dll)
    run("mTLS receipts and certificate revocation", sys.executable, tests / "check_lab_transport.py",
        dotnet, agent_dll, receiver_dll)
    run("NTFS integrity and signed baseline", sys.executable, tests / "check_file_integrity.py", dotnet, agent_dll)
    base = (dotnet, agent_dll, receiver_dll, nats, postgres)
    run("JetStream and PostgreSQL recovery", sys.executable, tests / "check_jetstream_ingest.py", *base)
    run("Spool retention through broker loss and PostgreSQL commit", sys.executable, tests / "check_commit_receipts.py", *base)
    run("JetStream saturation and committed-prefix recovery", sys.executable, tests / "check_broker_trim.py", *base)
    outage_options = ["--full"] if args.full_outage else []
    run("Offline spool, automatic retry and concurrent capture", sys.executable, tests / "check_outage_recovery.py",
        *base, *outage_options)
    run("Independent streams, saturation and agent heartbeat", sys.executable, tests / "check_fleet.py", *base)
    run("Delayed PubAck and per-enrollment backpressure recovery", sys.executable, tests / "check_backpressure.py", *base)
    run("Lost publication receipt with receiver, broker and worker restarts", sys.executable,
        tests / "check_receipt_restart.py", *base)
    run("Process attribution graph", sys.executable, tests / "check_process_graph.py", *base)
    run("Rules and independent evidence verification", sys.executable, tests / "check_detection_evidence.py",
        *base, rust / "sentinelx-verify.exe")
    run("Backup restore, evidence and certificate revocation", sys.executable, tests / "check_backup_restore.py",
        *base, rust / "sentinelx-verify.exe")
    run("Sysmon projection, restart, correlation and evidence", sys.executable, tests / "check_sysmon_capture.py",
        dotnet, agent_dll, "--pipeline", receiver_dll, nats, postgres, rust / "sentinelx-verify.exe")
    run("Live R09 checkpoint and late review", sys.executable, tests / "check_live_correlation.py", *base)
    run("Signed live windows, watermark and result cursor", sys.executable, tests / "check_live_windows.py", *base)
    run("Fleet commit deadline and log delay", sys.executable, tests / "check_fleet_deadline.py")
    window_check = (sys.executable, ROOT / "tools/benchmark_fleet.py", dotnet, receiver_dll, nats, postgres,
                    "--partitions", "2", "--rate", "180", "--seconds", "5", "--request-batch", "24",
                    "--fixture-seed", "1215")
    run("R09 window exact evidence", *window_check, "--window-r09")
    run("Mixed rules exact evidence", *window_check, "--mixed-rules")
    run("Linux audit fixture read", rust / "sentinelx-audit-replay.exe", ROOT / "lab/fixtures/linux-audit-synthetic.log")
    run("Console build", "npm.cmd", "run", "build", cwd=app / "console")
    run("Browser console checks", "npm.cmd", "test", cwd=app / "console")
    print("All local fixture checks passed.")


if __name__ == "__main__":
    main()
