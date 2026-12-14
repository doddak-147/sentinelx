"""Read-only Linux capability inventory for the approved development VM."""

import json
from pathlib import Path
import platform
import socket


def path_state(path):
    try:
        Path(path).stat()
        return "present"
    except FileNotFoundError:
        return "not-found"
    except PermissionError:
        return "permission-denied"


def main():
    if platform.system() != "Linux":
        print(json.dumps({"status": "linux-kernel-required", "os": platform.system()}))
        return

    effective = None
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("CapEff:"):
                effective = int(line.split()[1], 16)
                break
    except (FileNotFoundError, PermissionError):
        pass

    tracepoint = "events/sched/sched_process_exec/id"
    caps = {"CAP_BPF": 39, "CAP_PERFMON": 38, "CAP_SYS_ADMIN": 21}
    print(json.dumps({
        "status": "read-only-probe",
        "kernel": platform.release(),
        "arch": platform.machine(),
        "btf_vmlinux": path_state("/sys/kernel/btf/vmlinux"),
        "exec_tracepoint": {root: path_state(f"{root}/{tracepoint}")
                            for root in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")},
        "effective_capabilities": {name: None if effective is None else bool(effective & 1 << bit)
                                   for name, bit in caps.items()},
        "audit_netlink_constant_available": hasattr(socket, "AF_NETLINK"),
        "auditd_service_hint": path_state("/run/auditd.pid"),
    }, indent=2))


if __name__ == "__main__":
    main()
