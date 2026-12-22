#!/usr/bin/env python3
"""Sample verifier processes every 100 ms on Linux. Start before the load generator.

Run sar concurrently on the verifier, then export its UTC samples after the run:
  d=diagnostics/verifier-system
  mkdir -p "$d"
  LC_ALL=C sar -o "$d/sar.bin" 1 >/dev/null & sar_pid=$!
  mapfile -t pids < fixture/pids
  python3 sample.py "${pids[@]}" & sample_pid=$!
  # Run the client matrix. Stop both collectors after the last window.
  kill -TERM "$sample_pid" "$sar_pid"
  wait "$sample_pid"
  wait "$sar_pid" || true
  LC_ALL=C sadf -d "$d/sar.bin" -- -u > "$d/cpu.csv"
"""

import argparse
import csv
import os
from pathlib import Path
import signal
import subprocess
import threading
import time

PORTS = {
    "restful": 8082, "restful-rust": 8083,
    "builtin": 8080, "builtin-rust": 8180,
    "grpc-kbs": 8081, "grpc-kbs-rust": 8181,
    "grpc": 50004, "grpc-rust": 51004,
}


def bindings(args):
    if args.systemd_prefix is not None:
        if args.units:
            raise ValueError("Choose explicit PIDs or a systemd prefix")
        pids = {
            unit: int(subprocess.check_output([
                "systemctl", "show", "-p", "MainPID", "--value", "--", args.systemd_prefix + unit
            ]))
            for unit in PORTS
        }
    else:
        pids = {}
        for assignment in args.units:
            unit, _, pid = assignment.partition("=")
            if unit not in PORTS or unit in pids or not pid.isdigit():
                raise ValueError("Expected unique UNIT=PID assignments for " + ", ".join(PORTS))
            pids[unit] = int(pid)
    if not pids or min(pids.values()) <= 1 or len(set(pids.values())) != len(pids):
        raise ValueError("Each service needs a distinct, running PID")
    return pids


def measure(pid):
    # The comm field can contain spaces and parentheses. Start at field 3.
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    start = int(fields[19])
    ticks = int(fields[11]) + int(fields[12])
    return start, ticks, int(fields[21]) * os.sysconf("SC_PAGE_SIZE") // 1024


def sample(pids, directory, seconds):
    if os.sysconf("SC_CLK_TCK") != 100:
        raise ValueError("This benchmark requires 100 CPU ticks per second")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    directory.mkdir(parents=True, exist_ok=True)
    starts = {pid: measure(pid)[0] for pid in pids.values()}
    with (directory / "service-pids.csv").open("x", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["unix_s", "unit", "pid", "port"])
        for unit, pid in pids.items():
            writer.writerow([f"{time.time():.6f}", "trustee-perf-" + unit, pid, PORTS[unit]])
    with (directory / "ticks.csv").open("x", newline="", buffering=1) as f:
        writer = csv.writer(f)
        writer.writerow(["time_s", "unit", "pid", "ticks", "rss_kib"])
        next_sample = time.monotonic()
        deadline = next_sample + seconds
        while not stop.is_set() and time.monotonic() < deadline:
            rows = []
            for unit, pid in pids.items():
                start, ticks, rss = measure(pid)
                if start != starts[pid] or rss <= 0:
                    raise ValueError(f"Process for {unit} exited or changed")
                rows.append((unit, pid, ticks, rss))
            stamp = f"{time.time():.6f}"
            writer.writerows((stamp, *row) for row in rows)
            next_sample += 0.1
            stop.wait(max(0, next_sample - time.monotonic()))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("units", nargs="*", metavar="UNIT=PID", help=", ".join(PORTS))
    parser.add_argument("--systemd-prefix", help="Look up all eight units, e.g. trustee-perf-")
    parser.add_argument("--out", type=Path, default=Path("diagnostics/verifier-system"))
    parser.add_argument("--seconds", type=int, default=7200, help="Maximum duration (default 7200)")
    args = parser.parse_args()
    os.umask(0o077)
    if args.seconds <= 0:
        parser.error("Expected a positive duration")
    try:
        sample(bindings(args), args.out, args.seconds)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
