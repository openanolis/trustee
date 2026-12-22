#!/usr/bin/env python3
"""Verify a run-matrix.sh campaign and write per-window metrics to runs.csv.

Place results/<suite>/*.json and *.csv.gz beside diagnostics/verifier-system/
containing cpu.csv from sadf, service-pids.csv and ticks.csv from sample.py.
"""

import argparse
from bisect import bisect_left, bisect_right
import calendar
from collections import Counter, defaultdict
import csv
from datetime import datetime
from decimal import Decimal
import gzip
import json
import math
from pathlib import Path
from statistics import median

from sample import PORTS

FIELDS = (
    "scenario backend deployment concurrency repeat elapsed_s ok failed "
    "finished_after_window throughput_ops_s mean_ms p50_ms p90_ms p95_ms p99_ms "
    "max_ms verify_mean_ms resource_mean_ms cpu_samples cpu_busy_pct process_samples "
    "process_cpu_pct rss_max_mib"
).split()
UNITS = {"rest": ("restful",), "builtin": ("builtin",), "grpc": ("grpc-kbs", "grpc")}
LEVELS = (1, 8, 16, 32, 64, 128)
CASES = {
    ("as-verify", "rest"): LEVELS,
    ("as-verify-challenge", "rest"): LEVELS,
    ("kbs-verify", "builtin"): LEVELS,
    ("kbs-verify-get", "builtin"): LEVELS,
    ("kbs-verify", "grpc"): (8, 32, 64),
    ("kbs-verify-get", "grpc"): (8, 32, 64),
    ("kbs-session", "builtin"): (1, 8, 32, 64),
    ("kbs-bearer", "builtin"): (1, 8, 32, 64),
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def utc(value):
    check(value.endswith("Z"), "Expected a UTC start time")
    base, _, tail = value[:-1].partition(".")
    seconds = calendar.timegm(datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").timetuple())
    return Decimal(seconds) + Decimal("0." + tail)


def telemetry(directory):
    busy = {}
    with (directory / "cpu.csv").open() as f:
        for row in csv.reader(f, delimiter=";"):
            if not row or row[0].startswith("#") or row[3] not in ("-1", "all"):
                continue
            if Decimal(row[1]) == 1:
                end = calendar.timegm(datetime.strptime(row[2], "%Y-%m-%d %H:%M:%S UTC").timetuple())
                check(end not in busy, "Duplicate sar sample")
                busy[end] = sum(map(Decimal, row[4:7]))  # user + nice + system
    pids = {}
    with (directory / "service-pids.csv").open() as f:
        for row in csv.DictReader(f):
            unit = row["unit"].split("trustee-perf-", 1)[-1]
            check(PORTS.get(unit) == int(row["port"]) and unit not in pids, "Invalid unit binding")
            check(int(row["pid"]) > 1 and row["pid"] not in pids.values(), "Invalid PID")
            pids[unit] = row["pid"]
    samples = defaultdict(dict)
    with (directory / "ticks.csv").open() as f:
        for row in csv.DictReader(f):
            point = samples[Decimal(row["time_s"])]
            unit = row["unit"]
            check(pids.get(unit) == row["pid"] and unit not in point, "Duplicate sample or wrong PID")
            point[unit] = int(row["ticks"]), int(row["rss_kib"])
    check(busy and samples, "Empty telemetry")
    return busy, sorted(samples), samples


def resources(run, backend, deployment, traces):
    busy, stamps, samples = traces
    start = utc(run["started_at"])
    end = start + Decimal(str(run["elapsed_s"]))
    # Only include complete one-second sar intervals. Short batches may have none.
    host = [busy[t] for t in range(math.ceil(start) + 1, math.floor(end) + 1) if t in busy]
    times = stamps[bisect_left(stamps, start):bisect_right(stamps, end)]
    check(len(times) >= 2, "Too few process samples")
    edges = [start, *times, end]
    check(max(b - a for a, b in zip(edges, edges[1:])) < Decimal("0.199"), "Process sampling gap")
    units = [u + ("-rust" if backend == "rust" else "") for u in UNITS[deployment]]
    last = {}
    peak = 0
    for t in times:
        rss = 0
        for unit in units:
            check(unit in samples[t], "Missing service sample")
            ticks, kib = samples[t][unit]
            check(ticks >= last.get(unit, 0) and kib > 0, "Invalid tick or RSS reading")
            last[unit] = ticks
            rss += kib
        peak = max(peak, rss)  # gRPC sums simultaneous KBS and AS readings.
    delta = sum(last[u] - samples[times[0]][u][0] for u in units)
    # At 100 Hz a fully occupied core consumes 100 ticks per second.
    return dict(cpu_samples=len(host), cpu_busy_pct=median(host) if host else "",
                process_samples=len(times) - 1, rss_max_mib=peak / 1024,
                process_cpu_pct=round(Decimal(delta) / (times[-1] - times[0]), 6))


def phases(run, sustained):
    scenario = run["scenario"]
    c = run["concurrency"]
    get = scenario in ("kbs-session", "kbs-bearer", "kbs-verify-get")
    fresh = scenario.startswith("kbs-verify")
    check(run["schema"] == 1 and run["event_log"] and run["keepalive"], "Expected CCEL and keep-alive")
    check(run.get("deferred_decrypt", False) == get, "Unexpected decryption boundary")
    if get:
        check(run["payload_bytes"] == 32, "Expected a 32-byte test resource")
    if scenario.startswith("kbs-"):
        check(run["key_algorithm"] == "ECDH-ES+A256KW" and run.get("fresh_key", False) == fresh,
              "Unexpected key configuration")
    if fresh or scenario == "as-verify-challenge":
        check(run["measurement"] == "fixed-count" and run["warmup_s"] == 0
              and run["operations"] == run["corpus_size"] == (256 if c == 1 else 1024)
              and run["prep_concurrency"] == 12 and run["finished_after_window"] == 0,
              "Wrong prepared batch configuration")
    else:
        duration, warmup = (60, 3) if sustained else (6, 2)
        check(run["measurement"] == "duration" and run["elapsed_s"] == duration
              and run["warmup_s"] == warmup and 0 <= run["finished_after_window"] <= c,
              "Wrong timed window configuration")
        if scenario == "as-verify":
            check(run["corpus_size"] == 32, "Wrong quote corpus size")
    names = ["total"]
    if fresh or scenario.startswith("as-"):
        names.append("verify")
    if get:
        names.append("resource")
    return names


def timings(run, path, seconds=None):
    durations = {name: [] for name in phases(run, seconds is not None)}
    failures = Counter()
    with gzip.open(str(path), "rt") as f:
        reader = csv.reader(f)
        header = next(reader)
        check(header[:3] == ["finished_s", "success", "error"], "Unexpected timing columns")
        columns = {k: header.index(k + "_us") for k in durations}
        excluded = set(range(3, len(header))) - set(columns.values())
        for row in reader:
            # The client records completion offsets to six decimal places.
            check(0 <= float(row[0]) <= run["elapsed_s"] + 0.000000501, "Completion outside window")
            check(not any(row[i] for i in excluded), "Unexpected timed phase")
            if row[1] == "false" and row[2]:
                failures[row[2]] += 1
                continue
            check(row[1] == "true" and not row[2], "Bad sample status")
            for name, i in columns.items():
                durations[name].append(round(float(row[i]) * 1000))  # Recover integer ns.
            if seconds is not None:
                # Offsets are rounded to microseconds by the client.
                seconds[min(int(float(row[0])), len(seconds) - 1)].append(durations["total"][-1])
    n = len(durations["total"])
    check(n == run["ok"] and sum(failures.values()) == run["failed"]
          and failures == run["error_counts"] and n + run["failed"] == run["operations"],
          "Raw counts disagree with the summary")
    rate = n / run["elapsed_s"]
    check(math.isclose(rate, run["throughput_ops_s"]), "Throughput mismatch")
    check(set(run["phases"]) == (set(durations) if n else set()), "Phase mismatch")
    out = {"throughput_ops_s": rate}
    if not n:
        return out  # All-failed windows have undefined latency.
    for name, values in durations.items():
        values.sort()
        stats = {"mean_ms": sum(values) / n / 1e6, "max_ms": values[-1] / 1e6}
        for p in (50, 90, 95, 99):
            stats[f"p{p}_ms"] = values[(n * p - 1) // 100] / 1e6  # Nearest rank.
        original = run["phases"][name]
        check(original["count"] == n and values[0] > 0 and all(
            math.isclose(original[k], v) for k, v in stats.items() if k != "p90_ms"
        ), "Latency mismatch")
        if name == "total":
            out.update(stats)
        else:
            out[name + "_mean_ms"] = stats["mean_ms"]
    return out


def collect(root, partial):
    traces = telemetry(root / "diagnostics/verifier-system")
    expected = {(case, backend, deploy, c, r) for (case, deploy), levels in CASES.items()
                for backend in ("ffi", "rust") for c in levels for r in (1, 2, 3)}
    rows = {}
    windows = []
    for suite in sorted((root / "results").iterdir()):
        if not suite.is_dir() or suite.name == "smoke":
            continue
        files = sorted(suite.glob("*.json"))
        check({p.with_suffix(".csv.gz") for p in files} == set(suite.glob("*.csv.gz")),
              "Unpaired JSON or timing file")
        for source in files:
            run = json.loads(source.read_text())
            backend, deploy = run["group"].split("-")
            key = run["scenario"], backend, deploy, run["concurrency"], run["repeat"]
            check(key in expected and key not in rows, "Unexpected or duplicate measurement")
            start = utc(run["started_at"])
            windows.append((start - Decimal(str(run["warmup_s"])), start + Decimal(str(run["elapsed_s"]))))
            row = {k: run[k] for k in ("scenario", "concurrency", "repeat", "elapsed_s",
                                       "ok", "failed", "finished_after_window")}
            row.update(backend=backend, deployment=deploy)
            try:
                row.update(timings(run, source.with_suffix(".csv.gz")))
                row.update(resources(run, backend, deploy, traces))
            except ValueError as exc:
                raise ValueError(f"{key} {exc}") from None
            rows[key] = row
    check(rows and (partial or set(rows) == expected), "Incomplete matrix. Use --partial for a subset")
    windows.sort()
    check(all(a[1] <= b[0] for a, b in zip(windows, windows[1:])), "Overlapping test windows")
    return [rows[key] for key in sorted(rows)]


def sustained(root, output):
    """Second-by-second completions and nearest-rank P95, plus the pooled result."""
    rows = []
    for backend in ("ffi", "rust"):
        path = root / "sustained" / backend
        run = json.loads(path.with_suffix(".json").read_text())
        check(run["scenario"] == "as-verify" and run["concurrency"] == 8 and
              run["group"] == backend + "-rest" and not run["failed"], "Invalid stability run")
        seconds = [[] for _ in range(60)]
        summary = timings(run, path.with_suffix(".csv.gz"), seconds)
        for index, values in enumerate(seconds, 1):
            values.sort()
            p95 = values[(len(values) * 95 - 1) // 100] / 1e6 if values else ""
            rows.append((backend, index, len(values), p95))
        rows.append((backend, "all", run["ok"], summary["p95_ms"]))
    with output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(["backend", "second", "ok", "p95_ms"])
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."), help="Directory with results and diagnostics")
    parser.add_argument("--out", type=Path, help="CSV path (default ROOT/runs.csv)")
    parser.add_argument("--sustained", action="store_true", help="Summarize sustain.sh instead")
    parser.add_argument("--partial", action="store_true", help="Allow a subset of the matrix")
    args = parser.parse_args()
    try:
        if args.sustained:
            sustained(args.root, args.out or args.root / "sustained.csv")
            return
        rows = collect(args.root, args.partial)
        with (args.out or args.root / "runs.csv").open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
    except (ValueError, OSError, KeyError, IndexError, StopIteration, ArithmeticError) as exc:
        parser.error(str(exc))
    ok, failed = sum(r["ok"] for r in rows), sum(r["failed"] for r in rows)
    print(f"{len(rows)} windows, {ok} successful, {failed} failed")


if __name__ == "__main__":
    main()
