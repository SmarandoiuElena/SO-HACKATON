#!/usr/bin/env python3
"""Comparison table for the runs made by demo.sh.

Usage: python3 demo_table.py results-demo/baseline.json results-demo/stress.json ...
Each file has one JSON object per line (one per sample). The column name is
the file name without .json.

Interval fields are added over all samples. cpu_time_ms is cumulative since
attach, so the last sample already holds the total: we take that value.
"""
import json
import math
import os
import sys

SYSCALL_BUCKETS = ["<10us", "10-100us", "100us-1ms", "1-10ms", ">=10ms"]


def load(path):
    samples = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                samples.append(json.loads(line))
    return samples


def bucket_range(i, n):
    """Text for bucket i of the log2 histogram (microseconds)."""
    if i == 0:
        return "<2 us"
    if i == n - 1:
        return ">=%d us" % 2 ** i
    return "%d-%d us" % (2 ** i, 2 ** (i + 1))


def percentile_bucket(hist, p):
    """Bucket that holds the p-th percentile: only a range, not an exact value."""
    total = sum(hist)
    if total == 0:
        return "n/a"
    rank = max(1, math.ceil(p / 100 * total))  # rank of the wanted wait
    seen = 0
    for i, count in enumerate(hist):
        seen += count
        if seen >= rank:
            return bucket_range(i, len(hist))
    return "n/a"


def add_lists(rows, key):
    total = None
    for r in rows:
        h = r[key]
        total = list(h) if total is None else [a + b for a, b in zip(total, h)]
    return total


def summarize(samples):
    s = {}
    s["samples (partial)"] = "%d (%d)" % (
        len(samples), sum(1 for x in samples if x["partial"]))
    wall = sum(x["interval_ms"] for x in samples)
    cpu = samples[-1]["cpu_time_ms"]  # cumulative: last value is the total
    s["wall time ms (sum interval_ms)"] = "%d" % wall
    s["cpu_time_ms (last value)"] = "%.1f" % cpu
    s["avg CPU use %"] = "%.1f" % (100 * cpu / wall) if wall else "n/a"
    s["runnable_delay_ms (total)"] = "%.1f" % sum(
        x["runnable_delay_ms"] for x in samples)
    s["off_cpu_time_ms (total)"] = "%.1f" % sum(
        x["off_cpu_time_ms"] for x in samples)
    s["voluntary_switches"] = "%d" % sum(
        x["voluntary_switches"] for x in samples)
    s["involuntary_switches"] = "%d" % sum(
        x["involuntary_switches"] for x in samples)
    s["cpu_migrations"] = "%d" % sum(x["cpu_migrations"] for x in samples)
    rh = add_lists(samples, "runnable_delay_histogram_us")
    s["runnable delay p50 (approx.)"] = percentile_bucket(rh, 50)
    s["runnable delay p99 (approx.)"] = percentile_bucket(rh, 99)
    s["syscall_count"] = "%d" % sum(x["syscall_count"] for x in samples)
    sh = add_lists(samples, "syscall_duration_histogram")
    for name, count in zip(SYSCALL_BUCKETS, sh):
        s["  syscalls " + name] = "%d" % count
    return s


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 1
    names, cols = [], []
    for path in sys.argv[1:]:
        names.append(os.path.basename(path).rsplit(".json", 1)[0])
        try:
            samples = load(path)
        except (OSError, ValueError) as e:
            print("%s: cannot read (%s)" % (path, e), file=sys.stderr)
            samples = []
        cols.append(summarize(samples) if samples else {})

    rows = []
    for c in cols:
        for k in c:
            if k not in rows:
                rows.append(k)
    if not rows:
        print("no samples in any file (did the runs fail? see the .log files)")
        return 1
    width = max(len(r) for r in rows)
    print("%-*s" % (width, "metric") +
          "".join("%16s" % n for n in names))
    for r in rows:
        print("%-*s" % (width, r) +
              "".join("%16s" % c.get(r, "no data") for c in cols))
    print("p50/p99 are approximate: the histogram only gives a power-of-2 range.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
