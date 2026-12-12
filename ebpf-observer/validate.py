#!/usr/bin/env python3
"""Compare eBPF metrics with the kernel's counters (observer -k output).

Usage: python3 validate.py results-demo/validate-light.json ...

Per interval:
  eBPF CPU time    = cpu_time_ms[i] - cpu_time_ms[i-1]   (cpu_time_ms is cumulative)
  kernel CPU time  = kernel_cpu_time_ms                    (already per interval)
  and runnable_delay_ms, voluntary_switches, involuntary_switches against
  their kernel_* fields.

Intervals left out:
  - the first one (it starts at attach; the -k baseline is read slightly later)
  - partial ones (cut short by Ctrl-C/SIGINT or target exit)
  - samples without kernel_* fields
  - samples with a negative kernel delta: a thread exited, and /proc sums only
    live threads, so the kernel total drops (validate.sh avoids thread exits;
    this is a safety net)
"""
import json
import sys

METRICS = [
    # (label, eBPF value function, kernel field)
    ("cpu_time_ms", None, "kernel_cpu_time_ms"),
    ("runnable_delay_ms", "runnable_delay_ms", "kernel_runnable_delay_ms"),
    ("voluntary_switches", "voluntary_switches", "kernel_voluntary_switches"),
    ("involuntary_switches", "involuntary_switches",
     "kernel_involuntary_switches"),
]


def pct(a, b):
    if b == 0:
        return "n/a (kernel 0)" if a == 0 else "inf"
    return "%+.2f%%" % (100.0 * (a - b) / b)


def check(path):
    with open(path) as f:
        samples = [json.loads(l) for l in f if l.strip()]

    kept = []
    prev_cpu = 0.0
    skipped = {"first": 0, "partial": 0, "no -k": 0, "thread exit": 0}
    for i, s in enumerate(samples):
        cpu_delta = s["cpu_time_ms"] - prev_cpu
        prev_cpu = s["cpu_time_ms"]
        if i == 0:
            skipped["first"] += 1
            continue
        if s["partial"]:
            skipped["partial"] += 1
            continue
        if "kernel_cpu_time_ms" not in s:
            skipped["no -k"] += 1
            continue
        if any(s[k] < 0 for _, _, k in METRICS):
            skipped["thread exit"] += 1
            continue
        kept.append((cpu_delta, s))

    print("== %s: %d samples, %d compared, skipped %s" %
          (path, len(samples), len(kept), skipped))
    if not kept:
        print("   nothing to compare")
        return
    print("   %-22s %14s %14s %12s %18s" %
          ("metric", "eBPF total", "kernel total", "difference",
           "worst interval"))
    for label, field, kfield in METRICS:
        ours = [c if field is None else s[field] for c, s in kept]
        kern = [s[kfield] for _, s in kept]
        worst = max(abs(a - b) for a, b in zip(ours, kern))
        print("   %-22s %14.2f %14.2f %12s %18.3f" %
              (label, sum(ours), sum(kern), pct(sum(ours), sum(kern)), worst))
    # Time can move between "on CPU" and "waiting" depending on when each side
    # counts it; their sum shows whether any time is lost.
    ours = sum(c + s["runnable_delay_ms"] for c, s in kept)
    kern = sum(s["kernel_cpu_time_ms"] + s["kernel_runnable_delay_ms"]
               for _, s in kept)
    print("   %-22s %14.2f %14.2f %12s" %
          ("cpu + runnable (ms)", ours, kern, pct(ours, kern)))


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 1
    for path in sys.argv[1:]:
        check(path)
    print("worst interval = largest |eBPF - kernel| in one interval "
          "(ms for times, count for switches)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
