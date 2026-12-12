#!/usr/bin/env python3
"""Summarize results/*.json (one JSON object per line) into one table.

Usage: python3 summarize.py [results_dir]

Per file: number of samples, total syscalls, average syscalls/s over the observed time,
total errors, unmatched exits, start failures, and the histogram
summed over all samples (absolute and as % of syscalls).
"""
import json
import sys
from pathlib import Path

BUCKETS = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]


def load(path):
	rows = []
	for n, line in enumerate(path.read_text().splitlines(), 1):
		line = line.strip()
		if not line:
			continue
		try:
			rows.append(json.loads(line))
		except json.JSONDecodeError:
			print(f"warning: {path.name}:{n}: bad JSON, skipped",
			      file=sys.stderr)
	return rows


def main():
	d = Path(sys.argv[1] if len(sys.argv) > 1 else "results")
	files = sorted(d.glob("*.json"))
	if not files:
		sys.exit(f"no .json files in {d}")

	print("file | samples | syscalls | avg/s | errors | unmatched | "
	      "start_fail | " + " | ".join(BUCKETS))
	for f in files:
		rows = load(f)
		n = len(rows)
		calls = sum(r["syscall_count"] for r in rows)
		errs = sum(r["syscall_errors"] for r in rows)
		unm = sum(r["unmatched_exits"] for r in rows)
		sf = sum(r["start_failures"] for r in rows)
		hist = [sum(r["syscall_duration_histogram"][b] for r in rows)
			for b in range(len(BUCKETS))]
		# Rate over the real observed time when the observer reports it
		# (interval_ms); older output has 1 s per sample.
		secs = sum(r.get("interval_ms", 1000) for r in rows) / 1000
		avg = calls / secs if secs else 0
		pct = [100 * h / calls if calls else 0 for h in hist]
		cells = " | ".join(f"{h} ({p:.1f}%)" for h, p in zip(hist, pct))
		print(f"{f.stem} | {n} | {calls} | {avg:.0f} | {errs} | {unm} | "
		      f"{sf} | {cells}")


if __name__ == "__main__":
	main()
