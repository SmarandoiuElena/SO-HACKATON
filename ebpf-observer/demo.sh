#!/bin/bash
# demo.sh - cause -> effect demo for the scheduler metrics (bonus).
#
# Runs the real workload cpu-intensive / net / consumer with run_synced.sh
# (the consumer does Collatz work for each value it receives, ~10 s):
#   baseline - nothing else running
#   pinned   - the consumer is pinned to one CPU (skip with NO_PIN=1)
#   stress   - stress-ng keeps every CPU busy for the whole run
# Results: results-demo/<run>.json and .log, env.txt, table.txt
#
# The official results/cpu-intensive-net-consumer.json|log (written by
# run_all.sh) are saved first and put back at the end, whatever happens.
#
# Usage: ./demo.sh             all three runs
#        NO_PIN=1 ./demo.sh    skip the pinned run
#        PIN_CPU=3 ./demo.sh   pin to CPU 3 instead of the highest allowed CPU

set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
name=cpu-intensive-net-consumer
out=$root/results-demo
mkdir -p "$out"

# ---- checks before touching anything ----
if ! command -v stress-ng >/dev/null; then
	echo "stress-ng is not installed: sudo apt install -y stress-ng" >&2
	exit 1
fi
for cmd in python3 taskset pgrep; do
	if ! command -v "$cmd" >/dev/null; then
		echo "$cmd is missing" >&2
		exit 1
	fi
done

# A background sudo cannot ask for a password: authenticate now, in the
# foreground. run_synced.sh starts the observer with sudo in the background.
if [ "$(id -u)" -ne 0 ]; then
	sudo -v || exit 1
fi

# ---- save the official results, restore them on exit ----
backup=$(mktemp -d)
for ext in json log; do
	if [ -e "results/$name.$ext" ]; then
		cp -p "results/$name.$ext" "$backup/"
	fi
done

stress_pid=
pin_pid=
cleanup() {
	if [ -n "$stress_pid" ]; then
		kill "$stress_pid" 2>/dev/null || true
	fi
	if [ -n "$pin_pid" ]; then
		kill "$pin_pid" 2>/dev/null || true
	fi
	wait 2>/dev/null || true
	for ext in json log; do
		if [ -e "$backup/$name.$ext" ]; then
			cp -p "$backup/$name.$ext" results/
		else
			# There was no official file before: anything here is ours.
			rm -f "results/$name.$ext"
		fi
	done
	rm -rf "$backup"
}
trap cleanup EXIT
trap 'exit 130' INT TERM # Ctrl-C: exit, which runs cleanup

# ---- record the machine state: it changes the numbers ----
{
	echo "date: $(date -Is)"
	echo "kernel: $(uname -r)"
	echo "nproc (CPUs this script may use): $(nproc)"
	echo "nproc --all (CPUs online): $(nproc --all)"
	echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
	echo "power profile: $(powerprofilesctl get 2>/dev/null || echo unknown)"
	for ps in /sys/class/power_supply/*; do
		if [ "$(cat "$ps/type" 2>/dev/null)" = Mains ]; then
			echo "charger ($(basename "$ps")) online: $(cat "$ps/online")"
		fi
	done
} | tee "$out/env.txt"
if grep -q "online: 0" "$out/env.txt"; then
	echo "WARNING: on battery - plug in the charger, CPU speed changes the results" >&2
fi
: >"$out/status.txt"

# Run the workload once and move its files to results-demo/<label>.*
run_one() {
	local label=$1 status=0

	echo "=== run: $label ==="
	if [ "$(id -u)" -ne 0 ]; then
		sudo -v # refresh the sudo timestamp before every run
	fi
	./run_synced.sh cpu-intensive net consumer || status=$?
	for ext in json log; do
		if [ -e "results/$name.$ext" ]; then
			mv -f "results/$name.$ext" "$out/$label.$ext"
		fi
	done
	echo "$label exit=$status" >>"$out/status.txt"
	if [ "$status" -ne 0 ]; then
		echo "WARNING: $label: run_synced.sh exited with $status" \
			"(124 = workload timeout, data is partial)" >&2
	fi
	sleep 3 # let the CPUs settle before the next run
}

# Pin the consumer while it waits at run_synced.sh's gate.
# The gate wrapper is "sh -c '...; exec CONSUMER' gated ARMED GATE CONSUMER";
# it waits at the gate until the observer is attached. CPU affinity survives
# exec(), so pinning the wrapper pins the consumer. Only the consumer is
# pinned: the producer is started without the gate and stays free.
# The window is short (until the observer is ready), so we check: if the
# process is still "sh" after taskset, the pin happened before the workload
# started. Otherwise the run is marked not valid.
pin_gated() {
	local cpu=$1 i pid comm

	for ((i = 0; i < 3000; i++)); do # up to ~30 s
		# Matches the wrapper (the path is one of its arguments) and,
		# if we are late, the consumer itself.
		pid=$(pgrep -n -f "cpuint-net-consumer" || true)
		if [ -n "$pid" ]; then
			taskset -cp "$cpu" "$pid" >/dev/null 2>&1 || true
			comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)
			if [ "$comm" = sh ]; then
				echo "pinned: PID $pid to CPU $cpu before exec (valid)"
			else
				echo "pinned LATE: PID $pid was already '$comm' (not valid)"
			fi
			return 0
		fi
		sleep 0.01
	done
	echo "pin FAILED: gate wrapper not found (not valid)"
}

runs=(baseline)
run_one baseline

if [ -z "${NO_PIN:-}" ]; then
	pin_cpu=${PIN_CPU:-$(python3 -c 'import os; print(max(os.sched_getaffinity(0)))')}
	for attempt in 1 2 3; do
		pin_gated "$pin_cpu" >"$out/pinned.pin.txt" &
		pin_pid=$!
		run_one pinned
		wait "$pin_pid" || true
		pin_pid=
		cat "$out/pinned.pin.txt"
		if grep -q "(valid)" "$out/pinned.pin.txt"; then
			runs+=(pinned)
			break
		fi
		echo "pinned run not valid (attempt $attempt of 3)" >&2
	done
	if ! grep -q "(valid)" "$out/pinned.pin.txt"; then
		# Keep the files for inspection, but never show them as "pinned".
		for ext in json log; do
			if [ -e "$out/pinned.$ext" ]; then
				mv -f "$out/pinned.$ext" "$out/pinned-invalid.$ext"
			fi
		done
	fi
fi

# stress last: heat from it would slow down the runs after it.
ncpu=$(nproc)
echo "=== starting stress-ng --cpu $ncpu ==="
# --timeout: even if this script is killed with -9, stress-ng stops by itself.
stress-ng --cpu "$ncpu" --timeout 300s --quiet &
stress_pid=$!
sleep 2 # let every worker start
if ! kill -0 "$stress_pid" 2>/dev/null; then
	echo "stress-ng died at start" >&2
	exit 1
fi
run_one stress
kill "$stress_pid" 2>/dev/null || true
wait "$stress_pid" 2>/dev/null || true # stress-ng stops its workers on SIGTERM
stress_pid=
runs+=(stress)

files=()
for r in "${runs[@]}"; do
	files+=("$out/$r.json")
done
python3 "$root/demo_table.py" "${files[@]}" | tee "$out/table.txt"
if [ -e "$out/pinned.pin.txt" ] && [ -z "${NO_PIN:-}" ]; then
	cat "$out/pinned.pin.txt" >>"$out/table.txt"
fi
echo "Run status:" | tee -a "$out/table.txt"
tee -a "$out/table.txt" <"$out/status.txt"
# Non-zero exit if any run failed or timed out.
if grep -qv "exit=0" "$out/status.txt"; then
	exit 1
fi
