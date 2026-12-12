#!/bin/bash
# Usage: ./run_synced.sh <workload> <ipc> [role]
#   Same interface and output as run.sh, but the observed process cannot
#   start its workload before the observer is attached:
#     1. the target is started as a tiny wrapper that blocks on a FIFO
#        ("gate") and then exec()s the real binary - exec keeps the PID;
#     2. the observer is started on that PID and writes READY to a second
#        FIFO only after observer_bpf__attach() succeeded;
#     3. only then the gate is opened.
#   Observer diagnostics go to results/<name>.log, JSON to results/<name>.json.
#   Exit status: non-zero if the observer failed.

set -euo pipefail

READY_TIMEOUT=${READY_TIMEOUT:-60}	# seconds to wait for the observer
EXIT_TIMEOUT=${EXIT_TIMEOUT:-10}	# seconds for the observer to finish
RUN_TIMEOUT=${RUN_TIMEOUT:-300}		# seconds for the workload to finish

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
workload=$1
ipc=$2
role=${3:-consumer}

case $workload in
market-data) prefix=md ;;
cpu-intensive) prefix=cpuint ;;
io-intensive) prefix=io ;;
*) usage ;;
esac

case $ipc in
shm) dir=shm ;;
unix) dir=unix-sock ;;
net) dir=net-sock ;;
*) usage ;;
esac

case $role in
consumer | producer) ;;
*) usage ;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
bazel build //... >/dev/null

bin=$root/bazel-bin
name=$workload-$ipc-$role
out=$root/results/$name.json
log=$root/results/$name.log
mkdir -p "$root/results"
: >"$out"

# Authenticate in the foreground: a background sudo cannot ask for a password.
if [ -n "$sudo" ] && ! sudo -v; then
	echo "sudo authentication failed" >&2
	exit 1
fi

tmp=$(mktemp -d)
mkfifo "$tmp/gate" "$tmp/armed" "$tmp/ready"
# O_RDWR on a FIFO never blocks and keeps it open for both sides, so no
# open() below can hang and no write can be lost.
exec {gate_fd}<>"$tmp/gate" {armed_fd}<>"$tmp/armed" {ready_fd}<>"$tmp/ready"

pids=()
obs=
cleanup() {
	# Unblock/kill everything we started, then reap it: no orphans.
	kill "${pids[@]}" 2>/dev/null || true
	[ -n "$obs" ] && kill "$obs" 2>/dev/null || true
	wait 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT

running() { jobs -rp | grep -qx "$1"; }

# Start $1 blocked at the gate. The wrapper reports "armed" just before it
# blocks, so the observer is started only after the wrapper's own shell
# startup is over (those syscalls are not part of the workload).
start_gated() {
	sh -c 'echo armed >"$1"; read -r _ <"$2"; exec "$3"' \
		gated "$tmp/armed" "$tmp/gate" "$1" >/dev/null &
	gated=$!
	pids+=("$gated")
	if ! read -r -t 10 -u "$armed_fd" _; then
		echo "target wrapper did not start" >&2
		exit 1
	fi
}

start_free() {
	"$1" >/dev/null &
	pids+=("$!")
}

producer_bin=$bin/$workload/$prefix-$ipc-producer
consumer_bin=$bin/$workload/$prefix-$ipc-consumer

# Workloads open their input files relative to the variant directory.
cd "$root/$workload/$dir"

# Producer always initializes first (it creates the shm/socket).
if [ "$role" = producer ]; then
	start_gated "$producer_bin"
else
	start_free "$producer_bin"
	sleep 0.5	# workload ordering only, as in run.sh
	start_gated "$consumer_bin"
fi
target=$gated

$sudo "$bin/observer/observer" -r "$tmp/ready" "$target" >"$out" 2>"$log" &
obs=$!

# Wait for READY; fail fast if the observer dies (bad sudo, verifier...).
waited=0
until read -r -t 1 -u "$ready_fd" line && [ "$line" = READY ]; do
	waited=$((waited + 1))
	if ! running "$obs"; then
		echo "observer failed before attaching, see $log:" >&2
		cat "$log" >&2
		exit 1
	fi
	if [ "$waited" -ge "$READY_TIMEOUT" ]; then
		echo "observer not ready after ${READY_TIMEOUT}s" >&2
		exit 1
	fi
done

echo go >&"$gate_fd"	# release the target

if [ "$role" = producer ]; then
	sleep 0.5	# workload ordering only, as in run.sh
	start_free "$consumer_bin"
fi

# Bounded wait for the workload. cpu-intensive/shm can hang forever: its
# mutex is not PTHREAD_PROCESS_SHARED, so futex wake-ups between the two
# processes can be lost. On timeout we stop the workload, keep the partial
# data (the observer still prints its final sample) and exit 124.
timed_out=0
start=$SECONDS
for p in "${pids[@]}"; do
	while running "$p"; do
		if [ $((SECONDS - start)) -ge "$RUN_TIMEOUT" ]; then
			timed_out=1
			break 2
		fi
		sleep 0.2
	done
done
if [ "$timed_out" -eq 1 ]; then
	echo "workload still running after ${RUN_TIMEOUT}s, stopping it" >&2
	kill "${pids[@]}" 2>/dev/null || true
fi
wait "${pids[@]}" 2>/dev/null || true

# The observer stops by itself when the target exits (pidfd) and prints the
# final partial interval; give it a bounded time, then SIGTERM it.
waited=0
while running "$obs" && [ "$waited" -lt "$EXIT_TIMEOUT" ]; do
	sleep 1
	waited=$((waited + 1))
done
running "$obs" && kill "$obs" 2>/dev/null || true
obs_status=0
wait "$obs" || obs_status=$?
obs=

if [ "$obs_status" -ne 0 ]; then
	echo "observer exited with status $obs_status, see $log:" >&2
	cat "$log" >&2
	exit "$obs_status"
fi

echo "Observer output: $out ($(wc -l <"$out") samples), log: $log"
if [ "$timed_out" -eq 1 ]; then
	echo "TIMEOUT: $name did not finish, data is partial" | tee -a "$log" >&2
	exit 124
fi
