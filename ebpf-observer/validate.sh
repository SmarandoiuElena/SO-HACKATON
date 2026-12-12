#!/bin/bash
# validate.sh - check the eBPF scheduler metrics against the kernel's own
# counters. The observer runs with -k, which ALSO prints what /proc says for
# the same interval (kernel_* fields). /proc is read only for this check;
# every metric in the JSON still comes from eBPF.
#
# NOTE: -k was removed from the submitted observer (it reads nothing from
# /proc). To repeat this check, build the development version first:
#   git checkout c1cc474 -- observer/main.c && bazel build //observer
#   ./validate.sh
#   git checkout HEAD -- observer/main.c && bazel build //observer
#
# Test programs (tests/, built with gcc -O2 -pthread):
#   light    - 2 threads, 1 ms work + 9 ms sleep: little load, small numbers
#   workload - 2 x nproc threads, 2 ms work + 1 ms sleep: more runnable
#              threads than CPUs, so runnable delay and involuntary switches
#              are large enough to compare
# Results: results-demo/validate-<test>.json|log and validation.txt
#
# Usage: ./validate.sh            (DURATION=6 seconds per test by default)

set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
out=$root/results-demo
dur=${DURATION:-6}
mkdir -p "$out"

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=
if [ -n "$sudo" ]; then
	sudo -v || exit 1 # foreground: a background sudo cannot prompt
fi

bazel build //observer:observer >/dev/null
observer=$root/bazel-bin/observer/observer

tmp=$(mktemp -d)
target=
cleanup() {
	if [ -n "$target" ]; then
		kill "$target" 2>/dev/null || true
	fi
	wait 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

gcc -O2 -Wall -pthread -o "$tmp/light" tests/light.c
gcc -O2 -Wall -pthread -o "$tmp/workload" tests/workload.c

# check LABEL COMMAND...: start the test program, observe it for $dur s.
# The observer is stopped with SIGINT while the target still runs, so no
# thread exits during the measurement; the target is killed afterwards.
check() {
	local label=$1 status=0
	shift

	"$@" >/dev/null &
	target=$!
	sleep 0.5 # let all threads start before we attach
	# timeout runs as root (under sudo), so it may signal the observer.
	# --preserve-status: exit with the observer's status, not 124.
	$sudo timeout --preserve-status -s INT "$dur" \
		"$observer" -k "$target" >"$out/validate-$label.json" \
		2>"$out/validate-$label.log" || status=$?
	kill "$target" 2>/dev/null || true
	wait "$target" 2>/dev/null || true
	target=
	if [ "$status" -ne 0 ]; then
		echo "observer failed on $label (status $status):" >&2
		cat "$out/validate-$label.log" >&2
		exit 1
	fi
}

echo "nproc: $(nproc)"
check light "$tmp/light"
check workload "$tmp/workload" $((2 * $(nproc)))

python3 "$root/validate.py" "$out/validate-light.json" \
	"$out/validate-workload.json" | tee "$out/validation.txt"
