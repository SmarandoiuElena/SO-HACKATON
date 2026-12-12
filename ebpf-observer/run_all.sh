#!/bin/bash
# Run every workload x IPC x role combination.
# Usage: ./run_all.sh [pause_seconds]          (default pause: 3)
#   RUNNER=run.sh ./run_all.sh   to use the official launcher instead of
#                                run_synced.sh (default).
# Output: results/<workload>-<ipc>-<role>.json (+ .log with run_synced.sh)

set -uo pipefail

pause=${1:-3}
runner=${RUNNER:-run_synced.sh}
root=$(cd "$(dirname "$0")" && pwd)
cd "$root"

workloads="market-data cpu-intensive io-intensive"
ipcs="shm unix net"
roles="consumer producer"

# Ask for the sudo password once, before the long loop.
[ "$(id -u)" -eq 0 ] || sudo -v || exit 1

failed=()
timeouts=()
for w in $workloads; do
	for i in $ipcs; do
		for r in $roles; do
			echo "=== $w $i $r ==="
			# Keep the sudo timestamp fresh during long runs.
			[ "$(id -u)" -eq 0 ] || sudo -v
			"./$runner" "$w" "$i" "$r"
			case $? in
			0) ;;
			124) timeouts+=("$w-$i-$r") ;;
			*) failed+=("$w-$i-$r") ;;
			esac
			# Pause between runs so one run does not disturb the next.
			sleep "$pause"
		done
	done
done

[ ${#timeouts[@]} -gt 0 ] && echo "TIMED OUT (partial data): ${timeouts[*]}" >&2
if [ ${#failed[@]} -gt 0 ]; then
	echo "FAILED: ${failed[*]}" >&2
	exit 1
fi
echo "All runs done. Summary: python3 summarize.py results"
