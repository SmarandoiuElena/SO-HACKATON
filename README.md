# eBPF Market Data Observer

Team: LAZAR CRISTIANA-BIANCA, SMARANDOIU ELENA-ANDRADA. ACS UPB Operating Systems hackathon, 12 December 2026.

An observer written in C with eBPF and libbpf. It attaches to a process (PID) and
prints one JSON line per second with what that process asks from the kernel:
how many system calls, how many failed, and how long they took (histogram).
Our analysis is in [`ebpf-observer/REPORT.md`](ebpf-observer/REPORT.md).

## Requirements

* Linux with BTF (`/sys/kernel/btf/vmlinux` must exist) and `sudo`
* Packages:

  ```console
  sudo apt install -y build-essential clang llvm libbpf-dev libelf-dev zlib1g-dev \
      pkg-config linux-tools-common linux-tools-$(uname -r)
  ```

* Bazel through Bazelisk (the version is pinned in `ebpf-observer/.bazelversion`)
* `python3` for `summarize.py`

## Build

```console
cd ebpf-observer
bazel build //...
```

## Run

```console
# watch a running process; Ctrl-C prints the last partial interval and stops
sudo ./bazel-bin/observer/observer <PID>

# one workload, with synchronized start (same arguments as the official run.sh)
sudo -v
./run_synced.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]

# all 18 combinations, then the summary table
./run_all.sh
python3 summarize.py results > summary.txt
```

Results go to `results/<workload>-<ipc>-<role>.json` (one JSON object per line);
observer messages go to `results/<workload>-<ipc>-<role>.log`.
The official `run.sh` is unchanged.

## Output fields

| Field | Meaning |
|---|---|
| `timestamp` | Unix time of the sample |
| `pid` | observed process |
| `syscall_count` | completed syscalls in this interval (= sum of the histogram) |
| `syscall_errors` | syscalls that returned an error (negative value) |
| `unmatched_exits` | exits seen without their entry (started before we attached) |
| `start_failures` | entry times that could not be stored (map full) |
| `syscall_duration_histogram` | counts for <10us, <100us, <1ms, <10ms, >=10ms |
| `interval_ms` | real length of this sample |
| `partial` | `true` for the last, shorter sample (target exited or Ctrl-C) |

## What we changed or added

| File | What |
|---|---|
| `ebpf-observer/observer/observer.bpf.c` | TODO 1-4: syscall timing, histogram, errors, cleanup on thread exit |
| `ebpf-observer/observer/main.c` | TODO 5-6, plus READY handshake (`-r`), automatic stop on target exit, final partial sample, `interval_ms` |
| `ebpf-observer/run_synced.sh` | starts the observed program only after the observer is attached |
| `ebpf-observer/run_all.sh` | runs all 18 combinations |
| `ebpf-observer/summarize.py` | summary table with histogram percentages |
| `ebpf-observer/results/`, `ebpf-observer/summary.txt` | our measurements (laptop 1) |
| `ebpf-observer/REPORT.md` | analysis |

The workloads (`market-data/`, `cpu-intensive/`, `io-intensive/`) are not modified.

## Tested on

* Laptop 1 (official results): bare metal, Ubuntu 24.04.4 LTS, kernel 7.0.0-44-generic, clang 18.1.3
