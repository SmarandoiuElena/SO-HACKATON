# Experiments: are the scheduler metrics useful and correct?

All runs on **laptop 1** (bare metal, Ubuntu 24.04.4, kernel 7.0.0-44-generic).
Scripts: `demo.sh`, `demo_table.py`, `validate.sh`, `validate.py`.
Outputs: `results-demo/`. The observer and the workloads are not modified.

## 1. Goal

1. **Useful:** a known cause must produce the expected effect in the metrics, on a
   real workload from the assignment.
2. **Correct:** in the same interval, the eBPF numbers must agree with the kernel's
   own accounting.

## 2. Experiment A - cause and effect (`demo.sh`)

### Method

Workload: `./run_synced.sh cpu-intensive net consumer`, run three times:

| Run        | What is different                                   | Expected effect                                  |
|------------|-----------------------------------------------------|--------------------------------------------------|
| `baseline` | nothing else running                                | reference                                        |
| `pinned`   | the consumer may run only on one CPU                | `cpu_migrations` at most 1 (see below)           |
| `stress`   | `stress-ng --cpu $(nproc)`: one busy loop per CPU   | same `cpu_time_ms`, longer wall time, much higher `runnable_delay_ms` and `involuntary_switches` |

For each run `demo_table.py` prints:

* **wall time** = sum of `interval_ms` over all samples (real elapsed time of each
  sample, including the partial first and last ones);
* **cpu_time_ms** = value in the **last** sample (it is cumulative since attach);
* **avg CPU use %** = cpu_time_ms / wall time;
* **runnable_delay_ms**, **off_cpu_time_ms**, **voluntary/involuntary_switches**,
  **cpu_migrations** = sums over all samples (they are per interval);
* **runnable delay p50 / p99, approximate** from the summed
  `runnable_delay_histogram_us`. Bucket i holds waits in [2^i, 2^(i+1)) us, so we can
  only say which power-of-2 range holds the percentile, for example "2048-4096 us";
* the **syscall count and duration histogram**.

### Why these choices

* **cpu-intensive / net / consumer:** a real, unmodified workload. It is single
  threaded and CPU bound (Collatz work for each of the 10,000 values), so the
  amount of work is the same in every run. Since the work is fixed, `cpu_time_ms`
  must stay about the same. Any change in wall time is then time spent waiting,
  not time spent working, and the scheduler metrics should explain it.
* **`run_synced.sh`:** the observer is attached before the consumer starts, so the
  whole run is measured (section 3 of REPORT.md).
* **`stress-ng --cpu $(nproc)`:** one CPU hog per CPU the script may use. The
  consumer can no longer find a free CPU and has to share one, so we expect it to
  wait in the run queue (runnable delay) and to be preempted (involuntary
  switches). The observer filters by PID, so stress-ng itself is not counted.
* **Pinning only the consumer:** `run_synced.sh` starts the consumer as a small
  wrapper, `sh -c '...; exec CONSUMER' gated ...`, which waits at a FIFO gate until
  the observer is attached. `demo.sh` finds that wrapper and runs
  `taskset -cp CPU PID` on it. CPU affinity is kept across `exec()`, so the
  consumer runs pinned from its first instruction. The producer was started
  without the gate and is not touched, so we never force both processes onto the
  same CPU. (`taskset ./run_synced.sh` would pin the producer and the observer
  too, so we did not use it.) We did not edit `run_synced.sh`.
* **Order baseline, pinned, stress, with 3 s pauses:** a stress run heats the CPU,
  and a hot laptop CPU runs at a lower clock, which would slow down the runs after
  it. So stress goes last.
* **The syscall histogram is a control:** the work is the same, so the syscalls
  must stay the same (10,043 in our official run). If the slowdown under stress
  showed up there, it would point at the kernel or I/O. If the syscalls stay the
  same and only runnable delay grows, the time went to waiting for a CPU.

### Reading the results

* `stress` against `baseline`: if wall time grows while `cpu_time_ms` stays about the
  same, the extra time should be almost all `runnable_delay_ms`. Check that
  wall time minus baseline wall time is close to the growth of `runnable_delay_ms`.
  `avg CPU use %` shows the share of a CPU the consumer got.
* `pinned`: `cpu_migrations` should be 0 or 1. The 1, if present, is in the first
  sample: the wrapper last ran on another CPU, so when the gate opens the kernel
  moves it onto the allowed CPU (that is a migration event). After that it cannot
  move. In baseline the scheduler is free to move it.
* p50/p99 show the shape of the waits. Under stress, waits should be on the scale of
  a scheduler time slice (milliseconds) instead of microseconds.

### Results (laptop 1)

Machine state (`results-demo/env.txt`):

```
PASTE results-demo/env.txt
```

```
PASTE results-demo/table.txt
```

## 3. Experiment B - validation against the kernel (`validate.sh`)

### Method

During development the observer had a `-k` option that also printed the
kernel's own counters for the same interval, read from
`/proc/PID/task/*/schedstat` (CPU time, run-queue wait) and
`/proc/PID/task/*/status` (voluntary and nonvoluntary context switches). It was
used **only for this check** and then **removed from the submitted observer**,
which never opens `/proc`. The eBPF code was not changed. To repeat the check,
build the development version (commit `c1cc474`); the steps are at the top of
`validate.sh`.

Two test programs (added in `tests/`, built with `gcc -O2 -pthread`):

* `light`: 2 threads, 1 ms work and 9 ms sleep. Low load: many short waits.
* `workload`: 2 x nproc threads, 2 ms work and 1 ms sleep. There are more runnable
  threads than CPUs, so runnable delay and involuntary switches are large.

Each runs for 6 s (`DURATION=6`). `validate.py` compares per interval:

| eBPF                                              | kernel                        |
|---------------------------------------------------|-------------------------------|
| `cpu_time_ms[i] - cpu_time_ms[i-1]` (cumulative!) | `kernel_cpu_time_ms`          |
| `runnable_delay_ms`                               | `kernel_runnable_delay_ms`    |
| `voluntary_switches`                              | `kernel_voluntary_switches`   |
| `involuntary_switches`                            | `kernel_involuntary_switches` |

It prints the totals, the % difference, the worst single interval, and the
difference of **cpu + runnable**.

Intervals left out: the **first** one (it starts at attach and the `-k` baseline
is read a moment later), **partial** ones, and any interval with a **negative
kernel delta**. `/proc` sums only live threads, so when a thread exits its
lifetime counters vanish and the kernel total drops. `validate.sh` avoids thread
exits: it stops the observer with SIGINT (`timeout -s INT`) while the program
still runs and kills the program afterwards. The negative-delta check is only a
safety net.

### Why "cpu + runnable"

The two sides do not take their timestamps at the same instant. The kernel uses
its run-queue clock, read once at the start of the scheduler code. We read the
clock inside the tracepoint, a little later, and count CPU time when the thread
leaves the CPU. A few microseconds per switch can therefore count as "waiting" on
one side and as "running" on the other. If the sum agrees, no time is lost, only
moved. With many tiny waits (`light`) the runnable-delay **percentage** can be
large while the **absolute** difference is a few milliseconds over the whole run.
So we read the absolute numbers when the kernel value is small.

### Results (laptop 1)

```
PASTE results-demo/validation.txt
```

## 4. Edge cases and how the scripts handle them

| Problem | What we do |
|---|---|
| sudo password | A background `sudo` cannot ask for a password. Both scripts run `sudo -v` in the foreground first, and `demo.sh` runs it again before every run, so the 15 min sudo timeout cannot expire mid-demo. |
| stress-ng not installed | `demo.sh` stops before doing anything: `sudo apt install -y stress-ng`. |
| stress-ng left running | `trap` kills it on exit and on Ctrl-C. It also runs with `--timeout 300s`, so it stops even if the script is killed with `kill -9`. |
| Official results overwritten | `run_synced.sh` writes `results/cpu-intensive-net-consumer.json`, an official result file. `demo.sh` copies it away first and puts it back on exit, also after errors or Ctrl-C. |
| run_synced.sh timeout or failure | `RUN_TIMEOUT` (300 s) still applies. The exit status of each run goes to `results-demo/status.txt` and the table (124 = timeout, partial data), and `demo.sh` exits with status 1. Under stress the run is longer but far below 300 s. |
| nproc on laptop 1 | `stress-ng --cpu $(nproc)` starts one hog per CPU the script may use. Both `nproc` and `nproc --all` go to `env.txt`. Laptops with performance and efficiency cores run the same work at different speeds, so `cpu_time_ms` depends on which core the consumer got. Pinning removes that variable. |
| Power mode / charger | CPU speed changes `cpu_time_ms` and wall time. `env.txt` records the governor, the power profile and the charger state, and the script warns if the laptop is on battery. Plug in the charger and use `powerprofilesctl set performance` for all runs. |
| First interval partial | It starts at attach, not at a full second. The table sums `interval_ms` (real time), so short intervals count correctly. Validation skips the first and partial intervals. |
| Cumulative `cpu_time_ms` | The total is the last value, not the sum. Per-interval CPU time is the difference of consecutive values. |
| Observer slowed by stress | Its once-a-second wake-up can be late, so some intervals are longer than 1000 ms. We always use `interval_ms`, never "number of samples = seconds". |
| Pinning window | The wrapper is pinned while it waits at the gate (until the observer is ready). `demo.sh` checks the process is still `sh` right after `taskset`. If so, the pin happened before the workload started. If not, the run is retried (3 tries), and an unverified run is renamed `pinned-invalid.*` and never shown as "pinned". |
| Thread exit during validation | See section 3: SIGINT to the observer first, then kill the program. `timeout` runs under `sudo`, so it is allowed to signal the root-owned observer. `--preserve-status` makes the exit status the observer's own instead of 124. |
| Variance | One run per case. Run `demo.sh` twice: the direction of the changes is what matters, not the last digit. |

## 5. How to reproduce

```bash
cd ~/Desktop/facultate/jump_hack/SO-HACKATON/ebpf-observer
sudo apt install -y stress-ng            # once
powerprofilesctl set performance         # charger plugged in
chmod +x demo.sh validate.sh
./demo.sh            # ~1 min: results-demo/{baseline,pinned,stress}.json|log, env.txt, table.txt
./validate.sh        # ~15 s: results-demo/validate-{light,workload}.json|log, validation.txt
git status           # results/ must show no change (official files restored)
```

Options: `NO_PIN=1 ./demo.sh` skips the pinned run; `PIN_CPU=3 ./demo.sh` pins to
CPU 3; `DURATION=10 ./validate.sh` measures longer.
Tables again without re-running:
`python3 demo_table.py results-demo/baseline.json results-demo/pinned.json results-demo/stress.json`
and `python3 validate.py results-demo/validate-*.json`.

## 6. Limitations

* One machine, one run per case.
* p50/p99 are power-of-2 ranges, not exact values.
* The pinned run pins only the consumer. The producer can still be placed on the
  same CPU by the scheduler; we only avoid **forcing** that.
* The validation compares against counters of the same kernel. It shows the eBPF
  logic is right, but it is not an independent clock.
* The `/proc` cross-check (`-k`) exists only in the development build
  (commit `c1cc474`); the submitted observer has no `-k` and reads nothing from
  `/proc`.
