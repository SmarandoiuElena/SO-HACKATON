# REPORT: eBPF Market Data Observer

Team: LAZAR CRISTIANA-BIANCA, SMARANDOIU ELENA-ANDRADA. ACS UPB Operating Systems hackathon, 12 December 2026.

All numbers below come from `results/*.json` and `summary.txt`, generated on
**laptop 1** (bare metal, Ubuntu 24.04.4 LTS, kernel 7.0.0-44-generic, x86_64,
clang 18.1.3, libbpf 1.7, bpftool 7.7.0, Bazel 9.3.3), one run per combination,
with `./run_all.sh` (which uses our `run_synced.sh`).

## 1. How to run

```console
cd ebpf-observer
bazel build //...

# watch any running process (Ctrl-C prints the last partial interval and stops)
sudo ./bazel-bin/observer/observer <PID>

# one workload, synchronized start (same arguments as the official run.sh)
sudo -v
./run_synced.sh <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]

# all 18 combinations, then the summary table
./run_all.sh
python3 summarize.py results > summary.txt
```

The official `run.sh` is unchanged (kept for the before/after comparison in section 3).

## 2. How the observer works (TODO 1-6)

* `sys_enter` (TODO 2): if the thread belongs to the target process (upper 32 bits of
  `pid_tgid` = TGID), save `bpf_ktime_get_ns()` in the `syscall_start` hash map,
  keyed by the full `pid_tgid` (one entry per thread). A failed store increments
  `start_failures`.
* `sys_exit` (TODO 3): look up the entry time. Missing means we saw the exit but not
  the entry (`unmatched_exits`). Otherwise compute the duration, delete the entry,
  increment the histogram bucket (TODO 1: <10us, <100us, <1ms, <10ms, >=10ms) and,
  if `ret < 0`, `errors`.
* `sched_process_exit` (TODO 4): delete the exiting thread's entry. `exit()` and
  `exit_group()` enter the kernel but never return, so without this the map would
  slowly fill up with dead threads.
* `stats` is a `PERCPU_ARRAY`: every CPU updates its own copy, so there is no shared
  counter between cores. User space reads all copies and sums them (TODO 6), then
  prints the difference from the previous sample (TODO 5).

Check on laptop 1, observer attached to `yes > /dev/null`:

```json
{"timestamp":1797074383,"pid":41666,"syscall_count":3514411,"syscall_errors":0,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[3514410,1,0,0,0]}
```

About 2.7-3.5 million `write()` calls per second, almost all under 10 us, no errors.
`start_failures` is 0 in every result file, so the map never filled up.

## 3. Methodology: why we added `run_synced.sh`

**Problem with the official `run.sh`.** It starts the producer, then the consumer,
and only then the observer. Loading and attaching the BPF programs takes time, and
`market-data` has only 100 updates, so the observed process had already finished
when the observer started. With `run.sh`, laptop 1 got one all-zero sample for
`market-data shm consumer`:

```json
{"timestamp":1797074742,"pid":44171,"syscall_count":0,"syscall_errors":0,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[0,0,0,0,0]}
```

**Our fix (user side only, `observer.bpf.c` is unchanged):**

1. The observed program is started through a tiny wrapper that waits on a FIFO (the
   "gate") and then `exec()`s the real binary. `exec` keeps the same PID, so the
   observer can be attached to the PID before the workload runs.
2. The observer opens a `pidfd` for that PID, loads and attaches the BPF programs,
   and only then writes `READY` to a second FIFO (`-r` option).
3. `run_synced.sh` opens the gate only after it has read `READY`. No `sleep` is used
   to guess readiness. The producer still starts first, as in `run.sh`.
4. The observer stops by itself when the target's last thread exits (the `pidfd`
   becomes readable) and prints the remaining partial interval, marked
   `"partial":true`. `interval_ms` is the real length of each sample (measured with
   `CLOCK_MONOTONIC`).
5. The workloads run as the normal user. Only the observer runs with `sudo`.

Same workload after the fix:

```json
{"timestamp":1797079290,"pid":70854,"syscall_count":44,"syscall_errors":2,"unmatched_exits":1,"start_failures":0,"syscall_duration_histogram":[41,2,1,0,0],"interval_ms":0,"partial":true}
```

**What is included in the counts (measurement boundary):**

* `unmatched_exits = 1` in every run: the wrapper's `read()` on the gate was already
  waiting when the observer attached, so we see its exit but not its entry.
* Program start-up is counted: `execve`, the dynamic loader mapping libc, and libc
  initialization. Starting an empty program (`/bin/true`) through the same gate
  costs **33 syscalls** (1 error). We subtract about 33 when comparing very small
  runs (market-data).
* `syscall_errors = 2` in most runs comes from start-up, not from the IPC: the
  loader checks for `/etc/ld.so.preload` (does not exist) and stdio checks whether
  stdout is a terminal (it is `/dev/null`). The UNIX producers have one more error
  because they `unlink()` the socket path before creating it (it does not exist yet).
* market-data runs last about 1 ms, so they produce one partial sample. For them we
  compare **totals**, not `avg/s`.
* Durations are **wall time** from entry to exit. A slow syscall can be one that
  waited (for data, a lock or the disk), not one that used a lot of CPU.

## 4. Results (total syscalls per run)

| Workload | Role | shm | unix | net |
|---|---|---:|---:|---:|
| market-data (100 updates) | consumer | 44 | 143 | 143 |
| | producer | 49 | 153 | 152 |
| cpu-intensive (shm: 50,000 values; sockets: 10,000) | consumer | 44 | 52 | 10,043 |
| | producer | 44 | 58 | 10,047 |
| io-intensive (10,000 updates) | consumer | 30,015 | 30,111 | 30,113 |
| | producer | 19,940 | 10,141 | 10,140 |

The full table with histograms (counts and percentages) is in `summary.txt`.

## 5. Which IPC mechanism makes the most system calls? Why?

**The sockets (UNIX and TCP), whenever messages are sent one by one.** With a socket,
every message must be copied into the kernel by the sender (`send`) and out of the
kernel by the receiver (`recv`), so each message costs at least one syscall on each
side.

* **market-data:** 143 syscalls for the unix and net consumers versus 44 for shm.
  Without the ~33 start-up syscalls: about **110 vs 11**. 110 is roughly one `recv`
  per update (100), plus one final `recv` that returns 0 at the end of the stream,
  plus connection setup.
* **UNIX vs TCP:** the *number* of syscalls is the same (143 vs 143, 153 vs 152),
  because it depends on how many times the program calls `send`/`recv`, not on the
  socket type. The *cost per call* is different: the TCP producer had 27 calls
  (17.8%) in the 10-100 us bucket versus 6 (3.9%) for UNIX. Apart from a few setup
  calls, the two producers make the same calls, so the difference comes from the
  100 sends. A TCP send goes through
  the whole TCP/IP stack (on loopback), while a UNIX socket only copies the data into
  the other side's buffer.
* **The code matters as much as the mechanism (cpu-intensive):** the TCP version
  sends each 4-byte value with its own `send()` and `recv()`, giving 10,043 / 10,047
  syscalls. The UNIX version batches up to 1,024 values per `writev()` / `readv()`
  (`IOV_BATCH_LIMIT`), giving only 52 / 58 syscalls for the same 10,000 values.
  Fewer syscalls did not make it faster, though: the UNIX producer computes all
  values before sending and the consumer receives all before computing, so the work
  runs one after the other. The UNIX consumer run lasted 19 one-second samples
  versus 11 for TCP, where producer and consumer work on different values at the
  same time.
* **Exception (io-intensive producer):** here shm makes the most syscalls
  (19,940 versus ~10,140 for the sockets). See section 6.

## 6. Why does shm behave differently from the sockets?

With shared memory, both processes map the same memory region (`shm_open` + `mmap`).
Writing or reading an update is a normal memory access: **the data never passes
through the kernel**, so it costs no syscall. The kernel is involved only for:

* **setup and cleanup:** open, `mmap`, `munmap`, close, `shm_unlink`;
* **synchronization:** the process-shared `pthread_mutex` / `pthread_cond` use
  `futex`. A futex enters the kernel only when a process actually has to **sleep**
  (wait) or **wake** the other one. Taking a free lock stays in user space.

What we measured:

* **market-data shm:** 44 (consumer) and 49 (producer) syscalls in total, about 11
  and 16 beyond start-up. The 100 updates themselves cost no syscalls: the
  100-slot buffer holds all of them, so nobody has to wait.
* **cpu-intensive shm:** 44 syscalls in total although the run lasted 73-82
  one-second samples, so practically 0 syscalls per second. All the time is spent computing
  (Collatz) and polling in user space. (This variant processes 50,000 values with
  different parameters, so its duration is not comparable with the socket variants.)
* **io-intensive shm:** here synchronization becomes visible. The consumer is slow
  (it calls `fsync` after every update, section 7), so the 100-slot buffer is full
  and the producer has to sleep until a slot is freed, for every update. That is
  about 2 futex calls per update (sleep + wake), so **19,940 syscalls**. 9,891 of
  them (49.6%) last 100 us-1 ms, the same range as one `fsync`: the producer is
  really waiting for the disk, through the consumer.
* The socket producers do not sleep for every message, because the kernel's socket
  buffer queues many messages. The TCP producer sent all 10,000 updates in one
  sample. The UNIX producer had 48 calls of 10 ms or more: one is `accept()` waiting
  for the consumer to connect, and the others are most likely `send()` calls that
  waited because the UNIX socket buffer was full (backpressure from the slow
  consumer). Its run lasted about as long as the consumer's (4 samples versus 3).

**Conclusion:** shared memory removes the cost of *moving* data through the kernel,
so with little waiting it makes almost no syscalls. But when producer and consumer
must wait for each other, the waiting itself costs syscalls (futex), one or two per
item.

## 7. How does the histogram change between cpu-intensive and io-intensive?

**cpu-intensive: few syscalls, almost all fast.** The processes spend their time
computing in user space.

* net consumer: 10,043 syscalls in about 10 s (~980/s), 99.9% under 10 us;
* unix and shm: 44-58 syscalls for the whole run (0-6 per second);
* the few slow calls are waits: the UNIX consumer has 1 call of 10 ms or more,
  most likely its first `readv()` waiting for the producer to finish computing.

**io-intensive: many syscalls and a long tail.** For every update the consumer does
`recv` (or a futex for shm), `write` to `updates.log`, and **`fsync`**. `fsync` makes
the process wait until the SSD confirms the data is stored.

* all three consumers: ~30,000 syscalls (3 per update) in about 3 s, so
  ~10,500 syscalls per second, about 10 times more than cpu-intensive net;
* **33.2-33.3% of all calls (9,995-9,998, one per update) are in the 100 us-1 ms
  bucket**: these are the `fsync` calls. Most of the others (`recv` / `write`,
  ~62%) stay under 10 us, and ~5% are in 10-100 us;
* the pattern is the same for shm, unix and net: in io-intensive the **disk**, not
  the IPC mechanism, dominates;
* the producers show the waiting too: shm producer 49.6% in 100 us-1 ms, UNIX
  producer 48 calls of 10 ms or more (section 6).

**In short:** a CPU-bound program shows rare, short syscalls (the histogram is almost
entirely in the first bucket). An I/O-bound program shows many syscalls, and a large
group moves to the right, because those syscalls *wait* (wall time), not because
they use more CPU.

## 8. Improvements over the baseline (bonus)

1. **Synchronized start** (`run_synced.sh` + observer `-r READY_FIFO`).
   *What:* the observed process cannot start before the BPF programs are attached.
   *How measured:* same workload with `run.sh` (empty or all-zero file) versus
   `run_synced.sh` (44 syscalls for market-data shm consumer), section 3. *Shows:* short programs can now be
   measured at all.
2. **Automatic stop and final partial sample.** *What:* the observer stops when the
   target exits (`pidfd`) or on Ctrl-C / SIGTERM, and prints the last partial
   interval instead of losing it. *Example:* after Ctrl-C on `yes`,
   `"interval_ms":667,"partial":true` with 2,353,515 syscalls. *Shows:* no lost data
   at the end of a run and no extra all-zero lines.
3. **Accurate intervals.** *What:* samples on absolute `CLOCK_MONOTONIC` deadlines;
   `interval_ms` records the real length of each sample (about 1000 ms, e.g. 999).
   *Shows:* rates use the real time, without drift.
4. **Automation:** `run_all.sh` runs all 18 combinations and reports failures and
   timeouts; `summarize.py` builds the table with histogram percentages
   (`summary.txt`).
5. **Workload bug found:** `cpu-intensive/shm/producer.c` initializes its mutex with
   `pthread_mutex_init(&cb->mutex, NULL)`, without `PTHREAD_PROCESS_SHARED`
   (market-data and io-intensive set it). A private mutex uses private futexes, so a
   wake-up from the other process can be lost and the run can hang. We did not
   modify the workload; `run_synced.sh` stops a run after 300 s and reports it
   (no timeout happened in our final runs).

6. **Scheduler metrics** (`observer.bpf.c`, `main.c`; design and edge cases in
   `docs/design-sched-metrics.md`).
   *What:* besides syscalls, the observer now shows *why* a thread is slow:
   `cpu_time_ms` (cumulative since attach), `cpu_percent`, `context_switches`
   (= `voluntary_switches` + `involuntary_switches`), `cpu_migrations`,
   `runnable_delay_ms` (ready to run but waiting for a CPU), `off_cpu_time_ms`
   and its sleeping part `off_cpu_blocked_ms`, log2 histograms in microseconds
   for runnable delay and off-CPU periods, and `rss_bytes`.
   *How measured:* `tp_btf` tracepoints `sched_switch`, `sched_wakeup`,
   `sched_wakeup_new`, `sched_migrate_task`, filtered by `task->tgid`, so every
   thread of the process is seen. A per-thread hash map (key = TID) keeps when the
   thread went on the CPU, went off it, and became runnable:
   * switch-out: CPU time += now - on-CPU time; if the thread is still runnable
     (preempted) it is an involuntary switch and its wait for a CPU starts now,
     otherwise it is voluntary (it went to sleep);
   * wakeup: the wait for a CPU starts now;
   * switch-in: runnable delay = now - start of the wait; off-CPU time = now -
     switch-out time (blocked part = switch-out to wakeup).
   Totals are kept in a per-CPU array and summed in user space, like the
   syscall stats. The map entry of a thread is deleted when it exits.
   `rss_bytes` comes from the `kmem/rss_stat` tracepoint (no `/proc`); it is
   `null` until the first memory change is seen and after the target exits.
   *Example* (market-data unix consumer, histograms shortened):

   ```json
   {"syscall_count":143,...,"cpu_time_ms":0.860,"cpu_percent":73.36,"context_switches":3,"voluntary_switches":2,"involuntary_switches":1,"cpu_migrations":3,"thread_map_failures":0,"runnable_delay_ms":0.012,...,"off_cpu_time_ms":0.104,"off_cpu_blocked_ms":0.094,...,"rss_bytes":null,"interval_ms":1,"partial":true}
   ```

   *Shows:* whether a slow program is computing (CPU time), sleeping (blocked)
   or ready but not running (runnable delay). For a trading system the last one
   is the important one: "the thread was ready, but waited X us for a CPU".

7. **Validation against the kernel's own accounting** (`validate.sh`,
   `validate.py`; results in `results-demo/validation.txt`).
   *What:* checks that the new numbers are right. During development the
   observer had a temporary `-k` option that also printed what the kernel itself
   recorded for the same interval (from `/proc/<pid>/task/*/schedstat` and
   `status`). We used it only for this check, then **removed it from the
   submitted observer**, which reads nothing from `/proc`. The eBPF code was not
   changed. To repeat the check, use the development build (commit `c1cc474`, see
   `validate.sh`).
   *How measured:* two test programs from `tests/`, about 5 s each, comparing
   totals over the full intervals (the first and the partial last interval are
   skipped).

   | Test | Metric | eBPF | kernel | difference |
   |---|---|---:|---:|---:|
   | `workload` (2 x 20 threads, busy) | CPU time (ms) | 72,947.67 | 72,958.15 | -0.01% |
   | | runnable delay (ms) | 43,463.50 | 43,445.54 | +0.04% |
   | | voluntary switches | 41,484 | 41,484 | 0% |
   | | involuntary switches | 19,197 | 19,198 | -0.01% |
   | `light` (2 threads, mostly asleep) | CPU time (ms) | 802.72 | 817.26 | -1.78% |
   | | runnable delay (ms) | 12.70 | 2.95 | +330% |
   | | CPU time + runnable delay (ms) | 815.42 | 820.22 | -0.58% |
   | | voluntary / involuntary switches | 790 / 36 | 790 / 36 | 0% |

   *Shows:* under load, every metric matches the kernel within 0.04% and the
   switch counts are identical. The +330% on `light` is about a few milliseconds
   (12.7 vs 2.95 ms over ~4 s): the observer and the kernel put the boundary
   between "waiting" and "running" at slightly different moments, so a little
   time is counted on the other side. CPU time + runnable delay together match
   within 0.58%, so no time is lost; a percentage looks large only because the
   base value is almost zero.

8. **Cause and effect demo** (`demo.sh`; results in `results-demo/`).
   *What:* the same real workload (cpu-intensive, TCP, consumer, observed with
   `run_synced.sh`) three times: alone, pinned to one CPU with `taskset`, and with
   `stress-ng --cpu 20` keeping every CPU busy.

   | | baseline | pinned | stress |
   |---|---:|---:|---:|
   | wall time (ms) | 10,201 | 10,124 | 13,153 |
   | CPU time (ms) | 10,202.5 | 10,127.4 | 11,472.6 |
   | average CPU use | 100% | 100% | 87.2% |
   | runnable delay, total (ms) | 1.6 | 1.3 | 1,676.2 |
   | involuntary switches | 151 | 137 | 1,373 |
   | CPU migrations | 5 | 1 | 24 |
   | runnable delay p50 / p99 (approx.) | 4-8 / 32-64 us | 4-8 / 16-32 us | 128-256 / 4096-8192 us |
   | syscalls (total, 1-10 ms) | 10,043 (1) | 10,043 (0) | 10,043 (10) |

   *Shows:*
   * The program does exactly the same work in all three runs (10,043 syscalls).
   * Under stress it takes **29% longer** (13.2 s vs 10.2 s). The observer
     explains why: the consumer was ready to run but **waited 1.68 s in total
     for a CPU** (about 1,000 times more than alone), it was pushed off the CPU
     9 times more often (1,373 involuntary switches), and the typical wait grew
     from microseconds to 4-8 ms at p99. Its syscalls did not get slower because
     of I/O; 10 of them now take 1-10 ms, most likely because the thread had to
     wait for a CPU in the middle of them.
   * The numbers add up: wall time = CPU time + off-CPU time
     (11,472.6 + 1,689.2 = 13,161.8 ms vs 13,153 ms measured).
   * CPU time also grew under stress (11.5 s vs 10.2 s) for the same work. A
     likely reason is that the stress threads share the physical cores
     (hyper-threads) and the clock drops under full load; we did not measure this.
   * Pinning on an idle machine changes little: migrations drop from 5 to 1 and
     p99 runnable delay from 32-64 us to 16-32 us. Pinning alone cannot help when
     every CPU is busy; the fix for contention is fewer competitors or reserving
     CPUs for the latency-critical thread.

## 9. Limitations

* One run per combination, on one machine. A VM (like the course VM) would show
  slower syscalls and `fsync` times.
* Start-up syscalls (~33) are included in every count (section 3).
* Durations are wall time, not CPU time.
* `io-intensive/net-sock-iovec` is not covered (neither `run.sh` nor `run_synced.sh`
  supports it).
* For multi-threaded targets, every new thread adds one unmatched exit: the new
  thread returns from `clone()` without having entered it. Our workloads are
  single-threaded, so this does not affect the results.
* Scheduler metrics: threads already running or waiting when we attach are
  only counted from their next switch, so the first interval can be low. Stints
  still running at sample time are added from the threads map, so CPU-bound
  threads do not jump between intervals.
* `rss_bytes` is `null` until it is known; the first value can be slightly low
  and becomes exact the next time each memory counter changes
  (`docs/design-sched-metrics.md`, section 6).
* Percentiles from the log2 histograms are approximate (a power-of-2 range).
* The demo is one run of each case on laptop 1 (20 CPUs); exact values change
  from run to run.

## 10. How we used LLMs

We used two Claude accounts and ChatGPT, each with a separate role, so we would
get independent opinions instead of one tool checking its own work.

* **Understanding and setup:** Claude explained eBPF, the verifier, per-CPU maps,
  PID vs TGID and futex, and helped us install the toolchain on our own laptop
  instead of the slow VM.
* **Code:** for TODO 1-6, the synchronized start and the scheduler metrics, an
  LLM proposed the code; we pasted it ourselves, built it, and only kept it after
  testing on our machine (for example `yes > /dev/null`, the failing-syscall
  test, and the official workloads).
* **Review:** ChatGPT acted as an independent reviewer. It noticed that the
  official run.sh attaches the observer too late for market-data, which led to
  `run_synced.sh`. When the tools disagreed, we tested on the real machine and
  kept what the measurements showed.
* **Report:** the LLMs helped us structure the text, but every number comes from
  our own runs (`results/`, `results-demo/`, `summary.txt`), and we checked each
  explanation against the workload source code.

What we learned: the LLMs were fast at writing code, but they could not know how
it behaves on our kernel. Several problems (a stale binary, sudo not being able
to ask for a password in the background, a broken .gitignore line, the late
attach) were only found by running things and looking at the output.

## 11. Submitted artefacts

The results we analysed are copied in `results-submitted/` and
`results-demo/`, so running `run.sh`, `run_synced.sh` or `run_all.sh` again
(which write to `results/`) cannot overwrite them. To compile and run everything:
`cd ebpf-observer && bazel build //... && sudo -v && ./run_all.sh`
