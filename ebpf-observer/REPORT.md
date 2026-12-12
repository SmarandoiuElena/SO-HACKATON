# REPORT: eBPF Market Data Observer

Team: <team members>. ACS UPB Operating Systems hackathon, 12 December 2026.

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
{"timestamp":1797079039,"pid":64829,"syscall_count":143,"syscall_errors":2,"unmatched_exits":1,"start_failures":0,"syscall_duration_histogram":[139,3,1,0,0],"interval_ms":1,"partial":true}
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
  one-second samples, so practically 0 syscalls per second. All the time is spent computingthat they dont overlap, also, they need context etc sincer it will be new conversations. also we dont want to overcomplicate using all of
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
   `run_synced.sh` (143 syscalls), section 3. *Shows:* short programs can now be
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
