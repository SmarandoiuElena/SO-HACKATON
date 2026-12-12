# eBPF Market Data Observer

**LAZAR CRISTIANA-BIANCA and SMARANDOIU ELENA-ANDRADA**  
ACS UPB · Operating Systems hackathon · 12 December 2026

This report explains what we built, what we measured, and what we learned.
In short:

* **The observer (TODO 1-6).** It attaches to a process and prints, every
  second, how many system calls it made, how many failed and how long they took.
* **A real problem found and fixed.** The official `run.sh` starts the observer
  too late, so market-data (100 updates) finished before it was watching and we
  got zeros. The fix: `run_synced.sh` holds the program at a "gate" until the
  observer says READY. The observer also stops by itself when the program ends,
  saves the last partial second, and records the real length of each sample.
  `run.sh` itself is unchanged.
* **What the numbers show.** Sockets cost about one syscall per message, shared
  memory moves data without syscalls, and in io-intensive about a third of the
  calls are `fsync`, waiting for the disk. Fewer syscalls is not always faster:
  the UNIX consumer made 52 calls and took 18,838 ms, the TCP consumer made
  10,043 and took 10,249 ms.
* **Bonus: scheduler metrics.** We also measure CPU time, context switches and
  time spent waiting for a CPU. They match the kernel's own accounting within
  0.04% under load, and they explain why the same program ran 29% slower when
  every CPU was busy.

## 1. How to run

We ran the experiments on laptop 1, a bare-metal x86_64 machine with Ubuntu 24.04.4 LTS, kernel `7.0.0-44-generic`, Clang 18.1.3, libbpf 1.7, bpftool 7.7.0 and Bazel 9.3.3. We ran each combination once.

```bash
cd ebpf-observer
bazel build //...
sudo -v

# Run one example. The last argument can also be producer.
./run_synced.sh market-data shm consumer

# Run all 18 combinations and rebuild the summary.
./run_all.sh
python3 summarize.py results > summary.txt
```

For a running process, use `sudo ./bazel-bin/observer/observer <PID>`. To run the CPU contention experiment, use `./demo.sh` with `stress-ng` and `taskset` installed. This replaces the demo files, so use a separate checkout if you want to keep those runs.

We kept the original `run.sh` unchanged. We used `run_synced.sh` for the measurements in section 4. It accepts the same workload, IPC and role arguments. Section 3 explains why we needed it.

## 2. How the observer works (TODO 1–6)

We wrote the observer in C using eBPF and libbpf. We needed to answer two different questions for each syscall. Does it belong to the process we are watching? Which thread started it?

**Entry (TODO 2).** At `raw_syscalls/sys_enter` we compare the upper 32 bits of `pid_tgid` with the target TGID. We return immediately for other processes. For a match, we store `bpf_ktime_get_ns()` under the full `pid_tgid` in the `syscall_start` hash. That lets two threads enter syscalls at the same time. The hash is shared across CPUs because a thread can return on a different CPU. A failed insert increments `start_failures`.

**Exit (TODOs 1 and 3).** At `raw_syscalls/sys_exit` we copy the start time, delete the entry and put the elapsed time in one bucket. The five ranges are under 10 µs, 10–100 µs, 100 µs–1 ms, 1–10 ms and at least 10 ms. An exact boundary goes into the higher bucket.

If we missed the entry, we increment `unmatched_exits` and skip the duration. For matched calls, a negative return increments `syscall_errors`. We measure elapsed time inside the call, including any time the thread spent asleep or waiting for a CPU.

**Cleanup (TODO 4).** A thread calling `exit` or `exit_group` never returns to user space. We remove its pending timestamp at `sched_process_exit` so dead threads do not fill the hash.

**Sampling (TODOs 5 and 6).** Each CPU updates its own counters in a per-CPU array. Once a second, user space reads every possible CPU's copy, adds them and subtracts the previous totals. We sum the five bucket counts to get `syscall_count`. This counts a long call in the interval when it finishes.

As a first check we watched `yes > /dev/null`. In one sample, 3,514,410 of 3,514,411 calls took under 10 µs. That gave us a busy target to check before trying the short workloads.

## 3. Methodology: why we added `run_synced.sh`

Our first SHM market-data consumer sample showed **0 calls**. The input has only 100 updates. The original script starts both programs before loading the observer, so the consumer could finish while the BPF programs were still loading. The zero alone could not tell us whether we had missed the run.

We changed the launch order without editing the workloads.

1. A small shell wrapper waits on a FIFO. We give its PID to the observer.
2. The observer opens a `pidfd`, loads the BPF programs and attaches them. Only then does it send `READY` through a second FIFO using `-r`.
3. The script releases the wrapper. It calls `exec` to replace itself with the workload while keeping the same PID. We still give the producer a 0.5 s head start to set up the socket or shared memory.
4. When the last target thread exits, the `pidfd` wakes the observer. It reads the counters again and prints the remaining partial interval.

With the synchronized launcher, the [same SHM consumer](results-submitted/market-data-shm-consumer.json) gave us this row.

```json
{"timestamp":1797079290,"pid":70854,"syscall_count":44,"syscall_errors":2,"unmatched_exits":1,"start_failures":0,"syscall_duration_histogram":[41,2,1,0,0],"interval_ms":0,"partial":true}
```

The **44 calls** include startup and cleanup. The wrapper was already waiting when we attached, which explains the single unmatched exit we saw in each of the 18 runs. We recorded no entry storage failures.

We print whole milliseconds by rounding down. A short interval can therefore show `0` ms. The UNIX and TCP consumers both reported 1 ms. Their producers both reported 504 ms, including the wait for the consumer. We compare totals for market-data because the rates in the summary are unreliable at this scale.

In a separate startup check, running `/bin/true` through the gate gave us 33 calls and 1 error. This gives a sense of how much startup matters. Different binaries can initialize differently, so we kept the raw totals. Most runs recorded 2 negative returns and the UNIX producers recorded 3. Startup checks and removing an old socket path are possible sources. We did not record the syscall names or error codes.

## 4. Results (total syscalls per run)

Each cell comes from a separate run. We observed either the consumer or the producer. SHM means shared memory, UNIX means a local stream socket, and TCP uses loopback.

| Workload | Observed process | SHM | UNIX | TCP |
|---|---|---:|---:|---:|
| Market data | Consumer | 44 | 143 | 143 |
| Market data | Producer | 49 | 153 | 152 |
| CPU-intensive | Consumer | 44 | 52 | 10,043 |
| CPU-intensive | Producer | 44 | 58 | 10,047 |
| I/O-intensive | Consumer | 30,015 | 30,111 | 30,113 |
| I/O-intensive | Producer | 19,940 | 10,141 | 10,140 |

![Syscall totals for each workload, split by process and IPC mechanism](docs/img/syscalls_per_ipc.png)

We collected these [18 runs](results-submitted/) before adding the scheduler metrics. The [summary](summary.txt) includes counts and percentages for every bucket. We used separate [demo runs](results-demo/) for the scheduler analysis in section 8.

## 5. Which IPC mechanism makes the most system calls? Why?

**For market data the socket consumers tied. For CPU-intensive work TCP made the most calls. For the I/O producer SHM made the most.** We had to look at the loops on both sides to understand why the order changed.

In market-data, each socket producer sends one record at a time. Each consumer asks for one record at a time and makes a final receive to detect the end of the stream. That fits the 143 calls we saw for each socket consumer, compared with 44 for SHM.

The TCP producer had 27 calls (17.8%) in the 10–100 µs bucket. The UNIX producer had 6 (3.9%). TCP still does protocol processing on loopback. We cannot tell how much of this difference came from sending data because the histogram includes setup and every other syscall too.

The CPU workload was the surprising case. Both socket versions process 10,000 values. The [TCP producer](cpu-intensive/net-sock/producer.c) sends each 4-byte result as soon as it finishes computing it. The consumer can work on that result while the producer computes the next one.

The [UNIX producer](cpu-intensive/unix-sock/producer.c) computes all the values first. Its [I/O helpers](cpu-intensive/unix-sock/include/utils.h) group up to 1,024 values per `writev` or `readv`. The consumer receives the entire set before starting its own computation. That saves calls but leaves much less opportunity for the two computations to overlap. It explains how UNIX could make fewer calls and still finish later. We changed both batching and execution order between these variants, so this comparison cannot rank the two socket types by themselves.

## 6. Why does shm behave differently from the sockets?

Once both processes map the same pages, one can store a record and the other can load it without a syscall for the transfer. They still need to agree on when a slot is safe to use.

In **market-data**, all 100 records fit in the 100-slot buffer. With the producer starting first, it can finish filling the buffer before the consumer runs. That fits the low totals of 49 and 44.

In **CPU-intensive SHM**, the consumer checks a shared array in a loop. The producer and consumer each made 44 calls, even though we recorded 73 producer samples and 82 consumer samples. Polling and Collatz arithmetic can both use CPU without making syscalls. This version processes 50,000 values with `COLLATZ_BATCH=5000`. The socket versions use 10,000 values and `COLLATZ_BATCH=3000`. Comparing their running times as an IPC benchmark would be unfair.

In **I/O-intensive SHM**, the consumer writes a log and synchronizes it after each update. If the buffer fills, the producer waits for space. The process-shared mutex and condition variable can lead to `futex` waits and wakes. A wait can also return immediately if the condition has already changed.

The SHM producer made **19,940 calls**, including **9,891 (49.6%)** between 100 µs and 1 ms. This fits frequent waits for the consumer. We cannot infer a fixed number of futex calls per update.

The socket producers could queue data in kernel buffers. The TCP producer finished in 518 ms. The UNIX producer took 3,288 ms and had 48 calls lasting at least 10 ms. Waiting for the connection and later for buffer space could explain those long calls. These producer times tell us when sending finished. They do not tell us when the consumer finished saving the data.

## 7. How does the histogram change between cpu-intensive and io-intensive?

We first held the IPC mechanism and role fixed. For the TCP consumer, **99.9%** of CPU-intensive calls finished in under 10 µs. The I/O-intensive share was **62.2%**. The clearest change was in the 100 µs–1 ms bucket, which grew from **1 call to 9,998**.

![CPU-intensive and I/O-intensive TCP consumer syscall durations in five disjoint buckets](docs/img/histogram_cpu_vs_io.png)

We then checked whether the same pattern appeared with the other IPC mechanisms.

| I/O consumer | Calls per second | Under 10 µs | 10–100 µs | 100 µs–1 ms |
|---|---:|---:|---:|---:|
| SHM | 10,554 | 18,534 (61.7%) | 1,477 (4.9%) | 9,995 (33.3%) |
| UNIX | 10,481 | 18,754 (62.3%) | 1,352 (4.5%) | 9,997 (33.2%) |
| TCP | 10,832 | 18,718 (62.2%) | 1,389 (4.6%) | 9,998 (33.2%) |

All three consumers write each of the 10,000 updates to `updates.log`, call `fsync()` after each write and call it once more at the end. A buffered write can return before the data reaches storage. A sync can spend time waiting for the storage stack to report completion.

That makes synchronization our first suspect for the group of calls between 100 µs and 1 ms. The similar counts across all three consumers support that explanation. We would need timings grouped by syscall to confirm it.

The CPU-intensive TCP consumer averaged 980 calls per second. Its arithmetic happens between calls, so that work does not appear in the histogram. The CPU-intensive UNIX consumer had one call of at least 10 ms. Its first `readv()` may have waited for the producer to finish computing.

## 8. Improvements over the baseline (bonus)

### 8.1. Capturing short runs and automating the comparison

The gate in section 3 turned a zero sample into a measurable run. We also needed to keep the last fraction of a second. Otherwise the entire 44-call SHM sample would disappear. In a separate Ctrl-C test with `yes`, the last 667 ms contained 2,353,515 calls.

The observer waits for absolute `CLOCK_MONOTONIC` deadlines so the work of reading maps and printing JSON does not accumulate as extra sleep each second. It wakes on target exit or a stop signal and skips an empty final row if it already printed data.

We used `run_all.sh` to cover both roles for each workload and IPC choice. We checked all 229 rows in the submitted matrix. Each `syscall_count` equals the sum of its five buckets. This checks how we wrote the output. It cannot detect calls missed before attachment.

While checking why a run might hang, we found that the [CPU SHM producer](cpu-intensive/shm/producer.c) initializes its mutex with `pthread_mutex_init(&cb->mutex, NULL)`. The default mutex is process-private even when its memory is shared. Using it across processes can leave a waiter asleep. We left the workload unchanged and set a 300 s timeout in the launcher. None of the submitted runs timed out.

### 8.2. Where did the thread spend its time?

A long syscall could mean waiting for data or waiting for a CPU after the data arrived. To separate those cases, we followed each target thread through scheduler events. We check the TGID of the tasks in the event because the thread that wakes our target may belong to another process.

| Event | What we record |
|---|---|
| `sched_switch` out | Add the time since switch-in to CPU time. Start an off-CPU period. If the thread is still runnable, start its CPU wait immediately. |
| `sched_wakeup` or `sched_wakeup_new` | Start timing how long the ready thread waits to run. |
| `sched_switch` in | Close the CPU wait and any recorded off-CPU period. For a sleeping thread, the time before wakeup is the blocked part. |
| `sched_migrate_task` | Count a migration for the target thread. |

We count a switch out while runnable as involuntary and a switch out to sleep as voluntary. We keep timestamps by TID and totals per CPU. At each sample we also look at threads still running. Otherwise a thread that kept the CPU for a whole interval could appear idle until it switched out.

We report cumulative `cpu_time_ms`. To get `cpu_percent`, we divide the increase in CPU time by elapsed time and multiply by 100. Several threads can run at once, so a process can exceed 100%. The delay and off-CPU histograms group durations into powers of two in microseconds.

For example, the [first baseline sample](results-demo/baseline.json) had these fields.

```json
{
  "interval_ms": 1000,
  "syscall_count": 1031,
  "cpu_time_ms": 999.505,
  "cpu_percent": 99.88,
  "context_switches": 13,
  "voluntary_switches": 1,
  "involuntary_switches": 12,
  "cpu_migrations": 4,
  "thread_map_failures": 0,
  "runnable_delay_ms": 0.128,
  "off_cpu_time_ms": 1.214,
  "off_cpu_blocked_ms": 1.088,
  "rss_bytes": 1241088
}
```

This consumer spent nearly the whole interval on a CPU. Its 13 switches alone would not have told us how little time it spent off the CPU.

We also tracked resident memory. We add the latest file, anonymous and shared-memory counters from `kmem/rss_stat` and leave out swap. We can seed missing counters from the process's memory descriptor at switch-out. That first estimate can miss changes still held on individual CPUs. We show `null` when RSS is unknown or the process has exited. The [design notes](docs/design-sched-metrics.md) describe the edge cases.

### 8.3. Checking our numbers against kernel accounting

During development we wanted an independent check on the scheduler calculations. A temporary `-k` option in commit `c1cc474` read each live thread's `schedstat` and `status` from `/proc`. We removed that option from the submitted observer. Its metrics come from eBPF. The BPF code stayed the same.

We ran `tests/light.c` with 2 mostly sleeping workers and `tests/workload.c` with 40 workers on 20 CPUs. In each test we kept 4 of 6 samples. We skipped the first because the two measurements started at slightly different times and the last because it was partial. For CPU time we subtracted consecutive cumulative values before comparing them.

| Test | Metric | eBPF | Kernel | Difference |
|---|---|---:|---:|---:|
| Busy | CPU time (ms) | 72,947.67 | 72,958.15 | −0.01% |
| Busy | Runnable delay (ms) | 43,463.50 | 43,445.54 | +0.04% |
| Busy | Voluntary switches | 41,484 | 41,484 | +0.00% |
| Busy | Involuntary switches | 19,197 | 19,198 | −0.01% |
| Busy | CPU time + runnable delay (ms) | 116,411.17 | 116,403.69 | +0.01% |
| Light | CPU time (ms) | 802.72 | 817.26 | −1.78% |
| Light | Runnable delay (ms) | 12.70 | 2.95 | +330.05% |
| Light | Voluntary switches | 790 | 790 | +0.00% |
| Light | Involuntary switches | 36 | 36 | +0.00% |
| Light | CPU time + runnable delay (ms) | 815.42 | 820.22 | −0.58% |

In the busy test the voluntary counts matched and the involuntary counts differed by one. The [validation output](results-demo/validation.txt) also shows that individual intervals can disagree even when totals are close.

The light test is where we would be careful. We measured **12.70 ms** of runnable delay and the kernel reported **2.95 ms**. The small denominator makes the percentage large, but the disagreement is real. The tracepoint and the scheduler may start timing a wakeup at different points. We have not isolated the cause. The closer combined total does not validate the split.

### 8.4. What changed under CPU contention?

We repeated the CPU-intensive TCP consumer with the same input. First we ran it alone. Then we pinned only the consumer to CPU 2 with `taskset`. Finally, we ran it unpinned with `stress-ng --cpu 20`. We kept the producer free to move in all three runs.

![Elapsed time, runnable delay and involuntary switches for baseline, pinned and stressed TCP consumers](docs/img/contention_demo.png)

| Metric | Baseline | Pinned | Stress |
|---|---:|---:|---:|
| Wall time from recorded intervals (ms) | 10,201 | 10,124 | 13,153 |
| CPU time (ms) | 10,202.5 | 10,127.4 | 11,472.6 |
| Average CPU use | 100.0% | 100.0% | 87.2% |
| Runnable delay (ms) | 1.6 | 1.3 | 1,676.2 |
| Off-CPU time (ms) | 2.7 | 2.6 | 1,689.2 |
| Voluntary switches | 2 | 4 | 12 |
| Involuntary switches | 151 | 137 | 1,373 |
| CPU migrations | 5 | 1 | 24 |
| Runnable delay p50 (µs) | 4–8 | 4–8 | 128–256 |
| Runnable delay p99 (µs) | 32–64 | 16–32 | 4096–8192 |
| Total syscalls | 10,043 | 10,043 | 10,043 |
| Syscalls lasting 1–10 ms | 1 | 0 | 10 |

The [three runs](results-demo/table.txt) had the same syscall count. Under stress, wall time rose from **10,201 to 13,153 ms**. We looked at off-CPU time first. Of the **1,689.2 ms** off the CPU, the thread spent **1,676.2 ms** ready to run. Most of that time went into waiting for a CPU.

CPU time also increased from 10,202.5 to 11,472.6 ms. That leaves part of the slowdown unexplained. We did not measure clock frequency or contention between hardware threads. We also cannot tell which of the 10 longer syscalls included a scheduling delay.

With pinning, migrations fell from 5 to 1 and wall time changed little. We did not run the pinned case under stress. The p50 and p99 values are bucket ranges. The median describes a typical wait, while p99 describes the long waits.

## 9. Limitations

- We ran each case once on one laptop. We cannot estimate variation between runs or predict whether the course VM would be faster or slower.
- The syscall counts include startup. The producer and consumer were measured in separate runs. Their samples cannot be matched event by event.
- Whole-millisecond intervals lose fractions of a millisecond. Adding them can make the displayed wall time slightly smaller than CPU time. We also read the scheduler counters and running threads separately, so a switch between reads can move time between samples.
- For a thread already running or waiting at attachment, we may miss the start of its first interval. A thread returning from `clone()` can also produce an unmatched exit. A long wait is recorded when the thread runs again.
- We did not validate RSS, migrations or individual latency buckets against a second source. We did not measure the observer's own overhead.
- Neither launcher covers `io-intensive/net-sock-iovec`. We left all supplied workloads unchanged.

## What we would optimize next

We would use separate test programs so the original workloads stay comparable.

1. **Send smaller batches as soon as they are ready.** Keep the socket type and input fixed. Vary the batch size and measure calls, time to the first result and total time. We want to keep computation on both sides going.
2. **Test a different sync policy.** If the application can tolerate losing the latest group of updates after a crash, compare one `fsync()` per group with one per update. Measure throughput and how long each update waits to become durable.
3. **Fix sharing before tuning SHM.** Use `PTHREAD_PROCESS_SHARED` for the CPU benchmark's mutex in a separate version. Then compare polling with a process-shared condition variable at the same Collatz settings. Measure CPU time and wakeup delay.
4. **Separate pinning from isolation.** Repeat the stress run with the consumer pinned, then keep competing workers off that CPU. Compare p99 runnable delay and wall time. Pinning alone still lets competitors use the same CPU.
5. **Measure the cost of observing.** Repeat the same workload with tracing off, syscall tracing alone and all metrics enabled. We already filter early and use per-CPU counters. We would measure elapsed time and throughput before deciding whether to sample the thread map less often.

## 10. How we used LLMs

We used two Claude accounts and ChatGPT. We split the work so we could get a second opinion on the code and on our interpretation of the results.

Claude helped us set up the toolchain and understand the verifier, per-CPU maps, PID versus TGID and futexes. The two Claude sessions proposed code for the kernel and user-space parts, including TODOs 1–6, the synchronized launcher and scheduler metrics. We put the changes into our repository, built them and tested them with `yes`, a failing-syscall test and the supplied workloads.

ChatGPT reviewed the code and results. Its review of the zero sample led us to check when the observer attached. It also helped rewrite this report, check the tables against our JSON and prepare the charts from those measurements.

Running the programs ourselves caught things the generated code could not tell us, including a stale binary, a background `sudo` that could not ask for a password and a broken `.gitignore` line. When the tools disagreed, we checked the source and what happened on our machine.

## 11. Submitted artefacts

| File or directory | What to look for |
|---|---|
| `observer/observer.bpf.c`, `observer/observer.h`, `observer/main.c` | Tracepoints, shared structures, sampling and JSON output |
| `run.sh`, `run_synced.sh`, `run_all.sh` | Original launcher, synchronized launcher and full set of runs |
| [results-submitted/](results-submitted/), [summary.txt](summary.txt), `summarize.py` | Saved syscall measurements and the script that summarizes them. New runs write to `results/`. |
| [results-demo/](results-demo/), `demo.sh`, `demo_table.py` | Contention runs, machine settings, pinning log and comparison table |
| `tests/`, `validate.sh`, `validate.py` | Test programs and development checks. Only the earlier build supports the live `-k` check. |
| [Design notes](docs/design-sched-metrics.md), [experiment notes](docs/experiments.md), `docs/img/` | Implementation details, experiment setup and the three figures |

To check the tables from the saved data without running the workloads again, use these commands from `ebpf-observer/`.

```bash
python3 summarize.py results-submitted
python3 demo_table.py results-demo/baseline.json results-demo/pinned.json results-demo/stress.json
python3 validate.py results-demo/validate-light.json results-demo/validate-workload.json
```

## 12. Our process: attempts, failures and what we changed

We did not get things right the first time. These are the main problems we hit,
how we found them, and what we changed.

1. **The course VM was slow.** We moved to our own laptop. This meant installing
   a `bpftool` that matches our kernel. The skeleton generates `vmlinux.h` from
   the running kernel, so the code still builds on other machines.
2. **All zeros after merging TODO 1-6.** Our first idea was that our code was
   wrong. Instead of guessing, we looked inside the BPF map with
   `bpftool map dump name stats` while the observer was running: the kernel side
   had already counted about 28 million syscalls. So the BPF code was fine; we
   had run an old binary. After rebuilding from the merged code, `yes > /dev/null`
   showed about 3 million syscalls per second.
3. **Zeros again with the official `run.sh`.** Since the `yes` test worked, the
   problem had to be in how the program was started. market-data has only 100
   updates, so it finished before the BPF programs were attached. Our first idea
   was to let the observer start the workload itself, but then the workload
   would run as root, and the shared memory, the UNIX socket and `updates.log`
   would belong to root. We chose a small wrapper that waits on a FIFO instead:
   the workloads run as our normal user, and only the observer uses `sudo`. We
   did not use `sleep` to guess when the observer is ready; it says `READY`.
4. **The last second was lost.** The original loop dropped the final partial
   interval, so a short program could produce an empty file. Now the observer
   notices when the target exits (`pidfd`) and prints what is left.
5. **sudo could not ask for the password.** The script starts the observer in
   the background, where `sudo` cannot read from the keyboard. Running
   `sudo -v` first fixed it.
6. **Fewer syscalls, but slower.** We expected the UNIX version with 52 calls to
   be faster than TCP with 10,043. It was slower. Reading the source showed that
   it computes everything first and sends afterwards, so the two processes
   cannot work in parallel. We learned to look at the program's structure, not
   only at counters.
7. **RSS from /proc broke the rules.** The first version of the bonus read RSS
   from `/proc/<pid>/statm`. We replaced it with the `kmem/rss_stat`
   tracepoint and kept `/proc` only in the `-k` option, as a cross-check.
8. **A +330% difference in validation.** It looked like a bug. The absolute
   values were tiny (12.7 vs 2.95 ms over about 4 s), and CPU time + runnable
   delay matched the kernel within 0.58%. So no time was lost; the two tools
   split it slightly differently. Under load, everything matched within 0.04%.
9. **Pinning helped less than we expected.** On an idle machine it only reduced
   migrations (5 to 1). This showed us that pinning alone is not isolation: when
   every CPU is busy, you also have to keep other work off that CPU.
10. **Repository mistakes.** A `.gitignore` line without a final newline broke
    two rules, and we once committed a 31 MB zip by accident. We fixed both and
    built the final archive with `git archive`, so it contains only tracked files.
