# Design: scheduler and memory metrics (bonus)

This document explains how the observer computes the bonus metrics, which edge
cases we handle and how, what the known limitations are, and why we chose this
design. The syscall metrics (TODO 1-6) are unchanged and are not covered here.

Files: `observer/observer.bpf.c` (BPF programs), `observer/observer.h`
(structs shared with user space), `observer/main.c` (user space).

## 1. What we attach to

| Hook | Type | Used for |
| --- | --- | --- |
| `sched_switch` | `tp_btf` | CPU time, context switches, off-CPU time, runnable delay |
| `sched_wakeup` | `tp_btf` | start of a wait for a CPU after sleeping |
| `sched_wakeup_new` | `tp_btf` | same, for a newly created thread |
| `sched_migrate_task` | `tp_btf` | `cpu_migrations` |
| `sched_process_exec` | `tp_btf` | keep the thread map right when exec changes a TID |
| `kmem/rss_stat` | tracepoint | `rss_bytes` |

`tp_btf` programs get typed kernel pointers (`struct task_struct *`), so we can
read `prev->tgid`, `prev->pid` and the task state directly, with CO-RE.

Filter: every handler first checks `task->tgid == target_tgid` (the process we
watch). On a busy machine almost every event is for another process, so this
check is the first thing done and costs one comparison.

## 2. State we keep

- `threads`: hash map, key = TID (`task->pid`), value `struct thread_state`
  (`on_ts`, `off_ts`, `runq_ts`, `out_runnable`). A timestamp of 0 means
  "unknown". Maximum 16384 threads (`MAX_THREADS`).
- `sched`: per-CPU array with one `struct sched_stats`: counters only
  (`__u64`), summed over all threads of the target. Each CPU writes its own
  copy, so CPUs do not fight over one cache line.
- `rss`: array with one `struct rss_state`: the latest size of the file,
  anon and shmem counters of the target's memory.

User space (`main.c`) reads the per-CPU array once per second, adds the copies
of all CPUs, and subtracts the previous reading to get the interval's numbers.

## 3. Timeline of one thread

```
      running        off CPU (asleep)          waiting for CPU       running
  ----[=======]-------------------------------->...................[=======]---
      ^on_ts  ^switch-out (off_ts)            ^wakeup (runq_ts)    ^switch-in
              |<-------- off_cpu_blocked ----->|<- runnable_delay ->|
              |<------------------- off_cpu_time ------------------>|
```

If the thread is preempted instead of going to sleep, there is no wakeup: the
wait for a CPU starts at the switch-out itself (`runq_ts = off_ts`).

```
      running          waiting for CPU (preempted)        running
  ----[=======]......................................[=======]---
              ^switch-out = runq_ts                  ^switch-in
              |<----------- runnable_delay --------->|
              |<----------- off_cpu_time ----------->|   (blocked part = 0)
```

## 4. How each metric is computed

**Switch-out** (`sched_switch`, `prev` is a target thread):

1. Read the task state (`__state`). The switch is *involuntary* if the switch
   was a preemption (`preempt == true`) or the state is still `TASK_RUNNING`;
   otherwise it is *voluntary* (the thread goes to sleep). This is the same
   rule the kernel uses for `nonvoluntary_ctxt_switches` /
   `voluntary_ctxt_switches`.
2. If `on_ts` is known, add `now - on_ts` to `cpu_time_ns`.
3. Set `on_ts = 0`, `off_ts = now`, remember whether it left runnable, and set
   `runq_ts = now` if runnable (waiting starts now), else 0 (wait for wakeup).

**Wakeup** (`sched_wakeup`, `sched_wakeup_new`): if the thread is not on a CPU
and not already waiting (`on_ts == 0 && runq_ts == 0`), set `runq_ts = now`.

**Switch-in** (`sched_switch`, `next` is a target thread):

1. If `off_ts` is known: `off = now - off_ts` goes to `off_cpu_ns` and to the
   off-CPU histogram. If it had gone to sleep, the blocked part is
   `runq_ts - off_ts` (switch-out to wakeup), or all of `off` if we never saw
   the wakeup.
2. If `runq_ts` is known: `now - runq_ts` goes to `runnable_delay_ns` and to
   the runnable-delay histogram.
3. Set `on_ts = now`, clear `off_ts` and `runq_ts`.

**Migration** (`sched_migrate_task`): +1 to `migrations`.

**JSON fields** (per interval unless noted):

| Field | Computed as |
| --- | --- |
| `cpu_time_ms` | cumulative: completed stints (from `sched`) + stints still running at sample time (from `threads`, see 5.9) |
| `cpu_percent` | CPU time in the interval / interval length x 100 (can exceed 100 with several threads) |
| `voluntary_switches`, `involuntary_switches` | counters from switch-out; `context_switches` is their sum |
| `cpu_migrations` | counter |
| `runnable_delay_ms`, `runnable_delay_histogram_us` | from switch-in |
| `off_cpu_time_ms`, `off_cpu_blocked_ms`, `off_cpu_histogram_us` | from switch-in |
| `thread_map_failures` | events skipped because `threads` was full (should be 0) |
| `rss_bytes` | file + anon + shmem bytes from `rss`, `null` while unknown |
| `kernel_*` (only with `-k`) | the kernel's own `/proc` numbers, cross-check only |

**Histograms**: log2 of the duration in microseconds, 24 buckets. Bucket 0 is
[0, 2) us, bucket `i` is [2^i, 2^(i+1)) us, bucket 23 is everything from about
8.4 s up.

**RSS** (`kmem/rss_stat`): the kernel fires this tracepoint every time one of a
process's memory counters changes (page fault, munmap, exit, ...) and passes
`mm_id` (a hash of the address space), `curr` (1 if that address space belongs
to the task running now), `member` (file, anon, swap, shmem) and `size` (the
new exact total, in bytes). When `curr == 1` and the running task is ours, we
learn our `mm_id`. After that we also accept events with that `mm_id` when
`curr == 0` (our memory being freed at exit, or reclaimed by another task). We
store the latest size of file, anon and shmem; user space prints their sum.
This is the same sum `/proc/<pid>/statm` reports as resident. Swap entries are
not in RAM, so we skip them.

## 5. Edge cases and how they are handled

### 5.1 Thread already on a CPU when we attach

We never saw its switch-in, so `on_ts == 0`. At its first switch-out we count
the switch but not the CPU time of that first stint (we do not know when it
started). From the next switch-in on, everything is counted. This
undercounts at most one stint per thread, only at the start. Example from our
test: `yes` was already running at attach; the first interval showed 745 ms
against the kernel's 997 ms, every later interval matched.

### 5.2 Thread already waiting for a CPU when we attach

`runq_ts == 0` and `off_ts == 0`, so at switch-in we add no runnable delay and
no off-CPU time for that first wait. Same reasoning: we would have to guess
the start time, and a guess is worse than a known, bounded undercount.

### 5.3 Wakeup for a thread that is already runnable or on a CPU

`on_wakeup` returns early if `on_ts != 0` (on a CPU) or `runq_ts != 0`
(already waiting, e.g. preempted). This keeps the original start of the wait
instead of moving it later. A wakeup can also come for a thread that we saw
running but whose `on_ts` is 0 (case 5.1): it sets `runq_ts`, and the next
switch-out simply overwrites it, so nothing is counted from it.

### 5.4 Switch between two threads of the target on one CPU

`prev` and `next` are both ours. They have separate entries in `threads` (the
key is the TID), so `switch_out(prev)` and `switch_in(next)` run one after the
other with the same timestamp and do not interfere. `prev == next` (the same
thread) never reaches the tracepoint: the kernel only fires `sched_switch`
when it really changes the task.

### 5.5 Thread exit

The last switch of an exiting thread has state `TASK_DEAD`. We count the
switch, add its last CPU stint, and delete its entry from `threads`. A
dead thread never runs again, so nothing leaks. Test: `tests/churn.c` creates
and destroys a thread every ~0.5 ms; during the run `bpftool map dump name
threads` showed 1-2 entries every second, and `thread_map_failures` stayed 0.

### 5.6 exec

exec keeps the TGID, so the filter still matches.

- If the thread that calls exec is the main thread (the usual case, and the
  case in `run_synced.sh`), its TID does not change and nothing special
  happens.
- If another thread calls exec, the kernel kills the other threads (they go
  through 5.5) and gives the calling thread the leader's TID. Its entry under
  the old TID would stay with `on_ts` set forever, which matters because user
  space adds running stints (5.9). `sched_process_exec` gives us the old TID:
  we delete that entry and start a new stint under the new TID.
- RSS: exec gives the process a new address space with a new `mm_id`. The
  next event from one of our threads has a different `mm_id`, so we reset the
  three counters and continue with the new address space.

### 5.7 Threads map full

`thread_get` creates entries with `BPF_NOEXIST`. If two CPUs create the same
entry at once, the second gets `-EEXIST`, and the lookup right after finds the
entry. If the map is full (16384 live threads), the lookup returns NULL: the
handler skips that event, nothing crashes, and we add 1 to
`thread_map_failures`, which is printed in the JSON so it can be noticed.
Switch counts are still counted (they do not need the map); the time metrics
of that thread are missing.

### 5.8 Histogram index bounds (verifier)

`hist_slot()` computes the log2 bucket and then clamps it:
`if (slot >= SCHED_HIST_BUCKETS) slot = SCHED_HIST_BUCKETS - 1`. The verifier
sees that the index is always below 24 before it is used to index the array
in the map value, so the access is accepted. Durations of 2^32 us or more use
the upper 32 bits (`log2(hi) + 32`) and land in the last bucket.

### 5.9 CPU time of a thread that rarely leaves the CPU

CPU time is added at switch-out. A thread that runs without stopping (for
example `yes > /dev/null` on an idle machine, which was switched out only 1-8
times per second in our test) would get a whole second of CPU time at once,
and `cpu_percent` would jump between intervals (we saw 138 ms and 1406 ms in
consecutive one-second intervals before the fix). Fix in `main.c`: at each
sample, after reading the per-CPU sum, we read the `threads` map with a batch
lookup (safe while BPF adds and deletes entries) and add `now - on_ts` for
every thread that is on a CPU now. Both clocks are `CLOCK_MONOTONIC`
(`bpf_ktime_get_ns()` and `clock_gettime`). A stint that ends between the two
reads is missed once and counted at the next sample; `max(previous, current)`
keeps the cumulative total from ever going down. After the fix the same test
gave 99.99-100.0% in every full interval, matching the kernel's ~998 ms/s.

### 5.10 `__state` vs `state`, `TASK_RUNNING` / `TASK_DEAD`

The field was renamed from `state` to `__state` in kernel 5.14. We define two
small CO-RE "flavor" structs and read whichever field exists
(`bpf_core_field_exists`). The constants are `#define`s in the kernel, so they
are not in BTF and not in `vmlinux.h`: we define `TASK_RUNNING = 0x0000` and
`TASK_DEAD = 0x0080`, values unchanged for many kernel versions.

### 5.11 Per-CPU counters read while BPF updates them

Every counter only grows. User space reads each CPU's copy one `__u64` at a
time; a later read of the same CPU's counter can never be smaller than an
earlier one, so the sum over CPUs never goes down and interval deltas are
never negative. Two fields in one sample can be off by an event that was
happening during the read (e.g. a switch counted but its CPU time in the next
sample); the next sample includes it. We use `__sync_fetch_and_add` even on
per-CPU data because a handler can be interrupted by another handler on the
same CPU (for example a wakeup from an interrupt).

### 5.12 Races between wakeup and switch-in on different CPUs

Wakeup and switch-in of the same thread both run with that thread's run
queue locked, so they cannot overlap: the wakeup's `runq_ts` is always written
before the switch-in reads it.

### 5.13 RSS before the first event, and threads that never touch memory

`rss_stat` fires only when a counter changes. Before we know anything,
`rss_bytes` is `null`. To make it known sooner, we take one approximate
reading straight from the kernel's counters (`mm->rss_stat[i].count`) either
at our first own memory event or at the first switch-out of a target thread.
That approximate value leaves out small per-CPU amounts the kernel has not
added in yet; each counter becomes exact the next time it changes. With
`run_synced.sh` the target execs after we attach, so the address space is new
and every counter is seen from zero: in our test `rss_bytes` equaled
`kernel_rss_bytes` in every sample. If a future kernel changes the counters'
layout, the CO-RE check makes the approximate reading 0 instead of failing to
load.

### 5.14 Target exits / `run_synced.sh`

Unchanged: the observer waits on a pidfd, prints the leftover partial
interval with `"partial": true`, and stops. `-r READY_FIFO` writes `READY`
after attach. At exit `rss_bytes` is printed as `null` (the address space is
gone).

## 6. Known limitations

- First stint / first wait of threads that existed at attach is not counted
  (5.1, 5.2).
- Voluntary vs involuntary: if a thread was about to sleep but had a signal
  pending, recent kernels count the switch as voluntary while its state is
  already back to `TASK_RUNNING`, so we count it as involuntary. Rare; in our
  tests the counts matched the kernel exactly.
- `runnable_delay_ms` starts at the `sched_wakeup` tracepoint. On our test VM
  (2 vCPUs) it was ~4.1-4.6 ms/s for `tests/light.c` while the kernel's
  schedstat `run_delay` showed ~0.17 ms/s for the same ~197 wakeups/s. For
  preemptions (`yes` competing for a CPU) the two agreed (e.g. 345.4 vs 349.6
  ms). We think the kernel starts its wait clock later than the wakeup
  tracepoint fires, and on a VM waking an idle CPU is slow, but we have
  not confirmed this. Compare with `-k` on the machine you report numbers
  from.
- `rss_bytes`: `null` until known; the first value can be slightly low (5.13);
  two updates of the same counter on two CPUs at almost the same time can
  briefly leave the older one.
- `rss_stat` fires on every memory-counter change of every process (every page
  fault); for other processes the cost is one comparison.
- `-k` reads `/proc` and is a validation cross-check only. Its numbers come
  from live threads, so they drop when threads exit (e.g. with churn).
- Page size is fixed to 4096 bytes (x86_64), used only for the approximate RSS
  reading.

## 7. Why this design

- **Tracepoints, not kprobes.** Scheduler tracepoints are a stable interface;
  kprobes on internal scheduler functions break between kernel versions.
  `tp_btf` gives typed pointers without copying.
- **Timestamps per thread, sums per process.** CPU time and waiting are
  properties of a thread (only a thread runs on a CPU), so we keep one small
  state per TID and add finished periods into per-process totals.
- **Per-CPU counters.** Each CPU updates its own copy, no shared cache line
  between CPUs. User space does the summing once per second.
- **Same rule as the kernel for voluntary/involuntary**, so `-k` can check us
  directly.
- **No /proc for metrics.** Everything in the JSON (except `kernel_*` under
  `-k`) comes from BPF maps. RSS uses the kernel's own `rss_stat` tracepoint
  instead of `/proc/<pid>/statm`.
- **Unknown is reported as unknown.** We skip periods whose start we did not
  see, and print `null` for RSS before we know it, instead of guessing.
