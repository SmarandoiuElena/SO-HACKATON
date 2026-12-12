#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

/* Page size on x86_64 (not in BTF). Used only for the approximate seed. */
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096ULL
#endif

/* Task state bits from include/linux/sched.h (macros are not in BTF). */
#define TASK_RUNNING 0x0000
#define TASK_DEAD 0x0080

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_THREADS);
	__type(key, __u32); /* TID (task->pid) */
	__type(value, struct thread_state);
} threads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct sched_stats);
} sched SEC(".maps");

/* Resident memory of the target, see struct rss_state. One entry. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rss_state);
} rss SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline struct sched_stats *this_cpu_sched(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&sched, &zero);
}

/* TODO 1: syscall duration -> histogram bucket. */
static __always_inline __u32 duration_bucket(__u64 ns)
{
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	if (ns < NSEC_PER_MSEC)
		return 2;
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	return 4;
}

/* TODO 2: syscall entry of a target thread: remember the time. */
SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	__u64 ts;

	/* Fires for every syscall on the system: bail out first. */
	if (!is_target(pid_tgid))
		return 0;

	ts = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		/* Usually -E2BIG: syscall_start is full. */
		s = this_cpu_stats();
		if (s)
			__sync_fetch_and_add(&s->start_failures, 1);
	}
	return 0;
}

/* TODO 3: syscall exit: duration, bucket, errors. */
SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	__u64 now, start, *startp;
	__u32 b;

	if (!is_target(pid_tgid))
		return 0;

	now = bpf_ktime_get_ns();
	s = this_cpu_stats();
	if (!s)
		return 0;

	startp = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!startp) {
		/* Entry happened before we attached, or its store failed. */
		__sync_fetch_and_add(&s->unmatched_exits, 1);
		return 0;
	}
	/* Copy first: after delete, the slot can be reused by another update. */
	start = *startp;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	b = duration_bucket(now - start);
	if (b >= SYSCALL_HIST_BUCKETS)
		return 0;
	__sync_fetch_and_add(&s->duration_hist[b], 1);

	/* Only matched calls, so errors <= syscall_count in every sample. */
	if (ctx->ret < 0)
		__sync_fetch_and_add(&s->errors, 1);
	return 0;
}

/* TODO 4: thread exit: drop its pending syscall entry. */
SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* Runs in the context of the exiting thread (once per thread). */
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (!is_target(pid_tgid))
		return 0;

	/* exit()/exit_group() never reach sys_exit: drop their entry here. */
	bpf_map_delete_elem(&syscall_start, &pid_tgid);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Resident memory (RSS)                                               */
/* ------------------------------------------------------------------ */

/* Translate the kernel's counter number into our slot; -1 = not resident. */
static __always_inline int rss_slot(int member)
{
	if (member == MM_FILEPAGES)
		return RSS_FILE;
	if (member == MM_ANONPAGES)
		return RSS_ANON;
	if (member == MM_SHMEMPAGES)
		return RSS_SHMEM;
	return -1; /* MM_SWAPENTS: swapped out, not in RAM */
}

/*
 * Approximate value of one counter, read straight from the mm_struct.
 * Only the shared part of the per-CPU counter (percpu_counter.count): each
 * CPU may still hold a small unflushed difference. Used only to fill the
 * counters we have not yet seen an event for. 0 if the layout is unknown.
 */
static __always_inline __u64 mm_counter_approx(struct mm_struct *mm, int member)
{
	s64 v = 0;

	if (!bpf_core_field_exists(mm->rss_stat[0].count))
		return 0;
	if (member == MM_FILEPAGES)
		v = BPF_CORE_READ(mm, rss_stat[MM_FILEPAGES].count);
	else if (member == MM_ANONPAGES)
		v = BPF_CORE_READ(mm, rss_stat[MM_ANONPAGES].count);
	else if (member == MM_SHMEMPAGES)
		v = BPF_CORE_READ(mm, rss_stat[MM_SHMEMPAGES].count);
	/* The counters are in pages. */
	return v > 0 ? (__u64)v * PAGE_SIZE : 0;
}

/* Fill all counters from mm (approximate). Exact values replace them later. */
static __always_inline void rss_seed(struct rss_state *r, struct mm_struct *mm)
{
	r->bytes[RSS_FILE] = mm_counter_approx(mm, MM_FILEPAGES);
	r->bytes[RSS_ANON] = mm_counter_approx(mm, MM_ANONPAGES);
	r->bytes[RSS_SHMEM] = mm_counter_approx(mm, MM_SHMEMPAGES);
	r->valid = 1;
}

/*
 * Called when a target thread leaves a CPU. A program that never touches new
 * memory after we attach sends no rss_stat events, so we take a first
 * (approximate) value here, once.
 */
static __always_inline void rss_seed_once(struct task_struct *task)
{
	struct rss_state *r;
	struct mm_struct *mm;
	__u32 zero = 0;

	r = bpf_map_lookup_elem(&rss, &zero);
	if (!r || r->valid)
		return;
	mm = task->mm;
	if (!mm) /* exiting thread: its mm is already gone */
		return;
	rss_seed(r, mm);
}

/* ------------------------------------------------------------------ */
/* Scheduler metrics                                                   */
/* ------------------------------------------------------------------ */

/* task_struct::state was renamed to __state in 5.14: read whichever exists. */
struct task_struct___o {
	volatile long int state;
} __attribute__((preserve_access_index));

struct task_struct___x {
	unsigned int __state;
} __attribute__((preserve_access_index));

static __always_inline long get_task_state(void *task)
{
	struct task_struct___x *t = task;

	if (bpf_core_field_exists(t->__state))
		return BPF_CORE_READ(t, __state);
	return BPF_CORE_READ((struct task_struct___o *)task, state);
}

static __always_inline __u32 log2_u32(__u32 v)
{
	__u32 shift, r;

	r = (v > 0xFFFF) << 4;
	v >>= r;
	shift = (v > 0xFF) << 3;
	v >>= shift;
	r |= shift;
	shift = (v > 0xF) << 2;
	v >>= shift;
	r |= shift;
	shift = (v > 0x3) << 1;
	v >>= shift;
	r |= shift;
	r |= (v >> 1);
	return r;
}

/* Bucket index for a duration, see SCHED_HIST_BUCKETS in observer.h. */
static __always_inline __u32 hist_slot(__u64 ns)
{
	__u64 us = ns / NSEC_PER_USEC;
	__u32 hi = us >> 32;
	__u32 slot = hi ? log2_u32(hi) + 32 : log2_u32((__u32)us);

	if (slot >= SCHED_HIST_BUCKETS)
		slot = SCHED_HIST_BUCKETS - 1;
	return slot;
}

/*
 * Look up a thread's state, creating a zeroed entry on first sight.
 * Returns NULL only if the map is full: the caller then skips this event
 * and we count it in thread_map_failures.
 */
static __always_inline struct thread_state *thread_get(__u32 tid)
{
	struct thread_state zero = {};
	struct thread_state *t;
	struct sched_stats *s;

	t = bpf_map_lookup_elem(&threads, &tid);
	if (t)
		return t;
	/* -EEXIST (another CPU created it first) is fine: look it up again. */
	bpf_map_update_elem(&threads, &tid, &zero, BPF_NOEXIST);
	t = bpf_map_lookup_elem(&threads, &tid);
	if (!t) {
		s = this_cpu_sched();
		if (s)
			__sync_fetch_and_add(&s->thread_map_failures, 1);
	}
	return t;
}

/* A target thread leaves the CPU: close its on-CPU stint. */
static __always_inline void switch_out(struct sched_stats *s,
				       struct task_struct *prev, bool preempt,
				       __u64 now)
{
	long state = get_task_state(prev);
	__u32 tid = prev->pid;
	struct thread_state *t;
	/*
	 * The scheduler keeps the task on the run queue if it was preempted or
	 * its state is still TASK_RUNNING; otherwise it goes to sleep. This is
	 * the same rule /proc uses for nonvoluntary vs. voluntary switches.
	 */
	bool runnable = preempt || state == TASK_RUNNING;

	if (runnable)
		__sync_fetch_and_add(&s->switches_involuntary, 1);
	else
		__sync_fetch_and_add(&s->switches_voluntary, 1);

	if (state & TASK_DEAD) {
		/* Last switch of an exiting thread: account and forget it. */
		t = bpf_map_lookup_elem(&threads, &tid);
		if (t && t->on_ts && now > t->on_ts)
			__sync_fetch_and_add(&s->cpu_time_ns, now - t->on_ts);
		bpf_map_delete_elem(&threads, &tid);
		return;
	}

	t = thread_get(tid);
	if (!t)
		return;

	/* on_ts == 0: thread was already running when we attached. */
	if (t->on_ts && now > t->on_ts)
		__sync_fetch_and_add(&s->cpu_time_ns, now - t->on_ts);

	t->on_ts = 0;
	t->off_ts = now;
	t->out_runnable = runnable;
	/* Preempted: waiting for a CPU starts now. Asleep: wait for a wakeup. */
	t->runq_ts = runnable ? now : 0;
}

/* A target thread gets the CPU: close its off-CPU and waiting periods. */
static __always_inline void switch_in(struct sched_stats *s,
				      struct task_struct *next, __u64 now)
{
	__u32 tid = next->pid;
	struct thread_state *t;
	__u64 d;

	t = thread_get(tid);
	if (!t)
		return;

	if (t->off_ts && now > t->off_ts) {
		__u64 off = now - t->off_ts;
		__u64 blocked = 0;

		if (!t->out_runnable) {
			/* Asleep from switch-out until the wakeup, if we saw one. */
			if (t->runq_ts >= t->off_ts && t->runq_ts <= now)
				blocked = t->runq_ts - t->off_ts;
			else
				blocked = off;
		}
		__sync_fetch_and_add(&s->off_cpu_ns, off);
		__sync_fetch_and_add(&s->off_cpu_blocked_ns, blocked);
		__sync_fetch_and_add(&s->off_cpu_hist[hist_slot(off)], 1);
	}

	if (t->runq_ts && now > t->runq_ts) {
		d = now - t->runq_ts;
		__sync_fetch_and_add(&s->runnable_delay_ns, d);
		__sync_fetch_and_add(&s->runnable_delay_hist[hist_slot(d)], 1);
	}

	t->off_ts = 0;
	t->runq_ts = 0;
	t->on_ts = now;
}

/*
 * Every context switch on every CPU. prev and next may both be target
 * threads (two threads of the target on one CPU): they have separate map
 * entries (key = TID), so out and in are accounted independently.
 */
SEC("tp_btf/sched_switch")
int BPF_PROG(on_sched_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	struct sched_stats *s;
	__u64 now;

	/* The common case on a busy system: neither side is ours. */
	if (prev->tgid != target_tgid && next->tgid != target_tgid)
		return 0;

	s = this_cpu_sched();
	if (!s)
		return 0;
	now = bpf_ktime_get_ns();

	if (prev->tgid == target_tgid) {
		rss_seed_once(prev);
		switch_out(s, prev, preempt, now);
	}
	if (next->tgid == target_tgid)
		switch_in(s, next, now);
	return 0;
}

/* A sleeping thread became runnable: its wait for a CPU starts now. */
static __always_inline int on_wakeup(struct task_struct *p)
{
	struct thread_state *t;

	if (p->tgid != target_tgid)
		return 0;

	t = thread_get(p->pid);
	if (!t)
		return 0;
	/* Already on a CPU, or already waiting (preempted): keep that start. */
	if (t->on_ts || t->runq_ts)
		return 0;
	t->runq_ts = bpf_ktime_get_ns();
	return 0;
}

/* Wakeup of an existing thread (I/O done, lock released, timer, ...). */
SEC("tp_btf/sched_wakeup")
int BPF_PROG(on_sched_wakeup, struct task_struct *p)
{
	return on_wakeup(p);
}

/* First wakeup of a new thread, right after clone(). */
SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(on_sched_wakeup_new, struct task_struct *p)
{
	return on_wakeup(p);
}

/* A target thread is moved to another CPU. */
SEC("tp_btf/sched_migrate_task")
int BPF_PROG(on_sched_migrate, struct task_struct *p, int dest_cpu)
{
	struct sched_stats *s;

	if (p->tgid != target_tgid)
		return 0;
	s = this_cpu_sched();
	if (s)
		__sync_fetch_and_add(&s->migrations, 1);
	return 0;
}

/*
 * execve() succeeded. The TGID stays the same, but if a non-leader thread
 * called it, the kernel gives that thread the leader's TID (= TGID). Drop the
 * entry under the old TID, otherwise it would stay with on_ts set forever.
 * The thread is on a CPU right now, so its new stint starts here.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_sched_exec, struct task_struct *p, pid_t old_pid)
{
	struct thread_state *t;
	__u32 old_tid = old_pid;
	__u32 tid;

	if (p->tgid != target_tgid)
		return 0;
	tid = p->pid;
	if (old_tid == tid)
		return 0;
	bpf_map_delete_elem(&threads, &old_tid);
	t = thread_get(tid);
	if (t) {
		t->off_ts = 0;
		t->runq_ts = 0;
		t->on_ts = bpf_ktime_get_ns();
	}
	return 0;
}

/*
 * The kernel fires rss_stat every time one of a process's memory counters
 * changes (page fault, munmap, exit, ...). It passes:
 *   mm_id  - a hash of the mm_struct (the address space) that changed
 *   curr   - 1 if that mm belongs to the task running right now
 *   member - which counter (file, anon, swap, shmem)
 *   size   - the new exact total of that counter, in bytes
 * We keep the latest size of each counter; user space adds them up.
 */
/* A memory counter of some process changed: keep it if it is ours. */
SEC("tracepoint/kmem/rss_stat")
int on_rss_stat(struct trace_event_raw_rss_stat *ctx)
{
	struct task_struct *task;
	struct rss_state *r;
	__u32 zero = 0;
	long size;
	int slot;

	slot = rss_slot(ctx->member);
	if (slot < 0 || slot >= RSS_SLOTS)
		return 0;

	r = bpf_map_lookup_elem(&rss, &zero);
	if (!r)
		return 0;

	if (ctx->curr && is_target(bpf_get_current_pid_tgid())) {
		/* One of our threads changed its own memory: this mm is ours. */
		if (!r->mm_known || r->mm_id != ctx->mm_id) {
			/*
			 * First event since attach, or a new mm after execve().
			 * Fill the counters we have no event for yet; for a fresh
			 * mm after execve() these are ~0 anyway.
			 */
			task = bpf_get_current_task_btf();
			rss_seed(r, task->mm);
			r->mm_id = ctx->mm_id;
			r->mm_known = 1;
		}
	} else if (!r->mm_known || r->mm_id != ctx->mm_id) {
		/* Another process's memory (or ours before we know its mm_id). */
		return 0;
	}

	/*
	 * Also reached when curr == 0 but mm_id is ours: e.g. our memory being
	 * freed at exit, or reclaim run by another task.
	 */
	size = ctx->size;
	r->bytes[slot] = size > 0 ? (__u64)size : 0;
	return 0;
}
