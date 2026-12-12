#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

/* Task state bits from include/linux/sched.h (macros are not in BTF). */
#define TASK_RUNNING 0x0000
#define TASK_DEAD    0x0080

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

/* Scheduler state of one target thread. A timestamp of 0 means "unknown". */
struct thread_state {
    __u64 on_ts;        /* switched in at (0 = not on a CPU) */
    __u64 off_ts;       /* switched out at */
    __u64 runq_ts;      /* became runnable at (0 = not waiting for a CPU) */
    __u64 out_runnable; /* last switch-out left it runnable (preempted) */
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   /* TID (task->pid) */
    __type(value, struct thread_state);
} threads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sched_stats);
} sched SEC(".maps");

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

//TODO 1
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

//TODO2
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

//TODO3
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

//TODO 4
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

    r = (v > 0xFFFF) << 4; v >>= r;
    shift = (v > 0xFF) << 3; v >>= shift; r |= shift;
    shift = (v > 0xF) << 2; v >>= shift; r |= shift;
    shift = (v > 0x3) << 1; v >>= shift; r |= shift;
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

/* Look up a thread's state, creating a zeroed entry on first sight. */
static __always_inline struct thread_state *thread_get(__u32 tid)
{
    struct thread_state zero = {};
    struct thread_state *t;

    t = bpf_map_lookup_elem(&threads, &tid);
    if (t)
        return t;
    /* May fail if the map is full: callers then skip this thread. */
    bpf_map_update_elem(&threads, &tid, &zero, BPF_NOEXIST);
    return bpf_map_lookup_elem(&threads, &tid);
}

static __always_inline void switch_out(struct sched_stats *s,
                                       struct task_struct *prev,
                                       bool preempt, __u64 now)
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

    if (prev->tgid == target_tgid)
        switch_out(s, prev, preempt, now);
    if (next->tgid == target_tgid)
        switch_in(s, next, now);
    return 0;
}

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

SEC("tp_btf/sched_wakeup")
int BPF_PROG(on_sched_wakeup, struct task_struct *p)
{
    return on_wakeup(p);
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(on_sched_wakeup_new, struct task_struct *p)
{
    return on_wakeup(p);
}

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
