/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

/*
 * log2 histogram in microseconds:
 *   [0] = [0, 2) us, [i] = [2^i, 2^(i+1)) us, last bucket = >= 2^23 us (~8.4 s)
 */
#define SCHED_HIST_BUCKETS 24

struct syscall_stats {
    /* Completed syscalls, bucketed by duration. */
    __u64 duration_hist[SYSCALL_HIST_BUCKETS];
    /* Negative return values. */
    __u64 errors;
    /* Exits without a recorded entry. */
    __u64 unmatched_exits;
    /* Entry timestamps that could not be stored. */
    __u64 start_failures;
};

/*
 * Scheduler counters, summed over all threads of the target.
 * Every field is a __u64 counter: main.c sums and subtracts them word by word.
 */
struct sched_stats {
    /* Time on CPU, counted at switch-out (completed on-CPU stints only). */
    __u64 cpu_time_ns;
    /* Switch-outs where the thread went to sleep (matches /proc nvcsw). */
    __u64 switches_voluntary;
    /* Switch-outs where the thread was still runnable (matches /proc nivcsw). */
    __u64 switches_involuntary;
    /* Wakeup or preemption -> back on CPU. */
    __u64 runnable_delay_ns;
    __u64 runnable_delay_hist[SCHED_HIST_BUCKETS];
    /* Switch-out -> switch-in, whatever the reason. */
    __u64 off_cpu_ns;
    /* Part of off_cpu_ns spent asleep (switch-out -> wakeup). */
    __u64 off_cpu_blocked_ns;
    __u64 off_cpu_hist[SCHED_HIST_BUCKETS];
    /* sched_migrate_task events for target threads. */
    __u64 migrations;
};

#endif /* OBSERVER_H */
