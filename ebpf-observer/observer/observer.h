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
	/*
	 * Time on CPU of completed stints, added at switch-out. main.c adds
	 * the stints still running (from the threads map) when it samples.
	 */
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
	/* Events skipped because the threads map was full (should stay 0). */
	__u64 thread_map_failures;
};

/*
 * Scheduler state of one target thread (value of the "threads" map, key =
 * TID). A timestamp of 0 means "unknown". main.c reads on_ts to add the CPU
 * time of stints still in progress.
 */
struct thread_state {
	__u64 on_ts;	    /* switched in at (0 = not on a CPU) */
	__u64 off_ts;	    /* switched out at */
	__u64 runq_ts;	    /* became runnable at (0 = not waiting for a CPU) */
	__u64 out_runnable; /* last switch-out left it runnable (preempted) */
};

/* Size of the "threads" map (live target threads we can track). */
#define MAX_THREADS 16384

/*
 * Resident memory (RSS) of the target, kept up to date by the kmem/rss_stat
 * tracepoint. RSS = file pages + anonymous pages + shared-memory pages, the
 * same sum /proc/<pid>/statm reports as "resident". Swap entries are not
 * resident, so they are not kept.
 */
#define RSS_FILE 0
#define RSS_ANON 1
#define RSS_SHMEM 2
#define RSS_SLOTS 3

struct rss_state {
	/* Latest size of each counter, in bytes. */
	__u64 bytes[RSS_SLOTS];
	/* Hash of the target's mm_struct, as the tracepoint reports it. */
	__u64 mm_id;
	/* 1 once mm_id is known (after our first own rss_stat event). */
	__u64 mm_known;
	/* 0 until bytes[] has been filled at least once: RSS unknown. */
	__u64 valid;
};

#endif /* OBSERVER_H */
