#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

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

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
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
