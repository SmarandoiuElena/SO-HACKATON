#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"

#define SAMPLE_INTERVAL_SEC 1
#define NSEC_PER_SEC 1000000000LL
#define NSEC_PER_MSEC 1000000LL

/* Both stats structs are made only of __u64 counters: we add them word by word. */
_Static_assert(sizeof(struct syscall_stats) % sizeof(__u64) == 0,
	       "syscall_stats must be __u64 counters only");
_Static_assert(sizeof(struct sched_stats) % sizeof(__u64) == 0,
	       "sched_stats must be __u64 counters only");

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1; /* only async-signal-safe work here */
}

static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

static void u64_add(void *dst, const void *src, size_t size)
{
	__u64 *d = dst;
	const __u64 *s = src;
	size_t i;

	for (i = 0; i < size / sizeof(__u64); i++)
		d[i] += s[i];
}

static void u64_sub(void *dst, const void *src, size_t size)
{
	__u64 *d = dst;
	const __u64 *s = src;
	size_t i;

	for (i = 0; i < size / sizeof(__u64); i++)
		d[i] -= s[i];
}

static bool u64_is_zero(const void *p, size_t size)
{
	const __u64 *v = p;
	size_t i;

	for (i = 0; i < size / sizeof(__u64); i++)
		if (v[i])
			return false;
	return true;
}

/*
 * Sum the per-CPU values of a one-entry PERCPU_ARRAY into *total.
 * A user-space lookup returns one value per possible CPU, back to back;
 * each value is rounded up to 8 bytes, which our __u64-only structs already are.
 */
static int read_percpu_sum(const struct bpf_map *map, void *percpu, int ncpus,
			   void *total, size_t size)
{
	__u32 zero = 0;
	int cpu;
	int err;

	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   (size_t)ncpus * size, 0);
	if (err)
		return err;

	memset(total, 0, size);
	for (cpu = 0; cpu < ncpus; cpu++)
		u64_add(total, (char *)percpu + (size_t)cpu * size, size);

	return 0;
}

static long long ts_ns(const struct timespec *ts)
{
	return (long long)ts->tv_sec * NSEC_PER_SEC + ts->tv_nsec;
}

static long long now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts_ns(&ts);
}

/*
 * CPU time of the stints still in progress right now: now - on_ts for every
 * target thread that is on a CPU (on_ts != 0). Without it, a thread that
 * rarely leaves the CPU (e.g. `yes` on an idle machine) would get its CPU
 * time only at switch-out, and cpu_percent would jump between intervals.
 * The batch read is safe while BPF adds and deletes entries. Returns 0 on
 * error (then only completed stints count, as before).
 */
static unsigned long long running_ns(const struct bpf_map *map, __u32 *keys,
				     struct thread_state *vals)
{
	unsigned long long sum = 0;
	__u32 in_batch, out_batch;
	bool first = true;
	long long now;
	__u32 count, i;
	int fd = bpf_map__fd(map);
	int err;

	for (;;) {
		count = MAX_THREADS;
		err = bpf_map_lookup_batch(fd, first ? NULL : &in_batch,
					   &out_batch, keys, vals, &count,
					   NULL);
		if (err && errno != ENOENT)
			return 0; /* old kernel or error: skip */
		/* bpf_ktime_get_ns() is CLOCK_MONOTONIC, like now_ns(). */
		now = now_ns();
		for (i = 0; i < count; i++)
			if (vals[i].on_ts && (long long)vals[i].on_ts < now)
				sum += now - (long long)vals[i].on_ts;
		if (err) /* ENOENT: that was the last batch */
			break;
		in_batch = out_batch;
		first = false;
	}
	return sum;
}

/*
 * RSS from the BPF "rss" map (filled by the kmem/rss_stat tracepoint):
 * file + anonymous + shared-memory pages, in bytes. -1 if not known yet.
 */
static long long read_bpf_rss(const struct bpf_map *map)
{
	struct rss_state r;
	__u32 zero = 0;

	if (bpf_map__lookup_elem(map, &zero, sizeof(zero), &r, sizeof(r), 0))
		return -1;
	if (!r.valid)
		return -1;
	return (long long)(r.bytes[RSS_FILE] + r.bytes[RSS_ANON] +
			   r.bytes[RSS_SHMEM]);
}

/*
 * -k only (cross-check, never a metric): the kernel's own RSS from
 * /proc/<pid>/statm (field 2, in pages). -1 if unavailable.
 */
static long long read_statm_rss(pid_t pid)
{
	unsigned long long size, resident;
	char path[64];
	FILE *f;
	int n;

	snprintf(path, sizeof(path), "/proc/%d/statm", pid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	n = fscanf(f, "%llu %llu", &size, &resident);
	fclose(f);
	if (n != 2)
		return -1;
	return (long long)(resident * (unsigned long long)sysconf(_SC_PAGESIZE));
}

/*
 * -k only. VALIDATION CROSS-CHECK, NOT A METRIC: the kernel's own accounting,
 * summed over the live threads, printed next to our eBPF numbers so the two
 * can be compared. Off by default; leave it off for real measurements.
 *   /proc/<pid>/task/<tid>/schedstat: time on CPU (ns), time waiting on a
 *     run queue (ns), number of timeslices
 *   /proc/<pid>/task/<tid>/status: voluntary_ctxt_switches,
 *     nonvoluntary_ctxt_switches
 * These are lifetime counters of each thread; threads that exited drop out.
 */
struct kernel_acct {
	unsigned long long cpu_ns;
	unsigned long long runq_ns;
	unsigned long long vol;
	unsigned long long invol;
};

static int read_kernel_acct(pid_t pid, struct kernel_acct *k)
{
	char path[300], line[256];
	unsigned long long a, b, c, v;
	struct dirent *e;
	DIR *dir;
	FILE *f;

	memset(k, 0, sizeof(*k));
	snprintf(path, sizeof(path), "/proc/%d/task", pid);
	dir = opendir(path);
	if (!dir)
		return -1;

	while ((e = readdir(dir))) {
		if (e->d_name[0] == '.')
			continue;

		snprintf(path, sizeof(path), "/proc/%d/task/%s/schedstat", pid,
			 e->d_name);
		f = fopen(path, "r");
		if (f) { /* the thread may have exited since readdir() */
			if (fscanf(f, "%llu %llu %llu", &a, &b, &c) == 3) {
				k->cpu_ns += a;
				k->runq_ns += b;
			}
			fclose(f);
		}

		snprintf(path, sizeof(path), "/proc/%d/task/%s/status", pid,
			 e->d_name);
		f = fopen(path, "r");
		if (f) {
			while (fgets(line, sizeof(line), f)) {
				if (sscanf(line, "voluntary_ctxt_switches: %llu",
					   &v) == 1)
					k->vol += v;
				else if (sscanf(line,
						"nonvoluntary_ctxt_switches: %llu",
						&v) == 1)
					k->invol += v;
			}
			fclose(f);
		}
	}
	closedir(dir);
	return 0;
}

static void print_hist(const char *name, const __u64 *h, int n)
{
	int b;

	printf(",\"%s\":[", name);
	for (b = 0; b < n; b++)
		printf("%s%llu", b ? "," : "", (unsigned long long)h[b]);
	printf("]");
}

struct sample {
	const struct syscall_stats *sys;  /* interval delta */
	const struct sched_stats *sched;  /* interval delta */
	unsigned long long cpu_time_ns;   /* cumulative since attach */
	unsigned long long cpu_delta_ns;  /* CPU time in this interval */
	long long interval_ns;            /* real elapsed time (CLOCK_MONOTONIC) */
	long long rss_bytes;              /* snapshot from BPF, -1 if unknown */
	bool partial;
	bool have_kernel;                 /* -k: kernel accounting deltas */
	long long k_cpu_ns, k_runq_ns, k_vol, k_invol;
	long long k_rss;                  /* -k: /proc statm, -1 if unavailable */
};

/*
 * Returns 0 on success, -1 if stdout could not be written (e.g. disk full).
 * partial marks the last sample, cut short by target exit or a signal.
 */
static int print_sample(pid_t pid, const struct sample *x)
{
	const struct syscall_stats *s = x->sys;
	const struct sched_stats *c = x->sched;
	unsigned long long calls = 0;
	double cpu_pct = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];
	if (x->interval_ns > 0)
		cpu_pct = 100.0 * (double)x->cpu_delta_ns /
			  (double)x->interval_ns;

	printf("{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);

	/* syscalls */
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
	       (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
	       (unsigned long long)s->start_failures);
	print_hist("syscall_duration_histogram", s->duration_hist,
		   SYSCALL_HIST_BUCKETS);

	/* CPU */
	printf(",\"cpu_time_ms\":%.3f", (double)x->cpu_time_ns / NSEC_PER_MSEC);
	printf(",\"cpu_percent\":%.2f", cpu_pct);

	/* context switches and migrations (interval) */
	printf(",\"context_switches\":%llu",
	       (unsigned long long)(c->switches_voluntary +
				    c->switches_involuntary));
	printf(",\"voluntary_switches\":%llu",
	       (unsigned long long)c->switches_voluntary);
	printf(",\"involuntary_switches\":%llu",
	       (unsigned long long)c->switches_involuntary);
	printf(",\"cpu_migrations\":%llu", (unsigned long long)c->migrations);
	printf(",\"thread_map_failures\":%llu",
	       (unsigned long long)c->thread_map_failures);

	/* waiting for a CPU, and time off CPU (interval) */
	printf(",\"runnable_delay_ms\":%.3f",
	       (double)c->runnable_delay_ns / NSEC_PER_MSEC);
	print_hist("runnable_delay_histogram_us", c->runnable_delay_hist,
		   SCHED_HIST_BUCKETS);
	printf(",\"off_cpu_time_ms\":%.3f", (double)c->off_cpu_ns / NSEC_PER_MSEC);
	printf(",\"off_cpu_blocked_ms\":%.3f",
	       (double)c->off_cpu_blocked_ns / NSEC_PER_MSEC);
	print_hist("off_cpu_histogram_us", c->off_cpu_hist, SCHED_HIST_BUCKETS);

	/* memory (snapshot) */
	if (x->rss_bytes >= 0)
		printf(",\"rss_bytes\":%lld", x->rss_bytes);
	else
		printf(",\"rss_bytes\":null");

	/* -k: the kernel's own counters for the same interval (cross-check) */
	if (x->have_kernel) {
		printf(",\"kernel_cpu_time_ms\":%.3f",
		       (double)x->k_cpu_ns / NSEC_PER_MSEC);
		printf(",\"kernel_runnable_delay_ms\":%.3f",
		       (double)x->k_runq_ns / NSEC_PER_MSEC);
		printf(",\"kernel_voluntary_switches\":%lld", x->k_vol);
		printf(",\"kernel_involuntary_switches\":%lld", x->k_invol);
		if (x->k_rss >= 0)
			printf(",\"kernel_rss_bytes\":%lld", x->k_rss);
		else
			printf(",\"kernel_rss_bytes\":null");
	}

	printf(",\"interval_ms\":%lld,\"partial\":%s}\n",
	       x->interval_ns / NSEC_PER_MSEC, x->partial ? "true" : "false");

	/* printf() errors are sticky in the stream: check once, after flush. */
	if (fflush(stdout) || ferror(stdout))
		return -1;
	return 0;
}

/* pidfd: becomes readable when the whole process (all threads) has exited. */
static int open_pidfd(pid_t pid)
{
	return (int)syscall(SYS_pidfd_open, pid, 0);
}

/* Tell the launcher we are attached: write one line to a FIFO it holds open. */
static int signal_ready(const char *path)
{
	static const char msg[] = "READY\n";
	ssize_t n;
	int fd;

	fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	n = write(fd, msg, sizeof(msg) - 1);
	if (n != (ssize_t)(sizeof(msg) - 1)) {
		int err = n < 0 ? -errno : -EIO;

		close(fd);
		return err;
	}
	close(fd);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [-k] [-r READY_FIFO] PID\n"
		"  -r FIFO  write READY to FIFO once attached (run_synced.sh)\n"
		"  -k       validation cross-check only (off by default): also\n"
		"           print the kernel's own /proc accounting (schedstat,\n"
		"           ctxt_switches, statm) as kernel_* fields; leave it\n"
		"           off for real measurements\n",
		prog);
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct sched_stats sprev = {0}, scur, sdelta;
	struct kernel_acct kprev = {0}, kcur;
	struct syscall_stats *percpu = NULL;
	struct sched_stats *spercpu = NULL;
	struct thread_state *tvals = NULL;
	unsigned long long cpu_prev = 0, cpu_now;
	__u32 *tkeys = NULL;
	struct observer_bpf *skel = NULL;
	const char *ready_path = NULL;
	struct sigaction sa = {0};
	sigset_t block, orig;
	long long next_ns, last_ns, interval_ns;
	struct pollfd pfd;
	bool emitted = false;
	bool kernel_check = false;
	bool have_kprev = false;
	int pidfd = -1;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;
	int opt;

	while ((opt = getopt(argc, argv, "kr:")) != -1) {
		switch (opt) {
		case 'k':
			kernel_check = true;
			break;
		case 'r':
			ready_path = optarg;
			break;
		default:
			usage(argv[0]);
			return 1;
		}
	}
	if (optind != argc - 1 || parse_pid(argv[optind], &pid)) {
		usage(argv[0]);
		return 1;
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	spercpu = calloc(ncpus, sizeof(*spercpu));
	tkeys = calloc(MAX_THREADS, sizeof(*tkeys));
	tvals = calloc(MAX_THREADS, sizeof(*tvals));
	if (!percpu || !spercpu || !tkeys || !tvals) {
		perror("calloc");
		goto out;
	}

	/* Pin the exact process first: a pidfd cannot follow a reused PID. */
	pidfd = open_pidfd(pid);
	if (pidfd < 0) {
		fprintf(stderr, "Cannot watch PID %d: %s\n", pid,
			strerror(errno));
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	/* Did the target die before we were attached? Then we saw nothing. */
	pfd.fd = pidfd;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, 0) > 0) {
		fprintf(stderr, "PID %d exited before the observer attached\n",
			pid);
		goto out;
	}

	/*
	 * SIGINT/SIGTERM stay blocked except inside ppoll(), which unblocks
	 * them atomically: a signal can never slip in between checking
	 * 'stopping' and going to sleep.
	 */
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigemptyset(&block);
	sigaddset(&block, SIGINT);
	sigaddset(&block, SIGTERM);
	sigprocmask(SIG_BLOCK, &block, &orig);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	if (ready_path) {
		err = signal_ready(ready_path);
		if (err) {
			fprintf(stderr, "Cannot signal readiness on %s: %s\n",
				ready_path, strerror(-err));
			goto out;
		}
	}
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);

	/* Baseline for the kernel-accounting deltas. */
	if (kernel_check)
		have_kprev = read_kernel_acct(pid, &kprev) == 0;

	/* Absolute deadlines: work done per sample does not add drift. */
	interval_ns = SAMPLE_INTERVAL_SEC * NSEC_PER_SEC;
	last_ns = now_ns();
	next_ns = last_ns + interval_ns;

	for (;;) {
		long long now = now_ns();
		long long left = next_ns - now;
		struct timespec timeout;
		struct sample x = {0};
		bool exited = false;
		bool final;
		int n;

		if (left < 0)
			left = 0;
		timeout.tv_sec = left / NSEC_PER_SEC;
		timeout.tv_nsec = left % NSEC_PER_SEC;

		pfd.revents = 0;
		n = ppoll(&pfd, 1, &timeout, &orig);
		if (n < 0 && errno != EINTR) {
			perror("ppoll");
			goto out;
		}
		if (n > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR)))
			exited = true;

		now = now_ns();
		final = exited || stopping;
		if (!final && now < next_ns)
			continue; /* woken early, nothing to report yet */

		err = read_percpu_sum(skel->maps.stats, percpu, ncpus, &cur,
				      sizeof(cur));
		if (!err)
			err = read_percpu_sum(skel->maps.sched, spercpu, ncpus,
					      &scur, sizeof(scur));
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		u64_sub(&delta, &prev, sizeof(delta));
		prev = cur;
		sdelta = scur;
		u64_sub(&sdelta, &sprev, sizeof(sdelta));
		sprev = scur;

		x.sys = &delta;
		x.sched = &sdelta;
		/*
		 * Completed stints (per-CPU sum, read first) + running ones.
		 * A stint that ends between the two reads is missed once and
		 * counted next time; max() keeps the total from going back.
		 */
		cpu_now = scur.cpu_time_ns +
			  running_ns(skel->maps.threads, tkeys, tvals);
		if (cpu_now < cpu_prev)
			cpu_now = cpu_prev;
		x.cpu_time_ns = cpu_now;
		x.cpu_delta_ns = cpu_now - cpu_prev;
		cpu_prev = cpu_now;
		x.interval_ns = now - last_ns;
		x.partial = final && now < next_ns;
		x.rss_bytes = exited ? -1 : read_bpf_rss(skel->maps.rss);

		if (kernel_check && !exited && read_kernel_acct(pid, &kcur) == 0) {
			if (have_kprev) {
				x.have_kernel = true;
				x.k_cpu_ns = (long long)(kcur.cpu_ns - kprev.cpu_ns);
				x.k_runq_ns = (long long)(kcur.runq_ns - kprev.runq_ns);
				x.k_vol = (long long)(kcur.vol - kprev.vol);
				x.k_invol = (long long)(kcur.invol - kprev.invol);
				x.k_rss = read_statm_rss(pid);
			}
			kprev = kcur;
			have_kprev = true;
		}

		/*
		 * Final sample: report the leftover partial interval, but skip
		 * an all-zero tail unless nothing was printed at all.
		 */
		if (!final || !u64_is_zero(&delta, sizeof(delta)) ||
		    !u64_is_zero(&sdelta, sizeof(sdelta)) || !emitted) {
			if (print_sample(pid, &x)) {
				fprintf(stderr, "Failed to write output: %s\n",
					strerror(errno));
				goto out;
			}
			emitted = true;
		}
		last_ns = now;

		if (final) {
			fprintf(stderr, "Stopping: %s\n", exited ?
				"target exited" : "signal received");
			break;
		}

		/* If we overslept past several deadlines, skip, don't burst. */
		while (next_ns <= now)
			next_ns += interval_ns;
	}
	ret = 0;

out:
	observer_bpf__destroy(skel);
	if (pidfd >= 0)
		close(pidfd);
	free(percpu);
	free(spercpu);
	free(tkeys);
	free(tvals);
	return ret;
}
