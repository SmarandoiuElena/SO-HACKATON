#define _GNU_SOURCE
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
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"

#define SAMPLE_INTERVAL_SEC 1
#define NSEC_PER_SEC 1000000000LL
#define NSEC_PER_MSEC 1000000LL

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

static void stats_add(struct syscall_stats *dst,
			  const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;
}

static void stats_sub(struct syscall_stats *dst,
			  const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] -= src->duration_hist[b];

	dst->errors -= src->errors;
	dst->unmatched_exits -= src->unmatched_exits;
	dst->start_failures -= src->start_failures;
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
			   int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	/*
	 * A PERCPU_ARRAY lookup from user space returns one value per
	 * possible CPU, laid out back to back, so the buffer must hold
	 * ncpus entries (struct size is already a multiple of 8 bytes).
	 */
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   (size_t)ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	memset(total, 0, sizeof(*total));
	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);

	return 0;
}

static bool stats_is_zero(const struct syscall_stats *s)
{
	static const struct syscall_stats zero;

	return memcmp(s, &zero, sizeof(zero)) == 0;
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
 * Returns 0 on success, -1 if stdout could not be written (e.g. disk full).
 * interval_ms is the real elapsed time of this sample (CLOCK_MONOTONIC);
 * partial marks the last sample, cut short by target exit or a signal.
 */
static int print_sample(pid_t pid, const struct syscall_stats *s,
			long long interval_ms, bool partial)
{
	unsigned long long calls = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	printf("{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
	       (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
	       (unsigned long long)s->start_failures);
	printf(",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
		       (unsigned long long)s->duration_hist[b]);
	printf("],\"interval_ms\":%lld,\"partial\":%s}\n", interval_ms,
	       partial ? "true" : "false");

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
	fprintf(stderr, "Usage: %s [-r READY_FIFO] PID\n", prog);
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	const char *ready_path = NULL;
	struct sigaction sa = {0};
	sigset_t block, orig;
	long long next_ns, last_ns, interval_ns;
	struct pollfd pfd;
	bool emitted = false;
	int pidfd = -1;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;
	int opt;

	while ((opt = getopt(argc, argv, "r:")) != -1) {
		switch (opt) {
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
	if (!percpu) {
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

	/* Absolute deadlines: work done per sample does not add drift. */
	interval_ns = SAMPLE_INTERVAL_SEC * NSEC_PER_SEC;
	last_ns = now_ns();
	next_ns = last_ns + interval_ns;

	for (;;) {
		long long now = now_ns();
		long long left = next_ns - now;
		struct timespec timeout;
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

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;

		/*
		 * Final sample: report the leftover partial interval, but skip
		 * an all-zero tail unless nothing was printed at all.
		 */
		if (!final || !stats_is_zero(&delta) || !emitted) {
			if (print_sample(pid, &delta,
					 (now - last_ns) / NSEC_PER_MSEC,
					 final && now < next_ns)) {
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
	return ret;
}
