/* Test workload: N threads, each spins ~2 ms then sleeps ~1 ms, forever. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static long long now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void *worker(void *arg)
{
	(void)arg;
	for (;;) {
		long long end = now_ns() + 2000000;

		while (now_ns() < end)
			;
		usleep(1000);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	int n = argc > 1 ? atoi(argv[1]) : 4;
	pthread_t t;

	for (int i = 0; i < n; i++)
		pthread_create(&t, NULL, worker, NULL);
	pause();
	return 0;
}
