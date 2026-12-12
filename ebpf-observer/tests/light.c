/* Gentle test workload: 2 threads, each works ~1 ms then sleeps ~9 ms. About 20% CPU in total. */
#include <pthread.h>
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
		long long end = now_ns() + 1000000;	/* work 1 ms */
		while (now_ns() < end)
			;
		usleep(9000);				/* sleep 9 ms */
	}
	return NULL;
}

int main(void)
{
	pthread_t t1, t2;
	pthread_create(&t1, NULL, worker, NULL);
	pthread_create(&t2, NULL, worker, NULL);
	pthread_join(t1, NULL);
	return 0;
}
