#include <pthread.h>
#include <unistd.h>
static void *w(void *a) { (void)a; usleep(500); return 0; }
int main(void) { for (;;) { pthread_t t; pthread_create(&t, 0, w, 0); pthread_join(t, 0); } }
