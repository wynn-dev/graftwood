// Linux only, without the layer: two processes that take turns on a futex, asleep in between.
// The least a round trip can cost here when both sides sleep.
//   futex [runs] [round trips per run]
#define _GNU_SOURCE
#include <linux/futex.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static _Atomic int *turn;
static void pass(int me) {  // waits for its turn, then gives it away
  while (*turn != me) syscall(SYS_futex, turn, FUTEX_WAIT, 1 - me, 0, 0, 0);
  *turn = 1 - me;
  syscall(SYS_futex, turn, FUTEX_WAKE, 1, 0, 0, 0);
}
static int by_value(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return x < y ? -1 : x > y;
}
int main(int argc, char **argv) {
  int runs = argc > 1 ? atoi(argv[1]) : 20, n = argc > 2 ? atoi(argv[2]) : 50000;
  double *r = calloc((size_t)runs, sizeof *r);
  turn = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  pid_t peer = fork();
  if (!peer)
    for (;;) pass(1);
  for (int k = -1; k < runs; k++) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < n; i++) pass(0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    if (k >= 0) r[k] = ((double)(b.tv_sec - a.tv_sec) * 1e9 + (double)(b.tv_nsec - a.tv_nsec)) / 1e3 / n;
  }
  kill(peer, SIGKILL);
  qsort(r, (size_t)runs, sizeof *r, by_value);
  printf("bare futex, %d runs of %d: min %.2f  median %.2f  p90 %.2f  max %.2f us\n", runs, n, r[0], r[runs / 2], r[runs * 9 / 10],
         r[runs - 1]);
  return 0;
}
