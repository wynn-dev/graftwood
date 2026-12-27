// arm64 only. What a system call costs that a program makes with its own `svc #0x80`.
//   raw [runs] [calls per run]
#include "../tests/t.h"
#include "../tests/svc.h"

static int by_value(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return x < y ? -1 : x > y;
}
#if !defined(__APPLE__)
static long linux_getppid(void) {  // the same instruction with another number: Linux answers it itself
  register long x8 __asm__("x8") = 173, x0 __asm__("x0");
  __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
  return x0;
}
#endif
int main(int argc, char **argv) {
  int runs = argc > 1 ? atoi(argv[1]) : 20, n = argc > 2 ? atoi(argv[2]) : 200000;
  double *r = calloc((size_t)runs, sizeof *r);
  mach_port_t p = new_port();
  mach_port_type_t kind;
#define MEASURE(what, call)                                                                                     \
  do {                                                                                                          \
    for (int k = -1; k < runs; k++) {                                                                           \
      double t = now_ms();                                                                                      \
      for (int i = 0; i < n; i++) (void)(call);                                                                 \
      if (k >= 0) r[k] = (now_ms() - t) * 1e6 / n;                                                              \
    }                                                                                                           \
    qsort(r, (size_t)runs, sizeof *r, by_value);                                                                \
    printf("%-34s min %6.0f  median %6.0f  max %6.0f ns\n", what, r[0], r[runs / 2], r[runs - 1]);              \
  } while (0)
  MEASURE("getppid, raw", SYS(39).r);
  MEASURE("mach_port_mod_refs by 0, raw", SYS(-19, mach_task_self(), p, MACH_PORT_RIGHT_RECEIVE, 0).r);
  MEASURE("mach_port_mod_refs by 0, function", mach_port_mod_refs(mach_task_self(), p, MACH_PORT_RIGHT_RECEIVE, 0));
  MEASURE("mach_port_type, function", mach_port_type(mach_task_self(), p, &kind));
#if !defined(__APPLE__)
  MEASURE("getppid, asked of Linux", linux_getppid());
#endif
  return 0;
}
