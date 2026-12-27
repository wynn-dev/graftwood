// arm64 only. What a system call costs that a program makes with its own `svc #0x80`.
//   raw [runs] [calls per run]
#include "../tests/t.h"
#include "../tests/svc.h"
#include <sys/mman.h>

static int by_value(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return x < y ? -1 : x > y;
}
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
  // Linux's own getppid, from an address where Linux's code lives.
  static const uint32_t code[3] = {0xD2801588, 0xD4000001, 0xD65F03C0};
  void *linux_getppid = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  memcpy(linux_getppid, code, sizeof code);
  mprotect(linux_getppid, 16384, PROT_READ | PROT_EXEC);
  __builtin___clear_cache((char *)linux_getppid, (char *)linux_getppid + sizeof code);
  MEASURE("getppid, asked of Linux", ((int (*)(void))linux_getppid)());
#endif
  return 0;
}
