// Shared by every test program. The same sources build on a Mac against its own
// headers and on Linux against layer/include. A program prints what it saw; what
// a real Mac printed is kept in expected/ and is the specification.
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SECTION(s) printf("\n== %s\n", s)
// A call that returns a kern_return_t or mach_msg_return_t.
#define KR(e) printf("%s -> 0x%x\n", #e, (unsigned)(e))
// A call that returns 0 or -1 and sets errno.
#define RC(e)                                                       \
  do {                                                              \
    errno = 0;                                                      \
    long r_ = (long)(e);                                            \
    if (r_ == -1) printf("%s -> -1 errno %d\n", #e, errno);         \
    else printf("%s -> %ld\n", #e, r_);                             \
  } while (0)
// Any integer value.
#define V(e) printf("%s = %lld\n", #e, (long long)(e))
#define X(e) printf("%s = 0x%llx\n", #e, (unsigned long long)(e))

__attribute__((constructor)) static void line_buffered(void) { setvbuf(stdout, 0, _IOLBF, 0); }

static inline double now_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

// What the caller's name space says about one name.
static inline void show(const char *what, mach_port_t n) {
  mach_port_type_t t = 0;
  mach_port_urefs_t r[5] = {0};
  kern_return_t k = mach_port_type(mach_task_self(), n, &t);
  if (k) {
    printf("%s: no such name (0x%x)\n", what, k);
    return;
  }
  for (int i = 0; i < 5; i++) mach_port_get_refs(mach_task_self(), n, (mach_port_right_t)i, &r[i]);
  printf("%s: type 0x%x send %u receive %u once %u set %u dead %u\n", what, t, r[0], r[1], r[2], r[3], r[4]);
}

static inline mach_port_t new_port(void) {
  mach_port_t p = MACH_PORT_NULL;
  if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p)) abort();
  return p;
}
static inline mach_port_t new_port_with_send(void) {
  mach_port_t p = new_port();
  if (mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND)) abort();
  return p;
}

typedef struct {
  mach_msg_header_t h;
  int32_t v;
} small_t;
typedef struct {
  mach_msg_header_t h;
  int32_t v;
  mach_msg_max_trailer_t t;
} small_rcv_t;

static inline mach_msg_return_t send_small(mach_port_t to, int disp, mach_port_t reply, int reply_disp, int id, int v,
                                           mach_msg_option_t opt, mach_msg_timeout_t ms) {
  small_t m;
  memset(&m, 0, sizeof m);
  m.h.msgh_bits = MACH_MSGH_BITS((unsigned)disp, (unsigned)reply_disp);
  m.h.msgh_size = sizeof m;
  m.h.msgh_remote_port = to;
  m.h.msgh_local_port = reply;
  m.h.msgh_id = id;
  m.v = v;
  return mach_msg(&m.h, MACH_SEND_MSG | opt, sizeof m, 0, MACH_PORT_NULL, ms, MACH_PORT_NULL);
}
static inline mach_msg_return_t recv_small(mach_port_t from, small_rcv_t *m, mach_msg_option_t opt, mach_msg_timeout_t ms) {
  memset(m, 0, sizeof *m);
  return mach_msg(&m->h, MACH_RCV_MSG | opt, 0, sizeof *m, from, ms, MACH_PORT_NULL);
}
