// A message to another process and back, over and over. Same source on both sides.
//   rtt [runs] [round trips per run] [pause in us before each call]
// Built with -DRAW it traps into the kernel itself, as Apple's own library does.
#include "../tests/t.h"
#ifdef RAW
#include "../tests/svc.h"
static mach_msg_return_t trap(mach_msg_header_t *h, uint64_t option, uint32_t send, uint32_t room, mach_port_t from) {
  return (mach_msg_return_t)svc(-47, (long)h, (long)(option | SEND_TO_QUEUE), (long)PAIR(h->msgh_bits, send),
                                (long)PAIR(h->msgh_remote_port, h->msgh_local_port), (long)PAIR(0, h->msgh_id), (long)PAIR(0, from),
                                (long)PAIR(room, 0), 0).r;
}
#define mach_msg(h, option, send, room, from, ms, notify) trap(h, option, send, room, from)
#endif

#define me mach_task_self()

typedef struct {
  mach_msg_header_t h;
  int64_t v;
} msg_t;
typedef union {
  msg_t m;
  char room[sizeof(msg_t) + 128];
} buf_t;

static int by_value(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return x < y ? -1 : x > y;
}
static void serve(mach_port_t up) {
  mach_port_t p = new_port();
  buf_t b;
  memset(&b, 0, sizeof b);
  send_small(up, MACH_MSG_TYPE_COPY_SEND, p, MACH_MSG_TYPE_MAKE_SEND, 0, 0, 0, 0);
  if (mach_msg(&b.m.h, MACH_RCV_MSG, 0, sizeof b, p, 0, 0)) _exit(1);
  for (;;) {
    b.m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
    b.m.h.msgh_size = sizeof(msg_t);
    b.m.h.msgh_local_port = 0;
    b.m.v++;
    if (mach_msg(&b.m.h, MACH_SEND_MSG | MACH_RCV_MSG, sizeof(msg_t), sizeof b, p, 0, 0)) _exit(1);
  }
}
int main(int argc, char **argv) {
  int runs = argc > 1 ? atoi(argv[1]) : 20, n = argc > 2 ? atoi(argv[2]) : 100000, pause = argc > 3 ? atoi(argv[3]) : 0;
  mach_port_t up = new_port_with_send(), reply = new_port();
  if (task_set_special_port(me, TASK_BOOTSTRAP_PORT, up)) return 1;
  pid_t pid = fork();
  if (!pid) {
    task_get_special_port(me, TASK_BOOTSTRAP_PORT, &up);
    serve(up);
  }
  small_rcv_t hello;
  if (recv_small(up, &hello, 0, 0)) return 1;
  mach_port_t server = hello.h.msgh_remote_port;
  double *r = calloc((size_t)runs, sizeof *r);
  buf_t b;
  for (int k = -1; k < runs; k++) {  // the first run only warms up
    double t0 = now_ms(), spent = 0;
    for (int i = 0; i < n; i++) {
      if (pause) {
        usleep((unsigned)pause);
        t0 = now_ms();
      }
      b.m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
      b.m.h.msgh_size = sizeof(msg_t);
      b.m.h.msgh_remote_port = server;
      b.m.h.msgh_local_port = reply;
      b.m.h.msgh_voucher_port = 0;
      b.m.h.msgh_id = 1;
      b.m.v = i;
      if (mach_msg(&b.m.h, MACH_SEND_MSG | MACH_RCV_MSG, sizeof(msg_t), sizeof b, reply, 0, 0) || b.m.v != i + 1) return 2;
      if (pause) spent += now_ms() - t0;
    }
    if (!pause) spent = now_ms() - t0;
    if (k >= 0) r[k] = spent * 1000 / n;
  }
  kill(pid, SIGKILL);
  waitpid(pid, 0, 0);
  qsort(r, (size_t)runs, sizeof *r, by_value);
  printf("round trip, %d runs of %d%s: min %.2f  median %.2f  p90 %.2f  max %.2f us\n", runs, n, pause ? ", peer asleep" : "",
         r[0], r[runs / 2], r[runs * 9 / 10], r[runs - 1]);
  return 0;
}
