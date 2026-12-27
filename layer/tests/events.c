// Kernel event queues.
#include "t.h"
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/time.h>

#define me mach_task_self()

// Not in the Mac's public headers, but dispatch is built on it.
struct kevent_qos_s {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  int32_t qos;
  uint64_t udata;
  uint32_t fflags;
  uint32_t xflags;
  int64_t data;
  uint64_t ext[4];
};
int kevent_qos(int kq, const struct kevent_qos_s *in, int nin, struct kevent_qos_s *out, int nout, void *data_out,
               size_t *data_available, unsigned int flags);

static int kq;

static int set(uintptr_t id, int filter, int flags, unsigned ff, long data, void *u) {
  struct kevent e;
  EV_SET(&e, id, (short)filter, (unsigned short)flags, ff, data, u);
  return kevent(kq, &e, 1, 0, 0, 0);
}
static int by_id(const void *a, const void *b) {
  const struct kevent *x = a, *y = b;
  if (x->filter != y->filter) return x->filter < y->filter ? -1 : 1;
  return x->ident < y->ident ? -1 : x->ident > y->ident;
}
// Waits up to ms and prints what came, sorted, with the identity left out.
static void get(const char *what, int ms) {
  struct kevent e[8];
  struct timespec ts = {ms / 1000, ms % 1000 * 1000000};
  memset(e, 0, sizeof e);
  int n = kevent(kq, 0, 0, e, 8, &ts);
  printf("%s: %d", what, n);
  if (n < 0) printf(" errno %d", errno);
  if (n > 0) qsort(e, (size_t)n, sizeof e[0], by_id);
  for (int i = 0; i < n; i++)
    printf(" [filter %d flags 0x%x fflags 0x%x data %ld udata %ld]", e[i].filter, e[i].flags, e[i].fflags, (long)e[i].data,
           (long)e[i].udata);
  printf("\n");
}
static void *late_trigger(void *a) {
  (void)a;
  usleep(40000);
  set(1, EVFILT_USER, 0, NOTE_TRIGGER, 0, (void *)8);
  return 0;
}
static void *late_message(void *a) {
  usleep(40000);
  send_small(*(mach_port_t *)a, MACH_MSG_TYPE_MAKE_SEND, 0, 0, 71, 72, 0, 0);
  return 0;
}
static void nothing(int s) { (void)s; }

int main(void) {
  char buf[64];
  int fd[2];
  pthread_t t;
  kq = kqueue();
  V(kq >= 0);
  get("empty", 0);

  SECTION("read and write");
  pipe(fd);
  RC(set((uintptr_t)fd[0], EVFILT_READ, EV_ADD, 0, 0, (void *)1));
  get("nothing yet", 10);
  write(fd[1], "hello", 5);
  get("five bytes", 1000);
  get("still five", 0);
  read(fd[0], buf, 2);
  get("three left", 0);
  read(fd[0], buf, 60);
  get("drained", 0);
  RC(set((uintptr_t)fd[1], EVFILT_WRITE, EV_ADD | EV_ONESHOT, 0, 0, (void *)2));
  struct kevent w;
  struct timespec zero = {0, 0};
  V(kevent(kq, 0, 0, &w, 1, &zero));
  V(w.filter);
  V(w.data > 0);
  get("one shot is gone", 0);
  RC(set((uintptr_t)fd[1], EVFILT_WRITE, EV_DELETE, 0, 0, 0));
  write(fd[1], "xy", 2);
  close(fd[1]);
  get("end of file", 100);
  close(fd[0]);
  get("closed", 0);
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  RC(set((uintptr_t)sv[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)3));
  write(sv[1], "abc", 3);
  get("clear, first", 100);
  get("clear, again", 0);
  write(sv[1], "de", 2);
  get("clear, more came", 100);
  RC(set((uintptr_t)sv[0], EVFILT_READ, EV_DISABLE, 0, 0, (void *)3));
  write(sv[1], "f", 1);
  get("disabled", 0);
  RC(set((uintptr_t)sv[0], EVFILT_READ, EV_ENABLE, 0, 0, (void *)4));
  get("enabled", 100);
  RC(set((uintptr_t)sv[0], EVFILT_READ, EV_DELETE, 0, 0, 0));
  RC(set((uintptr_t)sv[0], EVFILT_READ, EV_ADD | EV_DISPATCH, 0, 0, (void *)5));
  get("dispatch", 100);
  get("dispatch, again", 0);
  RC(set((uintptr_t)sv[0], EVFILT_READ, EV_ENABLE | EV_DISPATCH, 0, 0, (void *)5));
  get("dispatch, enabled", 100);
  FILE *f = tmpfile();
  fwrite("0123456789", 1, 10, f);
  fflush(f);
  lseek(fileno(f), 4, SEEK_SET);
  RC(set((uintptr_t)fileno(f), EVFILT_READ, EV_ADD, 0, 0, (void *)6));
  get("a file", 100);
  fclose(f);
  close(sv[0]);
  close(sv[1]);

  SECTION("errors");
  RC(set(999, EVFILT_READ, EV_ADD, 0, 0, 0));
  RC(set(1, EVFILT_USER, EV_ENABLE, 0, 0, 0));
  RC(set(1, EVFILT_USER, EV_DELETE, 0, 0, 0));
  RC(set(1, -99, EV_ADD, 0, 0, 0));
  RC(kevent(999, 0, 0, 0, 0, 0));
  struct kevent two[2], out[4];
  EV_SET(&two[0], 5, EVFILT_USER, EV_ADD | EV_RECEIPT, 0, 0, 0);
  EV_SET(&two[1], 6, EVFILT_USER, EV_DELETE, 0, 0, 0);
  V(kevent(kq, two, 2, out, 4, 0));
  printf("flags 0x%x data %ld / flags 0x%x data %ld\n", out[0].flags, (long)out[0].data, out[1].flags, (long)out[1].data);
  RC(set(5, EVFILT_USER, EV_DELETE, 0, 0, 0));
  struct timespec negative = {-1, 0};
  RC(kevent(kq, 0, 0, out, 4, &negative));

  SECTION("user events");
  RC(set(1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, (void *)7));
  get("not triggered", 0);
  RC(set(1, EVFILT_USER, 0, NOTE_TRIGGER | NOTE_FFOR | 0x5, 0, (void *)7));
  get("triggered", 0);
  get("cleared", 0);
  RC(set(1, EVFILT_USER, 0, NOTE_FFCOPY | 0x30, 0, (void *)7));
  RC(set(1, EVFILT_USER, 0, NOTE_TRIGGER | NOTE_FFAND | 0x10, 0, (void *)7));
  get("and", 0);
  pthread_create(&t, 0, late_trigger, 0);
  get("from a thread", 2000);
  pthread_join(t, 0);
  RC(set(1, EVFILT_USER, EV_DELETE, 0, 0, 0));

  SECTION("timers");
  double t0 = now_ms();
  RC(set(1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 30, (void *)9));
  get("too early", 5);
  get("once", 2000);
  V(now_ms() - t0 >= 29);
  get("only once", 50);
  RC(set(2, EVFILT_TIMER, EV_ADD, NOTE_USECONDS, 10000, (void *)10));
  usleep(55000);
  struct kevent k;
  V(kevent(kq, 0, 0, &k, 1, &zero));
  V(k.data >= 4 && k.data <= 40);
  RC(set(2, EVFILT_TIMER, EV_DELETE, 0, 0, 0));
  struct timeval tv;
  gettimeofday(&tv, 0);
  t0 = now_ms();
  RC(set(3, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_ABSOLUTE | NOTE_USECONDS, tv.tv_sec * 1000000 + tv.tv_usec + 30000, 0));
  V(kevent(kq, 0, 0, &k, 1, 0));
  V(now_ms() - t0 >= 28 && now_ms() - t0 < 2000);
  RC(set(4, EVFILT_TIMER, EV_ADD, NOTE_SECONDS | NOTE_USECONDS, 1, 0));

  SECTION("processes");
  fflush(stdout);
  pid_t pid = fork();
  if (!pid) {
    usleep(30000);
    _exit(3);
  }
  RC(set((uintptr_t)pid, EVFILT_PROC, EV_ADD, NOTE_EXIT | NOTE_EXITSTATUS, 0, (void *)11));
  get("child", 3000);
  int st;
  V(waitpid(pid, &st, 0) == pid);
  V(WEXITSTATUS(st));
  RC(set(999999, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, 0));

  SECTION("signals");
  signal(SIGUSR1, SIG_IGN);
  RC(set(SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 0, (void *)12));
  kill(getpid(), SIGUSR1);
  get("ignored signal", 1000);
  signal(SIGUSR1, nothing);
  kill(getpid(), SIGUSR1);
  usleep(5000);
  kill(getpid(), SIGUSR1);
  get("handled twice", 1000);
  get("cleared", 0);
  RC(set(SIGUSR1, EVFILT_SIGNAL, EV_DELETE, 0, 0, 0));
  RC(set(99, EVFILT_SIGNAL, EV_ADD, 0, 0, 0));

  SECTION("messages");
  mach_port_t p = new_port_with_send(), ps;
  mach_port_allocate(me, MACH_PORT_RIGHT_PORT_SET, &ps);
  mach_port_insert_member(me, p, ps);
  RC(set(ps, EVFILT_MACHPORT, EV_ADD, 0, 0, (void *)13));
  V(kevent(kq, 0, 0, &k, 1, &zero));
  send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 70, 71, 0, 0);
  V(kevent(kq, 0, 0, &k, 1, &zero));
  printf("filter %d flags 0x%x fflags 0x%x ident is set %d data is port %d udata %ld\n", k.filter, k.flags, k.fflags,
         k.ident == ps, k.data == (long)p, (long)k.udata);
  small_rcv_t m;
  KR(recv_small(ps, &m, MACH_RCV_TIMEOUT, 0));
  V(m.v);
  V(kevent(kq, 0, 0, &k, 1, &zero));
  pthread_create(&t, 0, late_message, &p);
  struct timespec two_s = {2, 0};
  V(kevent(kq, 0, 0, &k, 1, &two_s));
  V(k.data == (long)p);
  pthread_join(t, 0);
  recv_small(p, &m, 0, 0);
  RC(set(ps, EVFILT_MACHPORT, EV_DELETE, 0, 0, 0));
  RC(set(0x4242403, EVFILT_MACHPORT, EV_ADD, 0, 0, 0));

  struct kevent64_s k6;
  EV_SET64(&k6, ps, EVFILT_MACHPORT, EV_ADD, MACH_RCV_MSG, 0, 14, (uint64_t)(uintptr_t)&m, sizeof m);
  RC(kevent64(kq, &k6, 1, 0, 0, 0, 0));
  int legacy = kq;  // it was used with kevent, so it stays with kevent
  kq = kqueue();
  EV_SET64(&k6, 1, EVFILT_USER, EV_ADD, 0, 0, 14, 0, 0);
  RC(kevent64(kq, &k6, 1, 0, 0, 0, 0));
  EV_SET64(&k6, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, 14, 0, 0);
  RC(kevent64(kq, &k6, 1, 0, 0, 0, 0));
  V(kevent64(kq, 0, 0, &k6, 1, 0, &two_s));
  printf("filter %d flags 0x%x udata %d\n", k6.filter, k6.flags, (int)k6.udata);
  EV_SET64(&k6, ps, EVFILT_MACHPORT, EV_ADD, MACH_RCV_MSG, 0, 14, (uint64_t)(uintptr_t)&m, sizeof m);
  RC(kevent64(kq, &k6, 1, 0, 0, 0, 0));
  RC(kevent(kq, 0, 0, &k, 1, &zero));
  close(kq);

  // The call dispatch uses: the message itself comes back with the event.
  kq = kqueue();
  struct kevent_qos_s q, got;
  memset(&q, 0, sizeof q);
  q.ident = ps;
  q.filter = EVFILT_MACHPORT;
  q.flags = EV_ADD;
  q.fflags = MACH_RCV_MSG;
  q.udata = 15;
  q.ext[0] = (uint64_t)(uintptr_t)&m;
  q.ext[1] = sizeof m;
  RC(kevent_qos(kq, &q, 1, 0, 0, 0, 0, 0));
  send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 80, 81, 0, 0);
  memset(&m, 0, sizeof m);
  memset(&got, 0, sizeof got);
  V(kevent_qos(kq, 0, 0, &got, 1, 0, 0, KEVENT_FLAG_IMMEDIATE));
  printf("filter %d flags 0x%x fflags 0x%x udata %d id %d value %d ext0 %d ext1 %d\n", got.filter, got.flags, got.fflags,
         (int)got.udata, m.h.msgh_id, m.v, got.ext[0] == (uint64_t)(uintptr_t)&m, (int)got.ext[1]);
  V(kevent_qos(kq, 0, 0, &got, 1, 0, 0, KEVENT_FLAG_IMMEDIATE));

  close(kq);
  kq = legacy;

  SECTION("a queue inside a queue");
  int outer = kqueue(), inner = kq;
  kq = outer;
  RC(set((uintptr_t)inner, EVFILT_READ, EV_ADD, 0, 0, (void *)15));
  get("inner is quiet", 0);
  kq = inner;
  set(20, EVFILT_USER, EV_ADD, 0, 0, 0);
  set(20, EVFILT_USER, 0, NOTE_TRIGGER, 0, 0);
  kq = outer;
  V(kevent(kq, 0, 0, &k, 1, &two_s));
  V(k.ident == (uintptr_t)inner);

  SECTION("a child does not inherit queues");
  fflush(stdout);
  pid = fork();
  if (!pid) {
    RC(kevent(inner, 0, 0, &k, 1, &zero));
    fflush(stdout);
    _exit(0);
  }
  waitpid(pid, &st, 0);
  return 0;
}
