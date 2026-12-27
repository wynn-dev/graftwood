// The Mac's kernel event queues on epoll.
//
// The program's descriptor is an epoll descriptor, so a queue can be watched by another
// queue and wakes everybody who waits on it. Files, timers and processes are registered in
// it. User events, signals and Mach ports are ours: they are looked at whenever somebody
// asks, and a `kick` makes the queue readable while one of them has something to say.
#include "layer.h"
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/pidfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/event.h>

struct qos {  // the widest of the three forms, and the one used inside
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  int32_t qos;
  uint64_t udata;
  uint32_t fflags, xflags;
  int64_t data;
  uint64_t ext[4];
};
struct knote {
  struct knote *next;
  uint64_t id;    // what epoll reports; never used twice
  struct qos k;   // as the program last described it
  bool off;       // disabled
  bool plain;     // a regular file, which epoll does not take
  bool triggered;
  int host;       // the timer, the process, or the program's own descriptor
  uint32_t seen;  // signals counted so far
  struct port *port;
};
struct kq {
  struct kq *next;
  int fd, writes, kick, sock;  // `writes` is a second epoll: one descriptor cannot be in one twice
  int form;                    // 1 for kevent, 2 for the other two, once it is known
  int users;
  bool closed;
  char address[8];
  pthread_mutex_t lock;
  struct knote *notes;
};
enum { KICK = 1, SOCK, WRITES, FIRST_ID = 16 };

static struct kq *queues;
static pthread_mutex_t queues_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic uint64_t ids = FIRST_ID;

static void take(pthread_mutex_t *m) { enter(), pthread_mutex_lock(m); }
static void give(pthread_mutex_t *m) { pthread_mutex_unlock(m), leave(); }

static struct kq *kq_get(int fd) {
  take(&queues_lock);
  struct kq *q = queues;
  while (q && q->fd != fd) q = q->next;
  if (q) q->users++;
  give(&queues_lock);
  return q;
}
static void note_free(struct kq *q, struct knote *n);
static void kq_put(struct kq *q) {
  take(&queues_lock);
  bool last = --q->users == 0;
  give(&queues_lock);
  if (!last) return;
  enter();
  while (q->notes) note_free(q, q->notes);
  close(q->writes);
  close(q->kick);
  if (q->sock >= 0) close(q->sock);
  leave();
  free(q);
}
static void ep_add(int ep, int fd, uint32_t events, uint64_t id) {
  struct epoll_event e = {events, {.u64 = id}};
  epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
}

EXPORT int gw_kqueue(void) {
  struct kq *q = calloc(1, sizeof *q);
  if (!q) FAIL(12);
  q->fd = epoll_create1(0);
  if (q->fd < 0) {
    ret(-1);
    free(q);
    return -1;
  }
  q->writes = epoll_create1(EPOLL_CLOEXEC);
  q->kick = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  q->sock = -1;
  q->users = 1;
  pthread_mutex_init(&q->lock, 0);
  ep_add(q->fd, q->kick, EPOLLIN, KICK);
  ep_add(q->fd, q->writes, EPOLLIN, WRITES);
  take(&queues_lock);
  q->next = queues;
  queues = q;
  give(&queues_lock);
  return q->fd;
}

// ---- One note ----

static bool on_file(const struct knote *n) { return n->k.filter == EVFILT_READ || n->k.filter == EVFILT_WRITE; }
static bool ours(const struct knote *n) {
  return n->plain || n->k.filter == EVFILT_USER || n->k.filter == EVFILT_SIGNAL || n->k.filter == EVFILT_MACHPORT;
}
static int ep_of(struct kq *q, const struct knote *n) { return n->k.filter == EVFILT_WRITE ? q->writes : q->fd; }
static void listen_stop(struct kq *q, struct knote *n) {
  if (!ours(n)) epoll_ctl(ep_of(q, n), EPOLL_CTL_DEL, n->host, 0);
}
static bool listen_start(struct kq *q, struct knote *n) {
  if (ours(n)) return true;
  struct epoll_event e = {EPOLLIN, {.u64 = n->id}};
  if (n->k.filter == EVFILT_READ) e.events |= EPOLLRDHUP;
  if (n->k.filter == EVFILT_WRITE) e.events = EPOLLOUT;
  if (n->k.flags & EV_CLEAR && on_file(n)) e.events |= EPOLLET;
  return epoll_ctl(ep_of(q, n), EPOLL_CTL_ADD, n->host, &e) == 0;
}
static void kick(struct kq *q) {
  uint64_t one = 1;
  if (write(q->kick, &one, 8) < 0) return;
}
static void note_free(struct kq *q, struct knote *n) {
  struct knote **at = &q->notes;
  while (*at != n) at = &(*at)->next;
  *at = n->next;
  if (!n->off) listen_stop(q, n);
  if (n->k.filter == EVFILT_TIMER || n->k.filter == EVFILT_PROC) close(n->host);
  if (n->k.filter == EVFILT_SIGNAL) signal_watch((int)n->k.ident, q->kick, false);
  if (n->port) {
    lock();
    struct watch **w = &n->port->watches;
    while (*w && !((*w)->task == this_task && !memcmp((*w)->address, q->address, sizeof q->address))) w = &(*w)->next;
    if (*w) watch_remove(w);
    port_unref(n->port);
    unlock();
  }
  free(n);
}
static int timer_set(struct knote *n) {
  uint32_t f = n->k.fflags;
  int64_t unit = f & NOTE_SECONDS ? 1000000000 : f & NOTE_USECONDS ? 1000 : f & NOTE_NSECONDS ? 1 : 1000000;
  if (__builtin_popcount(f & (NOTE_SECONDS | NOTE_USECONDS | NOTE_NSECONDS)) > 1) return 22;
  int64_t ns = n->k.data <= 0 ? 1 : n->k.data > INT64_MAX / unit ? INT64_MAX : n->k.data * unit;
  bool at = f & NOTE_ABSOLUTE;
  n->host = timerfd_create(at ? CLOCK_REALTIME : CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (n->host < 0) return err_mac(errno);
  struct timespec t = {ns / 1000000000, ns % 1000000000};
  struct itimerspec s = {.it_value = t};
  if (!at && !(n->k.flags & EV_ONESHOT)) s.it_interval = t;
  timerfd_settime(n->host, at ? TFD_TIMER_ABSTIME : 0, &s, 0);
  return 0;
}
// Other processes send to a port, too, and they cannot write to our eventfd. They can send
// to a socket. Its name is one Linux picks.
static bool sock_open(struct kq *q) {
  if (q->sock >= 0) return true;
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  socklen_t len = sizeof a;
  q->sock = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (q->sock < 0 || bind(q->sock, (void *)&a, sizeof(sa_family_t)) || getsockname(q->sock, (void *)&a, &len)) return false;
  memcpy(q->address, a.sun_path + 1, 5);
  ep_add(q->fd, q->sock, EPOLLIN, SOCK);
  return true;
}
void watches_poke(void) {
  int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  for (int i = 0; i < self.npoke; i++) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    memcpy(a.sun_path + 1, self.poke[i].address, 5);
    sendto(s, "", 1, MSG_DONTWAIT, (void *)&a, offsetof(struct sockaddr_un, sun_path) + 6);
  }
  close(s);
  self.npoke = 0;
}
static int port_watch(struct kq *q, struct knote *n) {
  if (!sock_open(q)) return 35;
  int e = 2;
  lock();
  struct entry *t = name_find(this_task, (mach_port_t)n->k.ident);
  if (t && t->rights & (RECEIVE | SET)) {
    struct watch *w = block_alloc(sizeof *w);
    if (w) {
      n->port = w->port = t->port;
      t->port->refs += 2;
      w->task = this_task;
      memcpy(w->address, q->address, sizeof w->address);
      w->next = t->port->watches;
      t->port->watches = w;
      e = 0;
    } else {
      e = 12;
    }
  }
  unlock();
  return e;
}

// One change from the program. Returns the Mac's error number.
static int change(struct kq *q, const struct qos *c) {
  struct knote *n = q->notes;
  while (n && (n->k.ident != c->ident || n->k.filter != c->filter)) n = n->next;
  switch (c->filter) {
    case EVFILT_READ: case EVFILT_WRITE: case EVFILT_PROC: case EVFILT_SIGNAL: case EVFILT_TIMER: case EVFILT_MACHPORT:
    case EVFILT_USER: break;
    default: return 22;
  }
  if (!n && !(c->flags & EV_ADD)) {
    if (on_file(&(struct knote){.k = *c}) && fcntl(c->ident, F_GETFD) < 0) return 9;
    return 2;
  }
  if (c->flags & EV_DELETE) {
    note_free(q, n);
    return 0;
  }
  bool fresh = !n;
  if (fresh) {
    n = calloc(1, sizeof *n);
    if (!n) return 12;
    n->id = ids++;
    n->k = *c;
    n->k.flags = EV_ADD | (c->flags & (EV_ONESHOT | EV_CLEAR | EV_DISPATCH));
    n->host = (int)c->ident;
    int e = 0;
    switch (c->filter) {
      case EVFILT_READ:
      case EVFILT_WRITE: {
        struct stat st;
        if (fstat(n->host, &st)) e = 9;
        else n->plain = S_ISREG(st.st_mode);
        break;
      }
      case EVFILT_TIMER:
        n->k.flags |= EV_CLEAR;
        e = timer_set(n);
        break;
      case EVFILT_PROC:
        n->k.flags |= EV_CLEAR;
        n->host = pidfd_open((pid_t)c->ident, 0);
        if (n->host < 0) e = err_mac(errno);
        break;
      case EVFILT_SIGNAL:
        n->k.flags |= EV_CLEAR;
        if (c->ident < 32) {
          n->seen = signal_count[c->ident];
          signal_watch((int)c->ident, q->kick, true);
        }
        break;
      case EVFILT_USER:
        n->k.fflags &= NOTE_FFLAGSMASK;
        break;
      case EVFILT_MACHPORT:
        e = port_watch(q, n);
        break;
    }
    n->off = c->flags & EV_DISABLE;
    if (!e && !n->off && !listen_start(q, n)) e = err_mac(errno);
    if (e) {
      free(n);
      return e;
    }
    n->next = q->notes;
    q->notes = n;
  } else {
    bool was_off = n->off;
    n->k.udata = c->udata;
    memcpy(n->k.ext, c->ext, sizeof c->ext);
    if (c->flags & EV_DISABLE) n->off = true;
    else if (c->flags & EV_ENABLE) n->off = false;
    if (c->flags & EV_ADD) {
      if (c->filter != EVFILT_USER) n->k.fflags = c->fflags;
      n->k.data = c->data;
    }
    if (c->flags & EV_DISPATCH) n->k.flags |= EV_DISPATCH;
    if (!was_off) listen_stop(q, n);
    if (c->filter == EVFILT_TIMER && c->flags & EV_ADD) {  // starts anew
      int old = n->host, e = timer_set(n);
      if (e) {
        n->host = old;
        if (!was_off) listen_start(q, n);
        return e;
      }
      close(old);
    }
    if (!n->off) listen_start(q, n);
  }
  if (c->filter == EVFILT_USER) {
    uint32_t v = c->fflags & NOTE_FFLAGSMASK, *f = &n->k.fflags;
    if (!fresh) switch (c->fflags & NOTE_FFCOPY) {
      case NOTE_FFAND: *f &= v; break;
      case NOTE_FFOR: *f |= v; break;
      case NOTE_FFCOPY: *f = v; break;
    }
    if (c->fflags & NOTE_TRIGGER) n->triggered = true;
  }
  return 0;
}

// Fills in an event if the note has something to say. `events` is what epoll said.
static bool report(struct knote *n, uint32_t events, struct qos *o) {
  *o = n->k;
  o->data = 0;
  if (on_file(n)) o->fflags = 0;
  switch (n->k.filter) {
    case EVFILT_READ: {
      int bytes = 0;
      if (n->plain) {
        struct stat st;
        off_t at = lseek(n->host, 0, SEEK_CUR);
        if (fstat(n->host, &st) || at < 0 || st.st_size <= at) return false;
        o->data = st.st_size - at;
        return true;
      }
      ioctl(n->host, FIONREAD, &bytes);
      o->data = bytes;
      if (events & (EPOLLRDHUP | EPOLLHUP)) o->flags |= EV_EOF;
      else if (!bytes) o->data = 1;  // a connection to accept, or a queue with events
      return true;
    }
    case EVFILT_WRITE: {
      int room = 0, used = 0;
      socklen_t len = sizeof room;
      if ((room = fcntl(n->host, F_GETPIPE_SZ)) >= 0) ioctl(n->host, FIONREAD, &used);
      else if (!getsockopt(n->host, SOL_SOCKET, SO_SNDBUF, &room, &len)) ioctl(n->host, TIOCOUTQ, &used);
      o->data = room > used ? room - used : 1;
      if (events & (EPOLLERR | EPOLLHUP)) o->flags |= EV_EOF;
      return true;
    }
    case EVFILT_TIMER: {
      uint64_t times;
      if (read(n->host, &times, 8) != 8) return false;
      o->fflags = 0;
      o->data = (int64_t)times;
      return true;
    }
    case EVFILT_PROC: {
      siginfo_t i = {0};
      waitid(P_PIDFD, (id_t)n->host, &i, WEXITED | WNOWAIT | WNOHANG);
      o->fflags = n->k.fflags & (NOTE_EXIT | NOTE_EXITSTATUS);
      if (n->k.fflags & NOTE_EXITSTATUS && i.si_pid)
        o->data = status_mac(i.si_code == CLD_EXITED ? i.si_status << 8 : i.si_status | (i.si_code == CLD_DUMPED ? 0x80 : 0));
      o->flags |= EV_EOF | EV_ONESHOT;
      return true;
    }
    case EVFILT_SIGNAL: {
      if (n->k.ident > 31) return false;
      uint32_t now = signal_count[n->k.ident];
      if (now == n->seen) return false;
      o->data = now - n->seen;
      o->fflags = 0;
      n->seen = now;
      return true;
    }
    case EVFILT_USER:
      if (!n->triggered) return false;
      if (n->k.flags & EV_CLEAR) n->triggered = false;
      return true;
    case EVFILT_MACHPORT: {
      struct port *from = 0;
      mach_port_t name = 0;
      lock();
      struct entry *e = name_find(this_task, (mach_port_t)n->k.ident);
      struct msg *m = e && e->port == n->port ? port_peek(n->port, &from) : 0;
      if (m) name = from->name;
      unlock();
      if (!m) return false;
      o->fflags = 0;
      o->data = name;
      if (n->k.fflags & MACH_RCV_MSG && n->k.ext[0]) {  // the message comes along
        mach_msg_header_t *h = (void *)n->k.ext[0];
        o->fflags = (uint32_t)msg_receive(h, (int)n->k.fflags | MACH_RCV_TIMEOUT, (uint32_t)n->k.ext[1], (mach_port_t)n->k.ident, 0);
        if (o->fflags == MACH_RCV_TIMED_OUT) return false;
        o->ext[1] = h->msgh_size + (o->fflags ? 0 : ((mach_msg_audit_trailer_t *)((char *)h + h->msgh_size))->msgh_trailer_size);
      }
      return true;
    }
  }
  return false;
}
static void reported(struct kq *q, struct knote *n) {
  if (n->k.flags & EV_ONESHOT || n->k.filter == EVFILT_PROC) note_free(q, n);
  else if (n->k.flags & EV_DISPATCH) listen_stop(q, n), n->off = true;
}
static int collect(struct kq *q, struct qos *out, int room) {
  int got = 0;
  for (struct knote *n = q->notes, *next; n && got < room; n = next) {
    next = n->next;
    if (n->off || !ours(n) || !report(n, 0, &out[got])) continue;
    got++;
    reported(q, n);
  }
  return got;
}
static bool pending(struct knote *n) {  // one of ours: would the next look find something?
  struct port *p;
  if (n->off || !ours(n)) return false;
  if (n->plain || n->triggered) return true;
  if (n->k.filter == EVFILT_SIGNAL) return n->k.ident < 32 && signal_count[n->k.ident] != n->seen;
  if (n->k.filter != EVFILT_MACHPORT) return false;
  lock();
  bool some = port_peek(n->port, &p) != 0;
  unlock();
  return some;
}
// Makes the queue readable for ours if, and only if, one of them has something to say.
static void settle(struct kq *q) {
  uint64_t x;
  char c;
  if (q->sock >= 0) {
    lock();
    for (struct knote *n = q->notes; n; n = n->next)
      for (struct watch *w = n->port ? n->port->watches : 0; w; w = w->next)
        if (w->task == this_task && !memcmp(w->address, q->address, sizeof w->address)) w->poked = false;
    unlock();
    while (recv(q->sock, &c, 1, 0) >= 0) {}
  }
  if (read(q->kick, &x, 8) < 0) x = 0;
  for (struct knote *n = q->notes; n; n = n->next)
    if (pending(n)) {
      kick(q);
      return;
    }
}

// Turns what epoll said into events. True when one of our own notes has to be looked at.
static bool from_epoll(struct kq *q, struct epoll_event *e, int n, struct qos *out, int room, int *got) {
  bool look = false;
  for (int i = 0; i < n; i++) {
    uint64_t id = e[i].data.u64;
    if (id == KICK || id == SOCK) {
      look = true;
    } else if (id == WRITES) {
      struct epoll_event w[16];
      int m = epoll_wait(q->writes, w, room - *got < 16 ? room - *got : 16, 0);
      if (m > 0) look |= from_epoll(q, w, m, out, room, got);
    } else {
      struct knote *k = q->notes;
      while (k && k->id != id) k = k->next;
      if (!k || k->off || *got == room || !report(k, e[i].events, &out[*got])) continue;
      ++*got;
      reported(q, k);
    }
  }
  return look;
}

static int kq_wait(struct kq *q, struct qos *out, int room, uint64_t deadline) {
  for (;;) {
    take(&q->lock);
    int got = collect(q, out, room);
    give(&q->lock);
    struct epoll_event e[32];
    int left = room - got;
    if (left) {
      struct timespec t = {0}, *p = &t;
      if (!got && deadline == NEVER) {
        p = 0;
      } else if (!got && deadline) {
        uint64_t n = now_ns(), d = deadline > n ? deadline - n : 0;
        t = (struct timespec){(time_t)(d / 1000000000), (long)(d % 1000000000)};
      }
      int n = epoll_pwait2(q->fd, e, left < 32 ? left : 32, p, 0);
      if (n < 0 && !got) return (int)ret(-1);
      take(&q->lock);
      bool look = n > 0 && from_epoll(q, e, n, out, room, &got);
      if (look) settle(q);
      give(&q->lock);
      if (look && !got) continue;
    }
    if (got || (deadline != NEVER && now_ns() >= deadline)) {
      take(&q->lock);
      settle(q);
      give(&q->lock);
      return got;
    }
  }
}

// ---- The three calls ----

typedef void get_fn(struct qos *, const void *, int);
typedef void put_fn(void *, int, const struct qos *);
static void get1(struct qos *o, const void *a, int i) {
  const struct kevent *k = (const struct kevent *)a + i;
  *o = (struct qos){.ident = k->ident, .filter = k->filter, .flags = k->flags, .fflags = k->fflags, .data = k->data,
                    .udata = (uint64_t)k->udata};
}
static void put1(void *a, int i, const struct qos *k) {
  ((struct kevent *)a)[i] = (struct kevent){k->ident, k->filter, k->flags, k->fflags, k->data, (void *)k->udata};
}
static void get64(struct qos *o, const void *a, int i) {
  const struct kevent64_s *k = (const struct kevent64_s *)a + i;
  *o = (struct qos){.ident = k->ident, .filter = k->filter, .flags = k->flags, .fflags = k->fflags, .data = k->data,
                    .udata = k->udata, .ext = {k->ext[0], k->ext[1]}};
}
static void put64(void *a, int i, const struct qos *k) {
  ((struct kevent64_s *)a)[i] = (struct kevent64_s){k->ident, k->filter, k->flags, k->fflags, k->data, k->udata, {k->ext[0], k->ext[1]}};
}
static void getq(struct qos *o, const void *a, int i) { *o = ((const struct qos *)a)[i]; }
static void putq(void *a, int i, const struct qos *k) { ((struct qos *)a)[i] = *k; }

static int all(int fd, int form, const void *in, int nin, void *out, int nout, const struct timespec *t, get_fn *get, put_fn *put) {
  if (nin < 0 || nout < 0 || (t && (t->tv_sec < 0 || t->tv_nsec < 0 || t->tv_nsec >= 1000000000))) FAIL(22);
  struct kq *q = kq_get(fd);
  if (!q) FAIL(9);
  uint64_t deadline = !t ? NEVER : t->tv_sec || t->tv_nsec ? now_ns() + (uint64_t)t->tv_sec * 1000000000 + (uint64_t)t->tv_nsec : 0;
  int n = 0, e = 0;
  take(&q->lock);
  if (!q->form) q->form = form;
  if (q->form != form) e = 22;
  for (int i = 0; i < nin && !e; i++) {
    struct qos k;
    get(&k, in, i);
    int bad = change(q, &k);
    if (!bad && !(k.flags & EV_RECEIPT)) continue;
    if (n < nout) {
      k.flags |= EV_ERROR;
      k.data = bad;
      put(out, n++, &k);
    } else {
      e = bad;
    }
  }
  if (nin) settle(q);
  give(&q->lock);
  if (!e && !n && nout) {
    struct qos some[32];
    n = kq_wait(q, some, nout < 32 ? nout : 32, deadline);
    for (int i = 0; i < n; i++) put(out, i, &some[i]);
  }
  kq_put(q);
  if (e) FAIL(e);
  return n;
}
EXPORT int gw_kevent(int q, const struct kevent *in, int nin, struct kevent *out, int nout, const struct timespec *t) {
  return all(q, 1, in, nin, out, nout, t, get1, put1);
}
static const struct timespec now;
EXPORT int gw_kevent64(int q, const struct kevent64_s *in, int nin, struct kevent64_s *out, int nout, unsigned flags,
                       const struct timespec *t) {
  return all(q, 2, in, nin, out, nout, flags & KEVENT_FLAG_IMMEDIATE ? &now : t, get64, put64);
}
EXPORT int kevent_qos(int q, const struct qos *in, int nin, struct qos *out, int nout, void *room, size_t *size, unsigned flags) {
  (void)room;  // for messages the caller has no buffer for: gate 1
  (void)size;
  return all(q, 2, in, nin, out, nout, flags & KEVENT_FLAG_IMMEDIATE ? &now : 0, getq, putq);
}

// ---- Descriptors that go away ----

void events_closing(int fd) {
  struct kq *mine = 0;
  if (!queues) return;
  take(&queues_lock);
  for (struct kq **q = &queues; *q;) {
    if ((*q)->fd == fd) {
      mine = *q;
      *q = mine->next;
      continue;
    }
    pthread_mutex_lock(&(*q)->lock);
    for (struct knote *n = (*q)->notes, *next; n; n = next) {
      next = n->next;
      if (on_file(n) && n->host == fd) note_free(*q, n);
    }
    pthread_mutex_unlock(&(*q)->lock);
    q = &(*q)->next;
  }
  give(&queues_lock);
  if (mine) kq_put(mine);
}
void events_forked(void) {  // a child has none of its parent's queues
  pthread_mutex_init(&queues_lock, 0);
  while (queues) {
    struct kq *q = queues;
    queues = q->next;
    for (struct knote *n = q->notes; n; n = n->next) {
      if (n->k.filter == EVFILT_TIMER || n->k.filter == EVFILT_PROC) close(n->host);
      if (n->k.filter == EVFILT_SIGNAL) signal_watch((int)n->k.ident, q->kick, false);
    }
    close(q->fd);
    close(q->writes);
    close(q->kick);
    if (q->sock >= 0) close(q->sock);
  }
}
