// The Mac's pthread interface: its objects, sizes and errors, on Linux threads and futexes.
#include "layer.h"
#include <linux/futex.h>
#include <limits.h>
#include <signal.h>

enum { E_PERM = 1, E_NOENT = 2, E_SRCH = 3, E_DEADLK = 11, E_NOMEM = 12, E_BUSY = 16, E_INVAL = 22, E_AGAIN = 35, E_TIMEDOUT = 60 };
enum { KEYS = 512, FIRST_KEY = 256 };

struct gw_pthread {
  pthread_t host;
  void *(*fn)(void *);
  void *arg, *result;
  size_t stack;
  int tid;
  mach_port_t port;
  bool main;
  _Atomic int left;  // 2 while it runs and may be joined; whoever takes it to 0 frees it
  bool detached;
  char name[64];
  sigset_t mask;  // its creator's, to begin with
  uint32_t shadow;
  jmp_buf out;
  void *values[KEYS];
};
static struct gw_pthread first;
#define ME (self.pthread)

static long wait_private(void *at, uint32_t v, uint64_t deadline) {
  struct timespec ts, *p = 0;
  if (deadline != NEVER) {
    uint64_t n = now_ns();
    if (n >= deadline) return ETIMEDOUT;
    ts = (struct timespec){(time_t)((deadline - n) / 1000000000), (long)((deadline - n) % 1000000000)};
    p = &ts;
  }
  return futex(at, FUTEX_WAIT_PRIVATE, v, p) < 0 ? errno : 0;
}
static void wake_private(void *at, int n) { futex(at, FUTEX_WAKE_PRIVATE, (uint32_t)n, 0); }

// ---- Threads ----

static _Atomic(void (*)(void *)) destructors[KEYS];
static _Atomic bool key_used[KEYS];

static void drop(struct gw_pthread *t) {
  if (atomic_fetch_sub(&t->left, 1) == 1) free(t);
}
static void *begin(void *a) {
  struct gw_pthread *t = a;
  self.pthread = t;
  t->host = pthread_self();
  t->tid = gettid();
  signals_thread();
  thread_attach();
  t->port = gw_thread_self();
  self.shadow = t->shadow;
  if (!_setjmp(t->out)) {
    pthread_sigmask(SIG_SETMASK, &t->mask, 0);
    t->result = t->fn(t->arg);
  }
  for (int round = 0, again = 1; round < 4 && again; round++) {
    again = 0;
    for (int i = 0; i < KEYS; i++) {
      void *v = t->values[i];
      if (!v || !key_used[i]) continue;
      t->values[i] = 0;
      if (destructors[i]) destructors[i](v), again = 1;
    }
  }
  enter();  // no more signals: what they need is going away
  sigset_t all;
  sigfillset(&all);
  sigdelset(&all, SIGSYS);
  pthread_sigmask(SIG_SETMASK, &all, 0);
  thread_detach();
  signals_thread_end();
  void *r = t->result;
  drop(t);
  return r;
}
struct attr { long sig; uint64_t stack; int detach; };  // the Mac's pthread_attr_t is larger

EXPORT int gw_pthread_create(struct gw_pthread **out, const struct attr *a, void *(*fn)(void *), void *arg) {
  struct gw_pthread *t = calloc(1, sizeof *t);
  if (!t) return E_AGAIN;
  t->fn = fn;
  t->arg = arg;
  t->stack = a ? a->stack : 512 << 10;
  t->left = 2;
  bool detached = t->detached = a && a->detach == 2;
  t->shadow = self.shadow;
  pthread_attr_t h;
  pthread_attr_init(&h);
  pthread_attr_setstacksize(&h, ROUND(t->stack));
  if (detached) {
    pthread_attr_setdetachstate(&h, PTHREAD_CREATE_DETACHED);
    t->left = 1;
  }
  sigset_t all;
  sigfillset(&all);
  sigdelset(&all, SIGSYS);
  *out = t;  // the new thread may look at it at once
  pthread_t host;
  pthread_sigmask(SIG_SETMASK, &all, &t->mask);
  sigset_t old = t->mask;
  int e = pthread_create(&host, &h, begin, t);
  if (!e && !detached) t->host = host;
  pthread_sigmask(SIG_SETMASK, &old, 0);
  pthread_attr_destroy(&h);
  if (e) free(t);
  return e ? E_AGAIN : 0;
}
EXPORT __attribute__((noreturn)) void gw_pthread_exit(void *r) {
  if (ME->main) pthread_exit(r);
  ME->result = r;
  _longjmp(ME->out, 1);
}
EXPORT int gw_pthread_join(struct gw_pthread *t, void **r) {
  if (t == ME) return E_DEADLK;
  if (t->detached || t->main) return E_INVAL;
  int e = pthread_join(t->host, 0);
  if (e) return err_mac(e);
  if (r) *r = t->result;
  drop(t);
  return 0;
}
EXPORT int gw_pthread_detach(struct gw_pthread *t) {
  if (t->detached) return E_INVAL;
  t->detached = true;
  if (t->main) return 0;
  pthread_detach(t->host);
  drop(t);
  return 0;
}
EXPORT struct gw_pthread *gw_pthread_self(void) { return ME; }
EXPORT int gw_pthread_equal(struct gw_pthread *a, struct gw_pthread *b) { return a == b; }
EXPORT int gw_pthread_main_np(void) { return ME->main; }
EXPORT int gw_pthread_kill(struct gw_pthread *t, int sig) {
  if (sig < 0 || sig > 31) return E_INVAL;
  int e = pthread_kill(t->host, sig_linux(sig));
  return e ? err_mac(e) : 0;
}
EXPORT int gw_pthread_threadid_np(struct gw_pthread *t, uint64_t *id) {
  *id = (uint64_t)(t ? t : ME)->tid;
  return 0;
}
EXPORT mach_port_t gw_pthread_mach_thread_np(struct gw_pthread *t) { return t->port; }
EXPORT int gw_pthread_setname_np(const char *name) {
  size_t n = strlen(name);
  if (n >= sizeof ME->name) return 63;
  memcpy(ME->name, name, n + 1);
  char s[16] = "";
  memcpy(s, name, n < 15 ? n : 15);
  pthread_setname_np(pthread_self(), s);
  return 0;
}
EXPORT int gw_pthread_getname_np(struct gw_pthread *t, char *out, size_t n) {
  snprintf(out, n, "%s", t->name);
  return 0;
}
EXPORT size_t gw_pthread_get_stacksize_np(struct gw_pthread *t) { return t->stack; }

EXPORT int gw_pthread_attr_init(struct attr *a) {
  *a = (struct attr){0x54484441, 512 << 10, 1};
  return 0;
}
EXPORT int gw_pthread_attr_getstacksize(const struct attr *a, size_t *n) { return *n = a->stack, 0; }
EXPORT int gw_pthread_attr_setstacksize(struct attr *a, size_t n) {
  if (n < 16384) return E_INVAL;
  a->stack = n;
  return 0;
}
EXPORT int gw_pthread_attr_setdetachstate(struct attr *a, int d) {
  if (d != 1 && d != 2) return E_INVAL;
  a->detach = d;
  return 0;
}

void threads_init(void) {
  first = (struct gw_pthread){.host = pthread_self(), .main = true, .tid = gettid(), .stack = 8 << 20, .left = 2};
  first.port = gw_thread_self();
  ME = &first;
}
void threads_forked(void) {  // the one thread that is left is the main thread now
  ME->main = true;
  ME->host = pthread_self();
  ME->tid = gettid();
  ME->port = gw_thread_self();
}

// ---- Keys and once ----

EXPORT int gw_pthread_key_create(unsigned long *k, void (*fn)(void *)) {
  for (int i = 0; i < KEYS; i++) {
    bool no = false;
    if (!atomic_compare_exchange_strong(&key_used[i], &no, true)) continue;
    destructors[i] = fn;
    *k = (unsigned long)i + FIRST_KEY;
    return 0;
  }
  return E_AGAIN;
}
static bool key_ok(unsigned long k) { return k >= FIRST_KEY && k < FIRST_KEY + KEYS && key_used[k - FIRST_KEY]; }
EXPORT int gw_pthread_key_delete(unsigned long k) {
  if (!key_ok(k)) return E_INVAL;
  destructors[k - FIRST_KEY] = 0;
  ME->values[k - FIRST_KEY] = 0;
  key_used[k - FIRST_KEY] = false;
  return 0;
}
EXPORT int gw_pthread_setspecific(unsigned long k, const void *v) {
  if (!key_ok(k)) return E_INVAL;
  ME->values[k - FIRST_KEY] = (void *)v;
  return 0;
}
EXPORT void *gw_pthread_getspecific(unsigned long k) { return key_ok(k) ? ME->values[k - FIRST_KEY] : 0; }

struct once { long sig; _Atomic uint32_t state; };  // 0 new, 1 running, 2 running with waiters, 3 done
EXPORT int gw_pthread_once(struct once *o, void (*fn)(void)) {
  for (;;) {
    uint32_t s = 0;
    if (atomic_compare_exchange_strong(&o->state, &s, 1)) {
      fn();
      if (atomic_exchange(&o->state, 3) == 2) wake_private(&o->state, INT_MAX);
      return 0;
    }
    if (s == 3) return 0;
    if (s == 1 && !atomic_compare_exchange_strong(&o->state, &s, 2)) continue;
    wait_private(&o->state, 2, NEVER);
  }
}

// ---- Mutex, condition, read-write lock ----

#define MUTEX_NEW 0x32AAABA7
#define MUTEX_SIG 0x4D555458
#define COND_NEW 0x3CB0B1BB
#define COND_SIG 0x434F4E44
#define RW_NEW 0x2DA8B3B4
#define RW_SIG 0x52574C4B
struct mutex {
  long sig;
  _Atomic uint32_t state;  // 0 free, 1 taken, 2 taken and somebody may be waiting
  _Atomic int owner;
  uint32_t depth;
  int type;
};
struct mutexattr { long sig; int type; };
_Static_assert(sizeof(struct mutex) <= 64, "fits a Mac's pthread_mutex_t");

static void futex_lock(_Atomic uint32_t *w) {
  uint32_t s = 0;
  if (atomic_compare_exchange_strong(w, &s, 1)) return;
  for (int i = 0; i < 100; i++) {
    s = 0;
    if (atomic_load_explicit(w, memory_order_relaxed) == 0 && atomic_compare_exchange_strong(w, &s, 1)) return;
  }
  while (atomic_exchange(w, 2)) wait_private(w, 2, NEVER);
}
static void futex_unlock(_Atomic uint32_t *w) {
  if (atomic_exchange(w, 0) == 2) wake_private(w, 1);
}
static bool mutex_ok(struct mutex *m) {
  if (m->sig == MUTEX_NEW) m->sig = MUTEX_SIG;
  return m->sig == MUTEX_SIG;
}
EXPORT int gw_pthread_mutexattr_init(struct mutexattr *a) { return *a = (struct mutexattr){0x4D545841, 0}, 0; }
EXPORT int gw_pthread_mutexattr_settype(struct mutexattr *a, int type) {
  if (type < 0 || type > 2) return E_INVAL;
  a->type = type;
  return 0;
}
EXPORT int gw_pthread_mutex_init(struct mutex *m, const struct mutexattr *a) {
  *m = (struct mutex){.sig = MUTEX_SIG, .type = a ? a->type : 0};
  return 0;
}
EXPORT int gw_pthread_mutex_destroy(struct mutex *m) {
  if (!mutex_ok(m)) return E_INVAL;
  if (m->state) return E_BUSY;
  m->sig = 0;
  return 0;
}
EXPORT int gw_pthread_mutex_lock(struct mutex *m) {
  if (!mutex_ok(m)) return E_INVAL;
  if (m->type && m->owner == ME->tid) {
    if (m->type == 1) return E_DEADLK;
    m->depth++;
    return 0;
  }
  futex_lock(&m->state);
  m->owner = ME->tid;
  m->depth = 1;
  return 0;
}
EXPORT int gw_pthread_mutex_trylock(struct mutex *m) {
  if (!mutex_ok(m)) return E_INVAL;
  uint32_t s = 0;
  if (!atomic_compare_exchange_strong(&m->state, &s, 1)) {
    if (m->type != 2 || m->owner != ME->tid) return E_BUSY;
    m->depth++;
    return 0;
  }
  m->owner = ME->tid;
  m->depth = 1;
  return 0;
}
EXPORT int gw_pthread_mutex_unlock(struct mutex *m) {
  if (!mutex_ok(m)) return E_INVAL;
  if (m->type) {
    if (m->owner != ME->tid) return E_PERM;
    if (--m->depth) return 0;
  }
  m->owner = 0;
  futex_unlock(&m->state);
  return 0;
}

struct cond { long sig; _Atomic uint32_t seq, waiters; };
static bool cond_ok(struct cond *c) {
  if (c->sig == COND_NEW) c->sig = COND_SIG;
  return c->sig == COND_SIG;
}
static int cond_wait(struct cond *c, struct mutex *m, uint64_t deadline) {
  if (!cond_ok(c) || !mutex_ok(m)) return E_INVAL;
  c->waiters++;
  uint32_t seq = c->seq, depth = m->depth;
  m->owner = 0;
  futex_unlock(&m->state);
  long e = wait_private(&c->seq, seq, deadline);
  c->waiters--;
  futex_lock(&m->state);
  m->owner = ME->tid;
  m->depth = depth;
  return e == ETIMEDOUT ? E_TIMEDOUT : 0;
}
EXPORT int gw_pthread_cond_wait(struct cond *c, struct mutex *m) { return cond_wait(c, m, NEVER); }
EXPORT int gw_pthread_cond_timedwait_relative_np(struct cond *c, struct mutex *m, const struct timespec *t) {
  if (t->tv_nsec < 0 || t->tv_nsec >= 1000000000) return E_INVAL;
  return cond_wait(c, m, t->tv_sec < 0 ? 0 : now_ns() + (uint64_t)t->tv_sec * 1000000000 + (uint64_t)t->tv_nsec);
}
EXPORT int gw_pthread_cond_timedwait(struct cond *c, struct mutex *m, const struct timespec *t) {
  if (t->tv_nsec < 0 || t->tv_nsec >= 1000000000) return E_INVAL;
  struct timespec n;
  clock_gettime(CLOCK_REALTIME, &n);
  int64_t left = (t->tv_sec - n.tv_sec) * 1000000000 + t->tv_nsec - n.tv_nsec;
  return cond_wait(c, m, left <= 0 ? 0 : now_ns() + (uint64_t)left);
}
static int cond_wake(struct cond *c, int n) {
  if (!cond_ok(c)) return E_INVAL;
  c->seq++;
  if (c->waiters) wake_private(&c->seq, n);
  return 0;
}
EXPORT int gw_pthread_cond_signal(struct cond *c) { return cond_wake(c, 1); }
EXPORT int gw_pthread_cond_broadcast(struct cond *c) { return cond_wake(c, INT_MAX); }
EXPORT int gw_pthread_cond_destroy(struct cond *c) {
  if (!cond_ok(c)) return E_INVAL;
  if (c->waiters) return E_BUSY;
  c->sig = 0;
  return 0;
}

struct rwlock {
  long sig;
  _Atomic uint32_t state;  // readers, or WRITER
  _Atomic uint32_t waiters;
  int owner;
};
#define WRITER 0x80000000u
static bool rw_ok(struct rwlock *l) {
  if (l->sig == RW_NEW) l->sig = RW_SIG;
  return l->sig == RW_SIG;
}
static int rw_lock(struct rwlock *l, bool write, bool try) {
  if (!rw_ok(l)) return E_INVAL;
  for (;;) {
    uint32_t s = l->state;
    if (write ? s == 0 : !(s & WRITER)) {
      if (!atomic_compare_exchange_weak(&l->state, &s, write ? WRITER : s + 1)) continue;
      if (write) l->owner = ME->tid;
      return 0;
    }
    if (try) return E_BUSY;
    if (s & WRITER && l->owner == ME->tid) return E_DEADLK;
    l->waiters++;
    wait_private(&l->state, s, NEVER);
    l->waiters--;
  }
}
EXPORT int gw_pthread_rwlock_rdlock(struct rwlock *l) { return rw_lock(l, false, false); }
EXPORT int gw_pthread_rwlock_wrlock(struct rwlock *l) { return rw_lock(l, true, false); }
EXPORT int gw_pthread_rwlock_tryrdlock(struct rwlock *l) { return rw_lock(l, false, true); }
EXPORT int gw_pthread_rwlock_trywrlock(struct rwlock *l) { return rw_lock(l, true, true); }
EXPORT int gw_pthread_rwlock_unlock(struct rwlock *l) {
  if (!rw_ok(l)) return E_INVAL;
  uint32_t s = l->state;
  if (!s) return E_PERM;
  if (s & WRITER) l->owner = 0, l->state = 0;
  else if (atomic_fetch_sub(&l->state, 1) != 1) return 0;
  if (l->waiters) wake_private(&l->state, INT_MAX);
  return 0;
}

// ---- Unfair locks ----

#define WAITED 0x80000000u
EXPORT bool gw_unfair_trylock(_Atomic uint32_t *l) {
  uint32_t s = 0;
  return atomic_compare_exchange_strong(l, &s, (uint32_t)ME->tid);
}
EXPORT void gw_unfair_lock(_Atomic uint32_t *l) {
  uint32_t s = 0, mine = (uint32_t)ME->tid;
  if (atomic_compare_exchange_strong(l, &s, mine)) return;
  if ((s & ~WAITED) == mine) abort();  // as on a Mac
  for (;;) {
    s = *l;
    // Having waited, we cannot know whether others still do.
    if (!s && atomic_compare_exchange_strong(l, &s, mine | WAITED)) return;
    if (s && (s & WAITED || atomic_compare_exchange_strong(l, &s, s | WAITED))) wait_private(l, s | WAITED, NEVER);
  }
}
EXPORT void gw_unfair_unlock(_Atomic uint32_t *l) {
  if ((*l & ~WAITED) != (uint32_t)ME->tid) abort();
  if (atomic_exchange(l, 0) & WAITED) wake_private(l, 1);
}

// ---- Waiting on an address ----
// The Mac says whether anybody was waiting, which a futex cannot, so waiters are listed.

struct sleeper { struct sleeper *next; void *at; _Atomic uint32_t woken; };
static struct { _Atomic uint32_t lock; struct sleeper *first; } rows[64];
#define ROW(at) (&rows[(uintptr_t)(at) >> 3 & 63])

static int sync_wait(void *at, uint64_t value, size_t size, uint32_t flags, uint64_t deadline) {
  if ((size != 4 && size != 8) || (uintptr_t)at % size) FAIL(E_INVAL);
  if (flags) FAIL(45);  // waiting across processes is left out
  struct sleeper me = {.at = at}, **q;
  enter();
  futex_lock(&ROW(at)->lock);
  bool same = size == 4 ? *(_Atomic uint32_t *)at == (uint32_t)value : *(_Atomic uint64_t *)at == value;
  if (same) {
    for (q = &ROW(at)->first; *q;) q = &(*q)->next;
    *q = &me;
  }
  futex_unlock(&ROW(at)->lock);
  leave();
  if (!same) return 0;
  while (!me.woken)
    if (wait_private(&me.woken, 0, deadline) == ETIMEDOUT) break;
  enter();
  futex_lock(&ROW(at)->lock);  // also so that whoever wakes us has finished with `me`
  for (q = &ROW(at)->first; *q && *q != &me;) q = &(*q)->next;
  if (*q) *q = me.next;
  futex_unlock(&ROW(at)->lock);
  leave();
  if (!me.woken) FAIL(E_TIMEDOUT);
  return 0;
}
static int sync_wake(void *at, size_t size, uint32_t flags, bool all) {
  if ((size != 4 && size != 8) || (uintptr_t)at % size) FAIL(E_INVAL);
  if (flags) FAIL(45);
  bool any = false;
  enter();
  futex_lock(&ROW(at)->lock);
  for (struct sleeper **q = &ROW(at)->first; *q && (all || !any);) {
    struct sleeper *s = *q;
    if (s->at != at) {
      q = &s->next;
      continue;
    }
    any = true;
    *q = s->next;
    s->woken = 1;
    wake_private(&s->woken, 1);
  }
  futex_unlock(&ROW(at)->lock);
  leave();
  if (!any) FAIL(E_NOENT);
  return 0;
}
EXPORT int gw_sync_wait(void *at, uint64_t v, size_t n, uint32_t f) { return sync_wait(at, v, n, f, NEVER); }
EXPORT int gw_sync_wait_timeout(void *at, uint64_t v, size_t n, uint32_t f, uint32_t clock, uint64_t ns) {
  if (clock != 32 || !ns) FAIL(E_INVAL);
  return sync_wait(at, v, n, f, now_ns() + ns);
}
EXPORT int gw_sync_wake_any(void *at, size_t n, uint32_t f) { return sync_wake(at, n, f, false); }
EXPORT int gw_sync_wake_all(void *at, size_t n, uint32_t f) { return sync_wake(at, n, f, true); }
