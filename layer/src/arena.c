// The shared memory, its lock and its allocator, and how threads sleep and are woken.
#include "layer.h"
#include <sched.h>
#include <sys/mman.h>

__thread struct self self;
int this_task = -1;

uint64_t now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (uint64_t)t.tv_sec * 1000000000 + (uint64_t)t.tv_nsec;
}

// ---- Blocks: powers of two, each with its size in front ----

struct block { uint64_t shift; struct block *next; };
#define HEAD 16

void *block_alloc(size_t n) {
  int s = 5;
  while ((1ul << s) < n + HEAD) s++;
  struct block *b = s < 32 ? ARENA->blocks[s] : 0;
  if (b) {
    ARENA->blocks[s] = b->next;
  } else {
    if (ARENA->brk + (1ul << s) > ARENA_SIZE) return 0;
    b = (void *)((char *)ARENA + ARENA->brk);
    ARENA->brk += 1ul << s;
    b->shift = (uint64_t)s;
  }
  void *p = (char *)b + HEAD;
  memset(p, 0, n < 512 ? n : 512);  // every structure of ours is smaller; message bytes get overwritten
  return p;
}
void block_free(void *p) {
  if (!p) return;
  struct block *b = (void *)((char *)p - HEAD);
  // A large block goes back to Linux, all but its first page.
  if (b->shift >= 20) madvise((void *)(((uintptr_t)b + 2 * PAGE) & ~(PAGE - 1)), (1ul << b->shift) - 2 * PAGE, MADV_REMOVE);
  b->next = ARENA->blocks[b->shift];
  ARENA->blocks[b->shift] = b;
}

// ---- Inside and outside the layer ----

// A signal that arrives while a thread is inside waits until it leaves, as it would for a
// thread inside the Mac's kernel. See signals.c for the other half.
void enter(void) {
  self.inside++;
  atomic_signal_fence(memory_order_seq_cst);
}
void leave(void) {
  atomic_signal_fence(memory_order_seq_cst);
  if (--self.inside || !self.deferred) return;
  self.deferred = false;
  siginfo_t info = self.signal;
  sigset_t mask = self.mask;
  int e = errno;
  syscall(SYS_rt_tgsigqueueinfo, getpid(), gettid(), info.si_signo, &info);
  sigprocmask(SIG_SETMASK, &mask, 0);
  errno = e;
}

static void take(void) {
  int r = 0;
  for (int i = 0; i < 200; i++) {
    r = pthread_mutex_trylock(&ARENA->lock);
    if (r != EBUSY) break;
#if defined(__aarch64__)
    __asm__ volatile("isb");
#else
    __asm__ volatile("pause");
#endif
  }
  if (r == EBUSY) r = pthread_mutex_lock(&ARENA->lock);
  if (r == EOWNERDEAD) {
    // A process was killed between two steps of a change. We carry on with what it left.
    pthread_mutex_consistent(&ARENA->lock);
    static const char say[] = "layer: a process died while it held the lock; ports may be damaged\n";
    if (write(2, say, sizeof say - 1) < 0) return;
  }
}
void lock(void) {
  enter();
  take();
}
void watches_poke(void);
void unlock(void) {
  while (ARENA->reap) {  // what a destroyed port left behind
    struct msg *m = ARENA->reap;
    ARENA->reap = m->next;
    msg_destroy(m);
  }
  pthread_mutex_unlock(&ARENA->lock);
  for (int i = 0; i < self.nwake; i++) futex(self.wake[i], FUTEX_WAKE, 1, 0);
  self.nwake = 0;
  if (self.npoke) watches_poke();
  leave();
}

// ---- Waiting ----

void wait_prepare(struct queue *q, struct port *p) {
  struct thr *t = self.thr;
  t->word = W_SPIN;
  t->result = 0;
  t->on = p;
  t->queue = q;
  t->next = 0;
  t->prev = q->tail;
  if (q->tail) q->tail->next = t;
  else q->head = t;
  q->tail = t;
  uint32_t w = W_SPIN;
  if (self.deferred) atomic_compare_exchange_strong(&t->word, &w, W_SIGNAL);
}
static void unlink_thr(struct thr *t) {
  struct queue *q = t->queue;
  if (!q) return;
  if (t->prev) t->prev->next = t->next;
  else q->head = t->next;
  if (t->next) t->next->prev = t->prev;
  else q->tail = t->prev;
  t->queue = 0;
}
void wait_finish(void) { unlink_thr(self.thr); }

bool wake_one(struct queue *q, int result) {
  for (struct thr *t; (t = q->head);) {
    unlink_thr(t);
    uint32_t old = t->word;
    do {
      if (old == W_SIGNAL) break;  // it is on its way out and will not look at the port
    } while (!atomic_compare_exchange_weak(&t->word, &old, W_WOKEN));
    if (old == W_SIGNAL) {
      if (!result) continue;
      t->result = result;
      continue;
    }
    t->result = result;
    if (old == W_ASLEEP) {
      if (self.nwake == 16) futex(&t->word, FUTEX_WAKE, 1, 0);
      else self.wake[self.nwake++] = &t->word;
    }
    return true;
  }
  return false;
}
void wake_all(struct queue *q, int result) {
  while (wake_one(q, result)) {}
}

// Waking a sleeping processor costs several microseconds, more than a whole round trip, so
// a receiver first watches its word for a moment. If that keeps failing it is tried less
// and less often, and never by more threads than half the processors.
enum { SPIN_NS = 4000, SKIP_MAX = 64 };

uint32_t wait_word(uint64_t deadline, bool spin) {
  struct thr *t = self.thr;
  uint32_t w;
  if (spin && ARENA->cpus > 1) {
    if (self.spin_skip > 0) {
      self.spin_skip--;
    } else if (t->spinning = true, atomic_fetch_add(&ARENA->spinners, 1) < (ARENA->cpus + 1) / 2) {
      uint64_t end = 0;
      for (int i = 0; !(w = atomic_load_explicit(&t->word, memory_order_acquire)); i++) {
#if defined(__aarch64__)
        __asm__ volatile("isb");
#else
        __asm__ volatile("pause");
#endif
        if (i % 16 == 15) {
          uint64_t n = now_ns();
          if (!end) end = n + SPIN_NS;
          else if (n > end) break;
        }
      }
      atomic_fetch_sub(&ARENA->spinners, 1);
      t->spinning = false;
      if (w) {
        self.spin_fails = 0;
        return w;
      }
      int skip = 1 << self.spin_fails;
      self.spin_skip = skip < SKIP_MAX ? skip : SKIP_MAX;
      if (skip < SKIP_MAX) self.spin_fails++;
    } else {
      atomic_fetch_sub(&ARENA->spinners, 1);
      t->spinning = false;
    }
  }
  w = W_SPIN;
  if (!atomic_compare_exchange_strong(&t->word, &w, W_ASLEEP)) return w;
  while ((w = t->word) == W_ASLEEP) {
    struct timespec ts, *p = 0;
    if (deadline != NEVER) {
      uint64_t n = now_ns();
      if (n >= deadline) return 0;
      ts = (struct timespec){(time_t)((deadline - n) / 1000000000), (long)((deadline - n) % 1000000000)};
      p = &ts;
    }
    futex(&t->word, FUTEX_WAIT, W_ASLEEP, p);
  }
  return w;
}

bool copy_user(void *to, const void *from, size_t n) {
  jmp_buf here;
  if (_setjmp(here)) {
    self.fault = 0;
    return false;
  }
  self.fault = &here;
  atomic_signal_fence(memory_order_seq_cst);
  memcpy(to, from, n);
  atomic_signal_fence(memory_order_seq_cst);
  self.fault = 0;
  return true;
}
