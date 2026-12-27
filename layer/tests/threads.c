// Threads and everything they wait on.
#include "t.h"
#include <mach/semaphore.h>
#include <os/lock.h>
#include <os/os_sync_wait_on_address.h>
#include <sys/time.h>

#define me mach_task_self()
#define P(e) printf("%s -> %d\n", #e, (int)(e))  // pthread calls return the error

static void *ret(void *a) { return a; }
static void *exits(void *a) { pthread_exit((char *)a + 1); }
static void *is_self(void *a) { return (void *)(uintptr_t)(pthread_equal(pthread_self(), *(pthread_t *)a) && !pthread_main_np()); }

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int turn, total;

static void *adder(void *a) {
  for (int i = 0; i < 50000; i++) {
    pthread_mutex_lock(&mu);
    total++;
    pthread_mutex_unlock(&mu);
  }
  return a;
}
static void *ping(void *a) {
  int mine = (int)(uintptr_t)a;
  for (int i = 0; i < 2000; i++) {
    pthread_mutex_lock(&mu);
    while (turn != mine) pthread_cond_wait(&cv, &mu);
    turn = !mine;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mu);
  }
  return 0;
}
static pthread_mutex_t errck, recur;
static void *other_unlock(void *a) { (void)a; return (void *)(uintptr_t)pthread_mutex_unlock(&errck); }
static void *other_try(void *a) { return (void *)(uintptr_t)pthread_mutex_trylock(a); }

static pthread_key_t key;
static int destroyed;
static void on_exit_key(void *v) { destroyed += (int)(uintptr_t)v; }
static void *uses_key(void *a) { (void)a; void *before = pthread_getspecific(key); pthread_setspecific(key, (void *)5); return before; }

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int once_ran;
static void once_fn(void) { usleep(10000); once_ran++; }
static void *do_once(void *a) { pthread_once(&once, once_fn); return a; }

static semaphore_t sem, sem2;
static void *sem_waiter(void *a) { (void)a; return (void *)(uintptr_t)semaphore_wait(sem); }

static _Atomic uint32_t word;
static _Atomic uint64_t wide;
static void *addr_waiter(void *a) {
  (void)a;
  while (word == 0) os_sync_wait_on_address(&word, 0, 4, OS_SYNC_WAIT_ON_ADDRESS_NONE);
  return (void *)1;
}
static void *wide_waiter(void *a) {
  (void)a;
  while (wide == 0) os_sync_wait_on_address(&wide, 0, 8, OS_SYNC_WAIT_ON_ADDRESS_NONE);
  return (void *)1;
}
static os_unfair_lock ul = OS_UNFAIR_LOCK_INIT;
static int utotal;
static void *uadder(void *a) {
  for (int i = 0; i < 50000; i++) {
    os_unfair_lock_lock(&ul);
    utotal++;
    os_unfair_lock_unlock(&ul);
  }
  return a;
}
static void *utry(void *a) { (void)a; return (void *)(uintptr_t)os_unfair_lock_trylock(&ul); }

static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static void *rw_try(void *a) { return (void *)(uintptr_t)(a ? pthread_rwlock_trywrlock(&rw) : pthread_rwlock_tryrdlock(&rw)); }
static void *rw_reader(void *a) { (void)a; int r = pthread_rwlock_rdlock(&rw); int t = total; pthread_rwlock_unlock(&rw); return (void *)(uintptr_t)(r ? 999 : t); }

static long run(void *(*f)(void *), void *a) {
  pthread_t t;
  void *r = 0;
  if (pthread_create(&t, 0, f, a) || pthread_join(t, &r)) return -1;
  return (long)(intptr_t)r;
}
static struct timespec from_now(int ms) {
  struct timeval tv;
  gettimeofday(&tv, 0);
  long long ns = tv.tv_usec * 1000ll + ms * 1000000ll;
  return (struct timespec){tv.tv_sec + ns / 1000000000, ns % 1000000000};
}

int main(void) {
  pthread_t t, u, all[4];
  void *r;

  SECTION("create and join");
  V(run(ret, (void *)42));
  V(run(exits, (void *)42));
  pthread_create(&t, 0, is_self, &t);
  usleep(20000);
  pthread_join(t, &r);
  V((long)r);
  V(pthread_main_np());
  P(pthread_join(pthread_self(), 0));
  pthread_attr_t at;
  P(pthread_attr_init(&at));
  size_t sz = 0;
  P(pthread_attr_getstacksize(&at, &sz));
  V(sz);
  P(pthread_attr_setstacksize(&at, 1000));
  P(pthread_attr_setstacksize(&at, 1 << 20));
  P(pthread_attr_setdetachstate(&at, 9));
  P(pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED));
  P(pthread_create(&t, &at, ret, 0));
  V(pthread_get_stacksize_np(pthread_self()) >= 1 << 20);
  uint64_t id1 = 0, id2 = 0;
  P(pthread_threadid_np(0, &id1));
  P(pthread_threadid_np(pthread_self(), &id2));
  V(id1 == id2 && id1 != 0);
  mach_port_t mt = pthread_mach_thread_np(pthread_self()), ms = mach_thread_self();
  V(mt == ms);
  mach_port_deallocate(me, ms);
  char name[64] = "";
  P(pthread_setname_np("worker"));
  P(pthread_getname_np(pthread_self(), name, sizeof name));
  printf("%s\n", name);

  SECTION("mutex");
  for (int i = 0; i < 4; i++) pthread_create(&all[i], 0, adder, 0);
  for (int i = 0; i < 4; i++) pthread_join(all[i], 0);
  V(total);
  P(pthread_mutex_lock(&mu));
  P(pthread_mutex_trylock(&mu));
  V(run(other_try, &mu));
  P(pthread_mutex_destroy(&mu));
  P(pthread_mutex_unlock(&mu));
  pthread_mutexattr_t ma;
  P(pthread_mutexattr_init(&ma));
  P(pthread_mutexattr_settype(&ma, 99));
  P(pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_ERRORCHECK));
  P(pthread_mutex_init(&errck, &ma));
  P(pthread_mutex_unlock(&errck));
  P(pthread_mutex_lock(&errck));
  P(pthread_mutex_lock(&errck));
  P(pthread_mutex_trylock(&errck));
  V(run(other_unlock, 0));
  P(pthread_mutex_unlock(&errck));
  P(pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_RECURSIVE));
  P(pthread_mutex_init(&recur, &ma));
  P(pthread_mutex_lock(&recur));
  P(pthread_mutex_lock(&recur));
  P(pthread_mutex_unlock(&recur));
  V(run(other_try, &recur));
  P(pthread_mutex_unlock(&recur));
  P(pthread_mutex_unlock(&recur));
  P(pthread_mutex_destroy(&recur));
  P(pthread_mutex_lock(&recur));

  SECTION("condition");
  pthread_create(&t, 0, ping, (void *)0);
  pthread_create(&u, 0, ping, (void *)1);
  P(pthread_join(t, 0));
  P(pthread_join(u, 0));
  pthread_mutex_lock(&mu);
  struct timespec ts = from_now(30);
  double t0 = now_ms();
  P(pthread_cond_timedwait(&cv, &mu, &ts));
  V(now_ms() - t0 >= 28);
  ts = (struct timespec){0, 20000000};
  t0 = now_ms();
  P(pthread_cond_timedwait_relative_np(&cv, &mu, &ts));
  V(now_ms() - t0 >= 19);
  ts = (struct timespec){1, 0};
  P(pthread_cond_timedwait(&cv, &mu, &ts));
  ts.tv_nsec = 2000000000;
  P(pthread_cond_timedwait(&cv, &mu, &ts));
  pthread_mutex_unlock(&mu);
  P(pthread_cond_signal(&cv));
  P(pthread_cond_destroy(&cv));

  SECTION("read-write lock");
  P(pthread_rwlock_rdlock(&rw));
  P(pthread_rwlock_rdlock(&rw));
  V(run(rw_try, 0) == 0);
  pthread_rwlock_unlock(&rw);  // the reader above left its hold behind
  V(run(rw_try, (void *)1));
  P(pthread_rwlock_unlock(&rw));
  P(pthread_rwlock_unlock(&rw));
  P(pthread_rwlock_wrlock(&rw));
  V(run(rw_try, 0));
  V(run(rw_try, (void *)1));
  total = 7;
  pthread_create(&t, 0, rw_reader, 0);
  usleep(20000);
  total = 8;
  P(pthread_rwlock_unlock(&rw));
  pthread_join(t, &r);
  V((long)r);

  SECTION("keys and once");
  P(pthread_key_create(&key, on_exit_key));
  P(pthread_setspecific(key, (void *)1));
  V(run(uses_key, 0));
  V(destroyed);
  V((long)pthread_getspecific(key));
  P(pthread_key_delete(key));
  P(pthread_key_delete(key));
  P(pthread_setspecific(key, (void *)1));
  for (int i = 0; i < 4; i++) pthread_create(&all[i], 0, do_once, 0);
  for (int i = 0; i < 4; i++) pthread_join(all[i], 0);
  V(once_ran);

  SECTION("Mach semaphores");
  KR(semaphore_create(me, &sem, SYNC_POLICY_FIFO, 1));
  KR(semaphore_wait(sem));
  mach_timespec_t mts = {0, 20000000};
  t0 = now_ms();
  KR(semaphore_timedwait(sem, mts));
  V(now_ms() - t0 >= 19);
  mts.tv_nsec = 0;
  KR(semaphore_timedwait(sem, mts));
  KR(semaphore_signal(sem));
  KR(semaphore_signal(sem));
  KR(semaphore_wait(sem));
  KR(semaphore_wait(sem));
  pthread_create(&t, 0, sem_waiter, 0);
  usleep(20000);
  KR(semaphore_signal(sem));
  pthread_join(t, &r);
  V((long)r);
  for (int i = 0; i < 3; i++) pthread_create(&all[i], 0, sem_waiter, 0);
  usleep(50000);
  KR(semaphore_signal_all(sem));
  for (int i = 0; i < 3; i++) pthread_join(all[i], 0);
  KR(semaphore_timedwait(sem, mts));
  pthread_create(&t, 0, sem_waiter, 0);
  usleep(50000);
  KR(semaphore_destroy(me, sem));
  pthread_join(t, &r);
  V((long)r);
  KR(semaphore_wait(sem));
  KR(semaphore_signal(sem));
  KR(semaphore_wait(MACH_PORT_NULL));
  mach_port_t notsem = new_port_with_send();
  KR(semaphore_wait(notsem));
  KR(semaphore_create(me, &sem2, SYNC_POLICY_FIFO, -1));
  KR(semaphore_create(me, &sem2, 77, 0));

  SECTION("waiting on an address");
  pthread_create(&t, 0, addr_waiter, 0);
  usleep(30000);
  word = 1;
  RC(os_sync_wake_by_address_any(&word, 4, OS_SYNC_WAKE_BY_ADDRESS_NONE));
  pthread_join(t, &r);
  V((long)r);
  pthread_create(&t, 0, wide_waiter, 0);
  pthread_create(&u, 0, wide_waiter, 0);
  usleep(30000);
  wide = 1ull << 40;  // only the upper half changes
  RC(os_sync_wake_by_address_all(&wide, 8, OS_SYNC_WAKE_BY_ADDRESS_NONE));
  pthread_join(t, 0);
  pthread_join(u, 0);
  RC(os_sync_wait_on_address(&word, 0, 4, OS_SYNC_WAIT_ON_ADDRESS_NONE));
  RC(os_sync_wake_by_address_any(&word, 4, OS_SYNC_WAKE_BY_ADDRESS_NONE));
  RC(os_sync_wait_on_address_with_timeout(&word, 1, 4, OS_SYNC_WAIT_ON_ADDRESS_NONE, OS_CLOCK_MACH_ABSOLUTE_TIME, 20000000));
  RC(os_sync_wait_on_address(&word, 1, 3, OS_SYNC_WAIT_ON_ADDRESS_NONE));
  RC(os_sync_wait_on_address((char *)&wide + 1, 1, 4, OS_SYNC_WAIT_ON_ADDRESS_NONE));

  SECTION("unfair lock");
  for (int i = 0; i < 4; i++) pthread_create(&all[i], 0, uadder, 0);
  for (int i = 0; i < 4; i++) pthread_join(all[i], 0);
  V(utotal);
  V(os_unfair_lock_trylock(&ul));
  V(run(utry, 0));
  V(os_unfair_lock_trylock(&ul));
  os_unfair_lock_unlock(&ul);
  V(run(utry, 0));

  SECTION("a thread ends the process politely");
  P(pthread_detach(pthread_self()));
  P(pthread_kill(pthread_self(), 0));
  P(pthread_kill(pthread_self(), 99));
  return 0;
}
