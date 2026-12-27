// Sizes and first words as on a Mac: programs keep these objects in their own memory and
// fill in the static initialisers themselves.
#pragma once
#include <gw/call.h>
#include <mach/mach.h>
#include <sys/types.h>

typedef struct gw_pthread *pthread_t;
typedef unsigned long pthread_key_t;
typedef struct { long sig; char room[56]; } pthread_mutex_t;
typedef struct { long sig; char room[8]; } pthread_mutexattr_t;
typedef struct { long sig; char room[40]; } pthread_cond_t;
typedef struct { long sig; char room[8]; } pthread_condattr_t;
typedef struct { long sig; char room[192]; } pthread_rwlock_t;
typedef struct { long sig; char room[16]; } pthread_rwlockattr_t;
typedef struct { long sig; char room[8]; } pthread_once_t;
typedef struct { long sig; char room[56]; } pthread_attr_t;
#define PTHREAD_MUTEX_INITIALIZER {0x32AAABA7, {0}}
#define PTHREAD_COND_INITIALIZER {0x3CB0B1BB, {0}}
#define PTHREAD_RWLOCK_INITIALIZER {0x2DA8B3B4, {0}}
#define PTHREAD_ONCE_INIT {0x30B1BCBA, {0}}
#define PTHREAD_CREATE_JOINABLE 1
#define PTHREAD_CREATE_DETACHED 2
#define PTHREAD_MUTEX_NORMAL 0
#define PTHREAD_MUTEX_ERRORCHECK 1
#define PTHREAD_MUTEX_RECURSIVE 2

int pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *) GW_CALL(pthread_create);
void pthread_exit(void *) GW_CALL(pthread_exit) __attribute__((noreturn));
int pthread_join(pthread_t, void **) GW_CALL(pthread_join);
int pthread_detach(pthread_t) GW_CALL(pthread_detach);
pthread_t pthread_self(void) GW_CALL(pthread_self);
int pthread_equal(pthread_t, pthread_t) GW_CALL(pthread_equal);
int pthread_main_np(void) GW_CALL(pthread_main_np);
int pthread_kill(pthread_t, int) GW_CALL(pthread_kill);
int pthread_threadid_np(pthread_t, uint64_t *) GW_CALL(pthread_threadid_np);
mach_port_t pthread_mach_thread_np(pthread_t) GW_CALL(pthread_mach_thread_np);
int pthread_setname_np(const char *) GW_CALL(pthread_setname_np);
int pthread_getname_np(pthread_t, char *, size_t) GW_CALL(pthread_getname_np);
size_t pthread_get_stacksize_np(pthread_t) GW_CALL(pthread_get_stacksize_np);

int pthread_attr_init(pthread_attr_t *) GW_CALL(pthread_attr_init);
int pthread_attr_getstacksize(const pthread_attr_t *, size_t *) GW_CALL(pthread_attr_getstacksize);
int pthread_attr_setstacksize(pthread_attr_t *, size_t) GW_CALL(pthread_attr_setstacksize);
int pthread_attr_setdetachstate(pthread_attr_t *, int) GW_CALL(pthread_attr_setdetachstate);

int pthread_mutexattr_init(pthread_mutexattr_t *) GW_CALL(pthread_mutexattr_init);
int pthread_mutexattr_settype(pthread_mutexattr_t *, int) GW_CALL(pthread_mutexattr_settype);
int pthread_mutex_init(pthread_mutex_t *, const pthread_mutexattr_t *) GW_CALL(pthread_mutex_init);
int pthread_mutex_destroy(pthread_mutex_t *) GW_CALL(pthread_mutex_destroy);
int pthread_mutex_lock(pthread_mutex_t *) GW_CALL(pthread_mutex_lock);
int pthread_mutex_trylock(pthread_mutex_t *) GW_CALL(pthread_mutex_trylock);
int pthread_mutex_unlock(pthread_mutex_t *) GW_CALL(pthread_mutex_unlock);

int pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *) GW_CALL(pthread_cond_wait);
int pthread_cond_timedwait(pthread_cond_t *, pthread_mutex_t *, const struct timespec *) GW_CALL(pthread_cond_timedwait);
int pthread_cond_timedwait_relative_np(pthread_cond_t *, pthread_mutex_t *, const struct timespec *)
    GW_CALL(pthread_cond_timedwait_relative_np);
int pthread_cond_signal(pthread_cond_t *) GW_CALL(pthread_cond_signal);
int pthread_cond_broadcast(pthread_cond_t *) GW_CALL(pthread_cond_broadcast);
int pthread_cond_destroy(pthread_cond_t *) GW_CALL(pthread_cond_destroy);

int pthread_rwlock_rdlock(pthread_rwlock_t *) GW_CALL(pthread_rwlock_rdlock);
int pthread_rwlock_wrlock(pthread_rwlock_t *) GW_CALL(pthread_rwlock_wrlock);
int pthread_rwlock_tryrdlock(pthread_rwlock_t *) GW_CALL(pthread_rwlock_tryrdlock);
int pthread_rwlock_trywrlock(pthread_rwlock_t *) GW_CALL(pthread_rwlock_trywrlock);
int pthread_rwlock_unlock(pthread_rwlock_t *) GW_CALL(pthread_rwlock_unlock);

int pthread_key_create(pthread_key_t *, void (*)(void *)) GW_CALL(pthread_key_create);
int pthread_key_delete(pthread_key_t) GW_CALL(pthread_key_delete);
int pthread_setspecific(pthread_key_t, const void *) GW_CALL(pthread_setspecific);
void *pthread_getspecific(pthread_key_t) GW_CALL(pthread_getspecific);
int pthread_once(pthread_once_t *, void (*)(void)) GW_CALL(pthread_once);
