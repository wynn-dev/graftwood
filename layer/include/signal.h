#pragma once
#include <gw/call.h>
#include <sys/types.h>
#define GW(n) n
#include <gw/signal_abi.h>
#undef GW
#define sa_handler fn.h
#define sa_sigaction fn.a
#define SIG_DFL ((void (*)(int))0)
#define SIG_IGN ((void (*)(int))1)
#define SIG_ERR ((void (*)(int)) - 1)
typedef int sig_atomic_t;

int sigaction(int, const struct sigaction *, struct sigaction *) GW_CALL(sigaction);
void (*signal(int, void (*)(int)))(int) GW_CALL(signal);
int sigprocmask(int, const sigset_t *, sigset_t *) GW_CALL(sigprocmask);
int sigpending(sigset_t *) GW_CALL(sigpending);
int sigsuspend(const sigset_t *) GW_CALL(sigsuspend);
int sigwait(const sigset_t *, int *) GW_CALL(sigwait);
int sigaltstack(const stack_t *, stack_t *) GW_CALL(sigaltstack);
int kill(pid_t, int) GW_CALL(kill);
int raise(int) GW_CALL(raise);
static inline int sigemptyset(sigset_t *s) { *s = 0; return 0; }
static inline int sigfillset(sigset_t *s) { *s = ~0u; return 0; }
static inline int sigaddset(sigset_t *s, int n) { *s |= 1u << (n - 1); return 0; }
static inline int sigdelset(sigset_t *s, int n) { *s &= ~(1u << (n - 1)); return 0; }
static inline int sigismember(const sigset_t *s, int n) { return *s >> (n - 1) & 1; }
