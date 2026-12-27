// The Mac's signal numbers and structures. signal.h includes this with GW(n) = n, the
// layer itself with GW(n) = gw_##n, because Linux uses the same names for other values.
#include <stddef.h>
#include <stdint.h>

enum {
  GW(SIGHUP) = 1, GW(SIGINT), GW(SIGQUIT), GW(SIGILL), GW(SIGTRAP), GW(SIGABRT), GW(SIGEMT), GW(SIGFPE),
  GW(SIGKILL), GW(SIGBUS), GW(SIGSEGV), GW(SIGSYS), GW(SIGPIPE), GW(SIGALRM), GW(SIGTERM), GW(SIGURG),
  GW(SIGSTOP), GW(SIGTSTP), GW(SIGCONT), GW(SIGCHLD), GW(SIGTTIN), GW(SIGTTOU), GW(SIGIO), GW(SIGXCPU),
  GW(SIGXFSZ), GW(SIGVTALRM), GW(SIGPROF), GW(SIGWINCH), GW(SIGINFO), GW(SIGUSR1), GW(SIGUSR2),
};
enum {
  GW(SA_ONSTACK) = 1, GW(SA_RESTART) = 2, GW(SA_RESETHAND) = 4, GW(SA_NOCLDSTOP) = 8, GW(SA_NODEFER) = 16,
  GW(SA_NOCLDWAIT) = 32, GW(SA_SIGINFO) = 64,
};
enum { GW(SIG_BLOCK) = 1, GW(SIG_UNBLOCK), GW(SIG_SETMASK) };
enum { GW(SS_ONSTACK) = 1, GW(SS_DISABLE) = 4 };
enum { GW(MINSIGSTKSZ) = 32768, GW(SIGSTKSZ) = 131072 };

typedef uint32_t GW(sigset_t);

typedef struct GW(siginfo) {
  int GW(si_signo), GW(si_errno), GW(si_code), GW(si_pid);
  unsigned GW(si_uid);
  int GW(si_status);
  void *GW(si_addr);
  union { int i; void *p; } GW(si_value);
  long GW(si_band);
  unsigned long pad_[7];
} GW(siginfo_t);

typedef struct GW(sigaltstack) {
  void *ss_sp;
  size_t ss_size;
  int ss_flags;
} GW(stack_t);

struct GW(sigaction) {
  union {
    void (*h)(int);
    void (*a)(int, GW(siginfo_t) *, void *);
  } GW(fn);
  GW(sigset_t) sa_mask;
  int sa_flags;
};

#if defined(__aarch64__)
struct GW(mcontext) {
  struct { uint64_t __far; uint32_t __esr, __exception; } __es;
  struct { uint64_t __x[29], __fp, __lr, __sp, __pc; uint32_t __cpsr, __pad; } __ss;
  struct { __uint128_t __v[32]; uint32_t __fpsr, __fpcr; } __ns;
};
#else
struct GW(mcontext) {
  struct { uint16_t __trapno, __cpu; uint32_t __err; uint64_t __faultvaddr; } __es;
  struct {
    uint64_t __rax, __rbx, __rcx, __rdx, __rdi, __rsi, __rbp, __rsp, __r8, __r9, __r10, __r11, __r12, __r13, __r14,
        __r15, __rip, __rflags, __cs, __fs, __gs;
  } __ss;
  uint8_t __fs[524];
};
#endif
typedef struct GW(ucontext) {
  int uc_onstack;
  GW(sigset_t) uc_sigmask;
  GW(stack_t) uc_stack;
  struct GW(ucontext) *uc_link;
  size_t uc_mcsize;
  struct GW(mcontext) *uc_mcontext;
} GW(ucontext_t);
