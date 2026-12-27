// The Mac's signals on top of Linux signals.
//
// Linux builds its frame on a small stack of the layer's own, because on arm64 it does not
// know the 128 bytes below the stack pointer that belong to the interrupted function on a
// Mac. From there the frame is copied to where the Mac would put it, the program's handler
// runs on the copy, and the copy takes the thread back. Nothing is left on the layer's
// stack by then, so a handler may just as well leave with longjmp.
#include "layer.h"
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/ucontext.h>

enum { EMT = 40, INFO = 41 };  // Linux has no such signals; two of its real-time ones serve
static const uint8_t to_linux[32] = {
    0,       SIGHUP,  SIGINT,  SIGQUIT, SIGILL,  SIGTRAP, SIGABRT, EMT,     SIGFPE,    SIGKILL, SIGBUS,
    SIGSEGV, SIGSYS,  SIGPIPE, SIGALRM, SIGTERM, SIGURG,  SIGSTOP, SIGTSTP, SIGCONT,   SIGCHLD, SIGTTIN,
    SIGTTOU, SIGIO,   SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF, SIGWINCH, INFO, SIGUSR1, SIGUSR2};
int sig_linux(int s) { return s > 0 && s < 32 ? to_linux[s] : 0; }
int sig_mac(int s) {
  for (int i = 1; i < 32; i++)
    if (to_linux[i] == s) return i;
  return 0;
}
#define BIT(s) (1u << ((s)-1))
// These two count as blocked in masks but are not. Signal 32 does not exist on Linux, and a
// blocked SIGSYS would turn the program's own system calls into its death (see raw.c).
#define SHADOW (BIT(32) | BIT(gw_SIGSYS))

static sigset_t mask_linux(uint32_t m) {
  sigset_t s;
  sigemptyset(&s);
  for (int i = 1; i < 32; i++)
    if (m & BIT(i) & ~SHADOW) sigaddset(&s, to_linux[i]);
  return s;
}
static uint32_t mask_mac(const sigset_t *s) {
  uint32_t m = self.shadow;
  for (int i = 1; i < 32; i++)
    if (!(SHADOW & BIT(i)) && sigismember(s, to_linux[i]) == 1) m |= BIT(i);
  return m;
}

static struct gw_sigaction actions[32];
_Atomic uint32_t signal_count[33];
static struct { _Atomic int sig, fd; } watchers[64];

// ---- Delivery ----

struct frame {  // on the program's stack
  ucontext_t *uc;  // Linux's, copied
  void (*fn)(void);
  int sig, flags;
  uint32_t mask;
  gw_siginfo_t info;
  gw_ucontext_t ucontext;
  struct gw_mcontext mcontext;
};

static void everything_blocked(sigset_t *s) {
  sigfillset(s);
  sigdelset(s, SIGSYS);
}
static void info_mac(gw_siginfo_t *o, const siginfo_t *i, int sig) {
  memset(o, 0, sizeof *o);
  o->gw_si_signo = sig;
  o->gw_si_code = i->si_code > 0 && i->si_code < SI_KERNEL ? i->si_code : 0;
  switch (sig) {
    case gw_SIGSEGV:
    case gw_SIGBUS:
      o->gw_si_addr = i->si_addr;
      if (i->si_signo == SIGSEGV) o->gw_si_code = sig == gw_SIGBUS ? 1 : 2;
      return;
    case gw_SIGILL:
      o->gw_si_addr = i->si_addr;
      o->gw_si_code = 2;
      return;
    case gw_SIGTRAP:
      o->gw_si_addr = i->si_addr;
      o->gw_si_code = 0;
      return;
    case gw_SIGFPE: {
      static const uint8_t code[9] = {0, 7, 8, 1, 2, 3, 4, 5, 6};
      o->gw_si_addr = i->si_addr;
      if (i->si_code > 0 && i->si_code < 9) o->gw_si_code = code[i->si_code];
      return;
    }
    case gw_SIGCHLD:
      o->gw_si_status = i->si_code == CLD_EXITED ? i->si_status : sig_mac(i->si_status);
  }
  o->gw_si_pid = i->si_pid;
  o->gw_si_uid = i->si_uid;
}

#if defined(__aarch64__)
#include <asm/sigcontext.h>
#define SP(uc) ((uc)->uc_mcontext.sp)
static void *context(ucontext_t *uc, uint32_t magic) {
  struct _aarch64_ctx *c = (void *)uc->uc_mcontext.__reserved;
  while (c->magic && c->magic != magic) c = (void *)((char *)c + c->size);
  return c->magic ? c : 0;
}
static void regs(struct gw_mcontext *m, ucontext_t *uc, bool back) {
  mcontext_t *l = &uc->uc_mcontext;
  struct fpsimd_context *f = context(uc, FPSIMD_MAGIC);
  if (!f) __builtin_unreachable();  // Linux always saves them
  if (back) {
    memcpy(l->regs, m->__ss.__x, 31 * 8);
    l->sp = m->__ss.__sp;
    l->pc = m->__ss.__pc;
    l->pstate = m->__ss.__cpsr;
    memcpy(f->vregs, m->__ns.__v, sizeof f->vregs);
    f->fpsr = m->__ns.__fpsr;
    f->fpcr = m->__ns.__fpcr;
    return;
  }
  struct esr_context *e = context(uc, ESR_MAGIC);
  m->__es.__far = l->fault_address;
  m->__es.__esr = e ? (uint32_t)e->esr : 0;
  memcpy(m->__ss.__x, l->regs, 31 * 8);
  m->__ss.__sp = l->sp;
  m->__ss.__pc = l->pc;
  m->__ss.__cpsr = (uint32_t)l->pstate;
  memcpy(m->__ns.__v, f->vregs, sizeof f->vregs);
  m->__ns.__fpsr = f->fpsr;
  m->__ns.__fpcr = f->fpcr;
}
// Linux's frame: siginfo, then the context with the vector registers inside it. (Only
// vectors above 2048 bits would not fit there; no such processor exists.)
static ucontext_t *frame_copy(char **sp, ucontext_t *uc) {
  size_t n = sizeof(siginfo_t) + sizeof(ucontext_t);
  *sp = (char *)((uintptr_t)(*sp - n) & ~15ul);
  memcpy(*sp, (char *)uc - sizeof(siginfo_t), n);
  return (void *)(*sp + sizeof(siginfo_t));
}
__attribute__((noreturn)) static void frame_return(ucontext_t *uc) {
  register long nr __asm__("x8") = SYS_rt_sigreturn;
  __asm__ volatile("mov sp, %0\n svc #0" : : "r"((char *)uc - sizeof(siginfo_t)), "r"(nr) : "memory");
  __builtin_unreachable();
}
__attribute__((noreturn)) static void switch_stack(char *sp, void (*fn)(struct frame *), struct frame *f) {
  register struct frame *x0 __asm__("x0") = f;
  __asm__ volatile("mov sp, %0\n mov x29, #0\n mov x30, #0\n br %1" : : "r"(sp), "r"(fn), "r"(x0) : "memory");
  __builtin_unreachable();
}
#else
#define SP(uc) (*(unsigned long long *)&(uc)->uc_mcontext.gregs[REG_RSP])
static void regs(struct gw_mcontext *m, ucontext_t *uc, bool back) {
  static const uint8_t order[18] = {REG_RAX, REG_RBX, REG_RCX, REG_RDX, REG_RDI, REG_RSI, REG_RBP, REG_RSP, REG_R8,
                                    REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15, REG_RIP, REG_EFL};
  uint64_t *g = (void *)uc->uc_mcontext.gregs, *r = &m->__ss.__rax;
  for (int i = 0; i < 18; i++) {
    if (back) g[order[i]] = r[i];
    else r[i] = g[order[i]];
  }
  if (!back) m->__es.__faultvaddr = g[REG_CR2];
}
static ucontext_t *frame_copy(char **sp, ucontext_t *uc) {
  uint32_t *fp = (void *)uc->uc_mcontext.fpregs;
  size_t n = fp[116] == 0x46505853 ? fp[117] : 512;  // how much the processor saved
  *sp = (char *)((uintptr_t)(*sp - n) & ~63ul);
  memcpy(*sp, fp, n);
  char *f = *sp;
  size_t size = 8 + sizeof(ucontext_t) + sizeof(siginfo_t);
  *sp = (char *)((uintptr_t)(*sp - size) & ~15ul) - 8;
  memcpy(*sp, (char *)uc - 8, 8 + sizeof(ucontext_t));
  uc = (void *)(*sp + 8);
  uc->uc_mcontext.fpregs = (void *)f;
  return uc;
}
__attribute__((noreturn)) static void frame_return(ucontext_t *uc) {
  __asm__ volatile("mov %0, %%rsp\n syscall" : : "r"(uc), "a"(SYS_rt_sigreturn) : "memory");
  __builtin_unreachable();
}
__attribute__((noreturn)) static void switch_stack(char *sp, void (*fn)(struct frame *), struct frame *f) {
  __asm__ volatile("mov %0, %%rsp\n xor %%ebp, %%ebp\n push $0\n jmp *%1" : : "r"(sp), "r"(fn), "D"(f) : "memory");
  __builtin_unreachable();
}
#endif

static struct gw_sigaltstack *guest_stack(void) { return (void *)self.altstack; }
static bool on_guest_stack(uint64_t sp) {
  struct gw_sigaltstack *s = guest_stack();
  return !(s->ss_flags & gw_SS_DISABLE) && sp - (uint64_t)s->ss_sp - 1 < s->ss_size;
}

static void run_handler(struct frame *f) {
  sigset_t m = mask_linux(f->mask);
  self.shadow = f->mask & SHADOW;
  sigprocmask(SIG_SETMASK, &m, 0);  // whatever is waiting and allowed runs right here, first
  if (f->flags & gw_SA_SIGINFO) ((void (*)(int, gw_siginfo_t *, void *))f->fn)(f->sig, &f->info, &f->ucontext);
  else ((void (*)(int))f->fn)(f->sig);
  regs(f->ucontext.uc_mcontext, f->uc, true);
  self.shadow = f->ucontext.uc_sigmask & SHADOW;
  f->uc->uc_sigmask = mask_linux(f->ucontext.uc_sigmask);
  frame_return(f->uc);
}

static void set_host(int sig);

static void on_signal(int linux_sig, siginfo_t *info, void *context) {
  ucontext_t *uc = context;
  int sig = sig_mac(linux_sig);
  bool fault = info->si_code > 0 && info->si_code < SI_KERNEL &&
               (sig == gw_SIGSEGV || sig == gw_SIGBUS || sig == gw_SIGILL || sig == gw_SIGFPE || sig == gw_SIGTRAP);
  if (fault && self.fault) {  // copy_user met a bad address
    sigprocmask(SIG_SETMASK, &uc->uc_sigmask, 0);
    _longjmp(*self.fault, 1);
  }
  if (self.inside) {
    if (fault) {
      static const char say[] = "layer: a fault inside the layer\n";
      if (write(2, say, sizeof say - 1) < 0) _exit(127);
      signal(linux_sig, SIG_DFL);
      return;  // and fault again
    }
    self.signal = *info;
    self.mask = uc->uc_sigmask;
    self.deferred = true;
    everything_blocked(&uc->uc_sigmask);
    if (self.thr) {
      uint32_t w = W_SPIN;
      if (!atomic_compare_exchange_strong(&self.thr->word, &w, W_SIGNAL) && w == W_ASLEEP)
        atomic_compare_exchange_strong(&self.thr->word, &w, W_SIGNAL);
    }
    return;
  }
  if (!fault) {
    int e = errno;
    uint64_t one = 1;
    signal_count[sig]++;
    for (int i = 0; i < 64; i++)
      if (watchers[i].sig == sig && write(watchers[i].fd, &one, 8) < 0) continue;
    errno = e;
  }
  if (linux_sig == SIGSEGV && info->si_code == SEGV_ACCERR) sig = gw_SIGBUS;  // the Mac's name for it
  struct gw_sigaction a = actions[sig];
  if (a.gw_fn.h == (void *)SIG_IGN) return;
  if (a.gw_fn.h == (void *)SIG_DFL) {
    if (sig == gw_SIGCHLD || sig == gw_SIGURG || sig == gw_SIGWINCH || sig == gw_SIGINFO || sig == gw_SIGIO || sig == gw_SIGCONT) return;
    signal(linux_sig, SIG_DFL);
    if (fault) return;  // it will happen again
    sigdelset(&uc->uc_sigmask, linux_sig);
    syscall(SYS_tgkill, getpid(), gettid(), linux_sig);  // waits until this handler returns
    return;
  }
  if (a.sa_flags & gw_SA_RESETHAND) {
    actions[sig].gw_fn.h = (void *)SIG_DFL;
    actions[sig].sa_flags = 0;
    set_host(sig);
  }

  bool was_on = on_guest_stack(SP(uc));
  char *sp = a.sa_flags & gw_SA_ONSTACK && !was_on && !(guest_stack()->ss_flags & gw_SS_DISABLE)
                 ? (char *)guest_stack()->ss_sp + guest_stack()->ss_size
                 : (char *)SP(uc) - 128;
  uint32_t mask = mask_mac(&uc->uc_sigmask);
  uc = frame_copy(&sp, uc);
  struct frame *f = (void *)((uintptr_t)(sp - sizeof *f) & ~63ul);
  f->uc = uc;
  f->fn = (void (*)(void))a.gw_fn.h;
  f->sig = sig;
  f->flags = a.sa_flags;
  f->mask = mask | a.sa_mask | (a.sa_flags & gw_SA_NODEFER ? 0 : BIT(sig));
  info_mac(&f->info, info, sig);
  f->ucontext = (gw_ucontext_t){
      .uc_onstack = was_on,
      .uc_sigmask = mask,
      .uc_stack = *guest_stack(),
      .uc_mcsize = sizeof f->mcontext,
      .uc_mcontext = &f->mcontext,
  };
  regs(&f->mcontext, uc, false);
  switch_stack((char *)f, run_handler, f);
}

// ---- Keeping Linux's table in step with the program's ----

static bool watched(int sig) {
  for (int i = 0; i < 64; i++)
    if (watchers[i].sig == sig) return true;
  return false;
}
static void set_host(int sig) {
  struct gw_sigaction *a = &actions[sig];
  void *h = (void *)a->gw_fn.h;
  struct sigaction n = {.sa_sigaction = on_signal, .sa_flags = SA_SIGINFO | SA_ONSTACK};
  everything_blocked(&n.sa_mask);
  bool w = watched(sig) || sig == gw_SIGSEGV || sig == gw_SIGBUS;  // copy_user needs these
  if (!w && (h == SIG_IGN || (h == SIG_DFL && (sig == gw_SIGINFO || sig == gw_SIGIO)))) n.sa_handler = SIG_IGN;
  else if (!w && h == SIG_DFL) n.sa_handler = SIG_DFL;
  else if (a->sa_flags & gw_SA_RESTART || h == SIG_IGN || h == SIG_DFL) n.sa_flags |= SA_RESTART;
  if (n.sa_handler == SIG_IGN || n.sa_handler == SIG_DFL) n.sa_flags &= ~SA_SIGINFO;
  if (a->sa_flags & gw_SA_NOCLDSTOP) n.sa_flags |= SA_NOCLDSTOP;
  if (a->sa_flags & gw_SA_NOCLDWAIT) n.sa_flags |= SA_NOCLDWAIT;
  if (sig == gw_SIGSYS && raw_active) return;  // raw.c owns it and passes the program's own on
  sigaction(sig_linux(sig), &n, 0);
}
void signal_pass(int sig, siginfo_t *i, void *uc) { on_signal(sig, i, uc); }

void signal_watch(int sig, int fd, bool on) {
  if (!sig_linux(sig)) return;
  for (int i = 0; i < 64; i++) {
    if (watchers[i].sig != (on ? 0 : sig) || (!on && watchers[i].fd != fd)) continue;
    watchers[i].sig = 0;
    watchers[i].fd = fd;
    if (on) watchers[i].sig = sig;
    break;
  }
  set_host(sig);
}

void signals_thread(void) {
  // One block: the program's alternate stack as it described it, then the layer's own.
  size_t n = 65536;
  char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED) abort();
  self.altstack = m;
  *guest_stack() = (struct gw_sigaltstack){.ss_flags = gw_SS_DISABLE};
  stack_t s = {.ss_sp = m + 4096, .ss_size = n - 4096};
  sigaltstack(&s, 0);
}
void signals_thread_end(void) {
  stack_t s = {.ss_flags = SS_DISABLE};
  sigaltstack(&s, 0);
  munmap(self.altstack, 65536);
}
void signals_init(void) {
  signals_thread();
  for (int s = 1; s < 32; s++) {
    struct sigaction o;
    if (sigaction(sig_linux(s), 0, &o) == 0 && o.sa_handler == SIG_IGN) actions[s].gw_fn.h = (void *)SIG_IGN;
    else if (s == gw_SIGINFO || s == gw_SIGIO || s == gw_SIGSEGV || s == gw_SIGBUS) set_host(s);
  }
}

// ---- What programs call ----

EXPORT int gw_sigaction(int sig, const struct gw_sigaction *in, struct gw_sigaction *out) {
  if (sig < 1 || sig > 31 || (in && (sig == gw_SIGKILL || sig == gw_SIGSTOP))) FAIL(22);
  static pthread_mutex_t one = PTHREAD_MUTEX_INITIALIZER;
  struct gw_sigaction n;
  if (in) n = *in;
  enter();
  pthread_mutex_lock(&one);
  if (out) *out = actions[sig];
  if (in) {
    actions[sig] = n;
    set_host(sig);
  }
  pthread_mutex_unlock(&one);
  leave();
  return 0;
}
EXPORT void (*gw_signal(int sig, void (*h)(int)))(int) {
  struct gw_sigaction n = {.sa_flags = gw_SA_RESTART}, o;
  n.gw_fn.h = h;
  return gw_sigaction(sig, &n, &o) ? (void (*)(int)) - 1 : o.gw_fn.h;
}
EXPORT int gw_sigprocmask(int how, const uint32_t *in, uint32_t *out) {
  sigset_t s, o;
  uint32_t shadow = self.shadow;
  if (in) {
    if (how < gw_SIG_BLOCK || how > gw_SIG_SETMASK) FAIL(22);
    s = mask_linux(*in);
    uint32_t m = *in & SHADOW;
    self.shadow = how == gw_SIG_BLOCK ? shadow | m : how == gw_SIG_UNBLOCK ? shadow & ~m : m;
  }
  // Read first: a signal let in here may run a handler that changes `shadow`.
  sigprocmask(how == gw_SIG_BLOCK ? SIG_BLOCK : how == gw_SIG_UNBLOCK ? SIG_UNBLOCK : SIG_SETMASK, in ? &s : 0, &o);
  if (out) {
    uint32_t now = self.shadow;
    self.shadow = shadow;
    uint32_t old = mask_mac(&o);
    self.shadow = now;
    *out = old;
  }
  return 0;
}
EXPORT int gw_sigpending(uint32_t *out) {
  sigset_t s;
  sigpending(&s);
  *out = mask_mac(&s) & ~SHADOW;
  return 0;
}
EXPORT int gw_sigsuspend(const uint32_t *m) {
  sigset_t s = mask_linux(*m);
  return (int)ret(sigsuspend(&s));
}
EXPORT int gw_sigwait(const uint32_t *m, int *sig) {
  sigset_t s = mask_linux(*m);
  int l, r = sigwait(&s, &l);
  if (r) return err_mac(r);
  *sig = sig_mac(l);
  return 0;
}
EXPORT int gw_sigaltstack(const struct gw_sigaltstack *in, struct gw_sigaltstack *out) {
  struct gw_sigaltstack *s = guest_stack(), old = *s;
  bool on = on_guest_stack((uint64_t)__builtin_frame_address(0));
  if (in) {
    if (in->ss_size < gw_MINSIGSTKSZ) FAIL(12);
    if (in->ss_flags & ~gw_SS_DISABLE) FAIL(22);
    if (on) FAIL(1);
    *s = *in;
  }
  if (out) {
    *out = old;
    if (on) out->ss_flags = gw_SS_ONSTACK;
  }
  return 0;
}
EXPORT int gw_kill(int pid, int sig) {
  if (sig < 0 || sig > 31) FAIL(22);
  return (int)ret(kill(pid, sig_linux(sig)));
}
EXPORT int gw_raise(int sig) {
  if (sig < 0 || sig > 31) FAIL(22);
  return (int)ret(syscall(SYS_tgkill, getpid(), gettid(), sig_linux(sig)));
}
