// arm64 only. What a handler learns about the processor, and what it may change.
#include "t.h"

extern char bad_load[], good_end[], trap_here[], bad_word[], below[];
__asm__(".text\n.balign 4\n"
#if defined(__APPLE__)
#define L "_"
#else
#define L ""
#endif
        L "bad_load: ldr w0, [x0]\n ret\n"
        L "good_end: mov w0, #55\n ret\n"
        L "trap_here: brk #1\n mov w0, #66\n ret\n"
        L "bad_word: .long 0\n mov w0, #77\n ret\n"
        L "below: str x0, [sp, #-8]\n str x0, [sp, #-128]\n brk #1\n"
        "ldr x1, [sp, #-8]\n ldr x2, [sp, #-128]\n sub x1, x1, x0\n sub x2, x2, x0\n orr x0, x1, x2\n ret\n");

static uint64_t at, lr, x0, x7, v3, far_;
static siginfo_t info;
static void redirect(int s, siginfo_t *i, void *c) {
  ucontext_t *u = c;
  info = *i;
  at = u->uc_mcontext->__ss.__pc;
  x0 = u->uc_mcontext->__ss.__x[0];
  x7 = u->uc_mcontext->__ss.__x[7];
  lr = u->uc_mcontext->__ss.__lr;
  far_ = u->uc_mcontext->__es.__far;
  memcpy(&v3, &u->uc_mcontext->__ns.__v[3], 8);
  if (s == SIGSEGV) u->uc_mcontext->__ss.__pc = (uint64_t)(uintptr_t)good_end;
  else u->uc_mcontext->__ss.__pc += 4;
}
static long call(char *f, long a) {
  register long r0 __asm__("x0") = a, r7 __asm__("x7") = 777;
  __asm__ volatile("fmov d3, #3.0\n blr %2" : "+r"(r0), "+r"(r7) : "r"(f) : "x30", "d3", "cc", "memory");
  return r0;
}

int main(void) {
  struct sigaction a;
  memset(&a, 0, sizeof a);
  a.sa_sigaction = redirect;
  a.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &a, 0);
  sigaction(SIGTRAP, &a, 0);
  sigaction(SIGILL, &a, 0);

  SECTION("a bad load, carried on elsewhere");
  V(call(bad_load, 16));
  V(at == (uint64_t)(uintptr_t)bad_load);
  V(x0);
  V(x7);
  V(far_);
  X(v3);
  V(lr != 0);

  SECTION("a breakpoint, stepped over");
  V(call(trap_here, 1));
  V(info.si_signo);
  V(info.si_code);
  V(at == (uint64_t)(uintptr_t)trap_here);
  V((uint64_t)(uintptr_t)info.si_addr == at);

  SECTION("an undefined instruction, stepped over");
  V(call(bad_word, 1));
  V(info.si_signo);
  V(info.si_code);
  V(at == (uint64_t)(uintptr_t)bad_word);
  V((uint64_t)(uintptr_t)info.si_addr == at);

  SECTION("the 128 bytes below the stack pointer");
  V(call(below, 1234567));
  return 0;
}
