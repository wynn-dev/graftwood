// arm64 only. Makes Darwin system calls and Mach traps itself with `svc #0x80`, the way
// Apple's loader does, and calls no library for them. Unchanged on a Mac.
#include "t.h"
#include <sys/mman.h>
#include <sys/syscall.h>

typedef struct { long r; int err; } res_t;

#define SVC(name)                                                                                          \
  __attribute__((noinline)) static res_t name(long n, long a, long b, long c, long d, long e, long f, long g, long h) { \
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d,   \
                  x4 __asm__("x4") = e, x5 __asm__("x5") = f, x6 __asm__("x6") = g, x7 __asm__("x7") = h,  \
                  x16 __asm__("x16") = n;                                                                  \
    int cs;                                                                                                \
    __asm__ volatile("svc #0x80\n cset %w[cs], cs"                                                         \
                     : "+r"(x0), "+r"(x1), [cs] "=r"(cs)                                                   \
                     : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6), "r"(x7), "r"(x16)                      \
                     : "cc", "memory", "x17");                                                             \
    return (res_t){x0, cs};                                                                                \
  }
SVC(svc)

#define SYS(n, ...) sys_(n, ##__VA_ARGS__, 0, 0, 0, 0, 0, 0, 0, 0)
#define sys_(n, a, b, c, d, e, f, g, h, ...) svc(n, (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f), (long)(g), (long)(h))

// The trap behind mach_msg since macOS 13: the header's fields travel in registers.
#define SEND_TO_QUEUE 0x400000000ul
#define PAIR(lo, hi) ((uint64_t)(uint32_t)(lo) | (uint64_t)(uint32_t)(hi) << 32)
static res_t msg2(void *data, uint64_t opt, uint32_t bits, uint32_t size, mach_port_t to, int id, mach_port_t from,
                  uint32_t room, uint64_t ms) {
  return svc(-47, (long)data, (long)opt, (long)PAIR(bits, size), (long)PAIR(to, 0), (long)PAIR(0, id), (long)PAIR(0, from),
             (long)PAIR(room, 0), (long)ms);
}

// Values in registers a system call must not touch.
static int registers_survive(void) {
  uint64_t bad;
  __asm__ volatile(
      "mov x19, #19\n mov x20, #20\n mov x28, #28\n mov x9, #9\n mov x15, #15\n fmov d8, #8.0\n fmov d31, #31.0\n"
      "str x19, [sp, #-16]\n"  // below the stack pointer: ours for 128 bytes
      "mov x16, #20\n svc #0x80\n"
      "ldr x10, [sp, #-16]\n sub x10, x10, #19\n"
      "sub x19, x19, #19\n sub x20, x20, #20\n sub x28, x28, #28\n sub x9, x9, #9\n sub x15, x15, #15\n"
      "orr x19, x19, x20\n orr x19, x19, x28\n orr x19, x19, x9\n orr x19, x19, x15\n orr x19, x19, x10\n"
      "fmov d0, #8.0\n fcmp d0, d8\n cset x20, ne\n orr x19, x19, x20\n"
      "fmov d0, #31.0\n fcmp d0, d31\n cset x20, ne\n orr %0, x19, x20\n"
      : "=r"(bad)
      :
      : "x0", "x1", "x9", "x10", "x15", "x16", "x17", "x19", "x20", "x28", "d0", "d8", "d31", "cc", "memory");
  return bad == 0;
}

int main(void) {
  res_t r;
  setvbuf(stdout, 0, _IONBF, 0);
#define R(e) (r = (e), printf("%s -> %ld carry %d\n", #e, r.r, r.err))

  SECTION("BSD calls");
  r = SYS(SYS_getpid);
  V(r.r == getpid() && !r.err);
  R(SYS(SYS_write, 1, "written raw\n", 12));
  R(SYS(SYS_write, 99, "x", 1));
  R(SYS(SYS_read, 99, 0, 0));
  R(SYS(SYS_close, 99));
  r = SYS(SYS_mmap, 0, 16384, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  V(!r.err && r.r % 16384 == 0);
  *(int *)r.r = 5;
  V(*(int *)r.r);
  R(SYS(SYS_munmap, r.r, 16384));
  R(SYS(SYS_mprotect, 0x123, 16384, PROT_READ));
  V(registers_survive());

  SECTION("Mach traps");
  mach_port_t self = (mach_port_t)SYS(-28).r;
  V(self == mach_task_self());
  mach_port_t reply = (mach_port_t)SYS(-26).r;
  show("mach_reply_port", reply);
  // Traps leave the carry flag alone, so only the result counts.
#define TRAP(e) printf("%s -> 0x%lx\n", #e, (e).r)
  mach_port_t p = 0;
  TRAP(SYS(-16, self, MACH_PORT_RIGHT_RECEIVE, &p));
  show("allocated", p);
  TRAP(SYS(-21, self, p, p, MACH_MSG_TYPE_MAKE_SEND));
  small_rcv_t m;
  memset(&m, 0, sizeof m);
  TRAP(msg2(&m, MACH_SEND_MSG | SEND_TO_QUEUE, MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof(small_t), p, 5, 0, 0, 0));
  memset(&m, 0, sizeof m);
  TRAP(msg2(&m, MACH_RCV_MSG, 0, 0, 0, 0, p, sizeof m, 0));
  V(m.h.msgh_id);
  V(m.h.msgh_size);
  TRAP(msg2(&m, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, 0, 0, 0, p, sizeof m, 0));
  TRAP(msg2(&m, MACH_SEND_MSG | SEND_TO_QUEUE, MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof(small_t), 0x4242403, 5, 0, 0, 0));
  TRAP(msg2((void *)16, MACH_SEND_MSG | SEND_TO_QUEUE, MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof(small_t), p, 5, 0, 0, 0));
  TRAP(SYS(-19, self, p, MACH_PORT_RIGHT_RECEIVE, -1));
  show("p", p);
  TRAP(SYS(-18, self, p));
  TRAP(SYS(-18, self, 0x4242403));
  uint64_t addr = 0;
  TRAP(SYS(-10, self, &addr, 32768, VM_FLAGS_ANYWHERE));
  V(addr && addr % 16384 == 0);
  TRAP(SYS(-12, self, addr, 32768));

  SECTION("a call nobody knows");
  signal(SIGSYS, SIG_IGN);
  R(SYS(9999));
  return 0;
}
