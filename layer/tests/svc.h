// arm64 only: Darwin system calls made with the instruction itself.
#pragma once
#include <mach/mach.h>
#include <stdint.h>

typedef struct { long r; int err; } res_t;

#define SVC(name)                                                                                          \
  __attribute__((noinline, unused)) static res_t name(long n, long a, long b, long c, long d, long e, long f, long g, long h) { \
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
static inline res_t msg2(void *data, uint64_t opt, uint32_t bits, uint32_t size, mach_port_t to, int id, mach_port_t from,
                  uint32_t room, uint64_t ms) {
  return svc(-47, (long)data, (long)opt, (long)PAIR(bits, size), (long)PAIR(to, 0), (long)PAIR(0, id), (long)PAIR(0, from),
             (long)PAIR(room, 0), (long)ms);
}
