// System calls and Mach traps that a program makes itself, with `svc #0x80`, on arm64.
//
// Two ways lead here, and a program can be served by both at once:
// - its code is searched for that instruction as it is loaded, and each one is replaced by a
//   jump to a few instructions nearby that call us. This costs next to nothing.
// - a seccomp filter makes Linux hand us, as a signal, every system call from the addresses
//   where Mac programs live. This catches what the search missed, for a microsecond or so.
// Linux's own code lives elsewhere, so its calls, ours included, are not affected.
// GW_RAW=rewrite or GW_RAW=trap chooses one of them, to compare.
#include "layer.h"
bool raw_active;

#if !defined(__aarch64__)
void raw_init(void) {}
#else
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ucontext.h>

#define SVC 0xD4001001u         // svc #0x80
#define LOW 0x100000000ul       // Mac programs start here, and end where the arena starts
#define REACH (120ul << 20)     // of a jump, with some room
#define FRAME 160               // 128 bytes that belong to the interrupted function, and 32 of ours

struct regs {
  uint64_t x[19], nzcv, x29, x30;
  __uint128_t q[32];
};
void raw_entry(void);
void raw_tail(void);

// Reached with sp lowered by FRAME, x17 and x30 stored there and x30 pointing to whatever
// restores them. Everything but x0, x1 and the carry flag comes back unchanged.
__asm__(
    ".text\n.balign 16\n.globl raw_entry\n.hidden raw_entry\n.type raw_entry, %function\nraw_entry:\n"
    "sub sp, sp, #688\n"
    "stp x0, x1, [sp]\n stp x2, x3, [sp, #16]\n stp x4, x5, [sp, #32]\n stp x6, x7, [sp, #48]\n"
    "stp x8, x9, [sp, #64]\n stp x10, x11, [sp, #80]\n stp x12, x13, [sp, #96]\n stp x14, x15, [sp, #112]\n"
    "stp x16, x17, [sp, #128]\n mrs x9, nzcv\n stp x18, x9, [sp, #144]\n stp x29, x30, [sp, #160]\n"
    "stp q0, q1, [sp, #176]\n stp q2, q3, [sp, #208]\n stp q4, q5, [sp, #240]\n stp q6, q7, [sp, #272]\n"
    "stp q8, q9, [sp, #304]\n stp q10, q11, [sp, #336]\n stp q12, q13, [sp, #368]\n stp q14, q15, [sp, #400]\n"
    "stp q16, q17, [sp, #432]\n stp q18, q19, [sp, #464]\n stp q20, q21, [sp, #496]\n stp q22, q23, [sp, #528]\n"
    "stp q24, q25, [sp, #560]\n stp q26, q27, [sp, #592]\n stp q28, q29, [sp, #624]\n stp q30, q31, [sp, #656]\n"
    "add x29, sp, #160\n mov x0, sp\n bl raw_call\n"
    "ldp q0, q1, [sp, #176]\n ldp q2, q3, [sp, #208]\n ldp q4, q5, [sp, #240]\n ldp q6, q7, [sp, #272]\n"
    "ldp q8, q9, [sp, #304]\n ldp q10, q11, [sp, #336]\n ldp q12, q13, [sp, #368]\n ldp q14, q15, [sp, #400]\n"
    "ldp q16, q17, [sp, #432]\n ldp q18, q19, [sp, #464]\n ldp q20, q21, [sp, #496]\n ldp q22, q23, [sp, #528]\n"
    "ldp q24, q25, [sp, #560]\n ldp q26, q27, [sp, #592]\n ldp q28, q29, [sp, #624]\n ldp q30, q31, [sp, #656]\n"
    "ldp x18, x9, [sp, #144]\n msr nzcv, x9\n ldp x29, x30, [sp, #160]\n"
    "ldp x0, x1, [sp]\n ldp x2, x3, [sp, #16]\n ldp x4, x5, [sp, #32]\n ldp x6, x7, [sp, #48]\n"
    "ldp x8, x9, [sp, #64]\n ldp x10, x11, [sp, #80]\n ldp x12, x13, [sp, #96]\n ldp x14, x15, [sp, #112]\n"
    "ldp x16, x17, [sp, #128]\n add sp, sp, #688\n ret\n"
    // After a signal: like the end of a stub, but where to go on is a value, so x17 is lost.
    ".globl raw_tail\n.hidden raw_tail\n.type raw_tail, %function\nraw_tail:\n"
    "ldr x30, [sp, #8]\n ldr x17, [sp, #16]\n add sp, sp, #160\n br x17\n");
_Static_assert(sizeof(struct regs) == 688 && offsetof(struct regs, q) == 176, "raw_entry knows this layout");

// ---- What the calls do. Only those the tests make; the rest is work for gate 1. ----

static mach_msg_return_t msg2(const uint64_t *x) {  // the header's fields come in registers, two in each
  void *data = (void *)x[0];
  uint64_t deadline = (uint32_t)x[7] ? now_ns() + (uint32_t)x[7] * 1000000ull : 0;
  int option = (int)x[1] | MACH_SEND_INTERRUPT | MACH_RCV_INTERRUPT;  // trying again is the library's business
  if (option & MACH_SEND_MSG) {
    if (x[2] >> 32 < sizeof(mach_msg_header_t)) return MACH_SEND_MSG_TOO_SMALL;
    mach_msg_return_t r = msg_send((uint32_t)x[2], (uint32_t)(x[2] >> 32), (mach_port_t)x[3], (mach_port_t)(x[3] >> 32),
                                   (int)(x[4] >> 32), (mach_msg_header_t *)data + 1, option,
                                   option & MACH_SEND_TIMEOUT ? deadline : NEVER);
    if (r) return r;
  }
  if (option & MACH_RCV_MSG)
    return msg_receive(data, option, (uint32_t)x[6], (mach_port_t)(x[5] >> 32), option & MACH_RCV_TIMEOUT ? deadline : NEVER);
  return 0;
}

__attribute__((used, visibility("hidden"))) void raw_call(struct regs *r) {
  uint64_t *x = r->x;
  int nr = (int)x[16], keep = self.err;
  task_t task = (task_t)x[0];
  kern_return_t k;
  long v;
  switch (nr) {
    case -10: {
      vm_address_t at = 0;
      if (!copy_user(&at, (void *)x[1], sizeof at)) k = KERN_INVALID_ARGUMENT;
      else if (!(k = gw_vm_allocate(task, &at, x[2], (int)x[3])) && !copy_user((void *)x[1], &at, sizeof at)) k = KERN_INVALID_ARGUMENT;
      break;
    }
    case -12: k = gw_vm_deallocate(task, x[1], x[2]); break;
    case -16: {
      mach_port_t n = 0;
      k = gw_port_allocate(task, (mach_port_right_t)x[1], &n);
      if (!k && !copy_user((void *)x[2], &n, sizeof n)) k = KERN_INVALID_ADDRESS;
      break;
    }
    case -18: k = gw_port_deallocate(task, (mach_port_t)x[1]); break;
    case -19: k = gw_port_mod_refs(task, (mach_port_t)x[1], (mach_port_right_t)x[2], (int)x[3]); break;
    case -21: k = gw_port_insert_right(task, (mach_port_t)x[1], (mach_port_t)x[2], (mach_msg_type_name_t)x[3]); break;
    case -26: {
      mach_port_t n = 0;
      gw_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &n);
      k = (kern_return_t)n;
      break;
    }
    case -28: k = (kern_return_t)task_self_name(); break;
    case -47: k = msg2(x); break;
    case 3: v = gw_read((int)x[0], (void *)x[1], x[2]); goto bsd;
    case 4: v = gw_write((int)x[0], (void *)x[1], x[2]); goto bsd;
    case 6: v = gw_close((int)x[0]); goto bsd;
    case 20: v = getpid(); goto bsd;
    case 39: v = getppid(); goto bsd;
    case 73: v = gw_munmap((void *)x[0], x[1]); goto bsd;
    case 74: v = gw_mprotect((void *)x[0], x[1], (int)x[2]); goto bsd;
    case 197: v = (long)gw_mmap((void *)x[0], x[1], (int)x[2], (int)x[3], (int)x[4], (long long)x[5]); goto bsd;
    default:
      gw_raise(gw_SIGSYS);  // as a Mac does; usually the end
      self.err = 78;
      v = -1;
      goto bsd;
  }
  x[0] = (uint32_t)k;  // a trap has no errors but its result, and leaves the flags alone
  self.err = keep;
  return;
bsd:
  x[0] = (uint64_t)(v == -1 ? self.err : v);
  x[1] = 0;
  r->nzcv = v == -1 ? r->nzcv | 1u << 29 : r->nzcv & ~(1u << 29);
  self.err = keep;
}

// ---- The filter ----

static void on_sigsys(int sig, siginfo_t *info, void *context) {
  ucontext_t *uc = context;
  mcontext_t *m = &uc->uc_mcontext;
  if (info->si_code != 1 /* SYS_SECCOMP */) return signal_pass(sig, info, uc);
  // Not served in here: a call may wait for long, and signals must reach the program then.
  uint64_t *sp = (uint64_t *)(m->sp -= FRAME);
  sp[0] = m->regs[17];
  sp[1] = m->regs[30];
  sp[2] = m->pc;  // after the instruction
  m->regs[30] = (uint64_t)raw_tail;
  m->pc = (uint64_t)raw_entry;
}
static void filter(void) {
  struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4),
      BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, LOW >> 32, 0, 2),
      BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint64_t)ARENA >> 32, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog p = {sizeof f / sizeof *f, f};
  struct sigaction a = {.sa_sigaction = on_sigsys, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART};
  sigfillset(&a.sa_mask);
  sigaction(SIGSYS, &a, 0);
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p)) {
    perror("layer: no filter for system calls");
    _exit(127);
  }
}

// ---- The search ----

static const uint32_t stub[7] = {
    0xD10283FF,  // sub sp, sp, #160
    0xA9007BF1,  // stp x17, x30, [sp]
    0x58000011,  // ldr x17, <the address at the end of the stubs>
    0xD63F0220,  // blr x17
    0xA9407BF1,  // ldp x17, x30, [sp]
    0x910283FF,  // add sp, sp, #160
    0x14000000,  // b <after the call>
};
static uint32_t jump(const uint32_t *from, const uint32_t *to) { return 0x14000000 | ((uint32_t)(to - from) & 0x3FFFFFF); }

int raw_rewrite(void *code, size_t size, int prot) {
  uint32_t *w = code, *end = w + size / 4, *near = MAP_FAILED;
  size_t n = 0, k = 0;
  for (uint32_t *p = w; p < end; p++) n += *p == SVC;
  if (!n) return 0;
  size_t room = ROUND(n * sizeof stub + 16);
  uint32_t *literal;
  for (uintptr_t at = ROUND(end); near == MAP_FAILED && at + room < (uintptr_t)w + REACH; at += PAGE)
    near = mmap((void *)at, room, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  for (uintptr_t at = (uintptr_t)w & ~(PAGE - 1); near == MAP_FAILED && at > LOW + room && at + REACH > (uintptr_t)end;) {
    at -= PAGE;
    near = mmap((void *)(at - room), room, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  }
  if (near == MAP_FAILED || mprotect(w, size, PROT_READ | PROT_WRITE)) return -1;
  literal = near + (n * 7 + 1) / 2 * 2;
  *(uint64_t *)literal = (uint64_t)raw_entry;
  for (uint32_t *p = w; p < end; p++) {
    if (*p != SVC) continue;
    uint32_t *s = near + 7 * k++;
    memcpy(s, stub, sizeof stub);
    s[2] |= ((uint32_t)(literal - (s + 2)) & 0x7FFFF) << 5;
    s[6] = jump(s + 6, p + 1);
    *p = jump(p, s);
  }
  mprotect(near, room, PROT_READ | PROT_EXEC);
  mprotect(w, size, prot);
  __builtin___clear_cache((char *)near, (char *)(near + room / 4));
  __builtin___clear_cache((char *)w, (char *)end);
  return (int)n;
}

void raw_init(void) {
  // What is loaded already. A loader for Mac programs will call raw_rewrite for each of them.
  const char *mode = getenv("GW_RAW");
  struct { uintptr_t at, end; int prot; } found[64];
  int n = 0, calls = 0;
  FILE *f = fopen("/proc/self/maps", "re");
  char line[512], p[5];
  uintptr_t a, b;
  while (f && n < 64 && fgets(line, sizeof line, f))
    if (sscanf(line, "%lx-%lx %4s", &a, &b, p) == 3 && a >= LOW && a < (uintptr_t)ARENA && p[2] == 'x' && p[0] == 'r') {
      found[n].at = a;
      found[n].end = b;
      found[n++].prot = PROT_READ | PROT_EXEC | (p[1] == 'w' ? PROT_WRITE : 0);
    }
  if (f) fclose(f);
  for (int i = 0; i < n; i++)
    for (uint32_t *w = (void *)found[i].at; w < (uint32_t *)found[i].end; w++) calls += *w == SVC;
  if (!calls) return;  // programs that call our functions need none of this, and pay nothing
  if (!mode || strcmp(mode, "rewrite")) {
    raw_active = true;
    filter();
  }
  if (!mode || strcmp(mode, "trap"))
    for (int i = 0; i < n; i++) raw_rewrite((void *)found[i].at, found[i].end - found[i].at, found[i].prot);
}
#endif
