// Shared by the layer's own files. The layer is built against the Linux C library; the
// Mac's values and structures come from ../include, renamed where Linux uses the same word.
#pragma once
#define _GNU_SOURCE
#define GW_TIMESPEC
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <mach/mach.h>
#include <mach/notify.h>
#define GW(n) gw_##n
#include <gw/signal_abi.h>
#undef GW

#define EXPORT __attribute__((visibility("default")))
#define NEVER UINT64_MAX
#define PAGE 16384ul  // what programs built for arm64 Macs expect, whatever Linux uses
#define ROUND(n) (((uint64_t)(n) + PAGE - 1) & ~(PAGE - 1))

// ---- The arena: one memory mapping shared by every process of the layer, at the same
// address in each, so that it can hold plain pointers. ----

enum { TASKS = 256, NAMES = 65536, HASH = 4096 };
enum kind { K_PORT = 1, K_SET, K_SEMAPHORE, K_TASK, K_THREAD, K_HOST };

struct msg;
struct port;

// A thread as other processes see it: what it waits for and the word that wakes it.
struct thr {
  int task;
  _Atomic uint32_t word;
  int result;
  bool spinning;
  struct port *on;            // in a queue of this port
  struct queue *queue;
  struct thr *next, *prev;
  struct port *port;          // what mach_thread_self names
  struct thr *task_next;
};
struct queue { struct thr *head, *tail; };

struct link {  // a port in a set
  struct port *port, *set;
  struct link *port_next, *set_next;
};
struct watch {  // a kernel event queue interested in a port or set
  struct watch *next;
  struct port *port;
  int task;
  char address[8];  // of the queue's socket
  bool poked;
};
struct request {  // for a dead-name notice
  struct request *next;
  struct port *notify;
  int task;
  mach_port_t name;
};

struct port {
  uint32_t refs;  // names, messages and requests that point here
  uint8_t kind;
  bool dead, strict, guarded;
  int task;  // whoever may receive, or -1
  mach_port_t name;
  struct port *transit;  // the port on whose queue the receive right waits
  uint32_t srights, sorights, mscount, seqno, qlimit, count;
  struct msg *head, *tail;
  struct queue waiters, senders;
  struct link *links;
  struct watch *watches;
  struct request *requests;
  struct port *no_senders, *destroyed;
  uint64_t context;
  int value;  // a semaphore's count, a task's process id
};
#define DEAD ((struct port *)-1)
#define REAL(p) ((p) != 0 && (p) != DEAD)

struct msg {
  struct msg *next;
  struct port *dest, *reply;
  uint8_t dest_type, reply_type;
  bool complex;
  int id;
  uint32_t size;  // header included
  uint32_t uid, gid, pid;
  _Alignas(8) uint8_t body[];
};

enum { SEND = 1, RECEIVE = 2, ONCE = 4, SET = 8, DEADNAME = 16 };  // 1 << MACH_PORT_RIGHT_*
struct entry {  // one name of one task
  struct port *port;
  struct request *request;
  uint32_t urefs, next;  // next free, or next in the hash chain
  uint8_t rights, gen;
};
struct task {
  int pid;
  _Atomic uint32_t alive;
  uint32_t used, free;
  struct port *self, *bootstrap;
  struct thr *threads;
  uint32_t hash[HASH];
};
struct arena {
  pthread_mutex_t lock;
  struct port *host;
  struct msg *reap;
  void *blocks[40];
  uint64_t brk;
  bool has_keeper;
  char keeper[5];  // the name of its socket
  _Atomic int spinners;
  int cpus;
  struct task tasks[TASKS];
  struct entry names[TASKS][NAMES];
};
#define ARENA ((struct arena *)0x4000000000)
#define ARENA_SIZE (4ul << 30)

void *block_alloc(size_t n);  // with the lock held; zeroed; NULL when the arena is full
void block_free(void *p);

// ---- This thread ----

struct gw_pthread;
struct self {
  struct thr *thr;
  struct gw_pthread *pthread;
  int inside;         // depth inside the layer: signals wait until it is 0
  int nwake, npoke;
  _Atomic uint32_t *wake[16];
  struct watch poke[8];
  volatile bool deferred;
  siginfo_t signal;
  sigset_t mask;
  jmp_buf *volatile fault;  // where a bad address given by the program ends up
  uint32_t shadow;          // signals that count as blocked but are not, see signal.c
  int spin_skip, spin_fails;
  char *altstack;
  int err;
};
extern __thread struct self self __attribute__((tls_model("initial-exec")));
extern int this_task;
extern uint32_t my_uid, my_gid;

void enter(void);
void leave(void);
void lock(void);
void unlock(void);
uint64_t now_ns(void);
void thread_attach(void);  // gives the calling thread its struct thr
void thread_detach(void);

// Copies between the program's memory and ours; false when the address was bad.
bool copy_user(void *to, const void *from, size_t n);

// ---- Waiting ----

enum { W_SPIN = 0, W_WOKEN = 1, W_ASLEEP = 2, W_SIGNAL = 3 };
void wait_prepare(struct queue *q, struct port *p);                // lock held
uint32_t wait_word(uint64_t deadline, bool spin);                  // lock not held; 0 when time is up
void wait_finish(void);                                            // lock held
bool wake_one(struct queue *q, int result);                        // lock held
void wake_all(struct queue *q, int result);
static inline long futex(void *a, int op, uint32_t v, const struct timespec *ts) {
  return syscall(SYS_futex, a, op, v, ts, 0, 0);
}

// ---- Ports (lock held) ----

struct entry *name_find(int task, mach_port_t name);
struct port *port_new(enum kind kind);
void port_unref(struct port *p);
kern_return_t right_in(int task, mach_port_t name, int disposition, struct port **p);
mach_port_t right_out(int task, struct port *p, int type);
void right_drop(struct port *p, int type);
struct msg *port_peek(struct port *p, struct port **from);
void task_release(int task);
void names_forget(int task);
mach_port_t task_self_name(void);
void watch_remove(struct watch **at);
void watches_poke(void);  // tells the queues in self.poke; lock may be held
void unlink_thr(struct thr *t);
int task_new(int pid, struct port *bootstrap);
int port_send_kind(int disposition);

mach_msg_return_t msg_send(uint32_t bits, uint32_t size, mach_port_t remote, mach_port_t local, int id, const void *body,
                           int option, uint64_t deadline);
mach_msg_return_t msg_receive(void *to, int option, uint32_t room, mach_port_t from, uint64_t deadline);
void msg_destroy(struct msg *m);

// ---- Everything else ----

int status_mac(int s);
int err_mac(int linux_errno);
long ret(long r);  // -1 from Linux: sets the program's errno
#define FAIL(e) return (self.err = (e), -1)
int sig_mac(int linux_sig);
int sig_linux(int mac_sig);
void signals_init(void);
void signals_thread(void);
void signals_thread_end(void);
void signal_pass(int linux_sig, siginfo_t *info, void *ucontext);
void signal_watch(int mac_sig, int eventfd, bool on);
extern _Atomic uint32_t signal_count[33];
void events_forked(void);
void events_closing(int fd);
void raw_init(void);
extern bool raw_active;
void threads_init(void);
void threads_forked(void);

EXPORT kern_return_t gw_vm_allocate(task_t, vm_address_t *, vm_size_t, int);
EXPORT kern_return_t gw_vm_deallocate(task_t, vm_address_t, vm_size_t);
EXPORT mach_port_t gw_thread_self(void);
EXPORT kern_return_t gw_port_allocate(task_t, mach_port_right_t, mach_port_t *);
EXPORT kern_return_t gw_port_deallocate(task_t, mach_port_t);
EXPORT kern_return_t gw_port_mod_refs(task_t, mach_port_t, mach_port_right_t, int);
EXPORT kern_return_t gw_port_insert_right(task_t, mach_port_t, mach_port_t, mach_msg_type_name_t);
EXPORT ssize_t gw_read(int, void *, size_t);
EXPORT ssize_t gw_write(int, const void *, size_t);
EXPORT int gw_close(int);
EXPORT void *gw_mmap(void *, size_t, int, int, int, long long);
EXPORT int gw_munmap(void *, size_t);
EXPORT int gw_mprotect(void *, size_t, int);
EXPORT int gw_raise(int);
