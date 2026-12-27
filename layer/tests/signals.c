// Signals: numbers, masks, stacks, restarts, faults.
#include "t.h"
#include <setjmp.h>
#include <sys/mman.h>
#include <sys/time.h>

#define me mach_task_self()

static volatile sig_atomic_t hits, last, order[8], n_order;
static siginfo_t info;
static void hit(int s) { hits++; last = s; if (n_order < 8) order[n_order++] = s; }
static void hit_info(int s, siginfo_t *i, void *c) { (void)c; hits++; last = s; info = *i; }

static int install(int sig, void (*f)(int), int flags, sigset_t mask) {
  struct sigaction a;
  memset(&a, 0, sizeof a);
  a.sa_handler = f;
  a.sa_flags = flags;
  a.sa_mask = mask;
  return sigaction(sig, &a, 0);
}
static int install_info(int sig, void (*f)(int, siginfo_t *, void *), int flags) {
  struct sigaction a;
  memset(&a, 0, sizeof a);
  a.sa_sigaction = f;
  a.sa_flags = flags | SA_SIGINFO;
  return sigaction(sig, &a, 0);
}

static int nest_seen, nest_mask;
static void nest(int s) {
  int before = hits++;
  if (before) return;
  raise(SIGUSR2);  // blocked by sa_mask: waits
  raise(s);        // blocked because its handler runs
  nest_seen = hits - before - 1;
  sigset_t now;
  sigprocmask(SIG_BLOCK, 0, &now);
  nest_mask = (sigismember(&now, s) != 0) + 2 * (sigismember(&now, SIGUSR2) != 0) + 4 * (sigismember(&now, SIGHUP) != 0);
}

static char *alt;
static int on_alt, alt_flags;
static void where(int s) {
  char here;
  stack_t st;
  (void)s;
  sigaltstack(0, &st);
  alt_flags = st.ss_flags;
  on_alt = &here > alt && &here < alt + SIGSTKSZ;
}

static sigjmp_buf jb;
static siginfo_t fault_info;
static void fault(int s, siginfo_t *i, void *c) { (void)c; fault_info = *i; siglongjmp(jb, s); }
#define FAULT(what, stmt)                                                                                  \
  do {                                                                                                     \
    int s_ = sigsetjmp(jb, 1);                                                                             \
    if (!s_) { stmt; printf("%s: no fault\n", what); }                                                     \
    else printf("%s: signal %d code %d address %s\n", what, s_, fault_info.si_code,                        \
                fault_info.si_addr == (void *)want ? "right" : "other");                                   \
  } while (0)

static void *poke_main(void *a) { usleep(40000); pthread_kill(*(pthread_t *)a, SIGUSR1); usleep(40000); return 0; }
static void *poke_then_write(void *a) { usleep(40000); pthread_kill(((pthread_t *)a)[0], SIGUSR1); usleep(40000); write((int)(intptr_t)((void **)a)[1], "z", 1); return 0; }
static void *waits(void *a) { int s = 0; int e = sigwait(a, &s); return (void *)(intptr_t)(e ? -e : s); }

static void die(const char *what, int sig, int flags) {
  fflush(stdout);
  pid_t pid = fork();
  if (!pid) {
    if (flags) install(sig, SIG_IGN, 0, 0);
    raise(sig);
    _exit(9);
  }
  int st;
  waitpid(pid, &st, 0);
  printf("%s: exited %d code %d signal %d\n", what, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : 0,
         WIFSIGNALED(st) ? WTERMSIG(st) : 0);
}

int main(void) {
  sigset_t s, old, none;
  struct sigaction o;
  pthread_t t, self = pthread_self();
  sigemptyset(&none);

  SECTION("install and raise");
  RC(install(SIGUSR1, hit, 0, none));
  RC(raise(SIGUSR1));
  V(hits);
  V(last);
  RC(kill(getpid(), SIGUSR1));
  V(hits);
  RC(sigaction(SIGUSR1, 0, &o));
  V(o.sa_handler == hit);
  X(o.sa_flags);
  X(o.sa_mask);
  RC(install(SIGUSR1, hit, SA_RESETHAND, none));
  raise(SIGUSR1);
  sigaction(SIGUSR1, 0, &o);
  V(o.sa_handler == SIG_DFL);
  X(o.sa_flags);
  V(signal(SIGUSR1, hit) == SIG_DFL);
  V(signal(SIGUSR1, hit) == hit);
  sigaction(SIGUSR1, 0, &o);
  X(o.sa_flags);
  for (int i = 1; i < 32; i++)
    if (i != SIGKILL && i != SIGSTOP) {
      install(i, hit, 0, none);
      last = 0;
      raise(i);
      if (last != i) printf("signal %d arrived as %d\n", i, (int)last);
      signal(i, SIG_DFL);
    }

  SECTION("must fail");
  RC(install(SIGKILL, hit, 0, none));
  RC(install(SIGSTOP, SIG_IGN, 0, none));
  RC(install(0, hit, 0, none));
  RC(install(32, hit, 0, none));
  RC(kill(getpid(), 99));
  RC(kill(999999, 0));
  RC(kill(getpid(), 0));
  RC(sigprocmask(77, &none, 0));
  RC(raise(99));
  V((long)signal(99, hit));

  SECTION("masks");
  install(SIGUSR1, hit, 0, none);
  install(SIGUSR2, hit, 0, none);
  hits = 0;
  sigemptyset(&s);
  sigaddset(&s, SIGUSR1);
  sigaddset(&s, SIGUSR2);
  X(s);
  RC(sigprocmask(SIG_BLOCK, &s, &old));
  X(old);
  raise(SIGUSR1);
  raise(SIGUSR1);
  kill(getpid(), SIGUSR2);
  V(hits);
  RC(sigpending(&old));
  X(old);
  n_order = 0;
  RC(sigprocmask(SIG_UNBLOCK, &s, 0));
  V(hits);
  printf("order %d %d\n", (int)order[0], (int)order[1]);
  sigfillset(&s);
  RC(sigprocmask(SIG_SETMASK, &s, 0));
  RC(sigprocmask(SIG_SETMASK, &none, &old));
  X(old);
  sigaddset(&none, SIGUSR2);
  install(SIGUSR1, nest, 0, none);
  sigemptyset(&none);
  hits = 0;
  raise(SIGUSR1);
  V(nest_seen);
  V(nest_mask);
  V(hits);
  install(SIGUSR1, hit, 0, none);
  sigemptyset(&s);
  sigaddset(&s, SIGUSR1);
  sigprocmask(SIG_BLOCK, &s, 0);
  hits = 0;
  raise(SIGUSR1);
  RC(sigsuspend(&none));
  V(hits);
  sigprocmask(SIG_BLOCK, 0, &old);
  X(old);
  pthread_create(&t, 0, waits, &s);
  usleep(20000);
  kill(getpid(), SIGUSR1);
  void *r;
  pthread_join(t, &r);
  V((long)r);
  V(hits);
  sigprocmask(SIG_UNBLOCK, &s, 0);

  SECTION("what the handler is told");
  install_info(SIGUSR1, hit_info, 0);
  kill(getpid(), SIGUSR1);
  V(info.si_signo);
  V(info.si_code);
  V(info.si_pid == getpid());
  V(info.si_uid == getuid());
  install_info(SIGCHLD, hit_info, 0);
  fflush(stdout);
  pid_t pid = fork();
  if (!pid) _exit(5);
  while (last != SIGCHLD) usleep(1000);
  V(info.si_code);
  V(info.si_status);
  V(info.si_pid == pid);
  waitpid(pid, 0, 0);
  signal(SIGCHLD, SIG_DFL);

  SECTION("alternate stack");
  alt = malloc(SIGSTKSZ);
  stack_t st = {.ss_sp = alt, .ss_size = SIGSTKSZ, .ss_flags = 0}, was;
  RC(sigaltstack(&st, 0));
  RC(sigaltstack(0, &was));
  V(was.ss_sp == alt && was.ss_size == SIGSTKSZ);
  V(was.ss_flags);
  install(SIGUSR1, where, SA_ONSTACK, none);
  raise(SIGUSR1);
  V(on_alt);
  V(alt_flags);
  install(SIGUSR1, where, 0, none);
  raise(SIGUSR1);
  V(on_alt);
  st.ss_size = 100;
  RC(sigaltstack(&st, 0));
  st.ss_flags = SS_DISABLE;
  RC(sigaltstack(&st, 0));
  st.ss_size = SIGSTKSZ;
  RC(sigaltstack(&st, 0));
  RC(sigaltstack(0, &was));
  V(was.ss_flags);

  SECTION("interrupted calls");
  char c;
  int fd[2];
  pipe(fd);
  install(SIGUSR1, hit, 0, none);
  pthread_create(&t, 0, poke_main, &self);
  RC(read(fd[0], &c, 1));
  pthread_join(t, 0);
  install(SIGUSR1, hit, SA_RESTART, none);
  void *arg[2] = {(void *)self, (void *)(intptr_t)fd[1]};
  pthread_create(&t, 0, poke_then_write, arg);
  RC(read(fd[0], &c, 1));
  pthread_join(t, 0);
  mach_port_t p = new_port();
  small_rcv_t m;
  for (int flags = 0; flags <= SA_RESTART; flags += SA_RESTART) {
    install(SIGUSR1, hit, flags, none);
    pthread_create(&t, 0, poke_main, &self);
    KR(recv_small(p, &m, MACH_RCV_TIMEOUT, 100));
    pthread_join(t, 0);
    pthread_create(&t, 0, poke_main, &self);
    KR(recv_small(p, &m, MACH_RCV_TIMEOUT | MACH_RCV_INTERRUPT, 1000));
    pthread_join(t, 0);
  }

  SECTION("faults");
  install_info(SIGSEGV, fault, 0);
  install_info(SIGBUS, fault, 0);
  volatile char *want = (char *)16;
  FAULT("read nowhere", (void)*want);
  want = mmap(0, 16384, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0);
  FAULT("write to read-only memory", *want = 1);
  mprotect((void *)want, 16384, PROT_NONE);
  FAULT("read forbidden memory", (void)*want);
  munmap((void *)want, 16384);
  FAULT("read unmapped memory", (void)*want);

  SECTION("default actions");
  die("term", SIGTERM, 0);
  die("abort", SIGABRT, 0);
  die("emt", SIGEMT, 0);
  die("info", SIGINFO, 0);
  die("child", SIGCHLD, 0);
  die("urgent", SIGURG, 0);
  die("usr2", SIGUSR2, 0);
  die("ignored hup", SIGHUP, 1);

  SECTION("alarm");
  install(SIGALRM, hit, 0, none);
  hits = 0;
  struct itimerval it = {{0, 0}, {0, 30000}};
  RC(setitimer(ITIMER_REAL, &it, 0));
  RC(usleep(500000));
  V(hits);
  V(last == SIGALRM);
  return 0;
}
