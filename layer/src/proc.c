// Starting up, fork, death, and waiting for a child.
//
// The Mac's kernel notices when a process dies and gives up its rights. Here a small
// keeper process does: it is started with the first fork, watches every process of the
// layer, and ends with the last.
#include "layer.h"
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

EXPORT mach_port_t mach_task_self_;
uint32_t my_uid, my_gid;

void names_forget(int task) { madvise(ARENA->names[task], sizeof ARENA->names[task], MADV_REMOVE); }

static void die(const char *what) {
  dprintf(2, "layer: %s: %s\n", what, strerror(errno));
  _exit(127);
}

void thread_attach(void) {
  lock();
  struct thr *t = block_alloc(sizeof *t);
  struct port *p = port_new(K_THREAD);
  if (!t || !p) die("the arena is full");
  p->refs = 1;
  t->task = this_task;
  t->port = p;
  t->task_next = ARENA->tasks[this_task].threads;
  ARENA->tasks[this_task].threads = t;
  self.thr = t;
  unlock();
}
void thread_detach(void) {
  struct thr *t = self.thr;
  lock();
  struct thr **q = &ARENA->tasks[this_task].threads;
  while (*q != t) q = &(*q)->task_next;
  *q = t->task_next;
  right_drop(t->port, MACH_MSG_TYPE_PORT_RECEIVE);
  block_free(t);
  self.thr = 0;
  unlock();
}

__attribute__((constructor(101))) static void start(void) {
  my_uid = geteuid();
  my_gid = getegid();
  int fd = memfd_create("layer", MFD_CLOEXEC);
  if (fd < 0 || ftruncate(fd, ARENA_SIZE)) die("no shared memory");
  if (mmap(ARENA, ARENA_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE | MAP_FIXED_NOREPLACE, fd, 0) != ARENA)
    die("cannot map the arena");
  close(fd);
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
  pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
  pthread_mutex_init(&ARENA->lock, &a);
  ARENA->brk = ROUND(sizeof(struct arena));
  cpu_set_t cpus;
  ARENA->cpus = sched_getaffinity(0, sizeof cpus, &cpus) ? 1 : CPU_COUNT(&cpus);
  lock();
  ARENA->host = port_new(K_HOST);
  ARENA->host->refs = ARENA->host->srights = 1;
  this_task = task_new(getpid(), 0);
  unlock();
  thread_attach();
  mach_task_self_ = task_self_name();
  signals_init();
  threads_init();
  raw_init();
}

// ---- The keeper ----

static socklen_t keeper_address(struct sockaddr_un *a) {
  *a = (struct sockaddr_un){.sun_family = AF_UNIX};
  memcpy(a->sun_path + 1, ARENA->keeper, sizeof ARENA->keeper);
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + sizeof ARENA->keeper);
}
static void keep(int sock) {
  struct pollfd p[TASKS + 1] = {{.fd = sock, .events = POLLIN}};
  int task[TASKS + 1], pid[TASKS + 1], n = 1;
  for (;;) {
    // A message only says "look again", so it does not matter who sent it.
    char c;
    while (recv(sock, &c, 1, MSG_DONTWAIT) >= 0) {}
    lock();
    for (int i = 0; i < TASKS; i++) {
      struct task *t = &ARENA->tasks[i];
      if (!t->alive || !t->pid) continue;
      bool known = false;
      for (int k = 1; k < n; k++) known |= task[k] == i && pid[k] == t->pid;
      if (known) continue;
      int fd = (int)syscall(SYS_pidfd_open, t->pid, 0);
      if (fd < 0) {  // dead and gone already
        task_release(i);
        futex(&t->alive, FUTEX_WAKE, INT32_MAX, 0);
        continue;
      }
      p[n] = (struct pollfd){.fd = fd, .events = POLLIN};
      task[n] = i;
      pid[n++] = t->pid;
    }
    int coming = 0;  // forks that are under way
    for (int i = 0; i < TASKS; i++) coming += ARENA->tasks[i].alive && !ARENA->tasks[i].pid;
    unlock();
    if (n == 1 && !coming) _exit(0);
    poll(p, (nfds_t)n, -1);
    for (int k = 1; k < n;) {
      if (!p[k].revents) {
        k++;
        continue;
      }
      lock();
      task_release(task[k]);
      unlock();
      futex(&ARENA->tasks[task[k]].alive, FUTEX_WAKE, INT32_MAX, 0);
      close(p[k].fd);
      n--;
      p[k] = p[n];
      task[k] = task[n];
      pid[k] = pid[n];
    }
  }
}
static void keeper_start(void) {
  if (ARENA->has_keeper) return;
  int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  socklen_t len = sizeof a;
  // Linux picks a free name when none is given.
  if (s < 0 || bind(s, (void *)&a, sizeof(sa_family_t)) || getsockname(s, (void *)&a, &len)) die("no socket for the keeper");
  memcpy(ARENA->keeper, a.sun_path + 1, sizeof ARENA->keeper);
  // Exit signal 0: the program must not hear of a child it did not make.
  pid_t p = (pid_t)syscall(SYS_clone, 0, 0, 0, 0, 0);
  if (p < 0) die("no keeper");
  if (!p) {
    if (fork()) _exit(0);
    setsid();
    sigset_t all;
    sigfillset(&all);
    sigprocmask(SIG_SETMASK, &all, 0);
    prctl(PR_SET_NAME, "layer-keeper");
    dup2(s, 3);
    close_range(4, ~0u, 0);
    int null = open("/dev/null", O_RDWR);
    for (int i = 0; i < 3; i++) dup2(null, i);
    close(null);
    self.thr = 0;
    this_task = -1;
    keep(3);
  }
  close(s);
  while (waitpid(p, 0, __WALL) < 0 && errno == EINTR) {}
  ARENA->has_keeper = true;
}
static void keeper_poke(void) {
  struct sockaddr_un a;
  socklen_t len = keeper_address(&a);
  int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  sendto(s, "", 1, MSG_DONTWAIT, (void *)&a, len);
  close(s);
}

// ---- What programs call ----

EXPORT int gw_fork(void) {
  static pthread_mutex_t one = PTHREAD_MUTEX_INITIALIZER;
  enter();  // no handler runs half way
  pthread_mutex_lock(&one);
  keeper_start();
  lock();
  int slot = task_new(0, ARENA->tasks[this_task].bootstrap);
  unlock();
  if (slot < 0) {
    pthread_mutex_unlock(&one);
    leave();
    FAIL(35);
  }
  int parent = this_task;
  pid_t p = fork();
  if (p == 0) {
    one = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
    this_task = slot;
    lock();
    ARENA->tasks[slot].pid = getpid();
    unlock();
    self.nwake = self.npoke = 0;
    thread_attach();
    mach_task_self_ = task_self_name();
    threads_forked();
    events_forked();
    leave();
    return 0;
  }
  this_task = parent;
  int e = errno;
  lock();
  if (p > 0) ARENA->tasks[slot].pid = p;
  else task_release(slot);
  unlock();
  if (p > 0) keeper_poke();
  pthread_mutex_unlock(&one);
  leave();
  if (p < 0) FAIL(err_mac(e));
  return p;
}

int status_mac(int s) {  // exit codes and stop marks sit in the same bits; signal numbers differ
  if (WIFSIGNALED(s)) return (s & ~0x7f) | sig_mac(WTERMSIG(s));
  if (WIFSTOPPED(s)) return sig_mac(WSTOPSIG(s)) << 8 | 0x7f;
  if (WIFCONTINUED(s)) return 0x13 << 8 | 0x7f;
  return s;
}
EXPORT int gw_waitpid(int pid, int *status, int options) {
  int s = 0;
  int r = waitpid(pid, &s, (options & 1 ? WNOHANG : 0) | (options & 2 ? WUNTRACED : 0));
  if (r <= 0) return (int)ret(r);
  if (WIFEXITED(s) || WIFSIGNALED(s)) {
    // On a Mac its rights are gone by now. Two seconds are for a keeper that was killed.
    for (int i = 0; i < TASKS; i++) {
      struct task *t = &ARENA->tasks[i];
      struct timespec two = {2, 0};
      if (t->pid != r || !t->alive) continue;
      while (t->alive && t->pid == r && (futex(&t->alive, FUTEX_WAIT, 1, &two) == 0 || errno != ETIMEDOUT)) {}
      break;
    }
  }
  if (status) *status = status_mac(s);
  return r;
}
