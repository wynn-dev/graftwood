// The BSD calls the tests need, and the Mac's error numbers.
#include "layer.h"
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>

int err_mac(int e) {
  static const uint8_t map[134] = {
      [EAGAIN] = 35,       [EDEADLK] = 11,      [EINPROGRESS] = 36,   [EALREADY] = 37,      [ENOTSOCK] = 38,
      [EDESTADDRREQ] = 39, [EMSGSIZE] = 40,     [EPROTOTYPE] = 41,    [ENOPROTOOPT] = 42,   [EPROTONOSUPPORT] = 43,
      [ESOCKTNOSUPPORT] = 44, [EOPNOTSUPP] = 102, [EPFNOSUPPORT] = 46, [EAFNOSUPPORT] = 47, [EADDRINUSE] = 48,
      [EADDRNOTAVAIL] = 49, [ENETDOWN] = 50,    [ENETUNREACH] = 51,   [ENETRESET] = 52,     [ECONNABORTED] = 53,
      [ECONNRESET] = 54,   [ENOBUFS] = 55,      [EISCONN] = 56,       [ENOTCONN] = 57,      [ESHUTDOWN] = 58,
      [ETIMEDOUT] = 60,    [ECONNREFUSED] = 61, [ELOOP] = 62,         [ENAMETOOLONG] = 63,  [EHOSTDOWN] = 64,
      [EHOSTUNREACH] = 65, [ENOTEMPTY] = 66,    [EUSERS] = 68,        [EDQUOT] = 69,        [ESTALE] = 70,
      [ENOLCK] = 77,       [ENOSYS] = 78,       [EOVERFLOW] = 84,     [ECANCELED] = 89,     [EIDRM] = 90,
      [ENOMSG] = 91,       [EILSEQ] = 92,       [EPROTO] = 100,       [ENODATA] = 96,       [EBADMSG] = 94,
  };
  if (e > 0 && e < 134 && map[e]) return map[e];
  return e > 0 && e < 35 ? e : 22;
}
long ret(long r) {
  if (r == -1) self.err = err_mac(errno);
  return r;
}

EXPORT int *gw_errno(void) { return &self.err; }
EXPORT ssize_t gw_read(int fd, void *b, size_t n) { return ret(read(fd, b, n)); }
EXPORT ssize_t gw_write(int fd, const void *b, size_t n) { return ret(write(fd, b, n)); }
EXPORT int gw_close(int fd) {
  events_closing(fd);
  return (int)ret(close(fd));
}
EXPORT int gw_fclose(FILE *f) {
  events_closing(fileno(f));
  return (int)ret(fclose(f));
}
EXPORT int gw_pipe(int fd[2]) { return (int)ret(pipe(fd)); }
EXPORT int gw_socketpair(int domain, int type, int protocol, int fd[2]) { return (int)ret(socketpair(domain, type, protocol, fd)); }

EXPORT int gw_usleep(unsigned us) {
  struct timespec t = {us / 1000000, us % 1000000 * 1000};
  return (int)ret(nanosleep(&t, 0));
}
EXPORT int gw_clock_gettime(int clock, struct timespec *t) {
  static const int map[17] = {[4] = CLOCK_MONOTONIC_RAW,        [5] = CLOCK_MONOTONIC_COARSE,  [6] = CLOCK_BOOTTIME,
                              [8] = CLOCK_MONOTONIC,            [9] = CLOCK_MONOTONIC_COARSE,  [12] = CLOCK_PROCESS_CPUTIME_ID,
                              [16] = CLOCK_THREAD_CPUTIME_ID};
  if (clock < 0 || clock > 16 || (clock && !map[clock])) FAIL(22);
  return (int)ret(clock_gettime(map[clock], t));
}
struct mac_timeval { long s; int us; };
EXPORT int gw_gettimeofday(struct mac_timeval *t, void *zone) {
  struct timespec n;
  (void)zone;
  clock_gettime(CLOCK_REALTIME, &n);
  *t = (struct mac_timeval){n.tv_sec, (int)(n.tv_nsec / 1000)};
  return 0;
}
EXPORT int gw_setitimer(int which, const struct mac_timeval in[2], struct mac_timeval out[2]) {
  struct itimerval n = {{in[0].s, in[0].us}, {in[1].s, in[1].us}}, o;
  int r = (int)ret(setitimer(which, &n, &o));
  if (!r && out) {
    out[0] = (struct mac_timeval){o.it_interval.tv_sec, (int)o.it_interval.tv_usec};
    out[1] = (struct mac_timeval){o.it_value.tv_sec, (int)o.it_value.tv_usec};
  }
  return r;
}

// ---- Memory, in pages of 16 KB ----

EXPORT void *gw_mmap(void *at, size_t n, int prot, int flags, int fd, long long offset) {
  int f = (flags & 3) | (flags & 0x10 ? MAP_FIXED : 0) | (flags & 0x40 ? MAP_NORESERVE : 0) | (flags & 0x1000 ? MAP_ANONYMOUS : 0);
  if (!n || offset % (long long)PAGE || (flags & 0x10 && (uintptr_t)at % PAGE)) return self.err = 22, MAP_FAILED;
  n = ROUND(n);
  void *p = mmap(at, n, prot, f, fd, offset);
  if (p != MAP_FAILED && (uintptr_t)p % PAGE) {  // Linux aligned it to its own, smaller pages
    munmap(p, n);
    char *room = mmap(0, n + PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (room == MAP_FAILED) return ret(-1), MAP_FAILED;
    char *start = (char *)ROUND(room);
    if (start > room) munmap(room, (size_t)(start - room));
    if (start < room + PAGE) munmap(start + n, (size_t)(room + PAGE - start));
    p = mmap(start, n, prot, f | MAP_FIXED, fd, offset);
  }
  if (p == MAP_FAILED) ret(-1);
  return p;
}
EXPORT int gw_munmap(void *at, size_t n) {
  if ((uintptr_t)at % PAGE || !n) FAIL(22);
  return (int)ret(munmap(at, ROUND(n)));
}
EXPORT int gw_mprotect(void *at, size_t n, int prot) {
  if ((uintptr_t)at % PAGE) FAIL(22);
  return (int)ret(mprotect(at, ROUND(n), prot));
}
EXPORT kern_return_t gw_vm_allocate(task_t task, vm_address_t *at, vm_size_t n, int flags) {
  if (task != mach_task_self_) return KERN_INVALID_ARGUMENT;
  if (!n) return *at = 0, 0;
  int fixed = flags & VM_FLAGS_ANYWHERE ? 0 : MAP_FIXED_NOREPLACE;
  if (fixed && *at % PAGE) return KERN_INVALID_ADDRESS;
  int e = self.err;
  void *p = fixed ? mmap((void *)*at, ROUND(n), 3, MAP_PRIVATE | MAP_ANONYMOUS | fixed, -1, 0) : gw_mmap(0, n, 3, 0x1002, -1, 0);
  self.err = e;
  if (p == MAP_FAILED) return KERN_NO_SPACE;
  *at = (vm_address_t)p;
  return 0;
}
EXPORT kern_return_t gw_vm_deallocate(task_t task, vm_address_t at, vm_size_t n) {
  if (task != mach_task_self_) return KERN_INVALID_ARGUMENT;
  if (!n) return 0;
  uint64_t start = at & ~(PAGE - 1);
  return munmap((void *)start, ROUND(at + n) - start) ? KERN_INVALID_ADDRESS : 0;
}
