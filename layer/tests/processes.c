// Two processes: how a child gets its first right, what crosses, and what a death does.
#include "t.h"
#include <mach/notify.h>

#define me mach_task_self()

static mach_port_t server;

typedef struct {
  mach_msg_header_t h;
  mach_msg_body_t b;
  mach_msg_ool_descriptor_t o;
  mach_msg_port_descriptor_t p;
  mach_msg_max_trailer_t t;
} parcel_t;

// The parent puts its port where a child inherits it; the child reads it back.
static pid_t child(void (*f)(mach_port_t parent)) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid) return pid;
  mach_port_t up = 0;
  if (task_get_special_port(me, TASK_BOOTSTRAP_PORT, &up)) _exit(99);
  f(up);
  fflush(stdout);
  _exit(0);
}
static void reap(pid_t pid) {
  int st = 0;
  V(waitpid(pid, &st, 0) == pid);
  printf("child: exited %d code %d signal %d\n", WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : 0,
         WIFSIGNALED(st) ? WTERMSIG(st) : 0);
}

static void c_names(mach_port_t up) {
  small_rcv_t m;
  // Rights the parent held are not the child's.
  V(recv_small(server, &m, MACH_RCV_TIMEOUT, 0) != 0);
  KR(send_small(up, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, getpid(), 0, 0));
}
static void c_rpc(mach_port_t up) {
  mach_port_t r = new_port();
  small_rcv_t m;
  for (int i = 0; i < 1000; i++) {
    if (send_small(up, MACH_MSG_TYPE_COPY_SEND, r, MACH_MSG_TYPE_MAKE_SEND_ONCE, 2, i, 0, 0)) _exit(1);
    if (recv_small(r, &m, 0, 0) || m.v != i * 2) _exit(2);
  }
}
static void c_parcel(mach_port_t up) {
  static char data[70000];
  for (int i = 0; i < 70000; i++) data[i] = (char)(i * 3);
  parcel_t m;
  memset(&m, 0, sizeof m);
  mach_port_t mine = new_port();
  m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
  m.h.msgh_size = offsetof(parcel_t, t);
  m.h.msgh_remote_port = up;
  m.b.msgh_descriptor_count = 2;
  m.o.address = data;
  m.o.size = sizeof data;
  m.o.copy = MACH_MSG_VIRTUAL_COPY;
  m.o.type = MACH_MSG_OOL_DESCRIPTOR;
  m.p.name = mine;
  m.p.disposition = MACH_MSG_TYPE_MAKE_SEND;
  m.p.type = MACH_MSG_PORT_DESCRIPTOR;
  if (mach_msg(&m.h, MACH_SEND_MSG, m.h.msgh_size, 0, 0, 0, 0)) _exit(1);
  small_rcv_t s;
  if (recv_small(mine, &s, 0, 0) || s.v != 808) _exit(2);
}
static void c_gives_port_then_dies(mach_port_t up) {
  mach_port_t mine = new_port();
  send_small(up, MACH_MSG_TYPE_COPY_SEND, mine, MACH_MSG_TYPE_MAKE_SEND, 3, 0, 0, 0);
  small_rcv_t s;
  recv_small(mine, &s, 0, 0);
  kill(getpid(), SIGKILL);
}
static void c_holds_reply(mach_port_t up) {
  mach_port_t mine = new_port();
  send_small(up, MACH_MSG_TYPE_COPY_SEND, mine, MACH_MSG_TYPE_MAKE_SEND, 4, 0, 0, 0);
  small_rcv_t s;
  recv_small(mine, &s, 0, 0);
  _exit(7);  // with the right to answer still in hand
}
static void c_sender(mach_port_t up) {
  send_small(up, MACH_MSG_TYPE_COPY_SEND, 0, 0, 5, 1234, 0, 0);
}

int main(void) {
  small_rcv_t m;
  server = new_port_with_send();
  KR(task_set_special_port(me, TASK_BOOTSTRAP_PORT, server));

  SECTION("a child starts with its own names");
  pid_t pid = child(c_names);
  reap(pid);  // first, for it prints as well
  KR(recv_small(server, &m, 0, 0));
  V(m.v == pid);

  SECTION("a thousand calls");
  pid = child(c_rpc);
  int bad = 0;
  for (int i = 0; i < 1000; i++) {
    bad += recv_small(server, &m, 0, 0) != 0;
    bad += send_small(m.h.msgh_remote_port, MACH_MSG_TYPE_MOVE_SEND_ONCE, 0, 0, 3, m.v * 2, 0, 0) != 0;
  }
  V(bad);
  reap(pid);

  SECTION("memory and a right from another process");
  pid = child(c_parcel);
  parcel_t q;
  memset(&q, 0, sizeof q);
  KR(mach_msg(&q.h, MACH_RCV_MSG | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT), 0, sizeof q, server, 0, 0));
  V(q.o.size);
  bad = 0;
  for (int i = 0; i < 70000; i++) bad += ((char *)q.o.address)[i] != (char)(i * 3);
  V(bad);
  V(((mach_msg_audit_trailer_t *)&q.t)->msgh_audit.val[5] == (unsigned)pid);
  show("the child's port", q.p.name);
  KR(send_small(q.p.name, MACH_MSG_TYPE_COPY_SEND, 0, 0, 0, 808, 0, 0));
  reap(pid);

  SECTION("the owner of a port is killed");
  pid = child(c_gives_port_then_dies);
  KR(recv_small(server, &m, 0, 0));
  mach_port_t his = m.h.msgh_remote_port, note = new_port(), prev = 0;
  show("his", his);
  KR(mach_port_request_notification(me, his, MACH_NOTIFY_DEAD_NAME, 0, note, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev));
  KR(send_small(his, MACH_MSG_TYPE_COPY_SEND, 0, 0, 0, 0, 0, 0));
  union {
    mach_dead_name_notification_t d;
    char room[256];
  } dn;
  KR(mach_msg(&dn.d.not_header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof dn, note, 3000, 0));
  V(dn.d.not_header.msgh_id);
  V(dn.d.not_port == his);
  show("his", his);
  KR(send_small(his, MACH_MSG_TYPE_COPY_SEND, 0, 0, 0, 0, 0, 0));
  reap(pid);

  SECTION("a caller learns that nobody will answer");
  pid = child(c_holds_reply);
  KR(recv_small(server, &m, 0, 0));
  mach_port_t r = new_port();
  KR(send_small(m.h.msgh_remote_port, MACH_MSG_TYPE_COPY_SEND, r, MACH_MSG_TYPE_MAKE_SEND_ONCE, 9, 0, 0, 0));
  KR(recv_small(r, &m, MACH_RCV_TIMEOUT, 3000));
  V(m.h.msgh_id);
  reap(pid);

  SECTION("a message outlives its sender");
  pid = child(c_sender);
  reap(pid);
  KR(recv_small(server, &m, MACH_RCV_TIMEOUT, 1000));
  V(m.v);

  SECTION("the last sender dies");
  mach_port_t last = new_port_with_send();
  KR(task_set_special_port(me, TASK_BOOTSTRAP_PORT, last));
  KR(mach_port_request_notification(me, last, MACH_NOTIFY_NO_SENDERS, 1, note, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev));
  pid = child(c_gives_port_then_dies);
  KR(recv_small(last, &m, 0, 0));
  KR(task_set_special_port(me, TASK_BOOTSTRAP_PORT, server));
  KR(mach_port_deallocate(me, last));
  KR(mach_msg(&dn.d.not_header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof dn, note, 100, 0));
  KR(send_small(m.h.msgh_remote_port, MACH_MSG_TYPE_COPY_SEND, 0, 0, 0, 0, 0, 0));
  KR(mach_msg(&dn.d.not_header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof dn, note, 3000, 0));
  V(dn.d.not_header.msgh_id);
  reap(pid);
  return 0;
}
