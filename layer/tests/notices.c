// Notices the kernel sends about rights: dead name, no senders, send-once, port destroyed.
#include "t.h"
#include <mach/notify.h>

#define me mach_task_self()

typedef union {
  mach_msg_header_t h;
  mach_dead_name_notification_t dead;
  mach_no_senders_notification_t none;
  mach_port_destroyed_notification_t destroyed;
  mach_port_deleted_notification_t deleted;
  char room[512];
} notice_t;

static mach_port_t n;
static notice_t m;

static mach_msg_return_t next(void) {
  memset(&m, 0, sizeof m);
  mach_msg_return_t r = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, n, 200, 0);
  if (!r) printf("notice id %d bits 0x%x size %u remote %u\n", m.h.msgh_id, m.h.msgh_bits, m.h.msgh_size, m.h.msgh_remote_port);
  return r;
}
static mach_port_t arm(mach_port_t name, int what, unsigned sync, kern_return_t *k) {
  mach_port_t prev = 0;
  *k = mach_port_request_notification(me, name, what, sync, n, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
  return prev;
}
#define ARM(name, what, sync)                                \
  do {                                                       \
    kern_return_t k_;                                        \
    mach_port_t v_ = arm(name, what, sync, &k_);             \
    printf("request %s on %s -> 0x%x previous %s\n", #what, #name, k_, v_ ? "yes" : "none"); \
    if (v_) mach_port_deallocate(me, v_);                    \
  } while (0)

int main(void) {
  n = new_port();

  SECTION("dead name");
  mach_port_t p = new_port_with_send();
  ARM(p, MACH_NOTIFY_DEAD_NAME, 0);
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_RECEIVE, -1));
  KR(next());
  V(m.dead.not_port == p);
  show("p", p);
  KR(mach_port_deallocate(me, p));
  KR(mach_port_deallocate(me, p));
  show("p", p);
  p = new_port_with_send();
  mach_port_mod_refs(me, p, MACH_PORT_RIGHT_RECEIVE, -1);
  ARM(p, MACH_NOTIFY_DEAD_NAME, 0);
  ARM(p, MACH_NOTIFY_DEAD_NAME, 1);
  KR(next());
  V(m.dead.not_port == p);
  show("p", p);

  SECTION("a request that is cancelled or outlived");
  p = new_port_with_send();
  ARM(p, MACH_NOTIFY_DEAD_NAME, 0);
  ARM(p, MACH_NOTIFY_DEAD_NAME, 0);
  KR(next());
  mach_port_t prev = 0;
  KR(mach_port_request_notification(me, p, MACH_NOTIFY_DEAD_NAME, 0, MACH_PORT_NULL, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev));
  V(prev != 0);
  mach_port_deallocate(me, prev);
  KR(next());
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_RECEIVE, -1));
  KR(next());

  SECTION("no senders");
  p = new_port();
  ARM(p, MACH_NOTIFY_NO_SENDERS, 0);
  KR(next());
  mach_port_insert_right(me, p, p, MACH_MSG_TYPE_MAKE_SEND);
  mach_port_insert_right(me, p, p, MACH_MSG_TYPE_MAKE_SEND);
  KR(mach_port_deallocate(me, p));
  KR(next());
  KR(mach_port_deallocate(me, p));
  KR(next());
  V(m.none.not_count);
  ARM(p, MACH_NOTIFY_NO_SENDERS, 1);
  KR(next());
  KR(send_small(p, MACH_MSG_TYPE_MAKE_SEND, 0, 0, 1, 1, 0, 0));
  ARM(p, MACH_NOTIFY_NO_SENDERS, 3);
  small_rcv_t s;
  KR(recv_small(p, &s, 0, 0));
  KR(next());
  V(m.none.not_count);

  SECTION("send-once");
  mach_port_t once = 0;
  mach_msg_type_name_t t;
  KR(mach_port_extract_right(me, n, MACH_MSG_TYPE_MAKE_SEND_ONCE, &once, &t));
  KR(mach_port_deallocate(me, once));
  KR(next());
  p = new_port_with_send();
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, n, MACH_MSG_TYPE_MAKE_SEND_ONCE, 1, 1, 0, 0));
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_RECEIVE, -1));
  KR(next());

  SECTION("port destroyed");
  p = new_port_with_send();
  ARM(p, MACH_NOTIFY_PORT_DESTROYED, 0);
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_RECEIVE, -1));
  KR(next());
  X(m.h.msgh_bits);
  V(m.destroyed.not_port.name == p);
  V(m.destroyed.not_port.disposition);
  show("p", p);

  SECTION("must fail");
  ARM(0x4242403, MACH_NOTIFY_DEAD_NAME, 0);
  mach_port_t r = new_port(), only = new_port_with_send();
  mach_port_mod_refs(me, only, MACH_PORT_RIGHT_RECEIVE, -1);
  ARM(only, MACH_NOTIFY_NO_SENDERS, 0);
  ARM(r, 12345, 0);
  KR(mach_port_request_notification(me, r, MACH_NOTIFY_NO_SENDERS, 0, 0x4242403, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev));
  return 0;
}
