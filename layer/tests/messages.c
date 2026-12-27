// Messages inside one process: rights in the header, queues, timeouts, trailers, sets.
#include "t.h"

#define me mach_task_self()

static void head(const small_rcv_t *m, mach_port_t local, mach_port_t remote) {
  printf("  bits 0x%x size %u local %s remote %s id %d value %d\n", m->h.msgh_bits, m->h.msgh_size,
         m->h.msgh_local_port == local ? "same" : "other",
         m->h.msgh_remote_port == 0 ? "null" : m->h.msgh_remote_port == remote ? "same" : "other", m->h.msgh_id, m->v);
}
static int count(mach_port_t p) {
  mach_port_status_t st;
  mach_msg_type_number_t n = MACH_PORT_RECEIVE_STATUS_COUNT;
  return mach_port_get_attributes(me, p, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &n) ? -1 : (int)st.mps_msgcount;
}
static void *late_sender(void *arg) {
  usleep(50000);
  send_small(*(mach_port_t *)arg, MACH_MSG_TYPE_MAKE_SEND, 0, 0, 60, 61, 0, 0);
  return 0;
}
static void *late_reader(void *arg) {
  small_rcv_t m;
  usleep(50000);
  recv_small(*(mach_port_t *)arg, &m, 0, 0);
  return 0;
}
static void *late_killer(void *arg) {
  usleep(50000);
  mach_port_mod_refs(me, *(mach_port_t *)arg, MACH_PORT_RIGHT_RECEIVE, -1);
  return 0;
}

int main(void) {
  small_rcv_t m;
  pthread_t t;
  mach_port_t p = new_port_with_send(), reply = new_port();

  SECTION("kinds of send right");
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 11, 0, 0));
  KR(recv_small(p, &m, 0, 0));
  head(&m, p, 0);
  show("p", p);
  KR(send_small(p, MACH_MSG_TYPE_MAKE_SEND, 0, 0, 2, 22, 0, 0));
  KR(recv_small(p, &m, 0, 0));
  head(&m, p, 0);
  KR(send_small(p, MACH_MSG_TYPE_MAKE_SEND_ONCE, 0, 0, 3, 33, 0, 0));
  KR(recv_small(p, &m, 0, 0));
  head(&m, p, 0);
  KR(send_small(p, MACH_MSG_TYPE_MOVE_SEND, 0, 0, 4, 44, 0, 0));
  show("p after move", p);
  KR(recv_small(p, &m, 0, 0));
  head(&m, p, 0);

  SECTION("reply port");
  mach_port_insert_right(me, p, p, MACH_MSG_TYPE_MAKE_SEND);
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, reply, MACH_MSG_TYPE_MAKE_SEND_ONCE, 5, 55, 0, 0));
  KR(recv_small(p, &m, 0, 0));
  head(&m, p, reply);
  mach_port_t once = m.h.msgh_remote_port;
  show("reply right", once);
  KR(send_small(once, MACH_MSG_TYPE_MOVE_SEND_ONCE, 0, 0, 105, 56, 0, 0));
  show("reply right", once);
  KR(recv_small(reply, &m, 0, 0));
  head(&m, reply, 0);
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, reply, MACH_MSG_TYPE_MAKE_SEND, 6, 66, 0, 0));
  KR(recv_small(p, &m, 0, 0));
  head(&m, p, reply);
  show("reply", reply);

  SECTION("send and receive in one call");
  small_rcv_t both;
  memset(&both, 0, sizeof both);
  both.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
  both.h.msgh_size = sizeof(small_t);
  both.h.msgh_remote_port = p;
  both.h.msgh_id = 7;
  both.v = 77;
  KR(mach_msg(&both.h, MACH_SEND_MSG | MACH_RCV_MSG, sizeof(small_t), sizeof both, p, 0, 0));
  head(&both, p, 0);

  SECTION("bad sends");
  KR(send_small(0, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, 0, 0));
  KR(send_small(MACH_PORT_DEAD, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, 0, 0));
  KR(send_small(0x4242403, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, 0, 0));
  KR(send_small(reply, MACH_MSG_TYPE_MOVE_SEND_ONCE, 0, 0, 1, 1, 0, 0));
  KR(send_small(p, 0, 0, 0, 1, 1, 0, 0));
  KR(send_small(p, MACH_MSG_TYPE_MOVE_RECEIVE, 0, 0, 1, 1, 0, 0));
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0x4242403, MACH_MSG_TYPE_COPY_SEND, 1, 1, 0, 0));
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0x4242403, 0, 1, 1, 0, 0));
  small_t s;
  memset(&s, 0, sizeof s);
  s.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
  s.h.msgh_remote_port = p;
  KR(mach_msg(&s.h, MACH_SEND_MSG, 8, 0, 0, 0, 0));
  KR(mach_msg(&s.h, MACH_SEND_MSG, 26, 0, 0, 0, 0));
  V(count(p));

  SECTION("bad receives");
  KR(recv_small(0, &m, MACH_RCV_TIMEOUT, 0));
  KR(recv_small(0x4242403, &m, MACH_RCV_TIMEOUT, 0));
  mach_port_t sendonly = new_port_with_send();
  mach_port_mod_refs(me, sendonly, MACH_PORT_RIGHT_RECEIVE, -1);
  KR(recv_small(sendonly, &m, MACH_RCV_TIMEOUT, 0));
  KR(send_small(sendonly, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, 0, 0));
  KR(recv_small(p, &m, MACH_RCV_TIMEOUT, 0));
  double t0 = now_ms();
  KR(recv_small(p, &m, MACH_RCV_TIMEOUT, 40));
  double dt = now_ms() - t0;
  V(dt >= 39 && dt < 2000);

  SECTION("buffer too small");
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 8, 88, 0, 0));
  KR(mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_LARGE, 0, sizeof(mach_msg_header_t), p, 0, 0));
  V(m.h.msgh_size);
  V(count(p));
  KR(mach_msg(&m.h, MACH_RCV_MSG, 0, sizeof(mach_msg_header_t), p, 0, 0));
  V(count(p));
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 8, 89, 0, 0));
  KR(mach_msg(&m.h, MACH_RCV_MSG, 0, sizeof(small_t), p, 0, 0));
  V(count(p));

  SECTION("full queue");
  int sent = 0;
  while (send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, sent, sent, MACH_SEND_TIMEOUT, 0) == 0) sent++;
  V(sent);
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, MACH_SEND_TIMEOUT, 30));
  KR(send_small(p, MACH_MSG_TYPE_MAKE_SEND_ONCE, 0, 0, 500, 500, MACH_SEND_TIMEOUT, 0));
  V(count(p));
  KR(recv_small(p, &m, 0, 0));
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, MACH_SEND_TIMEOUT, 0));  // five left: still full
  pthread_create(&t, 0, late_reader, &p);
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 501, 501, 0, 0));
  pthread_join(t, 0);
  printf("order:");
  while (recv_small(p, &m, MACH_RCV_TIMEOUT, 0) == 0) printf(" %d", m.v);
  printf("\n");
  for (int i = 0; i < 5; i++) send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, i, i, 0, 0);
  mach_port_t dying = new_port_with_send();
  for (int i = 0; i < 5; i++) send_small(dying, MACH_MSG_TYPE_COPY_SEND, 0, 0, i, i, 0, 0);
  pthread_create(&t, 0, late_killer, &dying);
  KR(send_small(dying, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, 0, 0));
  pthread_join(t, 0);
  show("dying", dying);
  while (recv_small(p, &m, MACH_RCV_TIMEOUT, 0) == 0) {}

  SECTION("a waiting receiver");
  pthread_create(&t, 0, late_sender, &p);
  KR(recv_small(p, &m, 0, 0));
  head(&m, p, 0);
  pthread_join(t, 0);
  mach_port_t gone = new_port();
  pthread_create(&t, 0, late_killer, &gone);
  KR(recv_small(gone, &m, 0, 0));
  pthread_join(t, 0);

  SECTION("trailers");
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 9, 99, 0, 0));
  KR(recv_small(p, &m, 0, 0));
  mach_msg_audit_trailer_t *tr = (void *)((char *)&m + m.h.msgh_size);
  V(tr->msgh_trailer_type);
  V(tr->msgh_trailer_size);
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 9, 99, 0, 0));
  KR(recv_small(p, &m, MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT) | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0), 0));
  V(tr->msgh_trailer_size);
  V(tr->msgh_seqno);
  V(tr->msgh_sender.val[0] == geteuid());
  V(tr->msgh_sender.val[1] == getegid());
  V(tr->msgh_audit.val[1] == geteuid());
  V(tr->msgh_audit.val[5] == (unsigned)getpid());
  KR(send_small(p, MACH_MSG_TYPE_COPY_SEND, 0, 0, 9, 99, 0, 0));
  KR(recv_small(p, &m, MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_SEQNO), 0));
  V(tr->msgh_trailer_size);
  V(tr->msgh_seqno);

  SECTION("sets");
  mach_port_t set, a = new_port_with_send(), b = new_port_with_send();
  mach_port_allocate(me, MACH_PORT_RIGHT_PORT_SET, &set);
  mach_port_insert_member(me, a, set);
  mach_port_insert_member(me, b, set);
  KR(recv_small(set, &m, MACH_RCV_TIMEOUT, 10));
  KR(send_small(b, MACH_MSG_TYPE_COPY_SEND, 0, 0, 10, 1, 0, 0));
  KR(recv_small(set, &m, 0, 0));
  head(&m, b, 0);
  KR(send_small(a, MACH_MSG_TYPE_COPY_SEND, 0, 0, 10, 2, 0, 0));
  KR(recv_small(a, &m, MACH_RCV_TIMEOUT, 0));
  pthread_create(&t, 0, late_sender, &a);
  KR(recv_small(set, &m, 0, 0));
  head(&m, a, 0);
  pthread_join(t, 0);
  KR(send_small(set, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 1, 0, 0));
  KR(send_small(set, MACH_MSG_TYPE_MAKE_SEND, 0, 0, 1, 1, 0, 0));

  SECTION("a larger body");
  enum { BIG = 200000 };
  char *big = calloc(1, BIG + 200);
  mach_msg_header_t *h = (void *)big;
  for (int i = sizeof *h; i < BIG; i++) big[i] = (char)(i * 7);
  h->msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
  h->msgh_size = BIG;
  h->msgh_remote_port = p;
  h->msgh_id = 12;
  KR(mach_msg(h, MACH_SEND_MSG, BIG, 0, 0, 0, 0));
  char *in = calloc(1, BIG + 200);
  KR(mach_msg((void *)in, MACH_RCV_MSG, 0, BIG + 200, p, 0, 0));
  V(((mach_msg_header_t *)in)->msgh_size);
  V(memcmp(in + sizeof *h, big + sizeof *h, BIG - sizeof *h));
  return 0;
}
