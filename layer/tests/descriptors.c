// What a message can carry besides bytes: rights, memory, arrays of rights.
#include "t.h"

#define me mach_task_self()

typedef struct {
  mach_msg_header_t h;
  mach_msg_body_t b;
  mach_msg_port_descriptor_t p;
  mach_msg_ool_descriptor_t o;
  mach_msg_ool_ports_descriptor_t a;
  int32_t v;
  mach_msg_max_trailer_t t;
} complex_t;
#define SEND_SIZE offsetof(complex_t, t)

static mach_port_t p;

static void base(complex_t *m, int n) {
  memset(m, 0, sizeof *m);
  m->h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
  m->h.msgh_size = SEND_SIZE;
  m->h.msgh_remote_port = p;
  m->h.msgh_id = 100;
  m->b.msgh_descriptor_count = (unsigned)n;
  m->v = 4711;
}
static void port_desc(mach_msg_port_descriptor_t *d, mach_port_t n, int disp) {
  d->name = n;
  d->disposition = (unsigned char)disp;
  d->type = MACH_MSG_PORT_DESCRIPTOR;
}
static void ool(mach_msg_ool_descriptor_t *d, void *a, mach_msg_size_t n, int copy, int dealloc) {
  d->address = a;
  d->size = n;
  d->copy = (unsigned char)copy;
  d->deallocate = dealloc;
  d->type = MACH_MSG_OOL_DESCRIPTOR;
}
static void ports(mach_msg_ool_ports_descriptor_t *d, mach_port_t *a, unsigned n, int disp) {
  d->address = a;
  d->count = n;
  d->copy = MACH_MSG_PHYSICAL_COPY;
  d->disposition = (unsigned char)disp;
  d->type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
}
static mach_msg_return_t snd(complex_t *m) { return mach_msg(&m->h, MACH_SEND_MSG, m->h.msgh_size, 0, 0, 0, 0); }
static mach_msg_return_t rcv(complex_t *m) {
  memset(m, 0, sizeof *m);
  return mach_msg(&m->h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof *m, p, 0, 0);
}
// A message holding only a port right: 1 descriptor.
static mach_msg_return_t snd1(mach_port_t n, int disp) {
  complex_t m;
  base(&m, 1);
  m.h.msgh_size = offsetof(complex_t, o);
  port_desc(&m.p, n, disp);
  return snd(&m);
}

int main(void) {
  complex_t m;
  p = new_port_with_send();

  SECTION("all three at once");
  mach_port_t carried = new_port(), x = new_port_with_send(), y = new_port_with_send();
  enum { LEN = 100000 };
  unsigned char *data = malloc(LEN);
  for (int i = 0; i < LEN; i++) data[i] = (unsigned char)(i * 13);
  mach_port_t arr[4] = {x, y, MACH_PORT_NULL, MACH_PORT_DEAD};
  base(&m, 3);
  port_desc(&m.p, carried, MACH_MSG_TYPE_MAKE_SEND);
  ool(&m.o, data, LEN, MACH_MSG_VIRTUAL_COPY, 0);
  ports(&m.a, arr, 4, MACH_MSG_TYPE_COPY_SEND);
  KR(snd(&m));
  memset(data, 0, LEN);  // the message keeps what was there when it was sent
  KR(rcv(&m));
  X(m.h.msgh_bits);
  V(m.h.msgh_size == SEND_SIZE);
  V(m.b.msgh_descriptor_count);
  V(m.v);
  V(m.p.name == carried);
  V(m.p.disposition);
  V(m.p.type);
  show("carried", carried);
  V(m.o.size);
  V(m.o.type);
  int bad = 0;
  for (int i = 0; i < LEN; i++) bad += ((unsigned char *)m.o.address)[i] != (unsigned char)(i * 13);
  V(bad);
  ((char *)m.o.address)[5] = 1;  // the receiver may write to its copy
  KR(vm_deallocate(me, (vm_address_t)m.o.address, LEN));
  V(m.a.count);
  V(m.a.disposition);
  mach_port_t *got = m.a.address;
  V(got[0] == x && got[1] == y && got[2] == MACH_PORT_NULL && got[3] == MACH_PORT_DEAD);
  show("x", x);
  KR(vm_deallocate(me, (vm_address_t)got, sizeof arr));

  SECTION("moving rights");
  mach_port_t moved = new_port_with_send();
  KR(snd1(moved, MACH_MSG_TYPE_MOVE_SEND));
  show("moved while queued", moved);
  KR(rcv(&m));
  V(m.p.name == moved);
  V(m.p.disposition);
  show("moved", moved);
  KR(snd1(moved, MACH_MSG_TYPE_MOVE_RECEIVE));
  show("moved while queued", moved);
  KR(send_small(moved, MACH_MSG_TYPE_COPY_SEND, 0, 0, 1, 321, 0, 0));
  KR(rcv(&m));
  V(m.p.name == moved);
  V(m.p.disposition);
  show("moved", moved);
  small_rcv_t s;
  KR(recv_small(moved, &s, MACH_RCV_TIMEOUT, 0));
  V(s.v);
  KR(snd1(moved, MACH_MSG_TYPE_MAKE_SEND_ONCE));
  KR(rcv(&m));
  V(m.p.name != moved);
  V(m.p.disposition);
  show("once", m.p.name);
  KR(snd1(m.p.name, MACH_MSG_TYPE_MOVE_SEND_ONCE));
  show("once", m.p.name);
  KR(rcv(&m));
  show("once", m.p.name);
  mach_port_deallocate(me, m.p.name);
  KR(snd1(MACH_PORT_NULL, MACH_MSG_TYPE_COPY_SEND));
  KR(rcv(&m));
  V(m.p.name);
  mach_port_t dead = new_port_with_send();
  mach_port_mod_refs(me, dead, MACH_PORT_RIGHT_RECEIVE, -1);
  KR(snd1(dead, MACH_MSG_TYPE_COPY_SEND));
  KR(rcv(&m));
  X(m.p.name);

  SECTION("giving memory away");
  vm_address_t give = 0;
  KR(vm_allocate(me, &give, 32768, VM_FLAGS_ANYWHERE));
  V(give % 16384);
  ((char *)give)[20000] = 9;
  base(&m, 1);
  mach_msg_ool_descriptor_t *o = (void *)&m.p;
  ool(o, (void *)give, 32768, MACH_MSG_VIRTUAL_COPY, 1);
  KR(snd(&m));
  KR(rcv(&m));
  V(((char *)o->address)[20000]);
  V((uintptr_t)o->address % 16384);
  KR(vm_deallocate(me, (vm_address_t)o->address, 32768));
  base(&m, 1);
  ool(o, 0, 0, MACH_MSG_VIRTUAL_COPY, 0);
  KR(snd(&m));
  KR(rcv(&m));
  V(o->address == 0);
  V(o->size);
  static char off[40000];
  strcpy(off + 777, "not page aligned");
  base(&m, 1);
  ool(o, off + 777, 20000, MACH_MSG_PHYSICAL_COPY, 0);
  KR(snd(&m));
  KR(rcv(&m));
  printf("%s\n", (char *)o->address);

  SECTION("must fail");
  KR(snd1(0x4242403, MACH_MSG_TYPE_COPY_SEND));
  mach_port_t r = new_port();
  KR(snd1(r, MACH_MSG_TYPE_COPY_SEND));
  KR(snd1(r, MACH_MSG_TYPE_MOVE_SEND_ONCE));
  KR(snd1(x, 77));
  base(&m, 1);
  ool(o, (void *)16, 50000, MACH_MSG_VIRTUAL_COPY, 0);
  KR(snd(&m));
  base(&m, 1);
  o->type = 99;
  KR(snd(&m));
  base(&m, 40);
  KR(snd(&m));
  base(&m, 1);
  ports((void *)&m.p, (mach_port_t *)16, 4, MACH_MSG_TYPE_COPY_SEND);
  KR(snd(&m));
  mach_port_t some[2] = {x, 0x4242403};
  base(&m, 1);
  ports((void *)&m.p, some, 2, MACH_MSG_TYPE_COPY_SEND);
  KR(snd(&m));
  show("x", x);
  KR(rcv(&m));

  SECTION("a message destroyed unread");
  mach_port_t inside = new_port_with_send(), box = new_port_with_send();
  complex_t c;
  base(&c, 1);
  c.h.msgh_size = offsetof(complex_t, o);
  c.h.msgh_remote_port = box;
  port_desc(&c.p, inside, MACH_MSG_TYPE_MOVE_RECEIVE);
  KR(snd(&c));
  show("inside", inside);
  KR(mach_port_mod_refs(me, box, MACH_PORT_RIGHT_RECEIVE, -1));
  show("inside", inside);

  SECTION("a port sent through itself");
  KR(snd1(p, MACH_MSG_TYPE_MOVE_RECEIVE));
  show("p", p);
  mach_port_t q1 = new_port_with_send(), q2 = new_port_with_send();
  base(&c, 1);
  c.h.msgh_size = offsetof(complex_t, o);
  c.h.msgh_remote_port = q1;
  port_desc(&c.p, q2, MACH_MSG_TYPE_MOVE_RECEIVE);
  KR(snd(&c));
  show("q2", q2);
  c.h.msgh_remote_port = q2;
  port_desc(&c.p, q1, MACH_MSG_TYPE_MOVE_RECEIVE);
  KR(snd(&c));
  show("q1", q1);
  show("q2", q2);
  return 0;
}
