// Port rights: names, reference counts, sets, dead names, guards, limits.
#include "t.h"

#define me mach_task_self()

int main(void) {
  mach_port_t p = 0, q = 0, set = 0, dead = 0, x = 0;
  mach_msg_type_name_t acquired = 0;

  SECTION("allocate");
  KR(mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &p));
  V((p & 3) == 3);
  show("receive", p);
  KR(mach_port_allocate(me, MACH_PORT_RIGHT_PORT_SET, &set));
  show("set", set);
  KR(mach_port_allocate(me, MACH_PORT_RIGHT_DEAD_NAME, &dead));
  show("dead", dead);
  KR(mach_port_allocate(me, MACH_PORT_RIGHT_SEND, &x));
  KR(mach_port_allocate(me, 77, &x));

  SECTION("send rights and counts");
  KR(mach_port_insert_right(me, p, p, MACH_MSG_TYPE_MAKE_SEND));
  show("p", p);
  KR(mach_port_insert_right(me, p, p, MACH_MSG_TYPE_MAKE_SEND));
  KR(mach_port_insert_right(me, p, p, MACH_MSG_TYPE_COPY_SEND));
  show("p", p);
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_SEND, 5));
  show("p", p);
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_SEND, -3));
  show("p", p);
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_SEND, 0));
  KR(mach_port_deallocate(me, p));
  show("p", p);
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_SEND, -4));
  show("p", p);
  KR(mach_port_mod_refs(me, p, MACH_PORT_RIGHT_RECEIVE, 0));
  KR(mach_port_mod_refs(me, p, 9, 1));

  SECTION("extract");
  q = 0;
  KR(mach_port_extract_right(me, p, MACH_MSG_TYPE_MAKE_SEND, &q, &acquired));
  V(q == p);
  V(acquired);
  show("p", p);
  KR(mach_port_extract_right(me, p, MACH_MSG_TYPE_MAKE_SEND_ONCE, &q, &acquired));
  V(q != p && q != 0);
  V(acquired);
  show("once", q);
  KR(mach_port_deallocate(me, q));
  show("once", q);

  SECTION("status and limits");
  mach_port_status_t st;
  mach_msg_type_number_t n = MACH_PORT_RECEIVE_STATUS_COUNT;
  memset(&st, 0xff, sizeof st);
  KR(mach_port_get_attributes(me, p, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &n));
  V(st.mps_pset);
  V(st.mps_seqno);
  V(st.mps_mscount);
  V(st.mps_qlimit);
  V(st.mps_msgcount);
  V(st.mps_sorights);
  V(st.mps_srights);
  V(st.mps_pdrequest);
  V(st.mps_nsrequest);
  mach_port_limits_t lim = {.mpl_qlimit = 9};
  KR(mach_port_set_attributes(me, p, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, MACH_PORT_LIMITS_INFO_COUNT));
  lim.mpl_qlimit = 0;
  n = MACH_PORT_LIMITS_INFO_COUNT;
  KR(mach_port_get_attributes(me, p, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, &n));
  V(lim.mpl_qlimit);
  lim.mpl_qlimit = 100000;
  KR(mach_port_set_attributes(me, p, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, MACH_PORT_LIMITS_INFO_COUNT));
  KR(mach_port_get_attributes(me, 0x4242403, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, &n));

  SECTION("sets");
  mach_port_t a = new_port(), set2 = 0;
  KR(mach_port_insert_member(me, a, set));
  KR(mach_port_insert_member(me, a, set));
  KR(mach_port_allocate(me, MACH_PORT_RIGHT_PORT_SET, &set2));
  KR(mach_port_insert_member(me, a, set2));
  mach_port_name_array_t members = 0;
  n = 0;
  KR(mach_port_get_set_status(me, set, &members, &n));
  V(n);
  V(n == 1 && members[0] == a);
  KR(mach_port_extract_member(me, a, set));
  KR(mach_port_extract_member(me, a, set));
  KR(mach_port_move_member(me, a, set));
  KR(mach_port_extract_member(me, a, set2));
  KR(mach_port_move_member(me, a, MACH_PORT_NULL));
  KR(mach_port_extract_member(me, a, set));
  KR(mach_port_insert_member(me, dead, set));
  KR(mach_port_insert_member(me, a, p));
  KR(mach_port_insert_member(me, 0x4242403, set));
  KR(mach_port_mod_refs(me, set2, MACH_PORT_RIGHT_PORT_SET, -1));
  show("set2", set2);

  SECTION("dead names");
  mach_port_t d = new_port_with_send();
  KR(mach_port_mod_refs(me, d, MACH_PORT_RIGHT_SEND, 2));
  KR(mach_port_mod_refs(me, d, MACH_PORT_RIGHT_RECEIVE, -1));
  show("d", d);
  KR(mach_port_mod_refs(me, d, MACH_PORT_RIGHT_DEAD_NAME, 1));
  show("d", d);
  KR(mach_port_mod_refs(me, d, MACH_PORT_RIGHT_SEND, -1));
  KR(mach_port_deallocate(me, d));
  show("d", d);
  KR(mach_port_mod_refs(me, d, MACH_PORT_RIGHT_DEAD_NAME, -3));
  show("d", d);
  KR(mach_port_deallocate(me, d));
  KR(mach_port_deallocate(me, MACH_PORT_NULL));
  KR(mach_port_deallocate(me, MACH_PORT_DEAD));

  SECTION("must fail");
  mach_port_t r = new_port();
  KR(mach_port_deallocate(me, r));
  KR(mach_port_mod_refs(me, r, MACH_PORT_RIGHT_SEND, 1));
  KR(mach_port_mod_refs(me, r, MACH_PORT_RIGHT_RECEIVE, 1));
  KR(mach_port_insert_right(me, r, MACH_PORT_NULL, MACH_MSG_TYPE_MAKE_SEND));
  KR(mach_port_insert_right(me, r, a, MACH_MSG_TYPE_MAKE_SEND));
  KR(mach_port_insert_right(me, r, r, 99));
  KR(mach_port_type(me, 0x4242403, &x));
  KR(mach_port_type(me, MACH_PORT_NULL, &x));
  mach_port_urefs_t refs = 0;
  KR(mach_port_get_refs(me, r, MACH_PORT_RIGHT_SEND, &refs));
  V(refs);
  KR(mach_port_get_refs(me, r, 9, &refs));
  KR(mach_port_get_refs(me, 0x4242403, MACH_PORT_RIGHT_SEND, &refs));

  SECTION("guards");
  mach_port_options_t o;
  memset(&o, 0, sizeof o);
  o.flags = MPO_CONTEXT_AS_GUARD | MPO_QLIMIT | MPO_INSERT_SEND_RIGHT;
  o.mpl.mpl_qlimit = 7;
  mach_port_t g = 0;
  KR(mach_port_construct(me, &o, 0x1234, &g));
  show("g", g);
  n = MACH_PORT_LIMITS_INFO_COUNT;
  KR(mach_port_get_attributes(me, g, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, &n));
  V(lim.mpl_qlimit);
  mach_port_context_t ctx = 0;
  KR(mach_port_get_context(me, g, &ctx));
  X(ctx);
  KR(mach_port_destruct(me, g, 0, 0x1234));
  show("g", g);
  KR(mach_port_guard(me, r, 0x77, 0));
  KR(mach_port_guard(me, r, 0x78, 0));
  KR(mach_port_unguard(me, r, 0x77));
  KR(mach_port_set_context(me, r, 0x99));
  KR(mach_port_get_context(me, r, &ctx));
  X(ctx);

  SECTION("names are reused with a new generation");
  mach_port_t first = new_port();
  mach_port_mod_refs(me, first, MACH_PORT_RIGHT_RECEIVE, -1);
  mach_port_t again = new_port();
  V(again != first);
  mach_port_mod_refs(me, again, MACH_PORT_RIGHT_RECEIVE, -1);

  SECTION("task and thread");
  V(mach_task_self() != 0);
  V(mach_host_self() != 0);
  mach_port_t th = mach_thread_self(), th2 = mach_thread_self();
  V(th == th2 && th != 0);
  KR(mach_port_deallocate(me, th));
  KR(mach_port_deallocate(me, th2));
  int pid = 0;
  KR(pid_for_task(me, &pid));
  V(pid == getpid());
  return 0;
}
