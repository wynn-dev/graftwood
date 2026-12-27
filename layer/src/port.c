// Ports, the rights to them, and the names each task gives those rights.
#include "layer.h"

// ---- Names ----

static uint32_t bucket(const struct port *p) { return (uint32_t)((uintptr_t)p >> 6) * 2654435761u >> 20; }
static mach_port_t name_of(int task, const struct entry *e) {
  return (mach_port_t)(e - ARENA->names[task]) << 8 | (uint32_t)e->gen << 2 | 3;
}
static struct entry *hash_find(int task, const struct port *p) {
  for (uint32_t i = ARENA->tasks[task].hash[bucket(p)]; i; i = ARENA->names[task][i].next)
    if (ARENA->names[task][i].port == p) return &ARENA->names[task][i];
  return 0;
}
static void hash_add(int task, struct entry *e) {
  uint32_t *h = &ARENA->tasks[task].hash[bucket(e->port)];
  e->next = *h;
  *h = (uint32_t)(e - ARENA->names[task]);
}
static void hash_remove(int task, struct entry *e) {
  uint32_t i = (uint32_t)(e - ARENA->names[task]), *h = &ARENA->tasks[task].hash[bucket(e->port)];
  while (*h && *h != i) h = &ARENA->names[task][*h].next;
  if (*h) *h = e->next;
}
static struct entry *name_new(int task) {
  struct task *t = &ARENA->tasks[task];
  uint32_t i = t->free;
  if (i) t->free = ARENA->names[task][i].next;
  else if (t->used + 1 < NAMES) i = ++t->used;
  else return 0;
  struct entry *e = &ARENA->names[task][i];
  e->gen = (e->gen + 1) & 63;
  e->port = 0;
  e->request = 0;
  e->urefs = 0;
  e->rights = 0;
  return e;
}

static void notice(struct port *to, int id, uint32_t value, struct port *carried);

static struct port *request_take(struct entry *e) {
  struct request *r = e->request;
  if (!r) return 0;
  struct request **q = &e->port->requests;
  while (*q && *q != r) q = &(*q)->next;
  if (*q) *q = r->next;
  struct port *n = r->notify;
  e->request = 0;
  block_free(r);
  return n;
}
static void name_free(int task, struct entry *e) {
  if (e->request) {
    struct port *n = request_take(e);
    notice(n, MACH_NOTIFY_PORT_DELETED, name_of(task, e), 0);
  }
  if (e->port) {
    if (e->rights & (SEND | RECEIVE | SET)) hash_remove(task, e);
    port_unref(e->port);
  }
  e->port = 0;
  e->rights = 0;
  e->next = ARENA->tasks[task].free;
  ARENA->tasks[task].free = (uint32_t)(e - ARENA->names[task]);
}
// A right to a port that has died turns into a dead name when somebody next looks at it.
static void name_settle(int task, struct entry *e) {
  if (!e->port || !e->port->dead || !(e->rights & (SEND | ONCE))) return;
  if (e->rights & SEND) hash_remove(task, e);
  port_unref(e->port);
  e->port = 0;
  if (e->rights & ONCE) e->urefs = 1;
  e->rights = DEADNAME;
}
struct entry *name_find(int task, mach_port_t name) {
  uint32_t i = name >> 8;
  if (!i || i >= NAMES) return 0;
  struct entry *e = &ARENA->names[task][i];
  if (!e->rights || name_of(task, e) != name) return 0;
  name_settle(task, e);
  return e;
}

// ---- Ports ----

struct port *port_new(enum kind kind) {
  struct port *p = block_alloc(sizeof *p);
  if (!p) return 0;
  p->kind = (uint8_t)kind;
  p->task = -1;
  p->qlimit = 5;
  return p;
}
void port_unref(struct port *p) {
  if (--p->refs == 0) block_free(p);
}
static void link_remove(struct port *port, struct port *set) {
  struct link **a = &port->links, **b = &set->links, *l;
  while ((*a)->set != set) a = &(*a)->port_next;
  l = *a;
  *a = l->port_next;
  while (*b != l) b = &(*b)->set_next;
  *b = l->set_next;
  block_free(l);
}
static struct link *link_find(struct port *port, struct port *set) {
  struct link *l = port->links;
  while (l && l->set != set) l = l->port_next;
  return l;
}

static void watch_all(struct port *p) {
  for (struct watch *w = p->watches; w; w = w->next)
    if (!w->poked) {
      w->poked = true;
      if (self.npoke == 8) watches_poke();
      self.poke[self.npoke++] = *w;
    }
}
static void port_kill(struct port *p) {
  if (p->destroyed && !p->dead) {  // somebody asked to be given the port instead
    struct port *n = p->destroyed;
    p->destroyed = 0;
    p->task = -1;
    p->refs++;
    notice(n, MACH_NOTIFY_PORT_DESTROYED, 0, p);
    return;
  }
  p->refs++;
  p->dead = true;
  p->task = -1;
  while (p->links) p->kind == K_SET ? link_remove(p->links->port, p) : link_remove(p, p->links->set);
  wake_all(&p->waiters, p->kind == K_SEMAPHORE ? KERN_TERMINATED : MACH_RCV_PORT_CHANGED);
  wake_all(&p->senders, 1);
  watch_all(p);
  for (struct request *r; (r = p->requests);) {
    struct entry *e = &ARENA->names[r->task][r->name >> 8];
    struct port *n = request_take(e);
    name_settle(r->task, e);
    e->urefs++;
    notice(n, MACH_NOTIFY_DEAD_NAME, name_of(r->task, e), 0);
  }
  if (p->no_senders) {
    struct port *n = p->no_senders;
    p->no_senders = 0;
    right_drop(n, MACH_MSG_TYPE_PORT_SEND_ONCE);
  }
  while (p->head) {
    struct msg *m = p->head;
    p->head = m->next;
    m->next = ARENA->reap;
    ARENA->reap = m;
  }
  p->tail = 0;
  p->count = 0;
  port_unref(p);
}

// ---- Rights on their way between tasks: each holds a reference ----

int port_send_kind(int d) {  // what a right becomes by being sent
  switch (d) {
    case MACH_MSG_TYPE_MOVE_RECEIVE: return MACH_MSG_TYPE_PORT_RECEIVE;
    case MACH_MSG_TYPE_MOVE_SEND: case MACH_MSG_TYPE_COPY_SEND: case MACH_MSG_TYPE_MAKE_SEND: return MACH_MSG_TYPE_PORT_SEND;
    case MACH_MSG_TYPE_MOVE_SEND_ONCE: case MACH_MSG_TYPE_MAKE_SEND_ONCE: return MACH_MSG_TYPE_PORT_SEND_ONCE;
  }
  return 0;
}

kern_return_t right_in(int task, mach_port_t name, int disposition, struct port **out) {
  if (!port_send_kind(disposition)) return KERN_INVALID_RIGHT;
  if (!MACH_PORT_VALID(name)) {
    *out = name ? DEAD : 0;
    return 0;
  }
  struct entry *e = name_find(task, name);
  if (!e) return KERN_INVALID_NAME;
  struct port *p = e->port;
  switch (disposition) {
    case MACH_MSG_TYPE_MAKE_SEND:
      if (!(e->rights & RECEIVE)) return KERN_INVALID_RIGHT;
      p->srights++;
      p->mscount++;
      break;
    case MACH_MSG_TYPE_MAKE_SEND_ONCE:
      if (!(e->rights & RECEIVE)) return KERN_INVALID_RIGHT;
      p->sorights++;
      break;
    case MACH_MSG_TYPE_MOVE_RECEIVE:
      if (!(e->rights & RECEIVE)) return KERN_INVALID_RIGHT;
      p->refs++;
      while (p->links) link_remove(p, p->links->set);
      wake_all(&p->waiters, MACH_RCV_PORT_CHANGED);
      p->task = -1;
      p->name = 0;
      e->rights &= (uint8_t)~RECEIVE;
      if (!e->rights) {
        e->rights = RECEIVE;  // so that it leaves the hash table
        name_free(task, e);
      }
      *out = p;
      return 0;
    case MACH_MSG_TYPE_MOVE_SEND_ONCE:
      if (e->rights & DEADNAME) break;
      if (!(e->rights & ONCE)) return KERN_INVALID_RIGHT;
      p->refs++;
      name_free(task, e);
      *out = p;
      return 0;
    case MACH_MSG_TYPE_MOVE_SEND:
    case MACH_MSG_TYPE_COPY_SEND:
      if (e->rights & DEADNAME) break;
      if (!(e->rights & SEND)) return KERN_INVALID_RIGHT;
      p->srights++;
      if (disposition == MACH_MSG_TYPE_MOVE_SEND) {
        p->refs++;
        p->srights--;  // the program's right itself moves
        if (--e->urefs == 0) {
          e->rights &= (uint8_t)~SEND;
          if (!e->rights) {
            e->rights = SEND;
            name_free(task, e);
          }
        } else {
          p->srights++;
        }
        *out = p;
        return 0;
      }
      break;
  }
  if (e->rights & DEADNAME) {
    if (disposition != MACH_MSG_TYPE_COPY_SEND && --e->urefs == 0) name_free(task, e);
    *out = DEAD;
    return 0;
  }
  p->refs++;
  *out = p;
  return 0;
}

mach_port_t right_out(int task, struct port *p, int type) {
  if (!REAL(p)) return p ? MACH_PORT_DEAD : MACH_PORT_NULL;
  if (p->dead) {
    right_drop(p, type);
    return MACH_PORT_DEAD;
  }
  struct entry *e = type == MACH_MSG_TYPE_PORT_SEND_ONCE ? 0 : hash_find(task, p);
  if (e) {
    if (type == MACH_MSG_TYPE_PORT_SEND) {
      if (e->rights & SEND) p->srights--;  // a task's rights under one name count once
      e->rights |= SEND;
      e->urefs++;
    }
    port_unref(p);
  } else {
    if (!(e = name_new(task))) {
      right_drop(p, type);
      return MACH_PORT_NULL;
    }
    e->port = p;  // with the reference it came with
    e->urefs = type != MACH_MSG_TYPE_PORT_RECEIVE;
    e->rights = type == MACH_MSG_TYPE_PORT_SEND ? SEND : type == MACH_MSG_TYPE_PORT_SEND_ONCE ? ONCE : RECEIVE;
    if (e->rights != ONCE) hash_add(task, e);
  }
  if (type == MACH_MSG_TYPE_PORT_RECEIVE) {
    e->rights |= RECEIVE;
    p->task = task;
    p->name = name_of(task, e);
    p->transit = 0;
  }
  return name_of(task, e);
}

void right_drop(struct port *p, int type) {
  if (!REAL(p)) return;
  if (type == MACH_MSG_TYPE_PORT_RECEIVE) {
    p->transit = 0;
    if (!p->dead) port_kill(p);
  } else if (type == MACH_MSG_TYPE_PORT_SEND) {
    if (--p->srights == 0 && p->no_senders && !p->dead) {
      struct port *n = p->no_senders;
      p->no_senders = 0;
      notice(n, MACH_NOTIFY_NO_SENDERS, p->mscount, 0);
    }
  } else if (!p->dead) {
    notice(p, MACH_NOTIFY_SEND_ONCE, 0, 0);  // which uses the right up
    return;
  } else {
    p->sorights--;
  }
  port_unref(p);
}

// ---- Queues ----

static void enqueue(struct port *p, struct msg *m) {
  m->next = 0;
  if (p->tail) p->tail->next = m;
  else p->head = m;
  p->tail = m;
  p->count++;
  if (wake_one(&p->waiters, 0)) return;
  watch_all(p);
  for (struct link *l = p->links; l; l = l->port_next) {
    if (wake_one(&l->set->waiters, 0)) return;
    watch_all(l->set);
  }
}
struct msg *port_peek(struct port *p, struct port **from) {
  if (p->kind != K_SET) {
    *from = p;
    return p->head;
  }
  for (struct link **l = &p->links; *l; l = &(*l)->set_next)
    if ((*l)->port->head) {
      *from = (*l)->port;
      return (*l)->port->head;
    }
  return 0;
}
static struct msg *dequeue(struct port *p) {
  struct msg *m = p->head;
  p->head = m->next;
  if (!p->head) p->tail = 0;
  p->count--;
  p->seqno++;
  if (p->count < p->qlimit) wake_one(&p->senders, 0);
  // Take turns: this port goes to the end of each set it is in.
  for (struct link *l = p->links; l; l = l->port_next) {
    struct link **q = &l->set->links;
    while (*q != l) q = &(*q)->set_next;
    if (!l->set_next) continue;
    *q = l->set_next;
    while (*q) q = &(*q)->set_next;
    *q = l;
    l->set_next = 0;
  }
  return m;
}

// A message from the layer itself. It uses up the send-once right it is given, and the
// receive right it carries.
static void notice(struct port *to, int id, uint32_t value, struct port *carried) {
  if (!REAL(to)) return;
  uint32_t extra = id == MACH_NOTIFY_SEND_ONCE ? 0 : carried ? 16 : 12;
  struct msg *m = to->dead ? 0 : block_alloc(sizeof *m + extra);
  if (!m) {
    to->sorights--;
    port_unref(to);
    if (carried) right_drop(carried, MACH_MSG_TYPE_PORT_RECEIVE);
    return;
  }
  m->dest = to;
  m->dest_type = MACH_MSG_TYPE_PORT_SEND_ONCE;
  m->id = id;
  m->size = (uint32_t)sizeof(mach_msg_header_t) + extra;
  if (carried) {
    m->complex = true;
    ((mach_msg_body_t *)m->body)->msgh_descriptor_count = 1;
    mach_msg_port_descriptor_t *d = (void *)(m->body + 4);
    memcpy(d, &carried, sizeof carried);
    d->type = MACH_MSG_PORT_DESCRIPTOR;
    d->disposition = MACH_MSG_TYPE_PORT_RECEIVE;
    carried->transit = to;
  } else if (extra) {
    static const uint8_t ndr[8] = {0, 0, 0, 0, 1, 0, 0, 0};
    memcpy(m->body, ndr, 8);
    memcpy(m->body + 8, &value, 4);
  }
  enqueue(to, m);
}

// ---- Messages ----

typedef union {
  mach_msg_port_descriptor_t port;
  mach_msg_ool_descriptor_t ool;
  mach_msg_ool_ports_descriptor_t ports;
} desc_t;
static uint32_t desc_size(const desc_t *d) {
  return d->port.type == MACH_MSG_PORT_DESCRIPTOR ? sizeof(mach_msg_port_descriptor_t) : sizeof(mach_msg_ool_descriptor_t);
}
#define EACH_DESC(d, b, n)                                    \
  for (uint32_t i_ = 0, n_ = (n); n_; n_ = 0)                 \
    for (desc_t *d = (void *)((char *)(b) + 4); i_ < n_; i_++, d = (void *)((char *)d + desc_size(d)))
#define COUNT(b) (((const mach_msg_body_t *)(b))->msgh_descriptor_count)

// While a message is in a queue, a descriptor holds an arena pointer in place of the
// name or address: 8 bytes in every kind of descriptor.
static void *held(const desc_t *d) {
  void *p;
  memcpy(&p, d, sizeof p);
  return p;
}
static void hold(desc_t *d, void *p) { memcpy(d, &p, sizeof p); }

void msg_destroy(struct msg *m) {
  if (m->dest) {  // its port is dead, or it never got there
    if (m->dest_type == MACH_MSG_TYPE_PORT_SEND) right_drop(m->dest, m->dest_type);
    else {
      m->dest->sorights--;
      port_unref(m->dest);
    }
  }
  right_drop(m->reply, m->reply_type);
  if (m->complex) {
    EACH_DESC(d, m->body, COUNT(m->body)) {
      void *p = held(d);
      if (d->port.type == MACH_MSG_PORT_DESCRIPTOR) {
        right_drop(p, d->port.disposition);
      } else if (p) {
        if (d->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR)
          for (uint32_t k = 0; k < d->ports.count; k++) right_drop(((struct port **)p)[k], d->ports.disposition);
        block_free(p);
      }
    }
  }
  block_free(m);
}

// Checks the descriptors and brings the memory they point to into the arena.
static mach_msg_return_t descs_fetch(uint8_t *body, uint32_t size) {
  uint32_t n = size < 4 ? 0 : COUNT(body), used = 4, i = 0;
  if (size < 4 || n > (size - 4) / 12) return MACH_SEND_MSG_TOO_SMALL;
  mach_msg_return_t r = 0;
  desc_t *d = (void *)(body + 4);
  for (; i < n; i++, d = (void *)((char *)d + desc_size(d))) {
    if (used + 12 > size || (used += desc_size(d)) > size) r = MACH_SEND_MSG_TOO_SMALL;
    else if (d->port.type > MACH_MSG_OOL_VOLATILE_DESCRIPTOR) r = MACH_SEND_INVALID_TYPE;
    if (r) break;
    if (d->port.type == MACH_MSG_PORT_DESCRIPTOR) continue;
    bool ports = d->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR;
    const void *from = d->ool.address;
    size_t len = d->ool.size;
    void *b = 0;
    if (len) {
      size_t bytes = ports ? len * 4 : len;
      lock();
      b = block_alloc(ports ? len * sizeof(struct port *) : len);
      unlock();
      if (!b) r = MACH_SEND_NO_BUFFER;
      else if (!copy_user(b, from, bytes)) r = MACH_SEND_INVALID_MEMORY;
      if (r) {
        lock();
        block_free(b);
        unlock();
        break;
      }
    }
    hold(d, b);
  }
  if (!r) return 0;
  lock();
  EACH_DESC(e, body, i) if (e->port.type != MACH_MSG_PORT_DESCRIPTOR) block_free(held(e));
  unlock();
  return r;
}
static void put_back(struct port *p, int disposition) {
  int type = port_send_kind(disposition);
  if (disposition <= MACH_MSG_TYPE_MOVE_SEND_ONCE) right_out(this_task, p, type);
  else if (type == MACH_MSG_TYPE_PORT_SEND) right_drop(p, type);
  else if (REAL(p)) {
    p->sorights--;
    port_unref(p);
  }
}
// Turns the names in the descriptors into rights; undoes everything if one is wrong.
static mach_msg_return_t descs_in(struct msg *m, struct port *dest, bool *circular) {
  uint32_t n = COUNT(m->body);
  EACH_DESC(d, m->body, n) {
    struct port *p;
    if (d->port.type == MACH_MSG_PORT_DESCRIPTOR) {
      int disp = d->port.disposition;
      if (right_in(this_task, d->port.name, disp, &p)) goto undo;
      if (disp == MACH_MSG_TYPE_MOVE_RECEIVE && REAL(p)) {
        for (struct port *q = dest; q; q = q->transit) *circular |= q == p;
        p->transit = dest;
      }
      hold(d, p);
    } else if (d->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR && held(d)) {
      struct port **a = held(d);
      mach_port_t *names = held(d);
      int disp = d->ports.disposition;
      for (uint32_t k = d->ports.count; k-- > 0;) {  // from the end: pointers are wider than names
        if (right_in(this_task, names[k], disp, &p)) {
          for (uint32_t j = k + 1; j < d->ports.count; j++) put_back(a[j], disp);
          goto undo;
        }
        a[k] = p;
      }
    }
    continue;
  undo:;
    desc_t *stop = d;
    EACH_DESC(u, m->body, n) {
      if (u == stop) break;
      if (u->port.type == MACH_MSG_PORT_DESCRIPTOR) put_back(held(u), u->port.disposition);
      else if (u->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR && held(u))
        for (uint32_t k = 0; k < u->ports.count; k++) put_back(((struct port **)held(u))[k], u->ports.disposition);
    }
    return MACH_SEND_INVALID_RIGHT;
  }
  EACH_DESC(e, m->body, n) {
    if (e->port.type == MACH_MSG_PORT_DESCRIPTOR) e->port.disposition = (unsigned char)port_send_kind(e->port.disposition);
    else if (e->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR) e->ports.disposition = (unsigned char)port_send_kind(e->ports.disposition);
  }
  return 0;
}

mach_msg_return_t msg_send(uint32_t bits, uint32_t size, mach_port_t remote, mach_port_t local, int id, const void *body,
                           int option, uint64_t deadline) {
  int rd = bits & 0x1f, ld = bits >> 8 & 0x1f;
  if (size < sizeof(mach_msg_header_t) || size & 3) return MACH_SEND_MSG_TOO_SMALL;
  if (rd < MACH_MSG_TYPE_MOVE_SEND || !port_send_kind(rd)) return MACH_SEND_INVALID_HEADER;
  if (local && (ld < MACH_MSG_TYPE_MOVE_SEND || !port_send_kind(ld))) return MACH_SEND_INVALID_HEADER;
  uint32_t n = size - (uint32_t)sizeof(mach_msg_header_t);
  bool complex = bits & MACH_MSGH_BITS_COMPLEX;
  _Alignas(8) uint8_t small[1024];
  struct msg *m = 0;
  // The bytes come in before the lock is taken; a small message costs one lock, not three.
  if (n <= sizeof small) {
    if (n && !copy_user(small, body, n)) return MACH_SEND_INVALID_DATA;
    mach_msg_return_t r = complex ? descs_fetch(small, n) : 0;
    if (r) return r;
  } else {
    lock();
    m = block_alloc(sizeof *m + n);
    unlock();
    if (!m) return MACH_SEND_NO_BUFFER;
    mach_msg_return_t r = copy_user(m->body, body, n) ? 0 : MACH_SEND_INVALID_DATA;
    if (!r && complex) r = descs_fetch(m->body, n);
    if (r) {
      lock();
      block_free(m);
      unlock();
      return r;
    }
  }
  mach_msg_return_t r = 0;
  struct port *dest = 0;
  bool too_late = false, circular = false;
  lock();
  for (;;) {
    struct entry *e = name_find(this_task, remote);
    dest = e ? e->port : 0;
    if (too_late || !dest || dest->kind != K_PORT) break;
    if (dest->count < dest->qlimit || port_send_kind(rd) == MACH_MSG_TYPE_PORT_SEND_ONCE) break;
    if (now_ns() >= deadline) {
      r = MACH_SEND_TIMED_OUT;
      break;
    }
    wait_prepare(&dest->senders, dest);
    enter();
    unlock();
    uint32_t w = wait_word(deadline, false);
    lock();
    wait_finish();
    unlock();
    leave();
    if (w == W_SIGNAL && option & MACH_SEND_INTERRUPT) r = MACH_SEND_INTERRUPTED;
    lock();
    if (r) break;
    too_late = self.thr->result != 0;  // the port died meanwhile: a success, to the sender
  }
  if (!r && !m) {
    m = block_alloc(sizeof *m + n);
    if (m) memcpy(m->body, small, n);
    else r = MACH_SEND_NO_BUFFER;
  }
  if (!r) {
    m->size = size;
    m->id = id;
    m->uid = my_uid;
    m->gid = my_gid;
    m->pid = (uint32_t)ARENA->tasks[this_task].pid;
    kern_return_t k = right_in(this_task, remote, rd, &m->dest);
    m->dest_type = (uint8_t)port_send_kind(rd);
    if (k || !m->dest || (m->dest == DEAD && !too_late) || (REAL(m->dest) && m->dest->kind != K_PORT)) {
      if (!k) put_back(m->dest, rd);
      m->dest = 0;
      r = MACH_SEND_INVALID_DEST;
    } else if (local && right_in(this_task, local, ld, &m->reply)) {
      put_back(m->dest, rd);
      r = MACH_SEND_INVALID_REPLY;
    } else {
      m->reply_type = local ? (uint8_t)port_send_kind(ld) : 0;
      if (complex && (r = descs_in(m, REAL(m->dest) ? m->dest : 0, &circular))) {
        put_back(m->dest, rd);
        if (local) put_back(m->reply, ld);
      }
    }
  }
  if (r) {
    uint8_t *b = m ? m->body : small;
    if (complex)
      EACH_DESC(d, b, COUNT(b)) if (d->port.type != MACH_MSG_PORT_DESCRIPTOR) block_free(held(d));
    block_free(m);
    unlock();
    return r;
  }
  m->complex = complex;
  if (!REAL(m->dest) || m->dest->dead || circular) {
    if (m->dest == DEAD) m->dest = 0;
    msg_destroy(m);
  } else {
    enqueue(m->dest, m);
  }
  unlock();
  return 0;
}

static const uint8_t trailer_sizes[8] = {8, 12, 20, 52, 60, 68, 68, 68};

mach_msg_return_t msg_receive(void *to, int option, uint32_t room, mach_port_t name, uint64_t deadline) {
  uint32_t trailer = trailer_sizes[option >> 24 & 7];
  struct port *p, *from = 0;
  struct msg *m;
  bool waited = false;
  lock();
  for (;;) {
    struct entry *e = name_find(this_task, name);
    if (!e || !(e->rights & (RECEIVE | SET)) || e->port->kind > K_SET) {
      unlock();
      return waited ? MACH_RCV_PORT_CHANGED : MACH_RCV_INVALID_NAME;
    }
    p = e->port;
    if ((m = port_peek(p, &from))) break;
    if (deadline != NEVER && (deadline == 0 || now_ns() >= deadline)) {
      unlock();
      return MACH_RCV_TIMED_OUT;
    }
    waited = true;
    wait_prepare(&p->waiters, p);
    enter();  // still inside after unlock, so that a signal cannot run between the two
    unlock();
    uint32_t w = wait_word(deadline, true);
    int result = 0;
    if (w != W_WOKEN) {
      lock();
      wait_finish();
      unlock();
    }
    result = self.thr->result;
    leave();  // here a waiting signal's handler runs
    if (result) return result;
    if (w == W_SIGNAL && option & MACH_RCV_INTERRUPT) return MACH_RCV_INTERRUPTED;
    lock();
  }
  if (room < m->size + trailer) {
    mach_msg_size_t size = m->size;
    if (option & MACH_RCV_LARGE) {
      wake_one(&p->waiters, 0);
    } else {
      dequeue(from);
      msg_destroy(m);
      size = 0;
    }
    unlock();
    mach_msg_header_t h = {.msgh_size = size};
    if (room >= sizeof h) copy_user(to, &h, sizeof h);
    return MACH_RCV_TOO_LARGE;
  }
  dequeue(from);
  _Alignas(8) uint8_t small[sizeof(mach_msg_header_t) + 1024 + 68];
  bool fits = m->size <= sizeof small - 68 && !m->complex;
  mach_msg_header_t h = {
      .msgh_bits = MACH_MSGH_BITS((unsigned)m->reply_type, (unsigned)m->dest_type) | (m->complex ? MACH_MSGH_BITS_COMPLEX : 0),
      .msgh_size = m->size,
      .msgh_id = m->id,
      .msgh_local_port = from->name,
  };
  struct { uint32_t type, size, seqno, sender[2], audit[8], rest[4]; } t = {
      0, trailer, from->seqno - 1, {m->uid, m->gid}, {m->uid, m->uid, m->gid, m->uid, m->gid, m->pid, 0, m->pid}, {0}};
  if (m->dest_type == MACH_MSG_TYPE_PORT_SEND) right_drop(m->dest, MACH_MSG_TYPE_PORT_SEND);
  else {
    m->dest->sorights--;
    port_unref(m->dest);
  }
  m->dest = 0;
  h.msgh_remote_port = right_out(this_task, m->reply, m->reply_type);
  uint32_t size = m->size, n = size - (uint32_t)sizeof h;
  if (fits) {
    memcpy(small + sizeof h, m->body, n);
    block_free(m);
    unlock();
    memcpy(small, &h, sizeof h);
    memcpy(small + size, &t, trailer);
    return copy_user(to, small, size + trailer) ? 0 : MACH_RCV_INVALID_DATA;
  }
  if (m->complex) {
    EACH_DESC(d, m->body, COUNT(m->body)) {
      if (d->port.type == MACH_MSG_PORT_DESCRIPTOR) {
        mach_port_t got = right_out(this_task, held(d), d->port.disposition);
        hold(d, 0);
        d->port.name = got;
      } else if (d->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR && held(d)) {
        struct port **a = held(d);
        mach_port_t *names = held(d);
        for (uint32_t k = 0; k < d->ports.count; k++) names[k] = right_out(this_task, a[k], d->ports.disposition);
      }
    }
  }
  unlock();
  // The message is ours alone now: its memory can go over without the lock.
  if (m->complex) {
    EACH_DESC(d, m->body, COUNT(m->body)) {
      void *b = held(d);
      if (d->port.type == MACH_MSG_PORT_DESCRIPTOR || !b) continue;
      size_t bytes = d->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR ? d->ports.count * 4ul : d->ool.size;
      vm_address_t at = 0;
      if (gw_vm_allocate(mach_task_self_, &at, bytes, VM_FLAGS_ANYWHERE) == 0) memcpy((void *)at, b, bytes);
      hold(d, (void *)at);
      lock();
      block_free(b);
      unlock();
    }
  }
  bool ok = copy_user(to, &h, sizeof h) && copy_user((char *)to + sizeof h, m->body, n) && copy_user((char *)to + size, &t, trailer);
  lock();
  block_free(m);
  unlock();
  return ok ? 0 : MACH_RCV_INVALID_DATA;
}

// ---- The calls ----

#define TASK_OK(t) \
  if ((t) != mach_task_self_) return KERN_INVALID_TASK  // only a task's own names, for now
#define FIND(e, name)                          \
  struct entry *e = name_find(this_task, name); \
  if (!e) return unlock(), KERN_INVALID_NAME
#define FIND_RECEIVE(e, name) \
  FIND(e, name);              \
  if (!(e->rights & RECEIVE)) return unlock(), KERN_INVALID_RIGHT
#define DONE(r)              \
  do {                       \
    kern_return_t done_ = (r); \
    unlock();                \
    return done_;            \
  } while (0)

EXPORT mach_msg_return_t gw_mach_msg(mach_msg_header_t *h, mach_msg_option_t option, mach_msg_size_t send, mach_msg_size_t room,
                                     mach_port_t from, mach_msg_timeout_t ms, mach_port_t notify) {
  (void)notify;
  uint64_t deadline = option & (MACH_SEND_TIMEOUT | MACH_RCV_TIMEOUT) ? ms ? now_ns() + ms * 1000000ull : 0 : NEVER;
  if (option & MACH_SEND_MSG) {
    if (send < sizeof *h) return MACH_SEND_MSG_TOO_SMALL;
    mach_msg_return_t r = msg_send(h->msgh_bits, send, h->msgh_remote_port, h->msgh_local_port, h->msgh_id, h + 1, option,
                                   option & MACH_SEND_TIMEOUT ? deadline : NEVER);
    if (r) return r;
    if (h->msgh_bits & MACH_MSGH_BITS_COMPLEX)
      EACH_DESC(d, h + 1, COUNT(h + 1)) {
        if (d->port.type != MACH_MSG_PORT_DESCRIPTOR && d->ool.deallocate && d->ool.size)
          gw_vm_deallocate(mach_task_self_, (vm_address_t)d->ool.address,
                           d->port.type == MACH_MSG_OOL_PORTS_DESCRIPTOR ? d->ool.size * 4ul : d->ool.size);
      }
  }
  if (option & MACH_RCV_MSG) return msg_receive(h, option, room, from, option & MACH_RCV_TIMEOUT ? deadline : NEVER);
  return 0;
}

EXPORT kern_return_t gw_port_allocate(task_t task, mach_port_right_t right, mach_port_t *out) {
  TASK_OK(task);
  if (right != MACH_PORT_RIGHT_RECEIVE && right != MACH_PORT_RIGHT_PORT_SET && right != MACH_PORT_RIGHT_DEAD_NAME)
    return KERN_INVALID_VALUE;
  mach_port_t n = 0;
  lock();
  if (right == MACH_PORT_RIGHT_DEAD_NAME) {
    struct entry *e = name_new(this_task);
    if (e) {
      e->rights = DEADNAME;
      e->urefs = 1;
      n = name_of(this_task, e);
    }
  } else {
    struct port *p = port_new(right == MACH_PORT_RIGHT_RECEIVE ? K_PORT : K_SET);
    if (p) {
      p->refs = 1;
      n = right_out(this_task, p, MACH_MSG_TYPE_PORT_RECEIVE);
      if (n && p->kind == K_SET) ARENA->names[this_task][n >> 8].rights = SET;
    }
  }
  unlock();
  if (!n) return KERN_RESOURCE_SHORTAGE;
  *out = n;
  return 0;
}

static kern_return_t refs_change(struct entry *e, mach_port_right_t right, int delta) {
  uint8_t bit = (uint8_t)(1 << right);
  if (!(e->rights & bit)) return KERN_INVALID_RIGHT;
  if (bit & (RECEIVE | SET)) {
    if (delta == 0) return 0;
    if (delta != -1) return KERN_INVALID_VALUE;
    struct port *p = e->port;
    p->refs++;
    e->rights &= (uint8_t)~bit;
    if (!e->rights) {
      e->rights = bit;
      name_free(this_task, e);
    }
    port_kill(p);
    port_unref(p);
    return 0;
  }
  if (bit & ONCE) {
    if (delta == 0) return 0;
    if (delta != -1) return KERN_INVALID_VALUE;
    struct port *p = e->port;
    p->refs++;
    name_free(this_task, e);
    right_drop(p, MACH_MSG_TYPE_PORT_SEND_ONCE);
    return 0;
  }
  if ((int64_t)e->urefs + delta < 0) return KERN_INVALID_VALUE;
  if ((int64_t)e->urefs + delta > 0xffff) return KERN_UREFS_OVERFLOW;
  e->urefs += (uint32_t)delta;
  if (e->urefs) return 0;
  struct port *p = e->port;
  if (p) p->refs++;
  e->rights &= (uint8_t)~bit;
  if (!e->rights) {
    e->rights = bit;
    name_free(this_task, e);
  }
  if (p) right_drop(p, MACH_MSG_TYPE_PORT_SEND);
  return 0;
}
EXPORT kern_return_t gw_port_mod_refs(task_t task, mach_port_t name, mach_port_right_t right, int delta) {
  TASK_OK(task);
  if (right > MACH_PORT_RIGHT_DEAD_NAME) return KERN_INVALID_VALUE;
  if (!MACH_PORT_VALID(name)) return right <= MACH_PORT_RIGHT_SEND_ONCE && right != MACH_PORT_RIGHT_RECEIVE ? 0 : KERN_INVALID_NAME;
  lock();
  FIND(e, name);
  DONE(refs_change(e, right, delta));
}
EXPORT kern_return_t gw_port_deallocate(task_t task, mach_port_t name) {
  TASK_OK(task);
  if (!MACH_PORT_VALID(name)) return 0;
  lock();
  FIND(e, name);
  mach_port_right_t right = e->rights & SEND       ? MACH_PORT_RIGHT_SEND
                            : e->rights & ONCE     ? MACH_PORT_RIGHT_SEND_ONCE
                            : e->rights & DEADNAME ? MACH_PORT_RIGHT_DEAD_NAME
                                                   : 99;
  DONE(right == 99 ? KERN_INVALID_RIGHT : refs_change(e, right, -1));
}
EXPORT kern_return_t gw_port_get_refs(task_t task, mach_port_t name, mach_port_right_t right, mach_port_urefs_t *out) {
  TASK_OK(task);
  if (right > MACH_PORT_RIGHT_DEAD_NAME) return KERN_INVALID_VALUE;
  lock();
  FIND(e, name);
  uint8_t bit = (uint8_t)(1 << right);
  *out = !(e->rights & bit) ? 0 : bit & (SEND | DEADNAME) ? e->urefs : 1;
  DONE(0);
}
EXPORT kern_return_t gw_port_type(task_t task, mach_port_t name, mach_port_type_t *out) {
  TASK_OK(task);
  lock();
  FIND(e, name);
  *out = (uint32_t)e->rights << 16;
  DONE(0);
}
EXPORT kern_return_t gw_port_insert_right(task_t task, mach_port_t name, mach_port_t right, mach_msg_type_name_t disp) {
  TASK_OK(task);
  if (!port_send_kind((int)disp)) return KERN_INVALID_RIGHT;
  if (!MACH_PORT_VALID(right)) return KERN_INVALID_NAME;
  if (disp == MACH_MSG_TYPE_MAKE_SEND_ONCE || disp == MACH_MSG_TYPE_MOVE_SEND_ONCE) return KERN_INVALID_RIGHT;
  if (name != right) {
    lock();
    FIND(e, right);
    (void)e;
    DONE(KERN_RIGHT_EXISTS);  // it is known under another name; a task cannot reach other tasks' ports here
  }
  struct port *p;
  lock();
  kern_return_t r = right_in(this_task, right, (int)disp, &p);
  if (!r) right_out(this_task, p, port_send_kind((int)disp));
  DONE(r);
}
EXPORT kern_return_t gw_port_extract_right(task_t task, mach_port_t name, mach_msg_type_name_t disp, mach_port_t *out,
                                           mach_msg_type_name_t *type) {
  TASK_OK(task);
  if (!MACH_PORT_VALID(name)) return KERN_INVALID_NAME;
  struct port *p;
  lock();
  kern_return_t r = right_in(this_task, name, (int)disp, &p);
  if (!r) {
    *type = (mach_msg_type_name_t)port_send_kind((int)disp);
    *out = right_out(this_task, p, (int)*type);
  }
  DONE(r);
}

EXPORT kern_return_t gw_port_get_attributes(task_t task, mach_port_t name, int flavor, mach_port_info_t info,
                                            mach_msg_type_number_t *n) {
  TASK_OK(task);
  lock();
  FIND_RECEIVE(e, name);
  struct port *p = e->port;
  if (flavor == MACH_PORT_LIMITS_INFO && *n >= MACH_PORT_LIMITS_INFO_COUNT) {
    ((mach_port_limits_t *)info)->mpl_qlimit = p->qlimit;
    *n = MACH_PORT_LIMITS_INFO_COUNT;
  } else if (flavor == MACH_PORT_RECEIVE_STATUS && *n >= MACH_PORT_RECEIVE_STATUS_COUNT) {
    *(mach_port_status_t *)info = (mach_port_status_t){
        .mps_pset = p->links != 0,
        .mps_seqno = p->seqno,
        .mps_mscount = p->mscount,
        .mps_qlimit = p->qlimit,
        .mps_msgcount = p->count,
        .mps_sorights = p->sorights,
        .mps_srights = p->srights != 0,
        .mps_pdrequest = p->destroyed != 0,
        .mps_nsrequest = p->no_senders != 0,
    };
    *n = MACH_PORT_RECEIVE_STATUS_COUNT;
  } else {
    DONE(KERN_FAILURE);
  }
  DONE(0);
}
EXPORT kern_return_t gw_port_set_attributes(task_t task, mach_port_t name, int flavor, mach_port_info_t info,
                                            mach_msg_type_number_t n) {
  TASK_OK(task);
  if (flavor != MACH_PORT_LIMITS_INFO || n < 1) return KERN_FAILURE;
  uint32_t limit = ((mach_port_limits_t *)info)->mpl_qlimit;
  if (limit > 1024) return KERN_INVALID_VALUE;
  lock();
  FIND_RECEIVE(e, name);
  e->port->qlimit = limit;
  if (e->port->count < limit) wake_all(&e->port->senders, 0);
  DONE(0);
}

// ---- Sets ----

static kern_return_t member(mach_port_t name, mach_port_t set, struct port **p, struct port **s) {
  struct entry *a = name_find(this_task, name), *b = name_find(this_task, set);
  if (!a || !b) return KERN_INVALID_NAME;
  if (!(a->rights & RECEIVE) || !(b->rights & SET)) return KERN_INVALID_RIGHT;
  *p = a->port;
  *s = b->port;
  return 0;
}
static kern_return_t link_add(struct port *p, struct port *s) {
  if (link_find(p, s)) return KERN_ALREADY_IN_SET;
  struct link *l = block_alloc(sizeof *l), **q = &s->links;
  if (!l) return KERN_RESOURCE_SHORTAGE;
  *l = (struct link){p, s, p->links, 0};
  p->links = l;
  while (*q) q = &(*q)->set_next;
  *q = l;
  if (p->head) {
    wake_one(&s->waiters, 0);
    watch_all(s);
  }
  return 0;
}
EXPORT kern_return_t gw_port_insert_member(task_t task, mach_port_t name, mach_port_t set) {
  TASK_OK(task);
  struct port *p, *s;
  lock();
  kern_return_t r = member(name, set, &p, &s);
  DONE(r ? r : link_add(p, s));
}
EXPORT kern_return_t gw_port_extract_member(task_t task, mach_port_t name, mach_port_t set) {
  TASK_OK(task);
  struct port *p, *s;
  lock();
  kern_return_t r = member(name, set, &p, &s);
  if (!r && !link_find(p, s)) r = KERN_NOT_IN_SET;
  if (!r) link_remove(p, s);
  DONE(r);
}
EXPORT kern_return_t gw_port_move_member(task_t task, mach_port_t name, mach_port_t set) {
  TASK_OK(task);
  struct port *p, *s = 0;
  lock();
  if (set) {
    kern_return_t r = member(name, set, &p, &s);
    if (r) DONE(r);
  } else {
    FIND_RECEIVE(e, name);
    p = e->port;
    if (!p->links) DONE(KERN_NOT_IN_SET);
  }
  while (p->links) link_remove(p, p->links->set);
  DONE(s ? link_add(p, s) : 0);
}
EXPORT kern_return_t gw_port_get_set_status(task_t task, mach_port_t set, mach_port_name_array_t *out, mach_msg_type_number_t *n) {
  TASK_OK(task);
  vm_address_t at = 0;
  uint32_t count = 0;
  lock();
  FIND(e, set);
  if (!(e->rights & SET)) DONE(KERN_INVALID_RIGHT);
  for (struct link *l = e->port->links; l; l = l->set_next) count++;
  if (gw_vm_allocate(mach_task_self_, &at, count * 4 + 4, VM_FLAGS_ANYWHERE)) DONE(KERN_RESOURCE_SHORTAGE);
  count = 0;
  for (struct link *l = e->port->links; l; l = l->set_next) ((mach_port_t *)at)[count++] = l->port->name;
  *out = (mach_port_t *)at;
  *n = count;
  DONE(0);
}

// ---- Guards ----

EXPORT kern_return_t gw_port_construct(task_t task, mach_port_options_t *o, mach_port_context_t context, mach_port_t *out) {
  uint32_t limit = o->flags & MPO_QLIMIT ? o->mpl.mpl_qlimit : 5;
  if (limit > 1024) return KERN_INVALID_VALUE;
  kern_return_t r = gw_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, out);
  if (r) return r;
  if (o->flags & MPO_INSERT_SEND_RIGHT) gw_port_insert_right(task, *out, *out, MACH_MSG_TYPE_MAKE_SEND);
  lock();
  FIND(e, *out);
  e->port->qlimit = limit;
  e->port->context = context;
  e->port->guarded = o->flags & MPO_CONTEXT_AS_GUARD;
  e->port->strict = o->flags & MPO_STRICT;
  DONE(0);
}
EXPORT kern_return_t gw_port_destruct(task_t task, mach_port_t name, mach_port_delta_t delta, mach_port_context_t guard) {
  TASK_OK(task);
  lock();
  FIND_RECEIVE(e, name);
  if (e->port->guarded && e->port->context != guard) DONE(KERN_INVALID_ARGUMENT);
  if (delta) {
    kern_return_t r = refs_change(e, MACH_PORT_RIGHT_SEND, delta);
    if (r) DONE(r);
  }
  DONE(refs_change(e, MACH_PORT_RIGHT_RECEIVE, -1));
}
EXPORT kern_return_t gw_port_guard(task_t task, mach_port_t name, mach_port_context_t guard, boolean_t strict) {
  TASK_OK(task);
  lock();
  FIND_RECEIVE(e, name);
  if (e->port->guarded || e->port->context) DONE(KERN_INVALID_ARGUMENT);
  e->port->context = guard;
  e->port->guarded = true;
  e->port->strict = strict != 0;
  DONE(0);
}
EXPORT kern_return_t gw_port_unguard(task_t task, mach_port_t name, mach_port_context_t guard) {
  TASK_OK(task);
  lock();
  FIND_RECEIVE(e, name);
  if (!e->port->guarded || e->port->context != guard) DONE(KERN_INVALID_ARGUMENT);
  e->port->guarded = e->port->strict = false;
  e->port->context = 0;
  DONE(0);
}
EXPORT kern_return_t gw_port_get_context(task_t task, mach_port_t name, mach_port_context_t *out) {
  TASK_OK(task);
  lock();
  FIND_RECEIVE(e, name);
  *out = e->port->strict ? 0 : e->port->context;
  DONE(0);
}
EXPORT kern_return_t gw_port_set_context(task_t task, mach_port_t name, mach_port_context_t context) {
  TASK_OK(task);
  lock();
  FIND_RECEIVE(e, name);
  if (e->port->strict) DONE(KERN_INVALID_ARGUMENT);
  e->port->context = context;
  DONE(0);
}

// ---- Notices ----

EXPORT kern_return_t gw_port_request_notification(task_t task, mach_port_t name, mach_msg_id_t id, mach_port_mscount_t sync,
                                                  mach_port_t notify, mach_msg_type_name_t disp, mach_port_t *previous) {
  TASK_OK(task);
  struct port *n, *old = 0;
  if (port_send_kind((int)disp) != MACH_MSG_TYPE_PORT_SEND_ONCE) return KERN_INVALID_CAPABILITY;
  lock();
  kern_return_t r = right_in(this_task, notify, (int)disp, &n);
  if (r) DONE(r == KERN_INVALID_NAME ? KERN_INVALID_NAME : KERN_INVALID_CAPABILITY);
  if (n == DEAD) n = 0;
  struct entry *e = name_find(this_task, name);
  if (id != MACH_NOTIFY_DEAD_NAME && id != MACH_NOTIFY_NO_SENDERS && id != MACH_NOTIFY_PORT_DESTROYED) r = KERN_INVALID_VALUE;
  else if (!e || (id != MACH_NOTIFY_DEAD_NAME && e->rights & DEADNAME)) r = KERN_INVALID_NAME;
  else if (id == MACH_NOTIFY_DEAD_NAME) {
    if (e->rights & DEADNAME) r = KERN_INVALID_ARGUMENT;
    else if (!(e->rights & (SEND | RECEIVE | ONCE))) r = KERN_INVALID_RIGHT;
    else {
      struct request *q = n ? block_alloc(sizeof *q) : 0;
      if (n && !q) r = KERN_RESOURCE_SHORTAGE;
      else {
        old = request_take(e);
        if (q) {
          *q = (struct request){e->port->requests, n, this_task, name};
          e->port->requests = q;
          e->request = q;
        }
      }
    }
  } else if (!(e->rights & RECEIVE)) {
    r = KERN_INVALID_RIGHT;
  } else if (id == MACH_NOTIFY_PORT_DESTROYED) {
    old = e->port->destroyed;
    e->port->destroyed = n;
  } else {
    old = e->port->no_senders;
    e->port->no_senders = 0;
    if (n && !e->port->srights && sync <= e->port->mscount) notice(n, MACH_NOTIFY_NO_SENDERS, e->port->mscount, 0);
    else e->port->no_senders = n;
  }
  if (r) right_drop(n, MACH_MSG_TYPE_PORT_SEND_ONCE);
  else *previous = right_out(this_task, old, MACH_MSG_TYPE_PORT_SEND_ONCE);
  DONE(r);
}

// ---- Semaphores ----

EXPORT kern_return_t gw_semaphore_create(task_t task, semaphore_t *out, int policy, int value) {
  TASK_OK(task);
  if (value < 0 || policy < 0 || policy > 7) return KERN_INVALID_ARGUMENT;
  lock();
  struct port *p = port_new(K_SEMAPHORE);
  if (!p) DONE(KERN_RESOURCE_SHORTAGE);
  p->value = value;
  p->task = this_task;
  p->refs = 1;
  p->srights = 1;
  *out = right_out(this_task, p, MACH_MSG_TYPE_PORT_SEND);
  DONE(*out ? 0 : KERN_RESOURCE_SHORTAGE);
}
#define FIND_SEMAPHORE(e, name)                                   \
  FIND(e, name);                                                  \
  if (e->rights & DEADNAME) return unlock(), KERN_INVALID_NAME;   \
  if (e->port->kind != K_SEMAPHORE) return unlock(), KERN_INVALID_CAPABILITY
EXPORT kern_return_t gw_semaphore_destroy(task_t task, semaphore_t name) {
  TASK_OK(task);
  lock();
  FIND_SEMAPHORE(e, name);
  if (e->port->task != this_task) DONE(KERN_INVALID_RIGHT);
  struct port *p = e->port;
  p->refs++;
  refs_change(e, MACH_PORT_RIGHT_SEND, -1);
  port_kill(p);
  port_unref(p);
  DONE(0);
}
static kern_return_t semaphore_wait_until(semaphore_t name, uint64_t deadline) {
  lock();
  FIND_SEMAPHORE(e, name);
  struct port *p = e->port;
  if (p->value > 0) {
    p->value--;
    DONE(0);
  }
  if (deadline == 0) DONE(KERN_OPERATION_TIMED_OUT);
  wait_prepare(&p->waiters, p);
  enter();
  unlock();
  uint32_t w = wait_word(deadline, false);
  if (w != W_WOKEN) {
    lock();
    wait_finish();
    unlock();
  }
  int result = self.thr->result;
  leave();
  if (result) return result;
  return w == W_WOKEN ? 0 : w == W_SIGNAL ? KERN_ABORTED : KERN_OPERATION_TIMED_OUT;
}
EXPORT kern_return_t gw_semaphore_wait(semaphore_t s) { return semaphore_wait_until(s, NEVER); }
EXPORT kern_return_t gw_semaphore_timedwait(semaphore_t s, mach_timespec_t t) {
  uint64_t ns = t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
  return semaphore_wait_until(s, ns ? now_ns() + ns : 0);
}
EXPORT kern_return_t gw_semaphore_signal(semaphore_t name) {
  lock();
  FIND_SEMAPHORE(e, name);
  if (!wake_one(&e->port->waiters, 0)) e->port->value++;
  DONE(0);
}
EXPORT kern_return_t gw_semaphore_signal_all(semaphore_t name) {
  lock();
  FIND_SEMAPHORE(e, name);
  wake_all(&e->port->waiters, 0);
  DONE(0);
}

// ---- Tasks ----

int task_new(int pid, struct port *bootstrap) {
  int i = 0;
  while (i < TASKS && ARENA->tasks[i].alive) i++;
  if (i == TASKS) return -1;
  struct task *t = &ARENA->tasks[i];
  struct port *p = port_new(K_TASK);
  if (!p) return -1;
  t->alive = 1;
  t->pid = pid;
  t->self = p;
  p->value = pid;
  p->refs = 1;
  p->srights = 1;
  if (REAL(bootstrap) && !bootstrap->dead) {
    bootstrap->refs++;
    bootstrap->srights++;
    t->bootstrap = bootstrap;
  }
  return i;
}
void watch_remove(struct watch **at) {
  struct watch *w = *at;
  *at = w->next;
  port_unref(w->port);
  block_free(w);
}
// Everything a dead process had: its threads leave their queues, its rights are given up.
void task_release(int task) {
  struct task *t = &ARENA->tasks[task];
  for (struct thr *h; (h = t->threads);) {
    t->threads = h->task_next;
    if (h->spinning) atomic_fetch_sub(&ARENA->spinners, 1);
    unlink_thr(h);
    right_drop(h->port, MACH_MSG_TYPE_PORT_RECEIVE);
    block_free(h);
  }
  // Receive rights first, so that nobody is sent notices about names that are going too.
  for (int pass = 0; pass < 2; pass++)
    for (uint32_t i = 1; i <= t->used; i++) {
      struct entry *e = &ARENA->names[task][i];
      if (!e->rights) continue;
      if (pass == 0 && REAL(e->port)) {
        for (struct watch **w = &e->port->watches; *w;) {
          if ((*w)->task == task) watch_remove(w);
          else w = &(*w)->next;
        }
        if (e->port->kind == K_SEMAPHORE && e->port->task == task && !e->port->dead) port_kill(e->port);
      }
      if (pass == 0 && !(e->rights & (RECEIVE | SET))) continue;
      struct port *p = e->port, *n = 0;
      uint8_t rights = e->rights;
      if (p) {
        p->refs++;
        if (e->request) n = request_take(e);
      }
      if (pass == 0 && rights & SEND) {
        e->rights = SEND;  // left for the second pass
      } else {
        name_free(task, e);
      }
      right_drop(n, MACH_MSG_TYPE_PORT_SEND_ONCE);
      if (!p) continue;
      if (pass == 0) {
        port_kill(p);
        port_unref(p);
      } else {
        right_drop(p, rights & SEND ? MACH_MSG_TYPE_PORT_SEND : MACH_MSG_TYPE_PORT_SEND_ONCE);
      }
    }
  right_drop(t->bootstrap, MACH_MSG_TYPE_PORT_SEND);
  if (t->self) port_kill(t->self);
  if (t->self) port_unref(t->self);
  names_forget(task);
  t->pid = 0;
  t->used = t->free = 0;
  t->self = t->bootstrap = 0;
  memset(t->hash, 0, sizeof t->hash);
  t->alive = 0;
}

EXPORT kern_return_t gw_task_get_special_port(task_t task, int which, mach_port_t *out) {
  TASK_OK(task);
  if (which != TASK_BOOTSTRAP_PORT) return KERN_INVALID_ARGUMENT;
  lock();
  struct port *p = ARENA->tasks[this_task].bootstrap;
  if (REAL(p)) {
    p->refs++;
    p->srights++;
  }
  *out = right_out(this_task, p, MACH_MSG_TYPE_PORT_SEND);
  DONE(0);
}
EXPORT kern_return_t gw_task_set_special_port(task_t task, int which, mach_port_t name) {
  TASK_OK(task);
  if (which != TASK_BOOTSTRAP_PORT) return KERN_INVALID_ARGUMENT;
  struct port *p;
  lock();
  kern_return_t r = right_in(this_task, name, MACH_MSG_TYPE_COPY_SEND, &p);
  if (r) DONE(r);
  struct port *old = ARENA->tasks[this_task].bootstrap;
  ARENA->tasks[this_task].bootstrap = p == DEAD ? 0 : p;
  right_drop(old, MACH_MSG_TYPE_PORT_SEND);
  DONE(0);
}
static mach_port_t another(struct port *p) {
  lock();
  p->refs++;
  p->srights++;
  mach_port_t n = right_out(this_task, p, MACH_MSG_TYPE_PORT_SEND);
  unlock();
  return n;
}
mach_port_t task_self_name(void) { return another(ARENA->tasks[this_task].self); }
EXPORT mach_port_t gw_host_self(void) { return another(ARENA->host); }
EXPORT mach_port_t gw_thread_self(void) { return another(self.thr->port); }
EXPORT kern_return_t gw_pid_for_task(mach_port_t name, int *out) {
  lock();
  FIND(e, name);
  if (!e->port || e->port->kind != K_TASK) DONE(KERN_FAILURE);
  *out = e->port->value;
  DONE(0);
}
