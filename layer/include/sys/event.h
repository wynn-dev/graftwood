#pragma once
#include <gw/call.h>
#include <sys/types.h>
#define EVFILT_READ (-1)
#define EVFILT_WRITE (-2)
#define EVFILT_PROC (-5)
#define EVFILT_SIGNAL (-6)
#define EVFILT_TIMER (-7)
#define EVFILT_MACHPORT (-8)
#define EVFILT_USER (-10)

#define EV_ADD 0x1
#define EV_DELETE 0x2
#define EV_ENABLE 0x4
#define EV_DISABLE 0x8
#define EV_ONESHOT 0x10
#define EV_CLEAR 0x20
#define EV_RECEIPT 0x40
#define EV_DISPATCH 0x80
#define EV_ERROR 0x4000
#define EV_EOF 0x8000

#define NOTE_TRIGGER 0x01000000
#define NOTE_FFNOP 0x00000000
#define NOTE_FFAND 0x40000000
#define NOTE_FFOR 0x80000000
#define NOTE_FFCOPY 0xc0000000
#define NOTE_FFLAGSMASK 0x00ffffff
#define NOTE_EXIT 0x80000000
#define NOTE_EXITSTATUS 0x04000000
#define NOTE_SECONDS 0x1
#define NOTE_USECONDS 0x2
#define NOTE_NSECONDS 0x4
#define NOTE_ABSOLUTE 0x8

#define KEVENT_FLAG_IMMEDIATE 0x1

struct kevent {
  uintptr_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  intptr_t data;
  void *udata;
};
struct kevent64_s {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  uint32_t fflags;
  int64_t data;
  uint64_t udata;
  uint64_t ext[2];
};
#define EV_SET(k, a, b, c, d, e, f) (*(k) = (struct kevent){(uintptr_t)(a), (int16_t)(b), (uint16_t)(c), (d), (e), (void *)(f)})
#define EV_SET64(k, a, b, c, d, e, f, g, h) \
  (*(k) = (struct kevent64_s){(a), (int16_t)(b), (uint16_t)(c), (d), (e), (f), {(g), (h)}})
int kqueue(void) GW_CALL(kqueue);
int kevent(int, const struct kevent *, int, struct kevent *, int, const struct timespec *) GW_CALL(kevent);
int kevent64(int, const struct kevent64_s *, int, struct kevent64_s *, int, unsigned, const struct timespec *) GW_CALL(kevent64);
