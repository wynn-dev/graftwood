#pragma once
#include <gw/call.h>
#include <sys/types.h>
struct timeval { long tv_sec; int tv_usec; };
struct itimerval { struct timeval it_interval, it_value; };
#define ITIMER_REAL 0
int gettimeofday(struct timeval *, void *) GW_CALL(gettimeofday);
int setitimer(int, const struct itimerval *, struct itimerval *) GW_CALL(setitimer);
