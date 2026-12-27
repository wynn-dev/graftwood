#pragma once
#include <gw/call.h>
#include <sys/types.h>
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 6
int clock_gettime(int, struct timespec *) GW_CALL(clock_gettime);
