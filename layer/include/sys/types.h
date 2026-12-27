#pragma once
#include <stddef.h>
#include <stdint.h>
typedef int pid_t;
typedef unsigned uid_t, gid_t;
typedef long ssize_t;
typedef long long off_t;
#ifndef GW_TIMESPEC
#define GW_TIMESPEC
struct timespec { long tv_sec, tv_nsec; };
#endif
