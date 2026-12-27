#pragma once
#include <gw/call.h>
#include <sys/types.h>
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) ((s) >> 8 & 0xff)
#define WTERMSIG(s) ((s) & 0x7f)
#define WIFSIGNALED(s) (WTERMSIG(s) != 0 && WTERMSIG(s) != 0x7f)
#define WNOHANG 1
pid_t waitpid(pid_t, int *, int) GW_CALL(waitpid);
