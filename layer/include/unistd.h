#pragma once
#include <gw/call.h>
#include <sys/types.h>
#define SEEK_SET 0
ssize_t read(int, void *, size_t) GW_CALL(read);
ssize_t write(int, const void *, size_t) GW_CALL(write);
int close(int) GW_CALL(close);
int pipe(int[2]) GW_CALL(pipe);
off_t lseek(int, off_t, int);
int usleep(unsigned) GW_CALL(usleep);
pid_t fork(void) GW_CALL(fork);
pid_t getpid(void);
uid_t getuid(void);
uid_t geteuid(void);
gid_t getegid(void);
void _exit(int) __attribute__((noreturn));
