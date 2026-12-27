#pragma once
#include <gw/call.h>
#include <sys/types.h>
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANON 0x1000
#define MAP_FAILED ((void *)-1)
void *mmap(void *, size_t, int, int, int, off_t) GW_CALL(mmap);
int munmap(void *, size_t) GW_CALL(munmap);
int mprotect(void *, size_t, int) GW_CALL(mprotect);
