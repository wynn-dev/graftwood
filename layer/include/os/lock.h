#pragma once
#include <gw/call.h>
#include <stdbool.h>
#include <stdint.h>
typedef struct { uint32_t owner; } os_unfair_lock;
#define OS_UNFAIR_LOCK_INIT ((os_unfair_lock){0})
void os_unfair_lock_lock(os_unfair_lock *) GW_CALL(unfair_lock);
void os_unfair_lock_unlock(os_unfair_lock *) GW_CALL(unfair_unlock);
bool os_unfair_lock_trylock(os_unfair_lock *) GW_CALL(unfair_trylock);
