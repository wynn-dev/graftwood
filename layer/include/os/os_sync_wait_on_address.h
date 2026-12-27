#pragma once
#include <gw/call.h>
#include <stddef.h>
#include <stdint.h>
#define OS_SYNC_WAIT_ON_ADDRESS_NONE 0
#define OS_SYNC_WAKE_BY_ADDRESS_NONE 0
#define OS_CLOCK_MACH_ABSOLUTE_TIME 32
int os_sync_wait_on_address(void *, uint64_t, size_t, uint32_t) GW_CALL(sync_wait);
int os_sync_wait_on_address_with_timeout(void *, uint64_t, size_t, uint32_t, uint32_t, uint64_t) GW_CALL(sync_wait_timeout);
int os_sync_wake_by_address_any(void *, size_t, uint32_t) GW_CALL(sync_wake_any);
int os_sync_wake_by_address_all(void *, size_t, uint32_t) GW_CALL(sync_wake_all);
