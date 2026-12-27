#pragma once
#include <mach/mach.h>
kern_return_t semaphore_wait(semaphore_t) GW_CALL(semaphore_wait);
kern_return_t semaphore_timedwait(semaphore_t, mach_timespec_t) GW_CALL(semaphore_timedwait);
kern_return_t semaphore_signal(semaphore_t) GW_CALL(semaphore_signal);
kern_return_t semaphore_signal_all(semaphore_t) GW_CALL(semaphore_signal_all);
