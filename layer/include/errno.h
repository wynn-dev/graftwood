#pragma once
#include <gw/call.h>
int *errno_(void) GW_CALL(errno);
#define errno (*errno_())
