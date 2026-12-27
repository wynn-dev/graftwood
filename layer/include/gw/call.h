// Every function of the layer is exported as gw_<name>, so that it can live in one
// process with the Linux C library. These headers give programs the names they expect.
#pragma once
#define GW_CALL(name) __asm__("gw_" #name)
