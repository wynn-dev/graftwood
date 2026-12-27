#pragma once
#include <gw/call.h>
#define AF_UNIX 1
#define SOCK_STREAM 1
int socketpair(int, int, int, int[2]) GW_CALL(socketpair);
