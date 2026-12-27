#pragma once
typedef long sigjmp_buf[64];
int sigsetjmp_(sigjmp_buf, int) __asm__("__sigsetjmp") __attribute__((returns_twice));
void siglongjmp(sigjmp_buf, int) __attribute__((noreturn));
#define sigsetjmp sigsetjmp_
