#pragma once
#include <gw/call.h>
#include <stddef.h>
typedef struct _IO_FILE FILE;
extern FILE *stdout, *stderr;
#define _IOLBF 1
#define _IONBF 2
int printf(const char *, ...) __attribute__((format(printf, 1, 2)));
int fprintf(FILE *, const char *, ...) __attribute__((format(printf, 2, 3)));
int setvbuf(FILE *, char *, int, size_t);
int fflush(FILE *);
FILE *tmpfile(void);
size_t fwrite(const void *, size_t, size_t, FILE *);
int fileno(FILE *);
int fclose(FILE *) GW_CALL(fclose);
