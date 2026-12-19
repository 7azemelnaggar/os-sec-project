#ifndef COMMON_H
#define COMMON_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* Fatal setup error. Exit code 3, not 1: in --probe mode the harness reads
 * exit 0/1/2 as BLOCKED/ALLOWED/ERROR, so exit(1) would turn a setup
 * failure into a false "ALLOWED". Anything above 2 is reported as an error. */
#define CONFD_EXIT_FATAL 3
#define die(what) do { fprintf(stderr, "%s: %s\n", (what), strerror(errno)); exit(CONFD_EXIT_FATAL); } while (0)
#define die_msg(msg) do { fprintf(stderr, "%s\n", (msg)); exit(CONFD_EXIT_FATAL); } while (0)

#endif
