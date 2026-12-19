#ifndef EXTRA_PROBES_H
#define EXTRA_PROBES_H
#include "../probes.h"

/* Our own probes, beyond the provided catalog. Same contract as
 * run_probe(): BLOCKED / ALLOWED, or ERROR for an unknown name. */
probe_result run_extra_probe(const char *name);

extern const char *const extra_probe_names[];   /* NULL-terminated */

#endif
