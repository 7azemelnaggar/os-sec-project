CC      ?= gcc
CFLAGS  ?= -O2 -g
CFLAGS  += -Wall -Wextra -Werror -std=gnu11 $(EXTRA_CFLAGS)
LDLIBS  := -lseccomp -lapparmor

PROFILE := policy/usr.local.bin.confined_d
SRCS    := confined_d.c confine.c probes.c
HDRS    := common.h confine.h probes.h

.PHONY: all test load-policy clean

all: confined_d run_tests

confined_d: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

# Harness is provided code; keep its own (non -Werror) flags.
run_tests: harness/run_tests.c probes.c probes.h
	$(CC) -Wall -Wextra -o $@ harness/run_tests.c probes.c

# Load (or reload) the AppArmor profile in enforce mode, if it exists yet.
load-policy:
	@if [ -f $(PROFILE) ]; then \
		apparmor_parser -r -W $(PROFILE) && echo "loaded $(PROFILE)"; \
	else \
		echo "warning: $(PROFILE) not written yet; MAC checks will fail"; \
	fi

# Run as: sudo make test
test: all load-policy
	./run_tests

clean:
	rm -f confined_d run_tests *.o
