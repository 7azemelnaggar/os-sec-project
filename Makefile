CC      ?= gcc
CFLAGS  ?= -O2 -g
CFLAGS  += -Wall -Wextra -Werror -std=gnu11 $(EXTRA_CFLAGS)
# No -lapparmor: the profile switch writes to /proc/self/attr directly
# (see enter_mac in confine.c), so libapparmor is not needed.
LDLIBS  := -lseccomp

PROFILE := policy/usr.local.bin.confined_d
SRCS    := confined_d.c confine.c probes.c tests/extra_probes.c
HDRS    := common.h confine.h probes.h tests/extra_probes.h

.PHONY: all test test-extra load-policy report clean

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
# Course harness first, then our own suite (tests/run_extra_tests.sh).
# Both always run; the target fails if either one does.
test: all load-policy
	@./run_tests; h=$$?; echo; tests/run_extra_tests.sh; e=$$?; \
	echo; echo "harness: $$([ $$h -eq 0 ] && echo PASS || echo FAIL)   extra: $$([ $$e -eq 0 ] && echo PASS || echo FAIL)"; \
	[ $$h -eq 0 ] && [ $$e -eq 0 ]

test-extra: all load-policy
	tests/run_extra_tests.sh

# Report.pdf from docs/report.html (needs: sudo apt install wkhtmltopdf).
report: Report.pdf

Report.pdf: docs/report.html
	wkhtmltopdf -q --page-size A4 -T 15mm -B 15mm -L 16mm -R 16mm $< $@

clean:
	rm -f confined_d run_tests *.o
