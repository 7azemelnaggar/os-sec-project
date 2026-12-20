CC      ?= gcc
CFLAGS  ?= -O2 -g
CFLAGS  += -Wall -Wextra -Werror -std=gnu11 $(EXTRA_CFLAGS)
# No -lapparmor: the profile switch writes to /proc/self/attr directly
# (see enter_mac in confine.c), so libapparmor is not needed.
LDLIBS  := -lseccomp

PROFILE := policy/usr.local.bin.confined_d
SRCS    := confined_d.c confine.c probes.c tests/extra_probes.c
HDRS    := common.h confine.h probes.h tests/extra_probes.h

.PHONY: all test test-extra preflight load-policy report clean

all: confined_d run_tests

confined_d: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

# Harness is provided code; keep its own (non -Werror) flags.
run_tests: harness/run_tests.c probes.c probes.h
	$(CC) -Wall -Wextra -o $@ harness/run_tests.c probes.c

# Fail early with a clear message instead of 20 confusing "error" results
# when the machine is not set up (see setup_vm.sh).
preflight:
	@[ "$$(id -u)" -eq 0 ] || { echo "error: run as root: sudo make test" >&2; exit 1; }
	@id confd >/dev/null 2>&1 || { echo "error: user 'confd' does not exist; run: sudo ./setup_vm.sh" >&2; exit 1; }
	@command -v apparmor_parser >/dev/null || { echo "error: apparmor_parser missing; run: sudo ./setup_vm.sh" >&2; exit 1; }
	@aa-enabled -q 2>/dev/null || { echo "error: AppArmor is not enabled in this kernel" >&2; exit 1; }

# Load (or reload) the AppArmor profile in enforce mode. Needed after every
# reboot: the daemon refuses to start if the profile is not loaded.
load-policy: preflight
	apparmor_parser -r -W $(PROFILE)
	@echo "loaded $(PROFILE) (enforce)"

# Run as: sudo make test
# Course harness first, then our own suite (tests/run_extra_tests.sh).
# Both always run; the target fails if either one does.
test: preflight all load-policy
	@./run_tests; h=$$?; echo; tests/run_extra_tests.sh; e=$$?; \
	echo; echo "harness: $$([ $$h -eq 0 ] && echo PASS || echo FAIL)   extra: $$([ $$e -eq 0 ] && echo PASS || echo FAIL)"; \
	[ $$h -eq 0 ] && [ $$e -eq 0 ]

test-extra: preflight all load-policy
	tests/run_extra_tests.sh

# Report.pdf from docs/report.html (needs: sudo apt install wkhtmltopdf).
report: Report.pdf

Report.pdf: docs/report.html
	wkhtmltopdf -q --page-size A4 -T 15mm -B 15mm -L 16mm -R 16mm $< $@

clean:
	rm -f confined_d run_tests *.o
