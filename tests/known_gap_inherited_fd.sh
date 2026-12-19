#!/usr/bin/env bash
# KNOWN GAP (report Q5): writing through an inherited file descriptor.
#
# A careless launcher starts the daemon with stderr appended to a root-only
# file under /root. All three layers are on, yet the confined daemon (uid
# confd, profile confined_d) can still write to that file:
#   * DAC checked permissions once, at open() time (done by root), and does
#     not re-check an fd that is already open;
#   * seccomp allows write() on fd 2 (our logging rule) and cannot see which
#     file fd 2 refers to;
#   * AppArmor does re-check open files after a profile change, but skips
#     files opened while the task was unconfined: the kernel treats them as
#     deliberately handed over ("delegated") by the unconfined opener. The
#     profile's "deny /root/** rw" is therefore never consulted.
#
# Lesson: the confinement is only as good as the fds it starts with. Fix
# outside the daemon: never point a confined service's stdio at sensitive
# files (systemd's StandardError=journal, or a pipe, has no path to abuse).
#
# The script PASSES when it confirms the gap exists (so a future kernel or
# design change that closes it is noticed too).
#
# Run as root from the repo root, with the profile loaded:
#   sudo tests/known_gap_inherited_fd.sh
set -u
cd "$(dirname "$0")/.." || exit 1
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }

F=/root/confd_gap_demo.log
rm -f "$F"
install -m 600 -o root -g root /dev/null "$F"

./confined_d -p 9710 2>>"$F" &
pid=$!
sleep 0.5
label=$(cat /proc/$pid/attr/current 2>/dev/null)
uid=$(awk '/^Uid:/{print $3}' /proc/$pid/status 2>/dev/null)
kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

echo "daemon ran as uid=$uid with label: $label"
echo "target: $F ($(stat -c '%a %U:%G' "$F"))"
echo "contents:"; sed 's/^/   /' "$F"

if grep -q "serving" "$F" && [ "$uid" != "0" ] && [[ "$label" == confined_d* ]]; then
    echo "GAP CONFIRMED  confined, unprivileged daemon wrote into a root-only file via inherited fd 2"
    rc=0
else
    echo "GAP NOT REPRODUCED  (closed by a kernel/design change? re-check the report)"
    rc=1
fi
rm -f "$F"
exit $rc
