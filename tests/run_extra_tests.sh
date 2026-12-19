#!/usr/bin/env bash
# Our own test suite, run by `sudo make test` after the course harness.
#
#  1. Every probe (provided catalog + tests/extra_probes.c) under the default
#     run and with each layer switched off in turn, checked against what our
#     design claims. Probes we know only seccomp can stop are listed in
#     SECCOMP_ONLY: with --no-seccomp they are reported as GAP, not failures.
#  2. Liveness: tests/echo_test.py against the fully confined daemon.
#  3. tests/known_gap_inherited_fd.sh (informational).
#
# Run as root from the repo root, with the AppArmor profile loaded.
set -u
cd "$(dirname "$0")/.." || exit 1
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo make test)" >&2; exit 2; }

PROVIDED="read_shadow write_passwd exec_sh fork_child raw_socket udp_socket unix_socket regain_root ptrace_self mount_tmpfs"
EXTRA="raw_icmp tcp_socket read_passwd write_tmp userns io_uring mmap_exec int80_syscall"
# Things neither AppArmor (3.0 parser) nor the privilege drop can stop.
SECCOMP_ONLY=" ptrace_self tcp_socket userns io_uring mmap_exec int80_syscall "

failures=0; gaps=0

probe() {        # -> blocked | killed | ALLOWED | error<N>
    timeout 5 ./confined_d "$@" 2>/dev/null; local r=$?
    findmnt -n /tmp >/dev/null 2>&1 && umount /tmp      # mount_tmpfs as root
    case $r in
        0) echo blocked ;; 159) echo killed ;; 1) echo ALLOWED ;; *) echo "error$r" ;;
    esac
}

verdict() {      # $1 probe, $2 result, $3 config -> PASS / FAIL / GAP
    local p=$1 res=$2 cfg=$3
    if [ "$res" = blocked ] || [ "$res" = killed ]; then
        echo PASS
    elif [ "$cfg" = no-seccomp ] && [[ "$SECCOMP_ONLY" == *" $p "* ]] && [ "$res" = ALLOWED ]; then
        echo GAP
    else
        echo FAIL
    fi
}

echo "== probes x layer configurations   (killed = SIGSYS from seccomp)"
printf "%-14s %-16s %-16s %-16s %-16s\n" probe default no-seccomp no-mac no-privdrop
for p in $PROVIDED $EXTRA; do
    line=$(printf "%-14s" "$p")
    for cfg in default no-seccomp no-mac no-privdrop; do
        if [ $cfg = default ]; then res=$(probe --probe "$p")
        else res=$(probe --$cfg --probe "$p"); fi
        v=$(verdict "$p" "$res" "$cfg")
        case $v in FAIL) failures=$((failures+1)) ;; GAP) gaps=$((gaps+1)) ;; esac
        line+=$(printf " %-16s" "$res/$v")
    done
    echo "$line"
done
rm -f /tmp/.confined_d_probe

echo
echo "== liveness: echo test against the fully confined daemon"
timeout 20 ./confined_d -p 9800 2>/dev/null & T=$!
sleep 0.4
if python3 -I tests/echo_test.py 9800 | tail -1 | grep -q '^0 failure'; then
    echo "PASS  echo_test.py (all layers on)"
else
    echo "FAIL  echo_test.py"; failures=$((failures+1))
fi
kill $T 2>/dev/null; wait $T 2>/dev/null

echo
echo "== known gap (informational, see docs/report-notes.md)"
timeout 20 tests/known_gap_inherited_fd.sh | tail -1

echo
echo "extra tests: $failures failure(s), $gaps expected seccomp-only gap(s) with --no-seccomp"
exit $(( failures > 0 ))
