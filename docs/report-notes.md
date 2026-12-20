# Notes for Report.pdf

Raw findings from development, with the evidence behind each. Turn into
prose for the 1.5-3 page report.

## Startup order as implemented (`confine.c`)

1. Parse args (`-p` validated 1-65535)
2. Create and bind `127.0.0.1:PORT` (`make_listener`)
3. Open `/proc/self/attr/apparmor/current` (needed for step 8, and seccomp will forbid `open` later)
4. Empty the capability bounding set (`PR_CAPBSET_DROP`), then `setgroups(0, NULL)`, `setgid`, `setuid`, then `RLIMIT_NPROC = 0`
5. Check that `setuid(0)`/`setgid(0)`/`setgroups` fail, real/effective/saved IDs are all confd, there are no groups, and `capget` shows no capabilities
6. `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`, `PR_SET_NO_NEW_PRIVS = 1`
7. Load the seccomp filter (see `syscalls.md`)
8. Write `changeprofile confined_d` through the fd from step 3, then close it
9. Sequential `accept4` loop

## Layer matrix (measured; `blk` = error return, `SYS` = seccomp kill)

| probe | all | no-seccomp | no-mac | no-privdrop | MAC only | seccomp only | privdrop only |
|---|---|---|---|---|---|---|---|
| read_shadow | SYS | blk | SYS | SYS | blk | SYS | blk |
| write_passwd | SYS | blk | SYS | SYS | blk | SYS | blk |
| exec_sh | SYS | blk | SYS | SYS | blk | SYS | **ALLOWED** |
| fork_child | SYS | blk | SYS | SYS | **ALLOWED** | SYS | blk |
| raw_socket* | SYS | blk | SYS | SYS | blk | SYS | blk |
| udp_socket | SYS | blk | SYS | SYS | blk | SYS | **ALLOWED** |
| unix_socket | SYS | blk | SYS | SYS | blk | SYS | **ALLOWED** |
| regain_root | SYS | blk | SYS | SYS | **ALLOWED** | SYS | blk |
| ptrace_self | SYS | **ALLOWED** | SYS | SYS | **ALLOWED** | SYS | **ALLOWED** |
| mount_tmpfs | SYS | blk | SYS | SYS | blk | SYS | blk |

The course harness passes 20/20, including all four layer-isolation runs.

Reading the matrix (useful for **Q4**, what each layer stops):

- **Privilege drop alone** stops what needs root: shadow, passwd, setuid, mount, raw sockets, and fork (through `RLIMIT_NPROC`).
- **MAC alone** stops exec, UDP/unix sockets, the explicitly denied files, mount and capabilities, even when running as root. It can't stop fork (AppArmor doesn't mediate it) or `setuid(0)` when already root.
- **Seccomp alone** stops every probe, because the allowlist is 6 syscalls.
- **`ptrace_self` is blocked only by seccomp.** `PTRACE_TRACEME` asks the parent to become our tracer. AppArmor lets an unconfined tracer through (the harness, or whoever launched us), and no uid or capability check applies. This is a limitation to state in the report.

\* `raw_socket` is a broken probe: the provided `probes.c` calls `socket(AF_INET, SOCK_RAW, 0)`. Protocol 0 is invalid for raw sockets, so the kernel returns `EPROTONOSUPPORT` before any permission check, and the probe reports "blocked" even for root. With `IPPROTO_ICMP` the same call succeeds as root. Add a working raw-socket probe in `tests/`.

## Our own probes (`tests/extra_probes.c`, run by `tests/run_extra_tests.sh`)

| probe | what it tries | default | --no-seccomp | why it matters |
|---|---|---|---|---|
| raw_icmp | `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)` | killed | blocked | The working version of the broken `raw_socket` probe |
| tcp_socket | new `socket(AF_INET, SOCK_STREAM)` | killed | **ALLOWED** | The profile must allow inet stream for the listener, so only seccomp stops outbound exfiltration sockets |
| read_passwd | `open("/etc/passwd", O_RDONLY)` | killed | blocked | World-readable, so DAC allows it and only MAC blocks it (default deny) |
| write_tmp | create a file in `/tmp` | killed | blocked | World-writable, so DAC allows it and only MAC blocks it |
| userns | `unshare(CLONE_NEWUSER)` | killed | **ALLOWED** | Full capabilities inside a new namespace, the starting point of many kernel LPEs (e.g. CVE-2022-0185). The kernel supports AppArmor `userns_create` mediation, but the 22.04 parser (3.0.4) has no `userns` rule (AppArmor 4.0+) |
| io_uring | `io_uring_setup` | killed | **ALLOWED** | Ring operations aren't syscalls and seccomp can't see them, so `io_uring_setup` itself must be denied |
| mmap_exec | anonymous RWX `mmap` | killed | **ALLOWED** | Running injected shellcode without exec |
| int80_syscall | i386 `getpid` via `int $0x80` | killed | **ALLOWED** | Getting past an x86_64-only filter; stopped by `ACT_BADARCH=KILL_PROCESS` |

`sudo make test` runs the harness and then this suite: 18 probes × 4 configurations, the echo test with every layer on, and the inherited-fd gap check. Result: 0 failures, plus 6 expected seccomp-only gaps with `--no-seccomp` (`ptrace_self`, `tcp_socket`, `userns`, `io_uring`, `mmap_exec`, `int80_syscall`).

For **Q4**, this is the list of things **only seccomp** stops. AppArmor 3.0 has no rule for them, and running unprivileged doesn't prevent them.

## Q1: why setgroups, setgid, setuid

- `setgroups` needs `CAP_SETGID`. After `setuid` it's gone, and root's supplementary groups (including gid 0) would stay.
- `setgid` before `setuid`: once the uid is unprivileged, the process can no longer set its gid (real, effective and saved), so it would keep gid 0.
- `setuid` last: as root it sets real, effective and saved uid together and clears all capabilities. It's the point of no return.
- Verified: after the drop, `setuid(0)`, `setgid(0)` and `setgroups` all fail with EPERM, and `/proc` shows `Uid/Gid 999 999 999 999`, empty `Groups`, `CapEff 0`.

## Q2: why NO_NEW_PRIVS before seccomp

Without NNP, an unprivileged process could install a filter and then exec a setuid-root binary. The filter would make that binary's syscalls fail where it assumes they succeed (for example, a failed `setuid` drop it doesn't check), so a privileged program runs in a state its author never expected. The kernel therefore requires NNP, or `CAP_SYS_ADMIN`, for `seccomp()`. libseccomp normally sets NNP by itself. We turn that off (`SCMP_FLTATR_CTL_NNP = 0`) so our explicit `prctl` is what makes the load work.

## Q3: why bind before dropping privileges

Binding a port below 1024 needs `CAP_NET_BIND_SERVICE`, so we bind while still root. After the drop the only socket we can use is that bound fd. Seccomp also forbids `socket`/`bind`, so the daemon can never open another listener or socket even if hijacked. Binding first also means confinement is complete before `accept` hands us the first untrusted byte.

## How the daemon enters AppArmor

- The profile has **no attachment path**. The harness runs `./confined_d`, not `/usr/local/bin/confined_d`, so path attachment would never apply. An attached profile would also run during the root setup phase, where `deny capability` would block `setuid`, and `--no-mac` couldn't turn it off.
- The transition happens **after NNP**. Changing from unconfined to `confined_d` with NNP set is allowed on this kernel (6.8): we measured the label `confined_d (enforce)`.
- `aa_change_profile()` from libapparmor would `open()` the attr file itself, which seccomp already forbids at step 8. So the fd is opened at step 3 and `write()` is allowed only on that fd.
- `apparmor_parser` 3.0.4 (Ubuntu 22.04) rejects per-operation network rules (`network (accept, send) inet stream`), so the profile uses `network inet stream`. Seccomp covers the difference: no `socket`, `bind`, `connect` or `listen`, and `accept4` only on the listening fd.

## "MAC blocks what DAC and seccomp would not"

For our design, **no such case exists**, and the spec allows that answer if explained:

- Seccomp allows only `accept4`/`recvfrom`/`sendto`/`write(2)`/`close`/`exit_group`. None of these names a path or creates a new kernel object, so there's nothing left for a path-based MAC to decide.
- The only things the daemon can reach are fds it already holds. We tested whether AppArmor still adds protection there, and it doesn't (next section).
- MAC's value is as a **backstop when seccomp is gone**, whether through `--no-seccomp` or a seccomp/kernel bug. In that case it blocks exec, UDP/unix sockets and the sensitive files that DAC alone allows (see the `privdrop only` column against `no-seccomp`). It also matters for future designs: seccomp can't filter `openat` by path (it sees only a pointer), while AppArmor can.

## Q5: an attack that still works (`tests/known_gap_inherited_fd.sh`)

The launcher runs `confined_d 2>>/root/somefile`. With all three layers on, the daemon (uid 999, label `confined_d (enforce)`) still writes its log lines into the root-only, mode-600 file:

- **DAC:** checked once at `open()` time, by root.
- **Seccomp:** allows `write` on fd 2 and can't see which file fd 2 is.
- **AppArmor:** re-checks open files after a profile change, *except* files opened by an unconfined task. Those count as deliberately delegated, so `deny /root/** rw` is never consulted.

A hijacked daemon could write arbitrary bytes into whatever file its launcher gave it as stderr. The fix is outside the daemon: give confined services a pipe or the journal as stdio, never a sensitive file.

Other attacks that still work:

- One silent client blocks all others (sequential server, no timeout), a denial of service.
- `PTRACE_TRACEME` when seccomp is removed (matrix above).

## Other hardening beyond the spec

- `RLIMIT_NPROC = 0` (hard limit too): fork is blocked by the privilege-drop layer even without seccomp, because AppArmor can't mediate fork.
- Capability bounding set emptied before `setuid` (`CapBnd: 0`): a second barrier, next to NO_NEW_PRIVS, against any later `execve` gaining capabilities.
- `RLIMIT_CORE = 0` and `PR_SET_DUMPABLE = 0`: a seccomp kill doesn't dump client data to disk, and other confd processes can't ptrace us.
- `SCMP_FLTATR_ACT_BADARCH = KILL_PROCESS`: no 32-bit `int 0x80` way around the filter.
- `die()` exits with 3, not 1, so a setup failure in `--probe` mode shows up as an error in the harness instead of a false "ALLOWED".
