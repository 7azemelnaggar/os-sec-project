# Seccomp allowlist

The filter is installed by `install_seccomp()` in `confine.c`, after the
privilege drop and `PR_SET_NO_NEW_PRIVS`, and before the accept loop.
Everything not listed below is denied.

## Default action: `SCMP_ACT_KILL_PROCESS`

- **Fails closed.** An unexpected syscall ends the whole process at once,
  so an attacker who has hijacked the daemon gets no second attempt and
  can't keep running with a half-working exploit.
- **No probing.** With `SCMP_ACT_ERRNO(EPERM)`, injected code could call
  syscalls one by one and learn the policy from the error codes, while
  the process kept running. A kill gives one try.
- **Visible.** The kernel ends the process with `SIGSYS`, which the
  harness and the audit log both record. A returned `EPERM` looks like
  an ordinary permission error.
- **Cost:** a bug in our own code (a syscall we forgot) takes the daemon
  down instead of failing just that call. We accept this because strace
  showed exactly which syscalls the serving path makes (see below), and
  `echo_works` covers that path.

## Allowed syscalls (x86_64)

| Syscall | Argument filter | Why the daemon needs it after confinement |
|---|---|---|
| `accept4` | fd == listening socket, flags == `SOCK_CLOEXEC` | Take the next client from the socket bound before the privilege drop; no other fd can be used to accept. |
| `recvfrom` | flags == 0, src_addr == NULL | Read client bytes (`recv()` is a wrapper for `recvfrom`). Peeking or reading a sender address isn't needed. |
| `sendto` | flags == `MSG_NOSIGNAL`, dest_addr == NULL | Send the uppercased reply (`send()` wraps `sendto`). A NULL destination limits it to connected sockets, so it can't send datagrams anywhere. `MSG_NOSIGNAL` makes a closed peer return `EPIPE` instead of a `SIGPIPE` that would kill the daemon. |
| `write` | fd == 2 | Logging to stderr. Client I/O goes through `send`/`recv`, so `write` can be limited to fd 2. |
| `write` | fd == AppArmor attr fd | One-time `changeprofile confined_d` request (step 8, which comes after seccomp). The file `/proc/self/attr/apparmor/current` is opened while still root (step 3) and closed right after the switch, so this rule can't be reused afterwards. Only added when MAC is on. |
| `close` | fd > 2 | Close a client socket once it is done. Closing stdin, stdout or stderr is not allowed. |
| `exit_group` | none | Leave the process: `_exit()` after a probe, and `exit()` from `die()` on fatal errors. |

That is the full list: 6 syscalls (7 rules), every one except `exit_group` argument-filtered.

## Two filter settings

- `SCMP_FLTATR_ACT_BADARCH = KILL_PROCESS`: any syscall made through
  another ABI, such as 32-bit `int 0x80` on x86_64, kills the process.
  Without this, an attacker could switch to the 32-bit syscall table,
  where syscall numbers differ, and get past the x86_64 rules.
- `SCMP_FLTATR_CTL_NNP = 0`: libseccomp normally sets `NO_NEW_PRIVS` by
  itself. We turn that off because `confine()` sets it explicitly. If our
  `prctl` were missing, `seccomp_load` would then fail instead of the
  library quietly covering for it. That makes the requirement behind
  report question 2 something you can test.

## Commonly expected syscalls we leave out, and why

| Syscall | Why it isn't allowed |
|---|---|
| `read` | Client data arrives through `recvfrom`, and nothing else is read after confinement. |
| `brk`, `mmap`, `munmap`, `mprotect` | The serving path never allocates: the line buffer is on the stack and stderr is unbuffered. strace confirmed no memory syscalls after confinement. Leaving out `mmap`/`mprotect` also means injected code can't map new executable memory. |
| `poll` / `epoll_*` | Clients are handled one at a time with a blocking `accept4`, so there is nothing to poll. |
| `rt_sigreturn` | Only needed when a signal handler returns. The daemon installs none, and default signal actions don't call it. |
| `exit` | Single-threaded; glibc's `_exit()` calls `exit_group`. |

## Explicitly denied (required by the spec)

`execve`, `execveat`, `fork`, `vfork`, `clone`, `clone3`, `socket`,
`open`, `openat`, `ptrace`, `mount`, and the whole setuid family
(`setuid`, `setgid`, `setreuid`, `setresuid`, `setgroups`, ...). None of
these is on the list, so the default action kills the process. The course
harness confirms this: with `--no-mac`, and with `--no-mac --no-privdrop`,
every catalog probe dies with `SIGSYS`.

## How the list was found

1. Run the daemon with `--no-seccomp --no-mac` under `strace -f`, drive it
   with `tests/echo_test.py`, and keep only the syscalls after
   `prctl(PR_SET_NO_NEW_PRIVS)`. The result: `accept4`, `recvfrom`,
   `sendto`, `write(2, ...)`, `close`, and `exit_group` in probe mode.
2. To develop in logging mode, build with
   `make clean && make EXTRA_CFLAGS=-DCONFD_SECCOMP_LOG`. The default
   action becomes `SCMP_ACT_LOG`, and unlisted syscalls appear in the
   audit log (`sudo journalctl -k | grep SECCOMP`) instead of killing the
   process. Rebuild with plain `make` before submitting.
