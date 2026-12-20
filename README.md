# confined_d: a TCP daemon confined by three independent layers

OS Security final project, Fall 2026, Faculty of Computers and Data Sciences, Alexandria University.
Team: Hazem ElNaggar, Jana ElDesouky, Aly Salem, Bassem Hussien, Ahmed Ibrahim.

`confined_d` listens on `127.0.0.1:9000` and replies to every line with the same line in upper case
(ECHO-UPPER). Before it accepts the first client, it confines itself with three layers. Each layer
holds on its own even if another is switched off:

1. **Privilege drop:** `setgroups`, `setgid`, `setuid` to the dedicated user `confd`, verified to be
   irreversible. All capabilities and the bounding set are cleared, and `RLIMIT_NPROC=0`.
2. **Seccomp:** a default-deny (`KILL_PROCESS`) allowlist of six syscalls, argument-filtered
   (see [syscalls.md](syscalls.md)).
3. **AppArmor:** the profile [policy/usr.local.bin.confined_d](policy/usr.local.bin.confined_d),
   which the daemon enters itself after setup, in enforce mode.

## Requirements

Ubuntu 22.04 or newer with AppArmor enabled. Use a VM, not your main machine: a bad profile can lock you
out of services. One-time setup installs the build tools and creates the `confd` user:

```sh
sudo ./setup_vm.sh
```

That runs, in short: `apt install build-essential libseccomp-dev apparmor-utils git strace netcat-openbsd`
and `useradd --system --no-create-home --shell /usr/sbin/nologin confd`.

## Build and test

```sh
make              # builds confined_d (-Wall -Wextra -Werror) and the course harness run_tests
sudo make test    # loads the AppArmor profile, runs the course harness, then our own suite
make clean
```

`sudo make test` prints the harness table (20 checks), then a probe × layer table from
[tests/run_extra_tests.sh](tests/run_extra_tests.sh), and ends with `harness: PASS   extra: PASS`.
It stops early with a clear message if it isn't run as root, if `confd` is missing, or if AppArmor
is off.

Build by hand (what `make` runs):

```sh
gcc -O2 -g -Wall -Wextra -Werror -std=gnu11 -o confined_d \
    confined_d.c confine.c probes.c tests/extra_probes.c -lseccomp
gcc -Wall -Wextra -o run_tests harness/run_tests.c probes.c
```

## Running the daemon

```sh
sudo apparmor_parser -r policy/usr.local.bin.confined_d   # once after every reboot
sudo ./confined_d                 # port 9000; -p PORT to change it
printf 'hello\n' | nc -q1 127.0.0.1 9000                   # -> HELLO
```

The daemon must start as root: it binds the socket and drops privileges itself. If the profile isn't
loaded, it refuses to start and says so.

### Test-only switches

```sh
sudo ./confined_d --probe NAME     # confine, run one probe, exit 0=blocked 1=allowed 2=unknown
sudo ./confined_d --no-seccomp ... # disable one layer (for the layer-isolation tests only)
sudo ./confined_d --no-mac ...
sudo ./confined_d --no-privdrop ...
```

The default invocation always applies all three layers. Probe names: the course catalog in `probes.c`
(`read_shadow`, `exec_sh`, `udp_socket`, ...) and ours in `tests/extra_probes.c` (`raw_icmp`,
`tcp_socket`, `read_passwd`, `write_tmp`, `userns`, `io_uring`, `mmap_exec`, `int80_syscall`). A probe
killed by seccomp exits with `SIGSYS` ("Bad system call", status 159). That also counts as blocked.

## Repository layout

| Path | Contents |
|---|---|
| `confined_d.c` | Argument parsing, listening socket, ECHO-UPPER loop, `--probe` dispatch |
| `confine.c`, `confine.h` | The three layers, applied in the required startup order |
| `common.h` | `die()` helpers (fatal errors exit 3, so the harness never reads them as "allowed") |
| `probes.c`, `probes.h`, `harness/` | Course-provided probes and test harness (unchanged) |
| `policy/usr.local.bin.confined_d` | AppArmor profile (no attachment path; the daemon switches into it) |
| `policy/bonus/usr.bin.ping` | Bonus: AppArmor profile for `/usr/bin/ping` |
| `syscalls.md` | The seccomp allowlist, with the reason for every rule |
| `tests/` | Our 8 extra probes, the suite runner, the echo protocol test, the inherited-fd gap test |
| `Report.pdf` | Design write-up (built from `docs/report.html` with `make report`) |
| `docs/report-notes.md` | Development notes and the measured data behind the report |
| `setup_vm.sh` | One-time VM setup |

## Rebuilding the report

```sh
sudo apt install wkhtmltopdf
make report
```
