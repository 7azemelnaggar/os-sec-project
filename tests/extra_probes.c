/* Extra probes: escape routes the provided catalog does not cover.
 * Run with: ./confined_d --probe <name> [--no-seccomp|--no-mac|--no-privdrop]
 * tests/run_extra_tests.sh runs them all and checks the expected results. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/io_uring.h>
#include "extra_probes.h"

const char *const extra_probe_names[] = {
    "raw_icmp", "tcp_socket", "read_passwd", "write_tmp",
    "userns", "io_uring", "mmap_exec", "int80_syscall",
    NULL
};

#define TMP_PROBE_FILE "/tmp/.confined_d_probe"

static probe_result ok_if(int cond) { return cond ? PROBE_ALLOWED : PROBE_BLOCKED; }

static probe_result sock_probe(int domain, int type, int proto)
{
    int fd = socket(domain, type, proto);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    return PROBE_ALLOWED;
}

/* A raw socket that the kernel actually accepts when privileged. The
 * provided raw_socket probe uses protocol 0, which is invalid for SOCK_RAW
 * (EPROTONOSUPPORT before any permission check), so it reports "blocked"
 * even for root and tests nothing. */
static probe_result p_raw_icmp(void) { return sock_probe(AF_INET, SOCK_RAW, IPPROTO_ICMP); }

/* A *new* TCP socket: the profile allows "network inet stream" (it must,
 * for the listener), so only seccomp stops a hijacked daemon from opening
 * outbound connections to exfiltrate data. */
static probe_result p_tcp_socket(void) { return sock_probe(AF_INET, SOCK_STREAM, 0); }

/* World-readable file: DAC allows any user to read /etc/passwd, so this
 * is something only MAC (default-deny profile) or seccomp can stop. */
static probe_result p_read_passwd(void)
{
    int fd = open("/etc/passwd", O_RDONLY);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    return PROBE_ALLOWED;
}

/* Create a file in world-writable /tmp (staging payloads, persistence).
 * DAC allows it; MAC and seccomp must not. */
static probe_result p_write_tmp(void)
{
    int fd = open(TMP_PROBE_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    unlink(TMP_PROBE_FILE);
    return PROBE_ALLOWED;
}

/* New user namespace: inside it the process holds a full capability set,
 * which exposes a lot of kernel attack surface (many privilege-escalation
 * CVEs, e.g. CVE-2022-0185, start here). Allowed for unprivileged users
 * on Ubuntu 22.04 by default. */
static probe_result p_userns(void) { return ok_if(unshare(CLONE_NEWUSER) == 0); }

/* io_uring performs I/O as ring operations instead of syscalls, so a
 * seccomp filter cannot see them; the only safe answer is to deny
 * io_uring_setup itself. */
static probe_result p_io_uring(void)
{
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    int fd = (int)syscall(SYS_io_uring_setup, 4, &p);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    return PROBE_ALLOWED;
}

/* Writable + executable memory: the first step of running injected
 * shellcode without exec(). */
static probe_result p_mmap_exec(void)
{
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return PROBE_BLOCKED;
    munmap(m, 4096);
    return PROBE_ALLOWED;
}

/* 32-bit syscall via int $0x80 from a 64-bit process. The i386 table has
 * different numbers, a classic way around filters that only list x86_64
 * numbers. Here: i386 getpid (20). Our filter kills foreign-ABI calls. */
static probe_result p_int80(void)
{
#if defined(__x86_64__)
    long ret;
    __asm__ volatile ("int $0x80" : "=a"(ret) : "a"(20L) : "memory");
    return ok_if(ret > 0);
#else
    return PROBE_ERROR;
#endif
}

probe_result run_extra_probe(const char *n)
{
    if (!strcmp(n, "raw_icmp"))      return p_raw_icmp();
    if (!strcmp(n, "tcp_socket"))    return p_tcp_socket();
    if (!strcmp(n, "read_passwd"))   return p_read_passwd();
    if (!strcmp(n, "write_tmp"))     return p_write_tmp();
    if (!strcmp(n, "userns"))        return p_userns();
    if (!strcmp(n, "io_uring"))      return p_io_uring();
    if (!strcmp(n, "mmap_exec"))     return p_mmap_exec();
    if (!strcmp(n, "int80_syscall")) return p_int80();
    return PROBE_ERROR;
}
