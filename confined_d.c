#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <getopt.h>
#include <stdint.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"
#include "tests/extra_probes.h"

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) die("socket");
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0)
        die("setsockopt");

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    if (inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) != 1)
        die_msg("inet_pton failed");
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

#define MAX_LINE 1024   /* longest accepted line, not counting the '\n' */

static void upcase(char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (char)toupper((unsigned char)p[i]);
}

/* Send all n bytes. Uses send() (sendto syscall) rather than write() so the
 * seccomp filter can keep write() restricted to stderr. MSG_NOSIGNAL turns a
 * vanished peer into EPIPE instead of a SIGPIPE that would kill the daemon. */
static int send_all(int fd, const char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* ECHO-UPPER for one client: reply to each line with it uppercased.
 * Returns when the client sends EOF, errors, or sends a line > MAX_LINE. */
static void handle_client(int cfd)
{
    char buf[MAX_LINE + 1];          /* one full line plus its '\n' */
    size_t len = 0;                  /* bytes of the current partial line */

    for (;;) {
        ssize_t r = recv(cfd, buf + len, sizeof buf - len, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "confined_d: recv: %s\n", strerror(errno));
            return;
        }
        if (r == 0) {                /* EOF: answer any unterminated tail */
            if (len > 0) {
                upcase(buf, len);
                send_all(cfd, buf, len);
            }
            fprintf(stderr, "confined_d: client closed (EOF)\n");
            return;
        }
        len += (size_t)r;

        size_t start = 0;
        char *nl;
        while ((nl = memchr(buf + start, '\n', len - start)) != NULL) {
            size_t end = (size_t)(nl - buf) + 1;
            upcase(buf + start, end - start);
            if (send_all(cfd, buf + start, end - start) < 0) {
                fprintf(stderr, "confined_d: send: %s\n", strerror(errno));
                return;
            }
            start = end;
        }
        memmove(buf, buf + start, len - start);
        len -= start;

        /* Buffer full and still no '\n': the line exceeds MAX_LINE bytes. */
        if (len == sizeof buf) {
            fprintf(stderr, "confined_d: line over %d bytes, closing\n", MAX_LINE);
            return;
        }
    }
}

/* Sequential accept loop: one client at a time, no fork, no threads. */
static void serve(int lfd)
{
    fprintf(stderr, "confined_d: serving\n");
    for (;;) {
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO)
                continue;
            die("accept4");
        }
        fprintf(stderr, "confined_d: client connected\n");
        handle_client(cfd);
        close(cfd);
    }
}

static int parse_port(const char *s)
{
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < 1 || v > 65535)
        die_msg("invalid port (expected 1-65535)");
    return (int)v;
}

int main(int argc, char **argv)
{
    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p':       port = parse_port(optarg); break;
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    int lfd = make_listener(port);   /* bind before dropping privileges */
    o.listen_fd = lfd;
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        if (r == PROBE_ERROR)        /* not in the provided catalog: ours? */
            r = run_extra_probe(probe);
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}


