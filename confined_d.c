#define _GNU_SOURCE
#include <arpa/inet.h>
#include <getopt.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

static void serve(int lfd)
{
    /* TODO(student): accept loop (sequential or poll).
     * For each line, reply with it uppercased. Close the client on EOF or
     * on a line over 1024 bytes. No fork/threads. Log to stderr only. */
    (void)lfd;
    for (;;) pause();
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
        case 'p':       port = atoi(optarg);  break;
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    int lfd = make_listener(port);   /* bind before dropping privileges */
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}


