#define _GNU_SOURCE
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/capability.h>
#include <fcntl.h>
#include <seccomp.h>
#include "common.h"
#include "confine.h"

/* Abort unless the process holds no capabilities at all (effective,
 * permitted, inheritable). Uses the raw syscall so we need no libcap. */
static void verify_no_capabilities(void)
{
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
    memset(data, 0, sizeof data);
    if (syscall(SYS_capget, &hdr, data) != 0) die("capget");
    for (int i = 0; i < _LINUX_CAPABILITY_U32S_3; i++)
        if (data[i].effective || data[i].permitted || data[i].inheritable)
            die_msg("capabilities still held after privilege drop");
}

/* Drop root for good. Order matters:
 *   1. setgroups(0, NULL) needs CAP_SETGID, so it must run while still root;
 *      skipping it would leave root's supplementary groups (e.g. gid 0).
 *   2. setgid() also needs privilege to set the saved GID; after setuid()
 *      we would no longer be allowed to change GIDs, and gid 0 would stay.
 *   3. setuid() last: as root it sets real, effective AND saved UID, and the
 *      kernel clears all capabilities, so nothing can be regained. */
static void drop_privileges(const char *user)
{
    errno = 0;
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user (create it: useradd --system confd)");
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;
    if (uid == 0 || gid == 0) die_msg("refusing to 'drop' to a root uid/gid");

    /* Empty the capability bounding set while we still hold CAP_SETPCAP.
     * It caps what any later execve could ever grant (file capabilities,
     * setuid-root binaries). NO_NEW_PRIVS already blocks those gains; this
     * is a second, independent barrier, and /proc shows CapBnd = 0.
     * The kernel returns EINVAL past the last capability it knows. */
    for (int cap = 0; ; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
            if (errno == EINVAL && cap > 0) break;
            die("prctl(PR_CAPBSET_DROP)");
        }
    }
    if (prctl(PR_CAPBSET_READ, CAP_SETUID, 0, 0, 0) != 0)
        die_msg("capability bounding set not cleared");

    if (setgroups(0, NULL) != 0) die("setgroups");
    if (setgid(gid) != 0)        die("setgid");
    if (setuid(uid) != 0)        die("setuid");

    /* --- verify the drop is complete and irreversible --- */
    if (setuid(0) == 0 || setgid(0) == 0)
        die_msg("privilege drop is reversible");
    if (setgroups(0, NULL) == 0)
        die_msg("setgroups still permitted after drop");

    uid_t ru, eu, su;
    gid_t rg, eg, sg;
    if (getresuid(&ru, &eu, &su) != 0) die("getresuid");
    if (getresgid(&rg, &eg, &sg) != 0) die("getresgid");
    if (ru != uid || eu != uid || su != uid) die_msg("uid not fully dropped (real/effective/saved)");
    if (rg != gid || eg != gid || sg != gid) die_msg("gid not fully dropped (real/effective/saved)");

    int ng = getgroups(0, NULL);
    if (ng < 0) die("getgroups");
    if (ng != 0) die_msg("supplementary groups not cleared");

    verify_no_capabilities();

    /* RLIMIT_NPROC = 0: an unprivileged uid that already has a process may
     * not create another, so fork/clone fail with EAGAIN even if seccomp
     * is switched off (AppArmor cannot mediate fork). Root and CAP_SYS_ADMIN/
     * CAP_SYS_RESOURCE ignore this limit, which is why it belongs to the
     * privilege-drop layer. Hard limit too, so it cannot be raised back. */
    struct rlimit zero = { 0, 0 };
    if (setrlimit(RLIMIT_NPROC, &zero) != 0) die("setrlimit(RLIMIT_NPROC)");

    fprintf(stderr, "confined_d: dropped to %s (uid=%u gid=%u)\n",
            user, (unsigned)uid, (unsigned)gid);
}

/* No core dumps and not dumpable: a seccomp kill (SIGSYS) must not write
 * client data from memory to disk, and other processes running as confd
 * must not be able to ptrace us or read /proc/<pid>/mem. */
static void disable_dumps(void)
{
    struct rlimit zero = { 0, 0 };
    if (setrlimit(RLIMIT_CORE, &zero) != 0) die("setrlimit(RLIMIT_CORE)");
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) die("prctl(PR_SET_DUMPABLE)");
}

/* NO_NEW_PRIVS: execve can never grant privileges again (setuid binaries,
 * file capabilities, AppArmor/SELinux transitions to wider domains).
 * The kernel requires it before an unprivileged process may load seccomp. */
static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("prctl(PR_SET_NO_NEW_PRIVS)");
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) die_msg("NO_NEW_PRIVS not set");
}

/* libseccomp returns -errno instead of setting errno. */
static void scmp_check(int rc, const char *what)
{
    if (rc < 0) {
        fprintf(stderr, "%s: %s\n", what, strerror(-rc));
        exit(CONFD_EXIT_FATAL);
    }
}

#define ALLOW(ctx, name, ...) \
    scmp_check(seccomp_rule_add((ctx), SCMP_ACT_ALLOW, SCMP_SYS(name), __VA_ARGS__), \
               "seccomp_rule_add(" #name ")")

/* Default-deny allowlist; see syscalls.md for the reason behind each rule.
 * Build with EXTRA_CFLAGS=-DCONFD_SECCOMP_LOG to log (not kill) unlisted
 * syscalls while developing; they appear in the kernel audit log. */
static void install_seccomp(int listen_fd, int mac_fd)
{
#ifdef CONFD_SECCOMP_LOG
    const uint32_t deny = SCMP_ACT_LOG;
#else
    const uint32_t deny = SCMP_ACT_KILL_PROCESS;
#endif
    scmp_filter_ctx ctx = seccomp_init(deny);
    if (!ctx) die_msg("seccomp_init failed");

    /* Syscalls from a foreign ABI (e.g. 32-bit int 0x80) kill the process,
     * so the filter cannot be bypassed by switching syscall tables. */
    scmp_check(seccomp_attr_set(ctx, SCMP_FLTATR_ACT_BADARCH, SCMP_ACT_KILL_PROCESS),
               "seccomp_attr_set(BADARCH)");
    /* We set NO_NEW_PRIVS ourselves (set_no_new_privs); stop libseccomp from
     * silently doing it, so a missing prctl makes seccomp_load fail. */
    scmp_check(seccomp_attr_set(ctx, SCMP_FLTATR_CTL_NNP, 0),
               "seccomp_attr_set(CTL_NNP)");

    /* accept4: only on our listening socket, only with SOCK_CLOEXEC. */
    ALLOW(ctx, accept4, 2,
          SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)listen_fd),
          SCMP_A3(SCMP_CMP_EQ, SOCK_CLOEXEC));
    /* recvfrom: plain receive (flags 0), no source-address buffer. */
    ALLOW(ctx, recvfrom, 2,
          SCMP_A3(SCMP_CMP_EQ, 0),
          SCMP_A4(SCMP_CMP_EQ, 0));
    /* sendto: reply on a connected socket only: flags MSG_NOSIGNAL, no
     * destination address (so it cannot be used to send datagrams). */
    ALLOW(ctx, sendto, 2,
          SCMP_A3(SCMP_CMP_EQ, MSG_NOSIGNAL),
          SCMP_A4(SCMP_CMP_EQ, 0));
    /* write: stderr logging only. */
    ALLOW(ctx, write, 1, SCMP_A0(SCMP_CMP_EQ, STDERR_FILENO));
    /* write: the one-time "changeprofile" request to the AppArmor attr
     * file opened before the drop (enter_mac). The fd is closed right
     * after, so this rule is unusable for the rest of the run. */
    if (mac_fd >= 0)
        ALLOW(ctx, write, 1, SCMP_A0(SCMP_CMP_EQ, (scmp_datum_t)mac_fd));
    /* close: client sockets; never stdin/stdout/stderr. */
    ALLOW(ctx, close, 1, SCMP_A0(SCMP_CMP_GT, STDERR_FILENO));
    /* exit_group: _exit()/exit() and die(). */
    ALLOW(ctx, exit_group, 0);

    scmp_check(seccomp_load(ctx), "seccomp_load");
    seccomp_release(ctx);
}

#define MAC_PROFILE "confined_d"

/* Startup step 3: open the AppArmor attr file while still root, before the
 * privilege drop and before seccomp forbids open(). Kernels with LSM
 * stacking expose attr/apparmor/current; older ones only attr/current. */
static int open_mac_attr(void)
{
    int fd = open("/proc/self/attr/apparmor/current", O_WRONLY | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT)
        fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (fd < 0) die("open AppArmor attr file");
    return fd;
}

/* Startup step 8: move this task into the confined_d profile. This is what
 * aa_change_profile() does, but libapparmor would open() the attr file
 * itself, which seccomp already forbids; so we write through the fd opened
 * earlier. The kernel switches the label synchronously: write() returning
 * the full length means we are confined. */
static void enter_mac(int fd)
{
    static const char cmd[] = "changeprofile " MAC_PROFILE;
    ssize_t n = write(fd, cmd, sizeof cmd - 1);
    if (n != (ssize_t)(sizeof cmd - 1)) {
        if (n < 0 && errno == ENOENT)
            die_msg("AppArmor profile '" MAC_PROFILE "' not loaded "
                    "(sudo apparmor_parser -r policy/usr.local.bin.confined_d)");
        die("AppArmor changeprofile");
    }
    if (close(fd) != 0) die("close AppArmor attr file");
    fprintf(stderr, "confined_d: entered AppArmor profile %s\n", MAC_PROFILE);
}

void confine(const struct confine_opts *o)
{
    int mac_fd = o->no_mac ? -1 : open_mac_attr();
    if (!o->no_privdrop) drop_privileges(o->user);
    disable_dumps();
    set_no_new_privs();
    if (!o->no_seccomp) install_seccomp(o->listen_fd, mac_fd);
    if (!o->no_mac) enter_mac(mac_fd);
}
