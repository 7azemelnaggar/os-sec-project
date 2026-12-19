#define _GNU_SOURCE
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/capability.h>
#include <seccomp.h>
/* #include <sys/apparmor.h>  // AppArmor option: link with -lapparmor */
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
    fprintf(stderr, "confined_d: dropped to %s (uid=%u gid=%u)\n",
            user, (unsigned)uid, (unsigned)gid);
}

/* NO_NEW_PRIVS: execve can never grant privileges again (setuid binaries,
 * file capabilities, AppArmor/SELinux transitions to wider domains).
 * The kernel requires it before an unprivileged process may load seccomp. */
static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) die("prctl(PR_SET_NO_NEW_PRIVS)");
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) die_msg("NO_NEW_PRIVS not set");
}

static void install_seccomp(void)
{
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");

    /* TODO(student): seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(x), 0)
     * for each syscall the daemon needs AFTER confinement. Justify each
     * one in syscalls.md. */

    if (seccomp_load(ctx) != 0) die("seccomp_load");
    seccomp_release(ctx);
}

static void enter_mac(void)
{
    /* TODO(student): AppArmor: aa_change_profile("confined_d") or rely on
     * an attached profile and verify /proc/self/attr/current.
     * SELinux: setcon("confined_d_t") from libselinux.
     * Abort if the label is still unconfined. */
}

void confine(const struct confine_opts *o)
{
    if (!o->no_privdrop) drop_privileges(o->user);
    set_no_new_privs();
    if (!o->no_seccomp) install_seccomp();
    if (!o->no_mac) enter_mac();
}
