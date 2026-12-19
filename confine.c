#define _GNU_SOURCE
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <seccomp.h>
/* #include <sys/apparmor.h>  // AppArmor option: link with -lapparmor */
#include "common.h"
#include "confine.h"

static void drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");

    /* TODO(student): setgroups(0, NULL), then setgid, then setuid.
     * Check every return value. Then verify setuid(0) and setgid(0) FAIL,
     * and that getresuid/getresgid show no saved root IDs. */
    (void)pw;
}

static void set_no_new_privs(void)
{
    /* TODO(student): prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), checked. */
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
