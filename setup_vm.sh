#!/usr/bin/env bash
# One-time VM setup for the OS Security project. Run with: sudo ./setup_vm.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root: sudo $0" >&2
    exit 1
fi

apt-get update
apt-get install -y build-essential libseccomp-dev apparmor-utils libapparmor-dev \
                   git strace netcat-openbsd

# Dedicated unprivileged account for the daemon (spec: not "nobody").
if ! id confd >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin confd
fi
id confd

aa-enabled
echo "setup done"
