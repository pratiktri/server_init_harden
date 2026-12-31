#!/bin/bash
# Paths and small helpers shared by the test setup
# shellcheck disable=SC2034 # The other files use these variables

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
REPO_DIR=$(dirname "$TESTS_DIR")

# Images, snapshots and VM disks. Needs about 20 GB
TEST_DIR=${TEST_DIR:-$HOME/.cache/server-init-harden-tests}
VMS_DIR=$TEST_DIR/vms

die() {
    echo "ERROR: $*" >&2
    exit 2
}

# Removes colors, cursor movements and carriage returns
strip_terminal_codes() {
    sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g; s/\x1b[()][A-Z0-9]//g' | tr -d '\r'
}

# Below the range that the system uses for outgoing connections
free_port() {
    python3 -c '
import random, socket
while True:
    port = random.randint(10000, 32000)
    try:
        with socket.socket() as s:
            s.bind(("127.0.0.1", port))
    except OSError:
        continue
    print(port)
    break'
}

check_requirements() {
    local missing=() tool
    for tool in qemu-system-x86_64 qemu-img genisoimage expect ssh ssh-keygen curl python3 xz; do
        command -v "$tool" >/dev/null || missing+=("$tool")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        echo "Debian/Ubuntu: apt install qemu-system-x86 qemu-utils genisoimage expect openssh-client curl python3 xz-utils" >&2
        die "missing tools: ${missing[*]}"
    fi
    [ -w /dev/kvm ] || die "/dev/kvm is not writable: the tests need KVM"

    SCREENSHOTS=true
    for tool in freeze rsvg-convert cwebp; do
        command -v "$tool" >/dev/null || SCREENSHOTS=false
    done
    python3 -c 'import PIL' 2>/dev/null || SCREENSHOTS=false
    if [ "$SCREENSHOTS" = false ]; then
        echo "WARNING: no screenshots, because they need freeze, rsvg-convert, cwebp and python3-pil" >&2
    fi
}
