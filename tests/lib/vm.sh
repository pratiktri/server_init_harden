#!/bin/bash
# Starts, stops and reaches VMs. A VM is a name, its files are $VMS_DIR/NAME.* and its disk is $DISKS_DIR/NAME.qcow2

KEY=$VMS_DIR/key

# $1: VM. Sets: SSH_OPTIONS, without a shared connection
ssh_options() {
    SSH_OPTIONS=(-p "$(sed -n 1p "$VMS_DIR/$1.ports")" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=30)
}

# $1: VM. Sets: ROOT_SSH, the command that reaches root in the VM
# It shares one connection that was opened before the hardening, so it still works when root can't log in anymore
root_ssh() {
    ssh_options "$1"
    ROOT_SSH=(ssh "${SSH_OPTIONS[@]}" -i "$KEY" -o ServerAliveInterval=15
        -o "ControlPath=/tmp/harden-test-${SSH_OPTIONS[1]}" root@127.0.0.1)
}

# $1: VM, $2: Command. Passes stdin on
vm_ssh() {
    local ROOT_SSH SSH_OPTIONS
    root_ssh "$1"
    "${ROOT_SSH[@]}" "$2"
}

# $1: VM, $2: Disk to start from, $3...: Extra QEMU arguments
vm_start() {
    local vm=$1 base=$2 ssh_port http_port other_port
    shift 2
    vm_delete "$vm"
    qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$DISKS_DIR/$vm.qcow2" 16G || return 1
    ssh_port=$(free_port) http_port=$(free_port) other_port=$(free_port)
    printf '%s\n' "$ssh_port" "$http_port" "$other_port" >"$VMS_DIR/$vm.ports"
    qemu-system-x86_64 -name "$vm" -enable-kvm -cpu host -m "$MEMORY" -smp 2 -display none -daemonize \
        -pidfile "$VMS_DIR/$vm.pid" -serial "file:$VMS_DIR/$vm.serial" \
        -drive "file=$DISKS_DIR/$vm.qcow2,if=virtio,cache=unsafe,discard=unmap" \
        -drive "file=$SEED,if=virtio,format=raw,readonly=on" -device virtio-rng-pci \
        -nic "user,ipv6=off,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$ssh_port-:22,hostfwd=tcp:127.0.0.1:$http_port-:80,hostfwd=tcp:127.0.0.1:$other_port-:8080" \
        "$@" || return 1
    vm_wait "$vm"
}

vm_is_running() {
    [ -f "$VMS_DIR/$1.pid" ] && kill -0 "$(cat "$VMS_DIR/$1.pid")" 2>/dev/null
}

# Waits up to 15 minutes until root can log in, and keeps that connection open
vm_wait() {
    local ROOT_SSH SSH_OPTIONS end=$((SECONDS + 900))
    root_ssh "$1"
    while [ $SECONDS -lt $end ] && vm_is_running "$1"; do
        "${ROOT_SSH[@]}" -fN -o ControlMaster=yes </dev/null >/dev/null 2>&1 && return 0
        sleep 2
    done
    return 1
}

vm_stop() {
    local ROOT_SSH SSH_OPTIONS pid
    [ -f "$VMS_DIR/$1.pid" ] || return 0
    root_ssh "$1"
    "${ROOT_SSH[@]}" -O exit >/dev/null 2>&1
    pid=$(cat "$VMS_DIR/$1.pid")
    kill "$pid" 2>/dev/null
    timeout 20 tail --pid="$pid" -f /dev/null
    rm -f "$VMS_DIR/$1.pid"
}

vm_delete() {
    vm_stop "$1"
    rm -f "$DISKS_DIR/$1.qcow2" "$VMS_DIR/$1".{ports,serial,pid}
}

# Lets root log in with the test key on first boot
# Sets: SEED, SEED_SCRIPT, SNAPSHOT. Their names change with their content, so an outdated one is never used
prepare_seed() {
    local seed_dir ca="" id
    mkdir -p "$VMS_DIR"
    [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C harden-test -f "$KEY"
    [ -z "${TEST_CA:-}" ] || ca=$(cat "$TEST_CA") || die "can't read TEST_CA"

    seed_dir=$(mktemp -d)
    printf 'instance-id: test\nlocal-hostname: server\n' >"$seed_dir/meta-data"
    {
        echo '#!/bin/sh'
        if [ -n "$ca" ]; then
            printf "cat >/tmp/test-ca.crt <<'CA'\n%s\nCA\n" "$ca"
            cat <<'EOF'
if [ "$(uname -s)" = FreeBSD ]; then
    mkdir -p /usr/local/share/certs
    cp /tmp/test-ca.crt /usr/local/share/certs/test-ca.pem
    certctl rehash
else
    for dir in /usr/local/share/ca-certificates /etc/pki/ca-trust/source/anchors /etc/pki/trust/anchors; do
        [ -d "$dir" ] && cp /tmp/test-ca.crt "$dir/"
    done
    if command -v update-ca-trust; then update-ca-trust; else update-ca-certificates; fi
fi
rm -f /tmp/test-ca.crt
EOF
        fi
        if declare -F local_first_boot >/dev/null; then
            local_first_boot "$OS" "$VERSION"
        fi
        cat <<EOF
mkdir -p -m 700 /root/.ssh
echo '$(cat "$KEY.pub")' >/root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
if command -v restorecon; then restorecon -R /root/.ssh; fi
if [ "\$(uname -s)" = FreeBSD ]; then
    echo 'PermitRootLogin prohibit-password' >>/etc/ssh/sshd_config
    service sshd restart
fi
exit 0
EOF
    } >"$seed_dir/first-boot.sh"

    id=$({
        cat "$seed_dir/first-boot.sh"
        echo "$IMAGE $PACKAGES_COMMAND"
    } | sha256sum | cut -c1-8)
    SEED=$VMS_DIR/$TARGET-$id.seed.iso
    SEED_SCRIPT=$VMS_DIR/$TARGET-$id.seed-script.iso
    SNAPSHOT=$VMS_DIR/$TARGET-$id.packages.qcow2

    # The same commands as a plain script, for FreeBSD and the scenario reboot-user-script
    cp "$seed_dir/first-boot.sh" "$seed_dir/user-data"
    make_seed "$SEED_SCRIPT" "$seed_dir"
    if [ "$FAMILY" = freebsd ]; then
        SEED=$SEED_SCRIPT
    else
        cat >"$seed_dir/user-data" <<EOF
#cloud-config
write_files:
  - path: /root/first-boot.sh
    encoding: b64
    content: $(base64 -w0 "$seed_dir/first-boot.sh")
runcmd:
  - [sh, /root/first-boot.sh]
EOF
        make_seed "$SEED" "$seed_dir"
    fi
    rm -r "$seed_dir"
}

# $1: ISO file, $2: Folder with user-data and meta-data
make_seed() {
    [ -f "$1" ] || genisoimage -quiet -V cidata -J -r -o "$1" "$2/user-data" "$2/meta-data" || die "failed to create $1"
}

# Installs the packages once, so that most scenarios skip the long installation
build_snapshot() {
    local vm=$TARGET@snapshot try pid
    [ -f "$SNAPSHOT" ] && return 0
    echo "Building the snapshot with the packages installed..."
    find "$VMS_DIR" -name "$TARGET-*.packages.qcow2" -delete
    vm_start "$vm" "$IMAGE" || die "the VM did not start, see $VMS_DIR/$vm.serial"
    for try in 1 2 3 4 5 6; do
        [ "$try" = 6 ] && die "failed to install the packages, see $RESULTS_DIR/snapshot.log"
        vm_ssh "$vm" "$PACKAGES_COMMAND" </dev/null >>"$RESULTS_DIR/snapshot.log" 2>&1 && break
        sleep 10
    done
    pid=$(cat "$VMS_DIR/$vm.pid")
    vm_ssh "$vm" 'sync; (sleep 1; shutdown -p now 2>/dev/null || poweroff) >/dev/null 2>&1 &' </dev/null
    timeout 120 tail --pid="$pid" -f /dev/null || die "the snapshot VM did not shut down"
    mv "$DISKS_DIR/$vm.qcow2" "$SNAPSHOT"
    vm_delete "$vm"
}
