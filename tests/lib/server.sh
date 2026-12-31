#!/bin/bash
# Checks a hardened server like its owner would: with only the passwords and keys the script printed
# shellcheck disable=SC2016 # Commands in single quotes run on the server

# Reads the credentials from the screen
# Sets: USER_PASSWORD, ROOT_PASSWORD, KEYS_DIR, OWNER_SSH
read_credentials() {
    local text
    text=$(strip_terminal_codes <"$SCREEN")
    ROOT_PASSWORD=$(sed -n 's/^New password for root: //p' <<<"$text")
    USER_PASSWORD=$(sed -n 's/^New user password: //p' <<<"$text")
    PASSPHRASE=$(sed -n 's/^SSH key passphrase.*: //p' <<<"$text" | tail -n 1)
    KEYS_DIR=$(mktemp -d)
    # The script prints the keys twice, take the summary at the end. The first key is Ed25519, the second post-quantum
    awk -v dir="$KEYS_DIR" '/^New user:/ { summary = 1 }
        summary && /BEGIN OPENSSH/ { n++; copy = 1 }
        copy { print > (dir "/key" n) }
        /END OPENSSH/ { copy = 0 }' <<<"$text"
    if [ ! -f "$KEYS_DIR/key1" ]; then
        record FAIL "the script printed the credentials" "no private key at the end of the output"
        return 1
    fi
    chmod 600 "$KEYS_DIR"/*
    if ssh-keygen -q -p -P "$PASSPHRASE" -N '' -f "$KEYS_DIR/key1" >/dev/null 2>&1; then
        record PASS "the Ed25519 key unlocks with the passphrase"
    else
        record FAIL "the Ed25519 key unlocks with the passphrase" "ssh-keygen refused it"
        return 1
    fi
    ssh_options "$VM"
    OWNER_SSH=(ssh "${SSH_OPTIONS[@]}" -o ControlPath=none -o BatchMode=yes -i "$KEYS_DIR/key1" jay@127.0.0.1)
}

# $1: Password, $2: Command without single quotes. Runs it through the owner's sudo
owner_sudo() {
    timeout 300 "${OWNER_SSH[@]}" "echo '$1' | sudo -S -p '' sh -c '$2'" </dev/null
}

# Like check, but through the owner's login
check_as_owner() {
    local output
    printf '\033[1;36mjay@server:~$\033[0m sudo %s\n' "$2" >>"$CHECKS"
    if output=$(owner_sudo "$SUDO_PASSWORD" "$2" 2>&1); then
        record PASS "$1"
    else
        record FAIL "$1" "$(tail -n 2 <<<"$output")"
    fi
}

check_no_password_login() {
    local answer
    answer=$(ssh "${SSH_OPTIONS[@]}" -o ControlPath=none -o PreferredAuthentications=none jay@127.0.0.1 2>&1 </dev/null)
    if [[ $answer == *publickey* && $answer != *password* && $answer != *keyboard* ]]; then
        record PASS "the server offers no password login"
    else
        record FAIL "the server offers no password login" "$answer"
    fi
}

check_post_quantum_key() {
    [ -f "$KEYS_DIR/key2" ] || return 0
    "${OWNER_SSH[@]}" 'umask 077; cat >/tmp/pq' <"$KEYS_DIR/key2"
    # The local ssh may not support the key, so the server logs in to itself
    check_local "the post-quantum key logs in" "${OWNER_SSH[@]}" "ssh-keygen -q -p -P '$PASSPHRASE' -N '' -f /tmp/pq &&
        ssh -v -F none -i /tmp/pq -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null jay@127.0.0.1 true 2>&1 |
        grep -i 'accepts key.*mldsa44'; s=\$?; rm -f /tmp/pq; exit \$s"
}

check_firewall() {
    if [ "$FAMILY" = freebsd ]; then
        check_as_owner "pf is on, also at boot" 'pfctl -s info 2>/dev/null | grep "Status: Enabled" && sysrc -n pf_enable | grep -x YES'
        check_as_owner "the firewall opens only ssh, http and https" 'pfctl -s rules 2>/dev/null | sed -n "s/^pass in .*proto tcp.*port = \([a-z0-9]*\).*/\1/p" | sort -u | xargs | grep -x "http https ssh"'
        check_as_owner "fail2ban blocks a banned IP" 'fail2ban-client set sshd banip 203.0.113.9; sleep 2; pfctl -a f2b/sshd -t f2b-sshd -T show | grep 203.0.113.9; s=$?; fail2ban-client set sshd unbanip 203.0.113.9; exit $s'
        check_as_owner "fail2ban runs, also after a boot" 'service fail2ban status && sysrc -n fail2ban_enable | grep -x YES'
    else
        check_as_owner "firewalld runs, also after a boot" 'systemctl is-active firewalld && systemctl is-enabled firewalld'
        check_as_owner "the firewall opens only ssh, http and https" 'firewall-cmd --list-services | tr " " "\n" | grep -vx dhcpv6-client | sort | xargs | grep -x "http https ssh" && [ -z "$(firewall-cmd --list-ports)" ]'
        check_as_owner "fail2ban blocks a banned IP" 'fail2ban-client set sshd banip 203.0.113.9; sleep 2; firewall-cmd --list-rich-rules | grep 203.0.113.9; s=$?; fail2ban-client set sshd unbanip 203.0.113.9; exit $s'
        check_as_owner "fail2ban runs, also after a boot" 'systemctl is-active fail2ban && systemctl is-enabled fail2ban'
    fi
}

check_auto_updates() {
    case $OS in
    debian | ubuntu)
        check_as_owner "the timer for automatic updates is active" 'systemctl is-active apt-daily-upgrade.timer'
        ;;
    fedora | rocky | almalinux | centos)
        check_as_owner "the timer for automatic updates is active" 'systemctl is-active dnf-automatic.timer && systemctl is-enabled dnf-automatic.timer'
        ;;
    leap)
        check_as_owner "the timer for automatic updates is active" 'systemctl is-active os-update.timer && systemctl is-enabled os-update.timer'
        ;;
    esac
}

# $1 (optional): without-updates, when the automatic updates were made to fail
check_server() {
    local secret found="" jail
    read_credentials || return
    check_local "the owner logs in with the Ed25519 key" "${OWNER_SSH[@]}" true
    if [ ${#USER_PASSWORD} = 15 ]; then
        record PASS "the user password has 15 characters"
    else
        record FAIL "the user password has 15 characters" "it has ${#USER_PASSWORD}"
    fi
    if root_can_log_in 2>/dev/null; then
        record FAIL "root can't log in, even with a valid key" "the login worked"
    else
        record PASS "root can't log in, even with a valid key"
    fi
    check_no_password_login
    check_post_quantum_key

    SUDO_PASSWORD=$USER_PASSWORD
    check_as_owner "sudo works with the user password" 'id -u | grep -x 0'
    if [ -n "$ROOT_PASSWORD" ]; then
        check_local "su works with the new root password" expect -c "
            set timeout 30
            spawn ${OWNER_SSH[*]} -tt {su root -c \"echo UID=\\\$(id -u)\"}
            expect -nocase password: { send \"$ROOT_PASSWORD\\r\" }
            expect UID=0 { exit 0 } timeout { exit 1 } eof { exit 1 }"
        # When sudo asks for the root password instead, the other checks still run
        owner_sudo "$SUDO_PASSWORD" true >/dev/null 2>&1 || SUDO_PASSWORD=$ROOT_PASSWORD
    fi
    if ! owner_sudo "$SUDO_PASSWORD" true >/dev/null 2>&1; then
        # Nothing below can run as the owner
        owner_sudo() { vm_ssh "$VM" "$2" </dev/null; }
    fi

    check_as_owner "authorized_keys belongs to the user, mode 400" 'cd /home/jay/.ssh; { stat -c "%U %a" authorized_keys 2>/dev/null || stat -f "%Su %Lp" authorized_keys; } | grep -x "jay 400"'
    check_as_owner "authorized_keys is locked" 'cd /home/jay/.ssh; if [ "$(uname -s)" = FreeBSD ]; then ls -lo authorized_keys | grep schg; else lsattr authorized_keys | cut -d" " -f1 | grep i; fi'
    check_as_owner "no private keys left on the server" '[ -z "$(ls -A /home/jay/.ssh | grep -vx authorized_keys)" ]'
    check_as_owner "the sudoers file has mode 0440" 'f=/etc/sudoers.d/wheel; [ -d /usr/local/etc/sudoers.d ] && f=/usr/local$f; ! getent group wheel || [ "$(stat -c %a $f 2>/dev/null || stat -f %Lp $f)" = 440 ]'
    check_firewall
    for jail in sshd nginx-http-auth nginx-botsearch nginx-limit-req haproxy-http-auth recidive; do
        check_as_owner "the fail2ban jail $jail is on" "fail2ban-client status $jail"
    done
    check_as_owner "recidive watches the fail2ban log" 'fail2ban-client get recidive logpath | grep /var/log/fail2ban.log'
    [ "${1:-}" = without-updates ] || check_auto_updates
    if [ "$FAMILY" = dnf ]; then
        check_as_owner "SELinux blocks nothing of fail2ban" '! grep denied /var/log/audit/audit.log 2>/dev/null | grep fail2ban'
    fi

    for secret in "$USER_PASSWORD" "$ROOT_PASSWORD" "$PASSPHRASE" "OPENSSH PRIVATE"; do
        [ -n "$secret" ] && grep -qF -- "$secret" "$SERVER_LOG" && found=yes
    done
    if [ -s "$SERVER_LOG" ] && [ -z "$found" ]; then
        record PASS "the log file has no password, passphrase or private key"
    else
        record FAIL "the log file has no password, passphrase or private key" "found one, or the log is empty"
    fi
}
