# shellcheck shell=bash disable=SC2016,SC2034 # Commands in single quotes run on the server
# Scenarios for every system

scenario normal-run "Full run with \`-r\`: finishes, and every README claim holds"
test_normal_run() {
    start_vm image
    harden -r -u jay
    expect_exit 0
    expect_screen "the run ends with its duration" 'Finished in [0-9]+m [0-9]+s'
    check_server
}

scenario no-terminal "Run over \`ssh\` without a terminal, without \`-r\`: starts right away"
test_no_terminal() {
    start_vm image
    run_recorded no-terminal "sh -s -- -u jay"
    expect_exit 0
    check_server
}

scenario arguments "Invalid arguments exit 1 and change nothing, \`-h\` shows the help"
test_arguments() {
    local arguments
    start_vm image
    check "-h shows the help and exits 0" 'out=$(sh harden.sh -h) && echo "$out" | grep SYNOPSIS'
    for arguments in '' '-u' '-u ""' '-u 1abc' '-u a.b' '-u root' '-x'; do
        check "[$arguments] exits 1" "sh harden.sh $arguments; [ \$? -eq 1 ]"
    done
    check "no log file and no hardening" '! ls /var/log/server-init-harden_* /etc/ssh/sshd_config.d/00-hardening.conf'
}

scenario unsupported-os "Unsupported system: exits 1 with the list of supported ones, and changes nothing"
test_unsupported_os() {
    if [ "$FAMILY" = freebsd ]; then
        start_vm image
        fake uname 'echo DragonFly; exit'
    else
        start_vm image 'mkdir /root/os; mv /etc/*-release /etc/debian_version /usr/bin/zypper /root/os/; ls /root/os'
    fi
    harden -u jay
    expect_exit 1
    expect_screen "the message lists the supported systems" 'use Debian, Ubuntu, Fedora'
    check "no log file, user or hardening" '! ls /var/log/server-init-harden_* /etc/ssh/sshd_config.d/00-hardening.conf && ! id jay'
}

# $1: Mode of terminal.exp, $2: Expected exit code, empty when the connection drops
interrupted_run() {
    start_vm packages
    RUN_MODE=$1
    harden -u jay
    expect_exit "$2"
    sleep 8
    check "the script stopped" '! pgrep -f "^sh /root/harden.sh"'
    check_no_private_keys
}

scenario ctrl-c "\`Ctrl + c\` during the run: private keys deleted"
test_ctrl_c() { interrupted_run ctrl-c 130; }

scenario kill "\`kill\` during the run: private keys deleted"
test_kill() { interrupted_run kill 143; }

scenario dropped-connection "SSH connection drops during the run: private keys deleted"
test_dropped_connection() { interrupted_run drop ""; }

# The first two restarts are the script's own try with both service names, the next ones belong to the revert
break_sshd_restart() {
    local body='n=/tmp/restarts; case "$1 $2" in "restart sshd" | "restart ssh" | "sshd restart" | "ssh restart") echo x >>$n; [ $(wc -l <$n) -le 2 ] && { echo simulated failure; exit 1; } ;; esac'
    if [ "$FAMILY" = freebsd ]; then fake service "$body"; else fake systemctl "$body"; fi
}

sshd_is_reverted() {
    check "sshd_config is as before" 'cat /etc/ssh/sshd_config 2>/dev/null | cksum | cmp - /root/before'
    check_local "root can still log in, as before" root_can_log_in
    check_no_private_keys
}

scenario sshd-restart-fails "\`sshd\` restart fails: the old SSH config comes back"
test_sshd_restart_fails() {
    start_vm packages 'cat /etc/ssh/sshd_config 2>/dev/null | cksum >/root/before'
    break_sshd_restart
    harden -u jay
    expect_exit 1
    check "the hardening file is gone" '[ ! -e /etc/ssh/sshd_config.d/00-hardening.conf ]'
    sshd_is_reverted
}

scenario sshd-restart-fails-existing-config "\`sshd\` restart fails with an existing \`00-hardening.conf\`: the old file comes back"
test_sshd_restart_fails_existing_config() {
    start_vm packages 'cat /etc/ssh/sshd_config 2>/dev/null | cksum >/root/before; mkdir -p /etc/ssh/sshd_config.d; echo "PermitRootLogin prohibit-password" >/etc/ssh/sshd_config.d/00-hardening.conf'
    break_sshd_restart
    harden -u jay
    expect_exit 1
    check "the old file is back" '[ "$(cat /etc/ssh/sshd_config.d/00-hardening.conf)" = "PermitRootLogin prohibit-password" ]'
    sshd_is_reverted
}

# $1: User whose password can't be set
break_password() {
    if [ "$FAMILY" = freebsd ]; then
        fake pw "[ \"\$1 \$2\" = \"usermod $1\" ] && exit 1"
    else
        fake passwd "[ \"\$1\" = $1 ] && exit 1"
    fi
}

scenario user-creation-fails "User creation fails: the user and home directory are removed, SSH is unchanged"
test_user_creation_fails() {
    start_vm packages 'cat /etc/ssh/sshd_config 2>/dev/null | cksum >/root/before'
    break_password jay
    harden -u jay
    expect_exit 1
    check "no user and no home directory" '! id jay && [ ! -e /home/jay ]'
    check "sshd_config is as before" 'cat /etc/ssh/sshd_config 2>/dev/null | cksum | cmp - /root/before && [ ! -e /etc/ssh/sshd_config.d/00-hardening.conf ]'
}

scenario root-password-fails "\`root\` password reset fails: the run continues and says so at the end"
test_root_password_fails() {
    start_vm packages
    break_password root
    harden -r -u jay
    expect_exit 0
    expect_screen "the end says so" 'Root password was NOT reset'
    check_server
}

scenario ip-lookup-fails "The public IP services are blocked: fail2ban still starts"
test_ip_lookup_fails() {
    start_vm packages 'echo "127.0.0.1 ifconfig.io icanhazip.com ipecho.net" >>/etc/hosts'
    harden -u jay
    expect_exit 0
    expect_screen "a warning says so" 'Failed to get the public IP address'
    check_server
}

scenario real-ban "Repeated failed logins ban the client"
test_real_ban() {
    local try answer
    start_vm packages
    harden -u jay
    expect_exit 0
    ssh_options "$VM"
    # sshd itself may also refuse a client for some seconds after failed logins, so keep trying
    for try in $(seq 40); do
        echo "failed login $try" >>"$CHECKS"
        ssh "${SSH_OPTIONS[@]}" -o ControlPath=none -o BatchMode=yes -i "$KEY" admin@127.0.0.1 true </dev/null >>"$CHECKS" 2>&1
        sleep 4
        vm_ssh "$VM" 'fail2ban-client status sshd' </dev/null | grep -q 'Banned IP list:.*10.0.2.2' && break
    done
    check "fail2ban banned the client" 'fail2ban-client status sshd | grep "Banned IP list:.*10.0.2.2"'
    answer=$(timeout 10 ssh-keyscan -T 6 -p "${SSH_OPTIONS[1]}" 127.0.0.1 2>/dev/null)
    check_local "the banned client gets no answer" [ -z "$answer" ]
}

scenario repeat-offender "The \`recidive\` jail blocks an IP that was banned 3 times"
test_repeat_offender() {
    local rules='firewall-cmd --list-rich-rules'
    [ "$FAMILY" = freebsd ] && rules='pfctl -a f2b/recidive -t f2b-recidive -T show'
    start_vm packages
    harden -u jay
    expect_exit 0
    show 'for i in $(seq 30); do fail2ban-client ping && break; sleep 1; done; for i in 1 2 3; do fail2ban-client set sshd banip 203.0.113.7; sleep 2; fail2ban-client set sshd unbanip 203.0.113.7; sleep 1; done; sleep 5'
    check "the jail banned the IP" 'fail2ban-client status recidive | grep 203.0.113.7'
    check "the firewall blocks the IP" "$rules | grep 203.0.113.7 || { grep -a stderr /var/log/fail2ban.log | tail -n 1; exit 1; }"
}

# Runs the script, reboots and checks again
harden_and_reboot() {
    local port boot_id='cat /proc/sys/kernel/random/boot_id 2>/dev/null || sysctl -n kern.boottime' before
    harden -r -u jay
    expect_exit 0
    before=$(vm_ssh "$VM" "$boot_id" </dev/null)
    port=$(sed -n 1p "$VMS_DIR/$VM.ports")
    timeout 10 "$TESTS_DIR/lib/vm-ssh.sh" "$VM" 'shutdown -r now' </dev/null >/dev/null 2>&1
    sleep 20
    for _ in $(seq 25); do
        [ -n "$(timeout 5 ssh-keyscan -T 4 -p "$port" 127.0.0.1 2>/dev/null)" ] && break
        sleep 3
    done
    if [ -z "$(timeout 5 ssh-keyscan -T 4 -p "$port" 127.0.0.1 2>/dev/null)" ]; then
        record FAIL "the server is reachable after the reboot" "$(strip_terminal_codes <"$VMS_DIR/$VM.serial" | grep -a . | tail -n 1)"
        return 1
    fi
    sleep 20 # fail2ban starts after sshd
    check_server
    check_as_owner "the server did reboot" "[ \"\$($boot_id)\" != \"$before\" ]"
}

scenario reboot "Everything still works after a reboot"
test_reboot() {
    start_vm packages
    harden_and_reboot || return
    if [ "$FAMILY" != freebsd ]; then
        # kdump needs more memory than the test VM has
        check_as_owner "no failed systemd units" 'f=$(systemctl --failed --plain --no-legend | grep -v ^kdump); echo "$f"; [ -z "$f" ]'
    fi
}
