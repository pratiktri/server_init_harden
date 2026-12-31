# shellcheck shell=bash disable=SC2016,SC2153 # Commands in single quotes run on the server
# Scenarios for every Linux distribution

# cloud-init then waits for the network at every boot, which can block the firewall and the network
scenario reboot-user-script "The server was set up by a cloud-init shell script: it is reachable after a reboot"
test_reboot_user_script() {
    # shellcheck disable=SC2034 # vm_start uses it
    local SEED=$SEED_SCRIPT
    start_vm image
    harden_and_reboot
}

scenario curl-pipe "The quickstart command works: \`curl | sh\` waits for \`Enter\`"
test_curl_pipe() {
    start_vm packages
    run_recorded enter "export TERM=xterm-256color; curl -sL http://10.0.2.2:$HTTP_PORT/harden.sh | sh -s -- -r -u jay"
    expect_exit 0
    check_server
}

scenario no-admin-group "Server without a \`wheel\` or \`sudo\` group: \`sudo\` still works"
test_no_admin_group() {
    start_vm packages 'groupdel wheel; groupdel sudo; getent group sudo wheel'
    harden -u jay
    expect_exit 0
    check_server
}

scenario custom-sshd-config "\`sshd_config\` without \`Include\` that allows root and passwords: the hardening still wins"
test_custom_sshd_config() {
    start_vm packages 'cd /etc/ssh; [ -f sshd_config ] || cp /usr/etc/ssh/sshd_config .; sed -i "/^Include/d" sshd_config; printf "PermitRootLogin yes\nPasswordAuthentication yes\n" >>sshd_config; tail -n 3 sshd_config'
    harden -u jay
    expect_exit 0
    check_server
}

scenario firewall-fails "The firewall step fails: exits 1 with the reason on stderr, private keys deleted"
test_firewall_fails() {
    start_vm packages 'systemctl mask firewalld'
    harden -u jay '2>/tmp/stderr'
    expect_exit 1
    check "the reason is on stderr" 'grep "Failed to start firewalld" /tmp/stderr'
    check_no_private_keys
}

scenario closed-ports "The firewall closes other ports and keeps HTTP open"
test_closed_ports() {
    local http_port other_port
    start_vm packages 'python=$(ls /usr/bin/python3* | grep -E "python3[.0-9]*$" | head -n 1); for port in 80 8080; do setsid nohup $python -m http.server $port >/dev/null 2>&1 </dev/null & done; sleep 2'
    http_port=$(sed -n 2p "$VMS_DIR/$VM.ports")
    other_port=$(sed -n 3p "$VMS_DIR/$VM.ports")
    harden -u jay
    expect_exit 0
    check "something listens on port 8080" 'curl -s --max-time 5 -o /dev/null http://127.0.0.1:8080/'
    check_local "port 80 answers" curl -s --max-time 5 -o /dev/null "http://127.0.0.1:$http_port/"
    check_local "port 8080 is blocked" bash -c "! curl -s --max-time 5 -o /dev/null http://127.0.0.1:$other_port/"
}

scenario readme-commands "The firewall and fail2ban commands in the README work"
test_readme_commands() {
    start_vm packages
    harden -u jay
    expect_exit 0
    check "firewall status" 'firewall-cmd --state && firewall-cmd --list-services'
    check "allow a service" 'firewall-cmd --permanent --add-service=dhcp && firewall-cmd --reload && firewall-cmd --list-services | grep -w dhcp'
    check "block a service" 'firewall-cmd --permanent --remove-service=http && firewall-cmd --reload && ! firewall-cmd --list-services | grep -w http'
    check "ban an IP" 'fail2ban-client set sshd banip 192.0.2.1; sleep 1; fail2ban-client status sshd | grep 192.0.2.1'
    check "un-ban an IP" 'fail2ban-client set sshd unbanip 192.0.2.1; sleep 1; ! fail2ban-client status sshd | grep 192.0.2.1'
    check "restart fail2ban" 'systemctl restart fail2ban; sleep 3; fail2ban-client status'
}

if [ -n "$AUTO_UPDATE_PACKAGE" ]; then
    scenario auto-updates-fail "Automatic updates can't be set up: one warning, the run continues"
    test_auto_updates_fail() {
        start_vm packages
        fake "$PACKAGE_TOOL" "case \"\$*\" in *$AUTO_UPDATE_PACKAGE*) echo simulated failure; exit 100 ;; esac"
        harden -u jay
        expect_exit 0
        expect_screen "a warning says so" 'Failed to set up automatic security updates'
        check_server without-updates
    }
fi

if [ "$OS" = leap ]; then
    scenario auto-updates-no-reboot "Automatic updates never reboot the server"
    test_auto_updates_no_reboot() {
        start_vm packages
        harden -u jay
        expect_exit 0
        check "the update runs, and the server stays up" 'id=$(cat /proc/sys/kernel/random/boot_id); systemctl start os-update.service && sleep 10 && [ "$id" = "$(cat /proc/sys/kernel/random/boot_id)" ]'
        check "no reboot is planned" '[ ! -e /run/systemd/shutdown/scheduled ]'
    }
fi
