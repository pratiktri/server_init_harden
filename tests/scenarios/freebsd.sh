# shellcheck shell=bash disable=SC2016 # Commands in single quotes run on the server
# Scenarios for FreeBSD

scenario fetch-pipe "The quickstart command works: \`fetch | sh\` waits for \`Enter\`, also without \`pkg\`"
test_fetch_pipe() {
    start_vm image 'pkg delete -fy pkg; ls /usr/local/sbin'
    run_recorded enter "export TERM=xterm-256color; fetch -qo - http://10.0.2.2:$HTTP_PORT/harden.sh | sh -s -- -r -u jay"
    expect_exit 0
    check_server
}

OLD_PF_CONF='printf "pass all\n# my old rules\n" >/etc/pf.conf; sysrc pf_enable=YES; service pf start; pfctl -s rules'
BREAK_PF_LOAD='[ "$1" = -vvf ] && { echo simulated failure; exit 1; }'

scenario existing-pf-conf "Existing \`/etc/pf.conf\`: it is backed up and replaced"
test_existing_pf_conf() {
    start_vm packages "$OLD_PF_CONF"
    harden -u jay
    expect_exit 0
    check "the backup has the old rules" 'grep "my old rules" /etc/pf.conf.bak.*'
    check_server
}

scenario pf-fails "The firewall rules don't load: \`pf\` is off again, private keys deleted"
test_pf_fails() {
    start_vm packages 'rm -f /etc/pf.conf'
    fake pfctl "$BREAK_PF_LOAD"
    harden -u jay
    expect_exit 1
    check "pf is off and has no config" '[ ! -e /etc/pf.conf ] && ! pfctl -s info | grep "Status: Enabled" && sysrc -n pf_enable | grep -x NO'
    check_no_private_keys
}

scenario pf-fails-existing-conf "The firewall rules don't load with an existing \`/etc/pf.conf\`: the old rules come back"
test_pf_fails_existing_conf() {
    start_vm packages "$OLD_PF_CONF"
    fake pfctl "$BREAK_PF_LOAD"
    harden -u jay
    expect_exit 1
    check "the old file is back" 'grep "my old rules" /etc/pf.conf'
    check "the old rules are loaded" 'pfctl -s rules | grep "^pass all"'
    check_no_private_keys
}

scenario fail2ban-fails "fail2ban does not start: exits 1, the firewall rules stay loaded"
test_fail2ban_fails() {
    start_vm packages
    fake service '[ "$1 $2" = "fail2ban restart" ] && { echo simulated failure; exit 1; }'
    harden -u jay
    expect_exit 1
    check "the firewall rules are loaded" 'pfctl -s rules | grep "port = https"'
    check_no_private_keys
}

scenario readme-commands "The \`pf\` and fail2ban commands in the README work"
test_readme_commands() {
    start_vm packages
    harden -u jay
    expect_exit 0
    check "add a port to pf" "sed -i.bak 's/{ http, https }/{ http, https, smtp }/' /etc/pf.conf && pfctl -nf /etc/pf.conf && pfctl -vvf /etc/pf.conf && pfctl -s rules | grep 'port = smtp'"
    check "only the http/https rule changed" '[ "$(diff /etc/pf.conf.bak /etc/pf.conf | grep -c "^>")" = 1 ]'
    check "ban an IP" 'fail2ban-client set sshd banip 192.0.2.1; sleep 1; fail2ban-client status sshd | grep 192.0.2.1'
    check "un-ban an IP" 'fail2ban-client set sshd unbanip 192.0.2.1; sleep 1; ! fail2ban-client status sshd | grep 192.0.2.1'
    check "restart fail2ban" 'service fail2ban restart; sleep 3; fail2ban-client status'
}

# $1: Last part of the address
second_network() {
    echo "sysrc ifconfig_vtnet1='inet 192.168.77.$1/24' ifconfig_vtnet1_ipv6='inet6 fd77::$1/64'; service netif restart vtnet1; ifconfig vtnet1"
}

scenario second-machine "Seen from a second machine: ping works, other ports are closed, a busy SSH session survives"
test_second_machine() {
    local peer=$VM-peer link busy size
    link=$(free_port)
    vm_start "$peer" "$IMAGE" -netdev "socket,id=link,listen=127.0.0.1:$link" -device virtio-net-pci,netdev=link,mac=52:54:00:00:00:0b ||
        abort "the second VM did not start"
    vm_ssh "$peer" "$(second_network 2)" </dev/null >/dev/null 2>&1
    start_vm packages "$(second_network 1)" -netdev "socket,id=link,connect=127.0.0.1:$link" -device virtio-net-pci,netdev=link,mac=52:54:00:00:00:0a

    ssh_options "$VM"
    ssh "${SSH_OPTIONS[@]}" -o ControlPath=none -i "$KEY" root@127.0.0.1 'while :; do seq 1 3000; sleep 0.05; done' </dev/null >"$VMS_DIR/$VM.busy" 2>/dev/null &
    busy=$!
    harden -u jay
    expect_exit 0
    size=$(stat -c %s "$VMS_DIR/$VM.busy")
    sleep 5
    check_local "a busy SSH session from before the run still works" [ "$(stat -c %s "$VMS_DIR/$VM.busy")" -gt "$size" ]
    kill $busy 2>/dev/null
    rm -f "$VMS_DIR/$VM.busy"

    show 'for port in 80 8080; do daemon -f nc -lk $port; done; daemon -f nc -6 -lk 443; sleep 1; sockstat -l | grep nc'
    check_on "$peer" "IPv4 ping works" 'ping -c2 -t5 192.168.77.1'
    check_on "$peer" "IPv6 ping works" 'ping6 -c2 fd77::1'
    check_on "$peer" "SSH is open" 'nc -zv -w4 192.168.77.1 22'
    check_on "$peer" "HTTP is open" 'nc -zv -w4 192.168.77.1 80'
    check_on "$peer" "HTTPS is open over IPv6" 'nc -6zv -w4 fd77::1 443'
    check_on "$peer" "port 8080 is closed" '! nc -zv -w4 192.168.77.1 8080'
    check "IPv6 ping works in the other direction" 'ping6 -c1 fd77::2'
}
