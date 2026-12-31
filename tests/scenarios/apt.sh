# shellcheck shell=bash disable=SC2016,SC2034 # Commands in single quotes run on the server
# Scenarios for Debian and Ubuntu

scenario apt-lock "Another process holds the \`apt\` lock: the script waits with one message"
test_apt_lock() {
    start_vm packages 'printf "import fcntl, time\nf = open(\"/var/lib/apt/lists/lock\", \"w\")\nfcntl.lockf(f, fcntl.LOCK_EX)\ntime.sleep(60)\n" >/tmp/lock.py; setsid nohup python3 /tmp/lock.py >/dev/null 2>&1 </dev/null & sleep 1; echo locked'
    harden -u jay
    expect_exit 0
    expect_screen "a message says that it waits" 'Waiting for another apt process'
    check_server
}

scenario bad-mirror "The package mirror does not answer: exits 1, private keys deleted"
test_bad_mirror() {
    NETWORK_FAILURE_EXPECTED=true
    start_vm image 'for f in /etc/apt/mirrors/*; do [ -f "$f" ] && echo http://10.0.2.2:9/debian >"$f"; done; sed -i -E "s#https?://[a-z.]*(ubuntu.com|debian.org)#http://10.0.2.2:9#" /etc/apt/sources.list /etc/apt/sources.list.d/*; grep -rh 10.0.2.2 /etc/apt'
    harden -u jay
    expect_exit 1
    expect_screen "the message says what failed" 'Failed to install packages'
    check_no_private_keys
}

scenario changed-sshd-config-upgrade "A changed \`sshd_config\` survives the package upgrade, and nothing asks about it"
test_changed_sshd_config_upgrade() {
    start_vm image 'sed -i "s/^X11Forwarding yes/X11Forwarding no/" /etc/ssh/sshd_config; echo "# my change" >>/etc/ssh/sshd_config; apt-get update >/dev/null 2>&1; echo "pending:"; apt-get -s upgrade | grep "^Inst openssh-server"'
    harden -u jay
    expect_exit 0
    check "the change is still there" 'grep "^# my change" /etc/ssh/sshd_config'
    check_server
}

scenario ufw-active "An active \`ufw\` is replaced by firewalld"
test_ufw_active() {
    start_vm packages 'command -v ufw || DEBIAN_FRONTEND=noninteractive apt-get install -y ufw >/dev/null 2>&1; ufw allow 22/tcp; ufw --force enable; ufw status'
    check "ufw was active" 'ufw status | grep "Status: active"'
    harden -u jay
    expect_exit 0
    check "ufw is off" '! ufw status | grep "Status: active"'
    check_server
}
