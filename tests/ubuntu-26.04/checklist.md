# Ubuntu 26.04

Tested on 2026-12-31 with the script at `153ff3b`.
Image: `ubuntu-26.04-server-cloudimg-amd64.img`.
27 of 27 scenarios passed.

## Standard Tests

- [x] Full run with `-r`: finishes, and every README claim holds (`normal-run`)
- [x] Run over `ssh` without a terminal, without `-r`: starts right away (`no-terminal`)
- [x] Invalid arguments exit 1 and change nothing, `-h` shows the help (`arguments`)
- [x] Unsupported system: exits 1 with the list of supported ones, and changes nothing (`unsupported-os`)
- [x] `Ctrl + c` during the run: private keys deleted (`ctrl-c`)
- [x] `kill` during the run: private keys deleted (`kill`)
- [x] SSH connection drops during the run: private keys deleted (`dropped-connection`)
- [x] `sshd` restart fails: the old SSH config comes back (`sshd-restart-fails`)
- [x] `sshd` restart fails with an existing `00-hardening.conf`: the old file comes back (`sshd-restart-fails-existing-config`)
- [x] User creation fails: the user and home directory are removed, SSH is unchanged (`user-creation-fails`)
- [x] `root` password reset fails: the run continues and says so at the end (`root-password-fails`)
- [x] The public IP services are blocked: fail2ban still starts (`ip-lookup-fails`)
- [x] Repeated failed logins ban the client (`real-ban`)
- [x] The `recidive` jail blocks an IP that was banned 3 times (`repeat-offender`)
- [x] Everything still works after a reboot (`reboot`)
- [x] The server was set up by a cloud-init shell script: it is reachable after a reboot (`reboot-user-script`)
- [x] The quickstart command works: `curl | sh` waits for `Enter` (`curl-pipe`)
- [x] Server without a `wheel` or `sudo` group: `sudo` still works (`no-admin-group`)
- [x] `sshd_config` without `Include` that allows root and passwords: the hardening still wins (`custom-sshd-config`)
- [x] The firewall step fails: exits 1 with the reason on stderr, private keys deleted (`firewall-fails`)
- [x] The firewall closes other ports and keeps HTTP open (`closed-ports`)
- [x] The firewall and fail2ban commands in the README work (`readme-commands`)
- [x] Automatic updates can't be set up: one warning, the run continues (`auto-updates-fail`)
- [x] Another process holds the `apt` lock: the script waits with one message (`apt-lock`)
- [x] The package mirror does not answer: exits 1, private keys deleted (`bad-mirror`)
- [x] A changed `sshd_config` survives the package upgrade, and nothing asks about it (`changed-sshd-config-upgrade`)
- [x] An active `ufw` is replaced by firewalld (`ufw-active`)
