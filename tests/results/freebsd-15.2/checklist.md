# FreeBSD 15.2

Tested on 2026-12-31 with the script at `79c92d2`.
Image: `FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2`.
22 of 22 scenarios passed.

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
    - Passed in a second run, after a fix to the test itself.
- [x] The `recidive` jail blocks an IP that was banned 3 times (`repeat-offender`)
- [x] Everything still works after a reboot (`reboot`)
- [x] The quickstart command works: `fetch | sh` waits for `Enter`, also without `pkg` (`fetch-pipe`)
- [x] Existing `/etc/pf.conf`: it is backed up and replaced (`existing-pf-conf`)
- [x] The firewall rules don't load: `pf` is off again, private keys deleted (`pf-fails`)
- [x] The firewall rules don't load with an existing `/etc/pf.conf`: the old rules come back (`pf-fails-existing-conf`)
- [x] fail2ban does not start: exits 1, the firewall rules stay loaded (`fail2ban-fails`)
- [x] The `pf` and fail2ban commands in the README work (`readme-commands`)
- [x] Seen from a second machine: ping works, other ports are closed, a busy SSH session survives (`second-machine`)
