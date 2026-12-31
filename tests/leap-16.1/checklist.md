# openSUSE Leap 16.1

Tested on 2026-12-31 with the script at `f6f2540`.
The VM was the official `Leap-16.1-Minimal-VM.x86_64-Cloud` image, with the repositories pinned to `downloadcontent.opensuse.org`.
Each item names its screenshots in this folder.
Tests that did not need a full install started from a checkpoint with the packages already installed.

Issues found in the script are fixed, see the notes below.

## All systems

- [x] Full run, with and without `-r`: ends with `Finished in Nm Ns`, exit code 0 (`01`, `02`)
- [x] `curl | sh` waits for `Enter`, and a run over `ssh` without a terminal starts right away (`07`, `02`)
- [x] The quickstart command in the README works, with the script served from a local server (`07`)
- [x] Unsupported system: exit code 1 with the list of supported systems, and no log file, user or SSH change (`04`)
- [x] Arguments (`03`):
    - `-h` shows the help and exits 0.
    - A missing `-u`, a bare `-u`, `""`, `1abc`, `a.b` and an existing user exit 1.
- [x] User (`01`, `05`):
    - The user and `root` passwords have 15 characters and work.
    - [x] `sudo` works with the password of the user.
        - Failed at first. Fixed in `198399e`, and passed when tested again.
    - `/etc/sudoers.d/wheel` has mode 0440.
- [x] Keys (`01`):
    - The `ed25519` key logs in when copied from the screen, and is the only key, because this OpenSSH has no post-quantum support.
    - `authorized_keys` belongs to the user and is locked.
- [x] SSH (`01`, `06`):
    - `root` and password logins are refused.
    - It also works when `sshd_config` does not start with the standard `Include`.
- [ ] fail2ban (`01`, `19`, `20`):
    - [x] All jails are listed, and `recidive` watches `/var/log/fail2ban.log`.
    - [x] It starts on an IPv4 server, and when all three IP services are blocked.
    - [x] Repeated failed logins ban the IP.
    - [ ] It starts on an IPv6-only server (not tested, the test network has no public IPv6).
- [x] A repeat offender is blocked by the `recidive` jail (`24`)
    - Failed at first. Fixed in `085180d`, and passed when tested again.
- [x] Firewall and fail2ban run again after a reboot (`21`)
- [x] The log file has no password, passphrase or private key (`01`)

## Failures

- [x] Late required step fails: exit code 1, error on stderr, log path printed once, private keys deleted (`10`)
- [x] `Ctrl + c`, `kill` and a dropped SSH session during the run: private keys deleted (`11`, `12`, `13`)
- [x] `sshd` restart fails: the old SSH config comes back, with and without an existing `00-hardening.conf` (`14`, `15`)
- [x] User creation fails: the user and home directory are removed (`16`)
- [x] `root` password reset fails: the script continues and says so at the end (`17`)
- [x] Automatic updates fail: one warning, exit code 0, credentials still shown, private keys deleted (`18`)

## openSUSE

- [ ] With pending updates that include a kernel or zypper: packages still install (not tested, the image had no pending updates)
- [x] The `os-update` package is installed, and its timer is active (`01`)
- [x] `os-update` does not reboot the server (`25`), tested without pending updates
- [x] fail2ban works under SELinux (`01`, `20`)
    - SELinux denies fail2ban a file watch on `/etc/fail2ban/emptylog`, which is an empty file, so the script needs no fix.
