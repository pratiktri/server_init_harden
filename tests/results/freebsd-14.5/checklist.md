# FreeBSD 14.5

Tested on 2026-12-31 with the script at `f6f2540`.
The VM was the official `FreeBSD-14.5-RELEASE-amd64-BASIC-CLOUDINIT-ufs` image, with `root` SSH login allowed for the test.
Each item names its screenshots in this folder.
Most tests started from a checkpoint with the packages already installed.

Issues found in the script are fixed, see the notes below.

## All systems

- [x] Full run, with and without `-r`: ends with `Finished in Nm Ns`, exit code 0 (`01`, `02`)
    - Some runs failed at first with `pfctl: DIOCADDRULENV: Device busy`. Fixed in `79c92d2`, and passed when tested again.
- [x] `fetch | sh` waits for `Enter`, and a run over `ssh` without a terminal starts right away (`05`, `02`)
- [x] The quickstart command in the README works with `fetch` (`05`)
- [x] Unsupported system: exit code 1 with the list of supported systems, and no log file, user or SSH change (`04`)
- [x] Arguments (`03`):
    - `-h` shows the help and exits 0.
    - A missing `-u`, a bare `-u`, `""`, `1abc`, `a.b` and an existing user exit 1.
- [x] User (`01`):
    - The user and `root` passwords have 15 characters and work.
    - `sudo` works, and `/usr/local/etc/sudoers.d/wheel` has mode 0440.
- [x] Keys (`01`):
    - The `ed25519` key logs in when copied from the screen, and is the only key, because this OpenSSH has no post-quantum support.
    - `authorized_keys` belongs to the user and is locked.
- [x] SSH (`01`):
    - `root` and password logins are refused.
    - The default `sshd_config` has no `Include`, and the script adds one at the top.
- [ ] fail2ban (`01`, `18`):
    - [x] All jails are listed, and `recidive` watches `/var/log/fail2ban.log`.
    - [x] It starts on an IPv4 server, and when all three IP services are blocked.
    - [ ] It starts on an IPv6-only server (not tested, the test network has no public IPv6).
- [x] A repeat offender is blocked by the `recidive` jail (`24`)
- [x] Firewall and fail2ban run again after a reboot (`23`)
- [x] The log file has no password, passphrase or private key (`01`)

## Failures

- [x] Late required step fails: exit code 1, log path printed once, private keys deleted (`08`, `10`)
- [x] `Ctrl + c`, `kill` and a dropped SSH session during the run: private keys deleted (`11`, `12`, `13`)
- [x] `sshd` restart fails: the old SSH config comes back, with and without an existing `00-hardening.conf` (`14`, `15`)
- [x] User creation fails: the user and home directory are removed (`16`)
- [x] `root` password reset fails: the script continues and says so at the end (`17`)

## FreeBSD

- [x] Starts without `pkg` installed, directly and with `fetch | sh` (`06`, `05`)
- [x] The SSH session survives the start of `pf`, also with a lot of output (`19`)
- [x] With and without an existing `/etc/pf.conf`: a normal run, and a rule load failure that restores the old state (`01`, `07`, `08`, `09`)
- [x] The fail2ban `pf` step fails: the firewall rules stay loaded (`10`)
- [x] Ping works over IPv4 and IPv6, and IPv6 still works after 7 minutes (`20`)
- [x] A banned IP shows up in `pfctl -a f2b/sshd -t f2b-sshd -T show` (`21`)
- [x] The README command that adds a port to `pf` changes only the http/https rule (`22`)
- [x] The manual update command is shown (`01`)
