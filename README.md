# Linux and FreeBSD Server Hardener

A POSIX shell script that secures a new Linux or FreeBSD server in one run: sudo user, SSH keys, key-only SSH login, firewall, fail2ban and automatic security updates.

It is meant for a freshly created VPS or server, and runs **interactively** as `root`.
It needs only the shell and tools that come with the OS, and installs the rest.

## Quickstart

```sh
curl -sL https://sot.li/hardensh | sh -s -- -r -u jay
```

This creates the sudo user `jay`, resets the `root` password and hardens the server.

FreeBSD comes with `fetch` instead of `curl`:

```sh
fetch -qo - https://sot.li/hardensh | sh -s -- -r -u jay
```

> There are security risks in running a script directly from the web, as done above. Everyone does it, but consider this the warning. [Review Before Running](#review-before-running) has the careful way.

![A complete run on openSUSE Tumbleweed](./.artifacts/tumbleweed-normal-run.webp)

## What It Changes

| Area | After the run |
| --- | --- |
| `root` user | Cannot log in over SSH. New random password with `-r` |
| New user | Has `sudo` access and a random password |
| SSH | Accepts keys only, no passwords |
| Packages | Installed packages upgraded (Linux only). curl, sudo, fail2ban and firewalld (Linux only) added |
| Firewall | Incoming SSH, HTTP and HTTPS allowed, other services closed |
| fail2ban | Blocks IPs after repeated failed logins |
| Security updates | Installed automatically, except on FreeBSD and openSUSE Tumbleweed |

[Details of Each Step](#details-of-each-step-in-their-order-of-execution) lists the rest.

## Supported Systems

| OS | Versions | Tested |
| --- | --- | --- |
| Debian | 13 | ✓ |
| Ubuntu | 24.04, 26.04 | ✓ |
| Fedora | 45 | ✓ |
| Rocky Linux | 10.3 | ✓ |
| CentOS Stream | 10 | ✓ |
| openSUSE | Leap 16.1, Tumbleweed | ✓ |
| FreeBSD | 14.5, 15.2 | ✓ |

> Tested with v4.0 of the script, on each OS's official qcow2 file through KVM virtualisation.

Supported, but not tested yet:

| OS | Versions | Tested | Closest tested system |
| --- | --- | --- | --- |
| Ubuntu | 22.04 | x | Ubuntu 24.04 |
| AlmaLinux | 10.3 | x | Rocky Linux 10.3 |
| RHEL | 10 | x | Rocky Linux 10.3 |
| FreeBSD | 15.1 | x | FreeBSD 15.2 |

## Screenshots

<details>
<summary>A complete run</summary>

**FreeBSD 15.2**

![A complete run on FreeBSD 15.2](./.artifacts/freebsd-15.2-normal-run.webp)

**Rocky Linux 10.3**

![A complete run on Rocky Linux 10.3](./.artifacts/rocky-10.3-normal-run.webp)

**Ubuntu 26.04**

![A complete run on Ubuntu 26.04](./.artifacts/ubuntu-26.04-normal-run.webp)

</details>

<details>
<summary>A step fails</summary>

The new user could not be created. The script removes what is left of it and stops.

**FreeBSD 15.2**

![Failed user creation on FreeBSD 15.2](./.artifacts/freebsd-15.2-error.webp)

**Rocky Linux 10.3**

![Failed user creation on Rocky Linux 10.3](./.artifacts/rocky-10.3-error.webp)

**Ubuntu 26.04**

![Failed user creation on Ubuntu 26.04](./.artifacts/ubuntu-26.04-error.webp)

</details>

<details>
<summary>A step fails, and the old configuration comes back</summary>

`sshd` did not restart with the new settings. The script restores the old ones, restarts `sshd` and stops.

**FreeBSD 15.2**

![Restored SSH configuration on FreeBSD 15.2](./.artifacts/freebsd-15.2-config-restored.webp)

**Rocky Linux 10.3**

![Restored SSH configuration on Rocky Linux 10.3](./.artifacts/rocky-10.3-config-restored.webp)

**Ubuntu 26.04**

![Restored SSH configuration on Ubuntu 26.04](./.artifacts/ubuntu-26.04-config-restored.webp)

</details>

## Usage

### Before Running

- Root access to the server is required.

- Keep 2 SSH sessions open to the server:
    - 1st: runs the script.
    - 2nd: shows the log, and is the way back in if something fails.
    - Close them only after a login with the new key works.

- **SAVE ALL CREDENTIALS SHOWN ON THE SCREEN.**
    - They are not saved anywhere and are not displayed again after the script ends.
    - The private keys are deleted from the server when the script ends.

### Review Before Running

```sh
curl -L -o harden.sh https://sot.li/hardensh
# FreeBSD: fetch -o harden.sh https://sot.li/hardensh

cat harden.sh          # review content
chmod +x harden.sh

# Create new privileged (sudo) user & harden server
./harden.sh -u jay

# Create new privileged user, reset root password & harden server
./harden.sh -r -u jay
```

The script lists what it is about to do and waits for `Enter`. `Ctrl + c` cancels.

### Options

| Option | Effect |
| --- | --- |
| `-u USERNAME`, `--username USERNAME` | Create a new user with sudo privileges (required) |
| `-r`, `--reset-root` | Reset the root password to a random value |
| `-h`, `--help` | Display the help message |

- `USERNAME`:
    - Starts with a letter.
    - Contains only letters, digits, `-` and `_`.
    - Must not exist on the server yet.

### Log File

Each run writes its own log file, which holds the reason for a failure.
Passwords and private keys are not written to it.

```sh
tail -f /var/log/server-init-harden_*.log
```

## After the Run

### Log In

Save the private key shown on the screen to a file on the local machine, then:

```sh
chmod 600 id_jay_ed25519
ssh -i id_jay_ed25519 jay@192.0.2.10
```

- SSH asks for the key passphrase.
- On the server, `sudo` asks for the new user's password, not the key passphrase.

### Firewall on Linux

```sh
# Check firewall status
sudo firewall-cmd --state && sudo firewall-cmd --list-services

# Allow a port/service (e.g., dhcp)
sudo firewall-cmd --permanent --add-service=dhcp && sudo firewall-cmd --reload

# Block a port/service (e.g., http)
sudo firewall-cmd --permanent --remove-service=http && sudo firewall-cmd --reload
```

### Firewall on FreeBSD

```sh
# Show active firewall rules
sudo pfctl -s rules

# Allow or block port/service
# Edit /etc/pf.conf & add/remove the port/service to the comma separated list { http, https }
#
# OR use the following command (e.g., also allow smtp on the http/https rule)
sudo sed -i.bak 's/{ http, https }/{ http, https, smtp }/' /etc/pf.conf && sudo pfctl -nf /etc/pf.conf && sudo pfctl -vvf /etc/pf.conf
```

### Fail2ban

```sh
# List all active jails
sudo fail2ban-client status

# List all IPs banned by a jail (e.g., sshd)
sudo fail2ban-client status sshd

# Manually ban an IP
sudo fail2ban-client set sshd banip 192.0.2.1

# Manually un-ban an IP
sudo fail2ban-client set sshd unbanip 192.0.2.1

# Restart fail2ban after installing nginx or haproxy, so their jails read the real log files
sudo systemctl restart fail2ban    # Linux
sudo service fail2ban restart      # FreeBSD
```

### Updates by Hand

These systems don't get automatic updates from the script:

```sh
# FreeBSD: the installed packages, then the system itself
sudo pkg upgrade
sudo freebsd-update fetch install

# openSUSE Tumbleweed
sudo zypper dup
```

On FreeBSD servers where `pkg` also manages the system itself, `pkg upgrade` updates both and `freebsd-update` refuses to run.

### Check the Result

[Lynis](https://cisofy.com/lynis/) audits the server and lists what can be hardened further. 

```sh
sudo lynis audit system
```

It only reports, and changes nothing. The script does not install it.

## Details of Each Step in their order of execution

1. (Optional) **Resets the `root` password**
    - Only with `-r`
    - The new password is random and shown on the screen.

2. **Creates a new user**
    - Can run admin commands with `sudo`.
    - Gets a random password, which `sudo` asks for.

3. **Creates SSH keys for the new user**
    - A key replaces the password at login. Unlike a password, it can't be guessed.
    - A passphrase protects the key if the file is ever stolen.
    - Two keys are created:
        - **Post-quantum** `ssh-mldsa44-ed25519`: made to withstand future quantum computers. Only created when the server's OpenSSH supports it.
        - `ed25519`: always created. It is the fallback when the server or the local machine doesn't support the post-quantum key.
    - The server's list of accepted keys, `~/.ssh/authorized_keys`, is locked against changes.

        > To add a key later, unlock it first:
        >
        > - Linux: `sudo chattr -i ~/.ssh/authorized_keys`
        > - FreeBSD: `sudo chflags noschg ~/.ssh/authorized_keys`

4. **Locks down SSH**
    - `root` can no longer log in.
    - Only keys are accepted, no passwords.

5. **Updates the server and installs the tools**
    - Linux: installed packages are upgraded first.
    - Adds `curl`, `sudo`, `fail2ban` and, on Linux, `firewalld`.
    - Debian and Ubuntu: the time zone is set to UTC, so that no package stops the installation to ask for it.

6. **Turns on the firewall**
    - Blocks incoming connections, except on these ports:
        - `22`: SSH
        - `80`: HTTP
        - `443`: HTTPS
    - Connections from the server to the internet still work.
    - Linux uses `firewalld`, which replaces `ufw`. FreeBSD uses `pf`.

7. **Blocks attackers with fail2ban**
    - An IP address that fails too often is banned for a while.
    - SSH is protected right away.
    - nginx and haproxy are protected once they are installed and [fail2ban is restarted](#fail2ban).

8. **Turns on automatic security updates**
    - Security fixes are installed every day, without anyone logging in.
    - The server never reboots by itself. Some updates, such as a new kernel, only work after a reboot.
    - CentOS Stream installs all updates, because it doesn't mark which ones are for security.
    - FreeBSD and openSUSE Tumbleweed are skipped, and need [updates by hand](#updates-by-hand).

9. **Shows all passwords and keys, then deletes the private keys from the server**
    - The copy on the screen is the only one left.

These are the fail2ban rules. A "jail" is the name fail2ban uses for a rule:

| Jail | Stops | Banned after | Ban time |
| --- | --- | --- | --- |
| `sshd` | Guessing SSH logins | 5 failures in 10 minutes | 1 hour |
| `nginx-http-auth` | Guessing website logins | 3 failures in 10 minutes | 6 hours |
| `nginx-botsearch` | Bots looking for weak pages | 5 failures in 10 minutes | 6 hours |
| `nginx-limit-req` | Too many requests | 10 failures in 10 minutes | 6 hours |
| `haproxy-http-auth` | Guessing website logins | 3 failures in 10 minutes | 6 hours |
| `recidive` | Repeat offenders | 3 bans in 1 day | 1 week |

### When a Step Fails

- **The script stops**:
    - Steps that already finished stay in place.
    - The [log file](#log-file) shows the reason.

- **The failed step puts its old settings back**:
    - Applies to SSH and fail2ban, and to the firewall on FreeBSD.
    - Before changing an existing config file, the script saves a copy next to it. The name ends in `.bak.` and the date and time, such as `jail.local.bak.2026-01-31-10-30-00`.
    - If the new settings don't work, the copy is put back and the service is restarted.
    - If there was no file before, the new one is deleted.

- **The post-quantum key falls back to `ed25519`**:
    - If the post-quantum key can't be created, the script shows a warning and continues with the `ed25519` key only.
    - If the `ed25519` key can't be created, the script stops before changing the SSH settings, so the existing login still works.

- **The private keys are deleted from the server**:
    - This also happens when the script fails or is cancelled with `Ctrl + c`.
    - If they were already shown, the copy on the screen is the only one left.
    - The public keys stay in `~/.ssh/authorized_keys`, so a saved private key still works.

- **Small problems only show a message**, and the script continues:
    - The `root` password can't be reset.
    - `authorized_keys` can't be locked.
    - The server's public IP can't be found, so fail2ban can't exclude it from bans.
    - Automatic security updates can't be turned on.

Bugs can be reported in the [issue tracker](https://github.com/pratiktri/server-init-harden/issues/new). The log file helps.

## Background

### Why `firewalld` and not `ufw`?

- It is the default firewall on Rocky Linux, SUSE, Fedora and RHEL.
- Commands for basic administration are similar to those of `ufw`.
- It comes with a lot more power when needed.

### Why a Shell Script?

Because it can run without any other dependencies. Every OS has a shell builtin, except Windows, which needs WSL. Copy the script and run it. Quick and easy.

Ansible CAN do everything this script does. It takes knowing how Ansible works (not trivial) and having its _control node_ installed on the local machine.

Personally, writing the script has given me a deeper understanding of cloud security, and of the similarities and differences between Unix-like operating systems.

Most VPS providers support cloud-init, which doesn't give as much control as this script does, but makes it _trivial_ to accomplish 80% of it...

## To-do

- [ ] cloud-init configuration to do what the script does
