# AGENTS.md

`init-linux-harden.sh` secures a new Linux or FreeBSD server in one run as `root`, on first boot.
[README.md](README.md) describes each step, the options and the supported systems.

**Never run the script on a development machine.**
It changes users, SSH login, the firewall and packages.
Run it only in a disposable VM.

## Scope

Assume a fresh OS image: no other users, SSH on port 22, only the config files the image ships, no hostile input.

In scope:

- One normal run, including its error handling, input checks, help text and README claims.
- The systems and versions listed in the README.
- RHEL: supported but untested. Fix reported bugs like those of any other system.

Planned, not supported yet:

- Repeated runs on the same server. Keep the timestamped backup files, because this needs them.

Out of scope:

- Arch Linux: it needs a full upgrade first, which can replace the running kernel mid-run.
- Non-LTS releases of a system that has LTS ones, such as Ubuntu 26.10.
- Power loss, `kill -9` and other unlikely failures.
- Bash, and any tool that must be installed before the script can start.
- Automatic reboots.

Rank a bug by whether a normal run hits it.
Don't add code for cases outside this scope.

## Behavior to Keep

- Create the user and key before hardening SSH. The other order can lock the owner out.
- Stop at the first failed required step. Finished steps stay in place.
- Continue when an optional step fails, such as the root password reset or automatic updates, and show a message.
- Back up an existing sshd, pf or fail2ban config before changing it, and restore it on failure.
- Show credentials only on the console. Delete the private keys from the server when the script ends, fails or is cancelled.
- Name the sshd drop-in `00-hardening.conf`: sshd uses the first value it reads.

## Code

- Write POSIX `sh` only, because the script is piped into dash and FreeBSD `sh`: no `local`, `readonly`, arrays, `[[ ]]` or `eval`.
- Use `UPPER_CASE` for variables shared between functions and `lower_case` for the rest, without function-name prefixes.
- All variables are global: a helper must not reuse a `lower_case` name its caller still needs.
- Use `output` and `command_status` right after the command that sets them.
- Put constants and the paths of changed files at the top of the script.
- Quote variables, except fixed word lists such as package names.
- List a function's parameters as `# $1: ...`. Otherwise comment only what the code cannot say.

After every change, both must print nothing:

```sh
shellcheck init-linux-harden.sh
shfmt -ln posix -i 4 -d init-linux-harden.sh
```

## Logging

- `log LEVEL MESSAGE [DETAIL]` writes to the console and the log file. `DETAIL` goes only to the log file.
- `run_logged COMMAND ...` runs a command and writes it, its exit code and its output only to the log file.
- Never pass a secret as an argument to `run_logged`. Send passwords on stdin, and run `ssh-keygen -N` directly, not through `run_logged`.
- Show credentials with `log_credentials` and `print_ssh_keys`.
- Name a step the same way throughout: "Hardening SSH..." (INFO), "Hardened SSH" (SUCCESS), "Failed to harden SSH" (ERROR).
- Write one sentence, with a capital first letter and no full stop. End with `...` only while work is in progress.
- Put `[ ]` around values only, and write tool names as the tool does: firewalld, sshd.
- Use ERROR when a required step fails, and WARNING when an optional one does or the server differs from what was asked or expected.
- Log a failure once, in the function that knows the reason. The step may add one closing line.

## Writing

- Say what happens and why. No sales pitch, corporate speak, filler or transitions.
- README: short, plain sentences that a reader new to server security can follow.
- Code comments can be more technical.
- In Markdown, write one sentence per line and don't wrap at 80 columns.
- Use nested bullets for details and tables for comparisons.
- Update the README and `usage` in the same change when behavior changes.

## Testing

Agents run the tests in QEMU VMs, from official OS images.
Test the versions the README lists as supported, and call a version tested only after a full run on it.

- AlmaLinux: not tested separately, because Rocky Linux is binary compatible.
- RHEL: not tested. Rocky Linux covers it, except for the RHEL-only code that detects the system and installs EPEL.

### Before Testing

The tests need:

- A Linux machine with KVM and QEMU. Inside a VM or sandbox, this needs nested virtualization.
- About 2 GB of memory per running VM.
- Disk space for the OS images, VM disks and results, outside the repo.
- Network access to the package mirrors of every system under test, including EPEL, and to the services the script calls to find the public IP.

Check all of these first.
If something is missing, ask for everything at once, then wait.

### What to Cover

- **Ways to run:** as a file, piped from `curl` or `fetch`, and over SSH without a terminal. With and without each option.
- **Rejected runs:** invalid arguments and an unsupported system exit 1 and change nothing.
- **Result:** every README claim holds, and still holds after a reboot.
    - Log in over SSH with only the key and passwords the script printed. The test setup's own root access would hide a lockout.
    - Prove that a block works, not only that it is configured: refused logins, closed ports, a banned IP.
    - The log file has no password, passphrase or private key.
- **Image differences:** missing packages or groups, changed config files, a locked package manager, pending updates.
- **Failures:** make each step fail.
    - A required step restores its old config and exits 1.
    - An optional step shows a message, and the run finishes with exit code 0.
- **Interruptions:** `Ctrl + c`, `kill` and a dropped SSH session delete the private keys.

A new feature adds its own checks for the result, a failure and a reboot.

### How to Run

- Test a batch of fixes together, not each fix alone.
- Start every scenario from a clean disk.
- Do the full-install runs first, then start from a disk snapshot that already has the packages installed.

### What to Keep

- `tests/scripts/`: the test scripts.
- `tests/<os>/checklist.md`: the result of each check. Mark what the script must fix as **Fix needed**, and say what was simulated or not tested.
- `tests/<os>/*.webp`: screenshots of each run, readable at full size. See [Screenshots](#screenshots).

### Screenshots

These rules apply to the test screenshots and to the README images in `.artifacts/`.

- Keep each image small, about 50 KB for 60 lines of text. Don't scale it up to reach a fixed resolution.
- Render each character exactly 12 pixels wide and each line 24 pixels high. Fractional sizes blur the text and make the file larger.
- Save as lossless WebP: `cwebp -lossless -z 9 -noalpha`.
- Reduce the image to a fixed palette, without dithering: the background, plus 5 even steps from the background to each color below.
    - Don't let a tool pick the palette. It merges the rare colors, so `FAIL` turns orange and `CREDS` turns grey.

| Color | Used for |
| --- | --- |
| `#171717` | Background |
| `#c4c4c4` | Text |
| `#8a8a8a` | Notes about shortened output |
| `#04d7d7` | Prompt |
| `#8056ff` | `INFO` |
| `#31bb71` | `DONE` |
| `#d3e561` | `WARN` |
| `#d74e6f` | `FAIL` |
| `#ed61d7` | `CREDS` |
| `#ff5a54`, `#e6bf29`, `#52c12b` | Window buttons |

### Not Final Yet

- The test scripts run only on the maintainer's setup: they hardcode `/test-vms` and the certificate of its sandbox.
- IPv6-only servers are untested, because the test network has no public IPv6.

## Git

- Format: `type(scope): Subject`, for example `fix(sshd): Turn off keyboard-interactive login`.
- Add a bulleted body only when the subject is not enough. No footers or trailers.
- Commit only when asked, and stage files by path.

## History

- **2018-2019:** Bash script for Debian and Ubuntu, written to save 30-90 minutes of manual setup per VPS.
- **2024-12:** Major rewrite. Added Fedora and FreeBSD.
- **2025-09 to 2025-10:** Added openSUSE, Arch, Rocky, AlmaLinux and CentOS. Moved from ufw to firewalld on Linux, and made the username required.
- **2026-12:** Full code review and v4.0. Added RHEL, post-quantum keys and automatic security updates. Removed Arch.
