#!/bin/sh
# Hardens a new server on first boot: user, SSH keys, sshd, firewall, fail2ban and automatic updates
# Runs once as root and must stay POSIX sh: it is piped into dash and FreeBSD sh

SSHD_CONFIG_DIR="/etc/ssh/sshd_config.d"
SSHD_CONFIG_FILE="$SSHD_CONFIG_DIR/00-hardening.conf"
SSHD_MAIN_CONFIG="/etc/ssh/sshd_config"
PF_CONF_FILE="/etc/pf.conf"
APT_AUTO_UPGRADES_FILE="/etc/apt/apt.conf.d/20auto-upgrades"
DNF_AUTOMATIC_CONFIG="/etc/dnf/automatic.conf"
OS_UPDATE_CONF="/etc/os-update.conf"

# Written to SSHD_CONFIG_FILE, then compared with what sshd reports
SSHD_SETTINGS="PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
MaxAuthTries 5
KbdInteractiveAuthentication no"

SCRIPT_NAME=server-init-harden
SCRIPT_VERSION=4.0
TIMESTAMP=$(date '+%Y-%m-%d-%H-%M-%S')
LOG_FILE_NAME="/var/log/${SCRIPT_NAME}_${TIMESTAMP}.log"

OS_ID=""
OS_FAMILY=""
USERNAME=""
RESET_ROOT=false
ROOT_PASSWORD=""
SSH_KEY_FILE=""
SSH_PQ_KEY_FILE=""
PRIVATE_KEYS_PRINTED=false

usage() {
    cat <<EOF
${SCRIPT_NAME} v${SCRIPT_VERSION}
Shell script to harden a new Linux/FreeBSD server's security configurations

SYNOPSIS
    $0 [OPTIONS]

DESCRIPTION
    Following security hardening operations are performed:
        - Reset root password (optional)
        - New user with privileged access
        - Generate OpenSSH keys for the new user
        - SSH Hardening (disables root login & password auth)
        - Sets up Firewalld/pf firewall rules
        - Configures Fail2ban for intrusion prevention
        - Configures automatic security updates where available, without automatic reboot

    Require root/sudo privileges
    Backs up and restores only the sshd, pf and fail2ban configuration

    All operations are logged to: /var/log/${SCRIPT_NAME}_TIMESTAMP.log

OPTIONS
    -u USERNAME Create new user with privileged (sudo) access (required)
    -r          Reset root password to a secure random value
    -h          Display this help message

EXAMPLES
    # Create new privileged (sudo) user & harden server
    $0 -u jay

    # Create new privileged user, reset root password & harden server
    $0 -r -u jay

REPORTING BUG
    https://github.com/pratiktri/server-init-harden/issues/new
EOF
    exit 0
}

parse_and_validate_args() {
    # $@: Script arguments

    while [ "$#" -gt 0 ]; do
        case "$1" in
        -u | --username)
            # Validate username format
            case "$2" in
            "" | [!a-zA-Z]* | *[!a-zA-Z0-9_-]*)
                console_log "ERROR" "Invalid username [ $2 ]: it must start with a letter and contain only alphanumeric characters, hyphens and underscores"
                exit 1
                ;;
            esac

            # Check if username already exists
            if id -u "$2" >/dev/null 2>&1; then
                console_log "ERROR" "User [ $2 ] already exists"
                exit 1
            fi

            USERNAME="$2"
            shift 2
            ;;
        -r | --reset-root)
            RESET_ROOT=true
            shift
            ;;
        -h | --help)
            usage
            ;;
        *)
            console_log "ERROR" "Unknown option [ $1 ]"
            exit 1
            ;;
        esac
    done

    if [ -z "$USERNAME" ]; then
        console_log "ERROR" "Missing username, use for example: $0 --username jay"
        exit 1
    fi
}

###########################################################################################
###################################### HELPER FUNCTIONS ###################################

file_log() {
    # $1: Log level
    # $2: Log message

    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    printf "[%s] %s: %s\n" "$timestamp" "$1" "$2" >>"$LOG_FILE_NAME"
}

console_log() {
    # $1: Log level
    # $2: Log message

    case "$1" in
    SUCCESS) printf "[\033[0;32m  DONE  \033[0m] %s\n" "$2" ;;
    ERROR) printf "[\033[0;31m  FAIL  \033[0m] %s\n" "$2" >&2 ;;
    WARNING) printf "[\033[0;33m  WARN  \033[0m] %s\n" "$2" ;;
    INFO) printf "[\033[0;34m  INFO  \033[0m] %s\n" "$2" ;;
    CREDENTIALS) printf "[\033[0;35m  CREDS \033[0m] %s\n" "$2" ;;
    *) printf "[     ] %s\n" "$2" ;;
    esac
}

log() {
    # Writes to the console and the log file
    # $1: Log level
    # $2: Log message
    # $3 (optional): Detail for the log file only

    console_log "$1" "$2"
    file_log "$1" "$2${3:+: $3}"
}

run_logged() {
    # Runs a command and writes it, its exit code and its output to the log file
    # Never pass a secret as an argument: arguments are logged. Use stdin instead.
    # $@: Command and its arguments
    # Sets: output

    output=$("$@" 2>&1)
    run_status=$?
    file_log "INFO" "Ran [ $* ], exit $run_status: $output"
    return $run_status
}

is_freebsd() {
    [ "$(uname -s)" = "FreeBSD" ]
}

detect_os() {
    # Sets: OS_ID, OS_FAMILY

    # shellcheck source=/dev/null
    OS_ID=$(. /etc/os-release 2>/dev/null && echo "$ID")
    if [ -f /etc/debian_version ]; then # Debian/Ubuntu
        OS_FAMILY=debian
    elif [ -f /etc/rocky-release ] || [ -f /etc/almalinux-release ] || [ -f /etc/centos-release ] ||
        [ "$OS_ID" = "rhel" ]; then # Rocky, AlmaLinux, CentOS, RHEL
        OS_FAMILY=rhel
    elif [ -f /etc/fedora-release ]; then # Fedora
        OS_FAMILY=fedora
    elif command -v zypper >/dev/null 2>&1; then # SUSE
        OS_FAMILY=suse
    elif is_freebsd; then
        OS_FAMILY=freebsd
    else
        console_log "ERROR" "Failed to detect a supported operating system: use Debian, Ubuntu, Fedora, Rocky, AlmaLinux, CentOS Stream, RHEL, openSUSE or FreeBSD"
        return 1
    fi
}

backup_file() {
    # $1: File to back up
    # $2 (optional): Extra word in the backup name
    # Sets: BACKUP_FILE, empty when there was no file to back up

    BACKUP_FILE=""
    if [ ! -f "$1" ]; then
        return 0
    fi
    new_backup="$1.${2:+$2.}bak.$TIMESTAMP"
    if ! run_logged cp -p "$1" "$new_backup"; then
        rm -f "$new_backup" # Never restore from a partial backup
        log "ERROR" "Failed to back up [ $1 ]"
        return 1
    fi
    file_log "INFO" "Backed up [ $1 ] to [ $new_backup ]"
    BACKUP_FILE="$new_backup"
}

restore_file() {
    # $1: File to restore
    # $2: Its backup. Empty when this script created $1, which is then removed

    if [ -n "$2" ]; then
        restore_message="Restored [ $1 ]"
        restore_failure="Failed to restore [ $1 ]"
        run_logged cp -p "$2" "$1"
    else
        restore_message="Removed [ $1 ]"
        restore_failure="Failed to remove [ $1 ]"
        run_logged rm -f "$1"
    fi
    restore_status=$?

    if [ $restore_status -eq 0 ]; then
        log "INFO" "$restore_message"
    else
        log "ERROR" "$restore_failure"
    fi
    return $restore_status
}

set_password() {
    # $1: Username
    # $2: Password

    # The password goes in on stdin, because run_logged logs arguments
    if is_freebsd; then
        printf '%s\n' "$2" | run_logged pw usermod "$1" -h 0
    else
        printf '%s\n%s\n' "$2" "$2" | run_logged passwd "$1"
    fi
}

log_credentials() {
    # $1: Message

    message="$1"
    console_log "CREDENTIALS" "$message"
}

print_ssh_keys() {
    # Console only, without brackets, so the keys can be copied as they are
    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        echo "SSH key passphrase (both keys): $SSH_KEY_PASSPHRASE"
    else
        echo "SSH key passphrase: $SSH_KEY_PASSPHRASE"
    fi
    echo

    echo "SSH private key (Ed25519):"
    cat "$SSH_KEY_FILE"
    echo
    echo "SSH public key (Ed25519):"
    cat "$SSH_KEY_FILE.pub"
    echo

    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        echo "SSH private key (Post-quantum ML-DSA-44/Ed25519):"
        cat "$SSH_PQ_KEY_FILE"
        echo
        echo "SSH public key (Post-quantum ML-DSA-44/Ed25519):"
        cat "$SSH_PQ_KEY_FILE.pub"
        echo
    fi
}

generate_password() {
    head -c 32 /dev/urandom | base64 | tr -dc "[:alnum:]" | head -c 15
}

print_operation_details() {
    echo "Following system hardening operations will be performed:"

    if [ "$RESET_ROOT" = true ]; then
        echo "    [-r]: root password will be reset"
    fi

    echo "    [-u $USERNAME]: New user $USERNAME will be created"
    echo "    [-u $USERNAME]: New SSH key will be generated for $USERNAME"

    echo "    SSH: login to root account will be disabled"
    echo "    SSH: can only login using generated SSH keys"
    echo "    Software repository will be updated & required software will be installed"
    echo "    Firewalld/pf: Firewall will be configured to only allow SSH, HTTP, HTTPS traffic into the server"
    echo "    Fail2ban: Configured to automatically block repeat offender IPs"
    echo "    Automatic security updates: Configured where available, without automatic reboot"
}

print_log_file_details() {
    echo
    echo "See following log file for detailed output of each operation."
    echo "Location: $LOG_FILE_NAME"
    echo "  tail -f $LOG_FILE_NAME    # Follow log in real-time"
    echo
    echo "WARNING: Credentials WILL be displayed on this screen"
    echo "WARNING: Save the credentials. CREDENTIALS WILL NOT BE SHOWN AGAIN."
}

manage_service() {
    # $1: Service name
    # $2: Action: start, stop, restart, enable or disable

    if command -v systemctl >/dev/null 2>&1; then
        run_logged systemctl "$2" "$1"
    else
        run_logged service "$1" "$2"
    fi
}

###########################################################################################
###################################### OPERATIONS #########################################

reset_root_password() {
    log "INFO" "Resetting root password..."

    ROOT_PASSWORD=$(generate_password)

    set_password root "$ROOT_PASSWORD"
    command_status=$?

    if [ $command_status -ne 0 ]; then
        ROOT_PASSWORD=""
        log "WARNING" "Failed to reset root password"
        return 1
    else
        log "SUCCESS" "Reset root password"
        log_credentials "New root password: [ $ROOT_PASSWORD ]"
    fi
}

revert_create_user() {
    log "INFO" "Removing user [ $USERNAME ]..."

    # Check if the user exists before attempting to remove
    if id "$USERNAME" >/dev/null 2>&1; then
        # Remove user and its home directory
        if is_freebsd; then
            run_logged pw userdel "$USERNAME" -r
        else
            run_logged userdel -r "$USERNAME"
        fi
        command_status=$?

        if [ $command_status -eq 0 ]; then
            log "INFO" "Removed user [ $USERNAME ] and its home directory"
        else
            log "ERROR" "Failed to remove user [ $USERNAME ]"
        fi
    else
        log "WARNING" "No user [ $USERNAME ] found to remove"
    fi
}

create_user() {
    log "INFO" "Creating user [ $USERNAME ]..."

    # Generate a 15-character random password
    USER_PASSWORD=$(generate_password)

    if is_freebsd; then
        # No usable password until the generated one is set below
        run_logged pw useradd "$USERNAME" -m -w no &&
            set_password "$USERNAME" "$USER_PASSWORD"
        command_status=$?
    else
        sed -i.bak 's/^\(USERGROUPS_ENAB\s\).*/\1yes/' /etc/login.defs >/dev/null 2>&1 && rm -f /etc/login.defs.bak >/dev/null 2>&1
        run_logged useradd -m "$USERNAME" &&
            set_password "$USERNAME" "$USER_PASSWORD"
        command_status=$?
    fi

    if [ $command_status -eq 0 ]; then
        log "SUCCESS" "Created user [ $USERNAME ]"
        log_credentials "$USERNAME's password [ $USER_PASSWORD ]"
    else
        log "ERROR" "Failed to create user [ $USERNAME ]"
        revert_create_user
        return 1
    fi
}

user_privileged_access() {
    log "INFO" "Granting sudo access to [ $USERNAME ]..."

    if ! getent group wheel >/dev/null 2>&1 && ! getent group sudo >/dev/null 2>&1; then
        run_logged groupadd wheel
        command_status=$?
    fi

    if getent group wheel >/dev/null 2>&1; then
        if is_freebsd; then
            sudoers_dir="/usr/local/etc/sudoers.d"
            run_logged pw groupmod wheel -m "$USERNAME"
            command_status=$?
        else
            sudoers_dir="/etc/sudoers.d"
            run_logged usermod -aG wheel "$USERNAME"
            command_status=$?
        fi

        mkdir -p "$sudoers_dir" >/dev/null

        # openSUSE asks for the root password by default
        if ! sudoers_output=$({ printf '%s\n' "Defaults:%wheel !targetpw" "%wheel ALL=(ALL) ALL" >"$sudoers_dir"/wheel && chmod 0440 "$sudoers_dir"/wheel; } 2>&1); then
            command_status=1
            log "ERROR" "Failed to write [ $sudoers_dir/wheel ]" "$sudoers_output"
        fi

        if command -v visudo >/dev/null 2>&1 &&
            ! run_logged visudo -cf "$sudoers_dir"/wheel; then
            rm -f "$sudoers_dir"/wheel
            command_status=1
            log "ERROR" "Failed to validate [ $sudoers_dir/wheel ]"
        fi
    elif getent group sudo >/dev/null 2>&1; then # Debian, Ubuntu
        run_logged usermod -aG sudo "$USERNAME"
        command_status=$?
    fi

    if [ "$command_status" -eq 0 ]; then
        log "SUCCESS" "Granted sudo access to [ $USERNAME ]"
    else
        log "ERROR" "Failed to grant sudo access to [ $USERNAME ]"
        return 1
    fi
}

supports_pq_user_key() {
    pq_key_algo="ssh-mldsa44-ed25519"

    # Exact match, because 10.4 and 10.5 have an incompatible @openssh.com variant
    ssh -Q key 2>/dev/null | grep -qx "$pq_key_algo" || return 1
    # shellcheck disable=SC2020
    sshd -T 2>/dev/null | grep -i '^pubkeyacceptedalgorithms ' |
        tr ' ,' '\n\n' | grep -qx "$pq_key_algo"
}

generate_ssh_key_pair() {
    # $1: Key type for ssh-keygen -t
    # $2: Path of the private key file

    key_type="$1"
    key_file="$2"

    file_log "INFO" "Generating $key_type SSH key for user [ $USERNAME ]..."
    # Not run_logged: the passphrase is an argument, and run_logged writes arguments to the log
    if ! output=$(ssh-keygen -o -a 100 -t "$key_type" -f "$key_file" -N "$SSH_KEY_PASSPHRASE" -C "$USERNAME" -q 2>&1); then
        rm -f "$key_file" "$key_file.pub"
        log "ERROR" "Failed to generate $key_type SSH key for user [ $USERNAME ]" "$output"
        return 1
    fi
    file_log "INFO" "Generated $key_type SSH key for user [ $USERNAME ]"

    # Swap in a complete copy, so a failed write can't leave a partial line
    if ! { { [ ! -f "$AUTHORIZED_KEYS" ] || cat "$AUTHORIZED_KEYS"; } && cat "$key_file.pub"; } >"$AUTHORIZED_KEYS.tmp" ||
        ! mv "$AUTHORIZED_KEYS.tmp" "$AUTHORIZED_KEYS"; then
        rm -f "$AUTHORIZED_KEYS.tmp" "$key_file" "$key_file.pub"
        log "ERROR" "Failed to add the public key to [ $AUTHORIZED_KEYS ]"
        return 1
    fi
    file_log "INFO" "Added the public key to [ $AUTHORIZED_KEYS ]"
}

lock_authorized_keys() {
    if is_freebsd; then
        lock_command="chflags schg"
        unlock_command="chflags noschg"
    else
        lock_command="chattr +i"
        unlock_command="chattr -i"
    fi

    AUTHORIZED_KEYS_UNLOCK=""
    # shellcheck disable=SC2086
    if run_logged $lock_command "$AUTHORIZED_KEYS"; then
        AUTHORIZED_KEYS_UNLOCK="$unlock_command $AUTHORIZED_KEYS"
        file_log "INFO" "Locked [ $AUTHORIZED_KEYS ], unlock with [ $AUTHORIZED_KEYS_UNLOCK ]"
    else
        log "WARNING" "Failed to lock [ $AUTHORIZED_KEYS ] against changes"
    fi
}

generate_ssh_key() {
    log "INFO" "Generating SSH keys for [ $USERNAME ]..."

    user_group=$(id -gn "$USERNAME")

    # Create .ssh directory & set proper permissions
    home_dir=$(getent passwd "$USERNAME" | cut -d: -f6)
    SSH_DIR="$home_dir/.ssh"
    if [ ! -d "$home_dir" ]; then
        log "ERROR" "Failed to find the home directory of [ $USERNAME ]"
        return 1
    fi
    if ! { mkdir -p "$SSH_DIR" && chown "$USERNAME:$user_group" "$SSH_DIR" && chmod 700 "$SSH_DIR"; }; then
        log "ERROR" "Failed to set up [ $SSH_DIR ]"
        return 1
    fi
    file_log "INFO" "Created [ $SSH_DIR ]"

    SSH_KEY_PASSPHRASE=$(generate_password)

    SSH_KEY_FILE="$SSH_DIR/id_${USERNAME}_ed25519"
    AUTHORIZED_KEYS="$SSH_DIR/authorized_keys"

    if ! generate_ssh_key_pair ed25519 "$SSH_KEY_FILE"; then
        return 1
    fi

    if supports_pq_user_key; then
        SSH_PQ_KEY_FILE="$SSH_DIR/id_${USERNAME}_mldsa44_ed25519"
        if ! generate_ssh_key_pair mldsa44-ed25519 "$SSH_PQ_KEY_FILE"; then
            SSH_PQ_KEY_FILE=""
            log "WARNING" "Skipped the post-quantum SSH key, continuing with the Ed25519 key only"
        fi
    else
        log "INFO" "Skipped the post-quantum SSH key: this OpenSSH does not support it"
    fi

    # Set proper permissions on authorized_keys
    if ! run_logged chown "$USERNAME:$user_group" "$AUTHORIZED_KEYS"; then
        log "ERROR" "Failed to change owner of [ $AUTHORIZED_KEYS ]"
        return 1
    fi
    if ! run_logged chmod 400 "$AUTHORIZED_KEYS"; then
        log "ERROR" "Failed to set permissions of [ $AUTHORIZED_KEYS ]"
        return 1
    fi
    lock_authorized_keys

    log "SUCCESS" "Generated SSH keys for [ $USERNAME ]"
    log "INFO" "Authorized keys path: [ $AUTHORIZED_KEYS ]"

    print_ssh_keys
    PRIVATE_KEYS_PRINTED=true
}

sshd_config_includes_hardening_first() {
    # Anything else gets our own Include on top, which is harmless when redundant
    first_setting=$(grep -Ev '^[[:space:]]*(#|$)' "$SSHD_MAIN_CONFIG" | head -n 1)
    [ "$first_setting" = "Include $SSHD_CONFIG_DIR/*.conf" ]
}

verify_ssh_hardening() {
    if ! sshd_settings=$(sshd -T -C user="$USERNAME",host=localhost,addr=127.0.0.1 2>&1); then
        log "ERROR" "Failed to check effective SSH configuration" "$sshd_settings"
        return 1
    fi

    while read -r keyword expected; do
        actual=$(printf '%s\n' "$sshd_settings" | grep -i "^$keyword " | cut -d' ' -f2-)
        if [ "$actual" != "$expected" ]; then
            log "ERROR" "Failed to apply SSH setting [ $keyword ]: it is [ $actual ], expected [ $expected ]"
            return 1
        fi
    done <<EOF
$SSHD_SETTINGS
EOF
}

harden_ssh_config() {
    log "INFO" "Hardening SSH..."

    SSHD_CONFIG_BACKUP_FILE=""

    mkdir -p "$SSHD_CONFIG_DIR" >/dev/null 2>&1

    backup_file "$SSHD_CONFIG_FILE" || return 1
    SSH_CONFIG_BACKUP_FILE="$BACKUP_FILE"

    printf '%s\n' "$SSHD_SETTINGS" >"$SSHD_CONFIG_FILE"

    # Include our settings at the top of sshd_config, because sshd uses the first value it finds
    if [ -f "$SSHD_MAIN_CONFIG" ] && ! sshd_config_includes_hardening_first; then
        if ! backup_file "$SSHD_MAIN_CONFIG"; then
            revert_ssh_config_changes
            return 1
        fi
        SSHD_CONFIG_BACKUP_FILE="$BACKUP_FILE"

        if {
            printf 'Include %s\n' "$SSHD_CONFIG_FILE"
            cat "$SSHD_CONFIG_BACKUP_FILE"
        } >"$SSHD_MAIN_CONFIG"; then
            log "INFO" "Added Include for [ $SSHD_CONFIG_FILE ] to the top of [ $SSHD_MAIN_CONFIG ]"
        else
            log "ERROR" "Failed to add Include to [ $SSHD_MAIN_CONFIG ]"
            revert_ssh_config_changes
            return 1
        fi
    fi

    if ! verify_ssh_hardening; then
        revert_ssh_config_changes
        return 1
    fi

    # Restart SSH service
    if manage_service sshd restart || manage_service ssh restart; then
        log "SUCCESS" "Hardened SSH"
    else
        log "ERROR" "Failed to restart sshd"
        revert_ssh_config_changes
        return 1
    fi
}

revert_ssh_config_changes() {
    log "INFO" "Reverting SSH configuration..."

    revert_status=0

    if restore_file "$SSHD_CONFIG_FILE" "$SSH_CONFIG_BACKUP_FILE"; then
        [ -n "$SSH_CONFIG_BACKUP_FILE" ] && rm -f "$SSH_CONFIG_BACKUP_FILE"
    else
        revert_status=1
    fi

    if [ -n "$SSHD_CONFIG_BACKUP_FILE" ]; then
        if restore_file "$SSHD_MAIN_CONFIG" "$SSHD_CONFIG_BACKUP_FILE"; then
            rm -f "$SSHD_CONFIG_BACKUP_FILE"
        else
            revert_status=1
        fi
    fi

    # Try restarting SSH with original config
    if manage_service sshd restart || manage_service ssh restart; then
        if [ "$revert_status" -eq 0 ]; then
            log "INFO" "Restarted sshd with the original configuration"
        else
            log "WARNING" "Restarted sshd, but the original configuration was not fully restored"
        fi
    else
        log "ERROR" "Failed to restart sshd even with the original configuration"
        revert_status=1
    fi

    return "$revert_status"
}

apt_get_update() {
    # apt-get update ignores DPkg::Lock::Timeout, so wait out the lock here
    waited=0
    warned=false
    while :; do
        run_logged env LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get update -y
        command_status=$?
        if [ $command_status -eq 0 ]; then
            return 0
        fi
        case "$output" in
        *"Could not get lock"*) ;;
        *) return $command_status ;;
        esac
        if [ $waited -ge 300 ]; then
            return $command_status
        fi
        if [ "$warned" = false ]; then
            log "WARNING" "Waiting for another apt process to release the apt lock..."
            warned=true
        fi
        sleep 10
        waited=$((waited + 10))
    done
}

run_zypper() {
    # $@: zypper command and its arguments

    # zypper exits 102 when a reboot is needed and 103 when zypper must be restarted
    run_logged zypper --non-interactive "$@"
    case $? in
    0 | 102 | 103) return 0 ;;
    *) return 1 ;;
    esac
}

install_packages() {
    log "INFO" "Installing packages (~5 minutes)..."

    linux_only_packages="firewalld fail2ban"
    common_packages="curl sudo"

    case "$OS_FAMILY" in
    debian)
        # Don't let timezone setting stop installation: make UTC server's timezone
        ln -fs /usr/share/zoneinfo/UTC /etc/localtime >/dev/null 2>&1
        log "WARNING" "Set the server timezone to UTC, so no package asks for it"

        file_log "INFO" "Installing $common_packages $linux_only_packages using apt..."
        apt_get_update
        command_status=$?
        if [ $command_status -eq 0 ]; then
            # shellcheck disable=SC2086
            run_logged env DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 &&
                run_logged env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 --no-install-recommends python3-systemd $common_packages $linux_only_packages
            command_status=$?
        fi
        ;;
    rhel)
        if [ "$OS_ID" = "rhel" ]; then
            epel_package="https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm"
        else
            epel_package="epel-release"
        fi
        file_log "INFO" "Installing $epel_package $common_packages $linux_only_packages using dnf..."
        # shellcheck disable=SC2086
        run_logged dnf makecache &&
            run_logged dnf upgrade -y &&
            run_logged dnf install -y "$epel_package" &&
            run_logged dnf install -y $common_packages $linux_only_packages
        command_status=$?
        ;;
    fedora)
        file_log "INFO" "Installing $common_packages $linux_only_packages using dnf..."
        # shellcheck disable=SC2086
        run_logged dnf makecache &&
            run_logged dnf upgrade -y &&
            run_logged dnf install -y $common_packages $linux_only_packages
        command_status=$?
        ;;
    suse)
        file_log "INFO" "Installing $common_packages $linux_only_packages using zypper..."
        run_logged zypper --non-interactive refresh
        command_status=$?
        if [ $command_status -eq 0 ]; then
            run_zypper update -y
            command_status=$?
        fi
        if [ $command_status -eq 0 ]; then
            # shellcheck disable=SC2086
            run_zypper install -y $common_packages $linux_only_packages
            command_status=$?
        fi
        ;;
    freebsd)
        # First run bootstraps pkg, which asks a question unless ASSUME_ALWAYS_YES is set
        run_logged env ASSUME_ALWAYS_YES=yes pkg update
        command_status=$?
        # fail2ban is packaged per Python version; take the newest from the catalogue
        freebsd_fail2ban_package=$(ASSUME_ALWAYS_YES=yes pkg rquery -g '%n' 'py3*-fail2ban' 2>/dev/null |
            sed -n 's/^py3\([0-9][0-9]*\)-fail2ban$/\1 &/p' | sort -n | tail -n 1 | cut -d' ' -f2)
        if [ $command_status -eq 0 ] && [ -n "$freebsd_fail2ban_package" ]; then
            freebsd_only_packages="$freebsd_fail2ban_package"
            file_log "INFO" "Installing $common_packages $freebsd_only_packages using pkg..."
            # shellcheck disable=SC2086
            run_logged env ASSUME_ALWAYS_YES=yes pkg install -y $common_packages $freebsd_only_packages
            command_status=$?
        elif [ $command_status -eq 0 ]; then
            log "ERROR" "Failed to find a package that matches [ py3*-fail2ban ]"
            command_status=1
        fi
        ;;
    esac

    if [ $command_status -eq 0 ]; then
        log "SUCCESS" "Installed packages"
    else
        log "ERROR" "Failed to install packages"
        return 1
    fi
}

configure_firewall_linux() {
    # Debian/Ubuntu -> Disable ufw if active
    if command -v ufw >/dev/null 2>&1 && ufw status 2>&1 | grep -q "Status: active"; then
        run_logged ufw disable
        log "WARNING" "Disabled ufw, because firewalld replaces it"
        run_logged systemctl disable --now ufw
    fi

    # Enable Firewalld
    if ! run_logged systemctl enable --now firewalld; then
        log "ERROR" "Failed to start firewalld"
        return 1
    fi

    for service in ssh http https; do
        run_logged firewall-cmd --permanent --add-service="$service"
    done

    # Drop what was open by default: only ssh, http, https and dhcpv6-client stay
    services=$(firewall-cmd --permanent --list-services 2>&1)
    file_log "INFO" "Permanent services before cleanup: $services"
    removed_services=""
    for service in $services; do
        case "$service" in
        # dhcpv6-client stays: a server that gets its IPv6 address over DHCPv6
        # loses it without the client
        ssh | http | https | dhcpv6-client) ;;
        *)
            run_logged firewall-cmd --permanent --remove-service="$service"
            removed_services="$removed_services $service"
            ;;
        esac
    done

    if [ -n "$removed_services" ]; then
        log "WARNING" "Removed pre-configured firewall services [$removed_services ]"
    fi

    ports=$(firewall-cmd --permanent --list-ports 2>&1)
    file_log "INFO" "Permanent ports before cleanup: $ports"
    for port in $ports; do
        run_logged firewall-cmd --permanent --remove-port="$port"
    done

    # Enable Firewall
    run_logged firewall-cmd --reload

    # Verify Firewall is active
    run_logged firewall-cmd --list-services

    active_services=" $(printf '%s' "$output" | tr '\n' ' ') "
    for service in ssh http https; do
        case "$active_services" in
        *" $service "*) ;;
        *)
            log "ERROR" "Failed to open firewall service [ $service ]"
            return 1
            ;;
        esac
    done

    for service in $output; do
        case "$service" in
        ssh | http | https | dhcpv6-client) ;;
        *)
            log "ERROR" "Failed to close firewall service [ $service ]"
            return 1
            ;;
        esac
    done

    return 0
}

configure_firewall_freebsd() {
    backup_file "$PF_CONF_FILE" || return 1
    pf_conf_backup_file="$BACKUP_FILE"

    cat >"$PF_CONF_FILE" <<EOF
# Network Hygiene: Normalize network packets
scrub in all

# Do not filter on the loopback interface for performance
set skip on lo0

# Block all incoming and outgoing traffic by default
# Only those that are allowed subsequently will happen
block all

# Allow all outgoing traffic and track connections
pass out all keep state

# Allow incoming ssh, http, https traffic
# ssh needs flags any in both directions: the state table is empty when these
# rules load, so the packets of an already open ssh session would be blocked
pass in proto tcp from any to any port ssh flags any keep state
pass out proto tcp from any port ssh to any flags any keep state
pass in proto tcp from any to any port { http, https } keep state

# Allow ping and IPv6 neighbor discovery
pass in inet proto icmp from any to any icmp-type echoreq keep state
pass in inet6 proto icmp6 from any to any icmp6-type { echoreq, neighbrsol, neighbradv, routeradv } keep state
EOF

    manage_service pf enable &&
        manage_service pf start

    # Verify rules and load configuration
    run_logged pfctl -nf "$PF_CONF_FILE" &&
        run_logged pfctl -vvf "$PF_CONF_FILE"
    command_status=$?

    # On config success, enable PF on boot
    if [ $command_status -eq 0 ]; then
        run_logged pfctl -e

        # Enable the PF firewall service on boot
        run_logged sysrc pf_enable="YES" &&
            run_logged sysrc pf_rules="$PF_CONF_FILE"
        command_status=$?
        if [ $command_status -ne 0 ]; then
            log "ERROR" "Failed to enable pf at boot"
            return 1
        fi

        if ! pfctl -s info 2>&1 | grep -q "Enabled"; then
            log "ERROR" "Failed to start pf after loading [ $PF_CONF_FILE ]"
            return 1
        fi

        file_log "SUCCESS" "Configured pf"

        return 0
    else # Error in PF configuration
        log "ERROR" "Failed to load [ $PF_CONF_FILE ]"

        log "INFO" "Reverting pf configuration..."

        if [ -n "$pf_conf_backup_file" ]; then
            restore_file "$PF_CONF_FILE" "$pf_conf_backup_file"

            # Load original PF config
            if pfctl -vvnf "$PF_CONF_FILE" >/dev/null 2>&1 && pfctl -f "$PF_CONF_FILE" >/dev/null 2>&1; then
                log "INFO" "Restarted pf with the original configuration"
            else
                log "ERROR" "Failed to restart pf even with the original configuration"
            fi
        else
            # There was no pf.conf before: turn PF off and remove the new file
            manage_service pf stop

            run_logged sysrc pf_enable="NO"

            rm -f "$PF_CONF_FILE"
            log "INFO" "Removed [ $PF_CONF_FILE ], pf was not in use before"
        fi

        return $command_status
    fi

    # TIP: Troubleshoot:
    # List defined "rules": pfctl -s rules
    # Debug rules:          pfctl -vvsr
    # Reset PF:             pfctl -F all
}

configure_firewall() {
    log "INFO" "Configuring firewall..."

    if is_freebsd; then
        configure_firewall_freebsd
    else
        configure_firewall_linux
    fi
    command_status=$?

    if [ $command_status -eq 0 ]; then
        log "SUCCESS" "Configured firewall"
    else
        log "ERROR" "Failed to configure firewall"
        return 1
    fi
}

revert_fail2ban_jail_file() {
    log "INFO" "Reverting fail2ban configuration..."

    if ! restore_file "$JAIL_LOCAL" "$JAIL_LOCAL_BACKUP"; then
        return 1
    fi

    # Try restarting fail2ban with original configuration
    if manage_service fail2ban restart; then
        log "INFO" "Restarted fail2ban with the original configuration"
    else
        manage_service fail2ban disable
        log "ERROR" "Failed to restart fail2ban even with the original configuration"
        return 1
    fi
}

is_ip_address() {
    # $1: Text to check

    # Keeps error pages and messages out of ignoreip; does not check ranges
    case "$1" in
    "" | *[!0-9a-fA-F:.]*) return 1 ;;
    *:*:* | [0-9]*.[0-9]*.[0-9]*.[0-9]*) return 0 ;;
    *) return 1 ;;
    esac
}

get_ip() {
    PUBLIC_IP=""

    for ip_version in 4 6; do
        for url in https://ifconfig.io https://icanhazip.com https://ipecho.net/plain; do
            reply=$(curl -"$ip_version" -fsS --max-time 10 "$url" 2>/dev/null)
            if is_ip_address "$reply"; then
                PUBLIC_IP="$reply"
                return 0
            fi
        done
    done

    log "WARNING" "Failed to get the public IP address, so fail2ban does not exempt server IP from bans"
}

fail2ban_jail_settings() {
    # $1: Path of jail.local

    JAIL_LOCAL=$1

    backup_file "$JAIL_LOCAL" || return 1
    JAIL_LOCAL_BACKUP="$BACKUP_FILE"

    # Get server's public IP
    file_log "INFO" "Getting the public IP address..."
    get_ip
    file_log "INFO" "Public IP address [ $PUBLIC_IP ]"

    # Dummy logfile so the configuration doesn't fail when nginx/haproxy are not installed
    jail_local_dir=$(dirname "$JAIL_LOCAL")
    touch "$jail_local_dir"/emptylog && chmod 644 "$jail_local_dir"/emptylog

    file_log "INFO" "Adding jails to [ $JAIL_LOCAL ]..."

    cat <<EOF >"$JAIL_LOCAL"
[DEFAULT]
backend = auto
banaction = firewallcmd-rich-rules[actiontype=<multiport>]
banaction_allports = firewallcmd-rich-rules[actiontype=<allports>]
ignoreip = 127.0.0.1/8 ::1 $PUBLIC_IP
bantime  = 1h
findtime = 10m
maxretry = 5
# Action: ban only (action_) or ban and email (action_mwl)
action = %(action_)s

#
# SSH Jail
#
[sshd]
enabled  = true
port     = ssh
filter   = sshd
logpath  = %(sshd_log)s
           /var/log/auth.log
           /var/log/secure
maxretry = 5
bantime  = 1h

#
# Nginx Bot Search - Blocks bots searching for vulnerabilities (404 errors)
#
[nginx-botsearch]
enabled  = true
port     = http,https
filter   = nginx-botsearch
logpath  = %(nginx_access_log)s
           $jail_local_dir/emptylog
maxretry = 5
bantime  = 6h

#
# Nginx HTTP Authentication
#
[nginx-http-auth]
enabled  = true
port     = http,https
filter   = nginx-http-auth
logpath  = %(nginx_error_log)s
           $jail_local_dir/emptylog
maxretry = 3
bantime  = 6h

#
# Nginx Limit Request (DDoS protection)
#
[nginx-limit-req]
enabled  = true
port     = http,https
filter   = nginx-limit-req
logpath  = %(nginx_error_log)s
           $jail_local_dir/emptylog
maxretry = 10
bantime  = 6h

#
# HAProxy HTTP Authentication Failures
#
[haproxy-http-auth]
enabled  = true
port     = http,https
filter   = haproxy-http-auth
logpath  = /var/log/haproxy.log
           /var/log/haproxy/haproxy.log
           /var/log/haproxy/*.log
           $jail_local_dir/emptylog
maxretry = 3
bantime  = 6h

#
# Recidive Jail - Ban repeat offenders
# This jail monitors fail2ban.log for IPs that have been banned multiple times
# Set port because firewalld rejects fail2ban's default range 0:65535
#
[recidive]
enabled  = true
port     = 1-65535
filter   = recidive
logpath  = /var/log/fail2ban.log
           $jail_local_dir/emptylog
banaction = %(banaction_allports)s
bantime  = 1w
findtime = 1d
maxretry = 3
EOF

    # FreeBSD specific ban-actions
    if is_freebsd; then
        sed -i.bak -E 's/(^banaction(_allports)? = )firewallcmd.*/\1pf[actiontype=<allports>]/' "$JAIL_LOCAL"
        rm "$JAIL_LOCAL".bak >/dev/null 2>&1
    fi

    file_log "INFO" "Added jails to [ $JAIL_LOCAL ]"

    # fail2ban resolves log paths when it starts, so the recidive jail watches the
    # real file only if it exists by then
    if [ ! -f /var/log/fail2ban.log ]; then
        if touch /var/log/fail2ban.log && chmod 640 /var/log/fail2ban.log; then
            # A file created by root gets the wrong label on SELinux systems
            if command -v restorecon >/dev/null 2>&1; then
                run_logged restorecon /var/log/fail2ban.log
            fi
            file_log "INFO" "Created [ /var/log/fail2ban.log ]"
        else
            log "WARNING" "Failed to create [ /var/log/fail2ban.log ]"
        fi
    fi

    run_logged fail2ban-client -t &&
        manage_service fail2ban enable &&
        manage_service fail2ban restart
    command_status=$?

    if [ $command_status -ne 0 ]; then
        log "ERROR" "Failed to start fail2ban"

        revert_fail2ban_jail_file

        return 1
    fi
}

fail2ban_freebsd_pf_conf() {
    backup_file "$PF_CONF_FILE" f2b || return 1
    pf_f2b_backup_file="$BACKUP_FILE"

    # Add fail2ban anchor to PF configuration
    cat <<EOF >>"$PF_CONF_FILE"

# Fail2ban anchor: its tables and block rules live inside the anchor
anchor "f2b/*"
EOF

    # Verify rules and load configuration
    run_logged pfctl -nf "$PF_CONF_FILE" &&
        run_logged pfctl -vvf "$PF_CONF_FILE"
    command_status=$?

    if [ $command_status -ne 0 ]; then
        log "ERROR" "Failed to load [ $PF_CONF_FILE ] with the fail2ban anchor"

        if ! restore_file "$PF_CONF_FILE" "$pf_f2b_backup_file"; then
            return 1
        fi

        # Try restarting pf with original configuration
        if pfctl -f "$PF_CONF_FILE" >/dev/null 2>&1; then
            log "INFO" "Restarted pf with the original configuration"
        else
            log "ERROR" "Failed to restart pf even with the original configuration"
        fi

        return 1
    fi
}

configure_fail2ban() {
    log "INFO" "Configuring fail2ban..."

    if is_freebsd; then
        if fail2ban_jail_settings "/usr/local/etc/fail2ban/jail.local"; then
            # Perform additional pf specific configuration
            fail2ban_freebsd_pf_conf
            command_status=$?
        else
            command_status=1
        fi
    else
        fail2ban_jail_settings "/etc/fail2ban/jail.local"
        command_status=$?
    fi

    if [ "$command_status" -eq 0 ]; then
        log "SUCCESS" "Configured fail2ban"
    else
        log "ERROR" "Failed to configure fail2ban"
        return 1
    fi
}

configure_auto_updates() {
    log "INFO" "Configuring automatic security updates..."

    auto_updates_failure=""

    case "$OS_FAMILY" in
    debian)
        # The apt package enables the timers, and unattended-upgrades never reboots by default
        if ! run_logged env DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 --no-install-recommends unattended-upgrades; then
            auto_updates_failure="Failed to install unattended-upgrades"
        elif ! printf '%s\n' \
            'APT::Periodic::Update-Package-Lists "1";' \
            'APT::Periodic::Unattended-Upgrade "1";' >"$APT_AUTO_UPGRADES_FILE"; then
            auto_updates_failure="Failed to write [ $APT_AUTO_UPGRADES_FILE ]"
        fi
        ;;
    rhel | fedora)
        if ! run_logged dnf install -y dnf-automatic; then
            auto_updates_failure="Failed to install dnf-automatic"
        else
            upgrade_type=security
            if [ "$OS_ID" = "centos" ]; then
                # With security, dnf-automatic would install nothing
                upgrade_type=default
                log "INFO" "CentOS Stream publishes no security metadata, so automatic updates include all packages"
            fi
            # dnf 4 also tries to send mail without emit_via
            if ! printf '%s\n' \
                '[commands]' \
                "upgrade_type = $upgrade_type" \
                'apply_updates = yes' \
                'reboot = never' \
                '' \
                '[emitters]' \
                'emit_via = stdio' >"$DNF_AUTOMATIC_CONFIG"; then
                auto_updates_failure="Failed to write [ $DNF_AUTOMATIC_CONFIG ]"
            elif ! manage_service dnf-automatic.timer enable; then
                auto_updates_failure="Failed to enable dnf-automatic.timer"
            elif ! manage_service dnf-automatic.timer start; then
                auto_updates_failure="Failed to start dnf-automatic.timer"
            fi
        fi
        ;;
    suse)
        if [ "$OS_ID" != "opensuse-leap" ]; then
            log "INFO" "Skipped automatic security updates: this openSUSE has no separate security updates, run zypper dup by hand"
            return 0
        fi
        # Before the install: without this file os-update installs all updates and reboots
        if ! printf '%s\n' \
            'UPDATE_CMD=security' \
            'REBOOT_CMD=none' >"$OS_UPDATE_CONF"; then
            auto_updates_failure="Failed to write [ $OS_UPDATE_CONF ]"
        elif ! run_zypper install -y os-update; then
            auto_updates_failure="Failed to install os-update"
        elif ! manage_service os-update.timer enable; then
            auto_updates_failure="Failed to enable os-update.timer"
        elif ! manage_service os-update.timer start; then
            auto_updates_failure="Failed to start os-update.timer"
        fi
        ;;
    freebsd)
        log "INFO" "Skipped automatic security updates: run pkg upgrade by hand, and freebsd-update fetch install unless pkg manages the base system"
        return 0
        ;;
    esac

    if [ -n "$auto_updates_failure" ]; then
        log "WARNING" "Failed to set up automatic security updates, install security updates by hand" "$auto_updates_failure"
        return 0
    fi

    log "SUCCESS" "Configured automatic security updates"
    return 0
}

delete_private_keys() {
    if [ -n "$SSH_KEY_FILE" ]; then
        rm -f "$SSH_KEY_FILE" "$SSH_KEY_FILE.pub"
    fi
    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        rm -f "$SSH_PQ_KEY_FILE" "$SSH_PQ_KEY_FILE.pub"
    fi
}

delete_private_keys_on_early_stop() {
    if [ ! -f "$SSH_KEY_FILE" ] && [ ! -f "$SSH_PQ_KEY_FILE" ]; then
        return 0
    fi

    delete_private_keys
    if [ -f "$SSH_KEY_FILE" ] || [ -f "$SSH_PQ_KEY_FILE" ]; then
        log "ERROR" "Failed to remove the private SSH keys from [ $SSH_DIR ]"
    elif [ "$PRIVATE_KEYS_PRINTED" = true ]; then
        log "WARNING" "Removed the private SSH keys from the server, the copy printed above is the only one"
    else
        log "WARNING" "Removed the private SSH keys from the server before they were printed"
    fi
}

on_exit() {
    exit_status=$?
    delete_private_keys_on_early_stop
    exit "$exit_status"
}

on_signal() {
    # $1: Exit code

    delete_private_keys_on_early_stop
    exit "$1"
}

print_credentials_and_clean_up() {
    echo
    echo "#########################################################################################"

    if [ "$RESET_ROOT" = "true" ]; then
        if [ -n "$ROOT_PASSWORD" ]; then
            echo "New password for root: $ROOT_PASSWORD"
        else
            echo "Root password was NOT reset"
        fi
        echo
    fi

    echo "New user: $USERNAME"
    echo "New user password: $USER_PASSWORD"
    echo

    print_ssh_keys
    delete_private_keys
    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        echo "Post-quantum SSH key next steps:"
        echo "  - Check support on your laptop: ssh -Q key | grep -x ssh-mldsa44-ed25519"
        echo "  - If it prints a line, use the post-quantum key to log in."
        echo "  - After a successful login with it, remove the Ed25519 line from ~/.ssh/authorized_keys."
        echo
    fi

    if [ -n "$AUTHORIZED_KEYS_UNLOCK" ]; then
        echo "authorized_keys is locked. Before you edit it or delete the user, run as root:"
        echo "  $AUTHORIZED_KEYS_UNLOCK"
    fi
    echo "########################################################################################"
}

main() {
    # $@: Script arguments

    trap on_exit EXIT
    trap 'on_signal 129' HUP
    trap 'on_signal 130' INT
    trap 'on_signal 143' TERM

    parse_and_validate_args "$@"
    if ! detect_os; then
        exit 1
    fi
    touch "$LOG_FILE_NAME"
    clear

    print_operation_details
    print_log_file_details

    echo
    echo "Press [Enter] to continue. [Ctrl + c] to cancel..."
    # stdin is the script when run through a pipe, and /dev/tty can exist
    # without being openable
    if (: </dev/tty) 2>/dev/null; then
        # shellcheck disable=SC2162,SC2034
        read dummy </dev/tty
    fi

    # Log script start
    start_time=$(date +%s)
    log "INFO" "Starting $SCRIPT_NAME v$SCRIPT_VERSION..."

    # Reset root password if requested
    if [ "$RESET_ROOT" = true ]; then
        reset_root_password
        # Continue regardless of error
    fi

    # Every other step needs the one before it, so stop at the first failure
    if ! { create_user &&
        user_privileged_access &&
        generate_ssh_key &&
        harden_ssh_config &&
        install_packages &&
        configure_firewall &&
        configure_fail2ban; }; then
        print_log_file_details
        return 1
    fi

    configure_auto_updates

    duration=$(($(date +%s) - start_time))
    log "SUCCESS" "Finished in $((duration / 60))m $((duration % 60))s"

    print_log_file_details
    print_credentials_and_clean_up
    return 0
}

main "$@"
