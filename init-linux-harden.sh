#!/bin/sh
# Hardens a new server on first boot: user, SSH keys, sshd, firewall and fail2ban
# Runs once as root and must stay POSIX sh: it is piped into dash and FreeBSD sh

SSHD_CONFIG_FILE="/etc/ssh/sshd_config.d/00-hardening.conf"
SSHD_MAIN_CONFIG="/etc/ssh/sshd_config"
PF_CONF_FILE="/etc/pf.conf"

SCRIPT_NAME=server-init-harden
SCRIPT_VERSION=3.7
TIMESTAMP=$(date '+%Y-%m-%d-%H-%M-%S')
LOG_FILE_NAME="/var/log/${SCRIPT_NAME}_${TIMESTAMP}.log"

USERNAME=""
RESET_ROOT=false
ROOT_PASSWORD=""
pq_key_algo="ssh-mldsa44-ed25519"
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

create_log_file() {
    if [ ! -d "/var/log" ]; then
        mkdir -p "/var/log"
    fi

    touch "$LOG_FILE_NAME"
}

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
    Success | SUCCESS) printf "[\033[0;32m  DONE  \033[0m] %s\n" "$2" ;;
    Error | ERROR) printf "[\033[0;31m  FAIL  \033[0m] %s\n" "$2" >&2 ;;
    Warning | WARNING) printf "[\033[0;33m  WARN  \033[0m] %s\n" "$2" ;;
    Info | INFO) printf "[\033[0;34m  INFO  \033[0m] %s\n" "$2" ;;
    CREDENTIALS) printf "[\033[0;35m  CREDS \033[0m] %s\n" "$2" ;;
    *) printf "[     ] %s\n" "$2" ;;
    esac
}

log() {
    # Console and log file. $3 (optional): detail for the log file only
    console_log "$1" "$2"
    file_log "$1" "$2${3:+: $3}"
}

log_credentials() {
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

    if [ -n "$USERNAME" ]; then
        echo "    [-u $USERNAME]: New user $USERNAME will be created"
        echo "    [-u $USERNAME]: New SSH key will be generated for $USERNAME"
    fi

    echo "    SSH: login to root account will be disabled"
    echo "    SSH: can only login using generated SSH keys"
    echo "    Software repository will be updated & required software will be installed"
    echo "    Firewalld/pf: Firewall will be configured to only allow SSH, HTTP, HTTPS traffic into the server"
    echo "    Fail2ban: Configured to automatically block repeat offender IPs"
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

formatted_execution_duration() {
    end_time=$(date +%s)
    duration=$((end_time - START_TIME))
    days=$((duration / 86400))
    hours=$(((duration % 86400) / 3600))
    minutes=$(((duration % 3600) / 60))
    seconds=$((duration % 60))

    if [ $days -gt 0 ]; then
        echo "${days}d ${hours}h ${minutes}m ${seconds}s"
    elif [ $hours -gt 0 ]; then
        echo "${hours}h ${minutes}m ${seconds}s"
    elif [ $minutes -gt 0 ]; then
        echo "${minutes}m ${seconds}s"
    else
        echo "${seconds}s"
    fi
}

manage_service() {
    service_name="$1"
    action="$2" # start, stop, restart, enable

    command_status=0

    # Try systemctl first (systemd)
    if command -v systemctl >/dev/null 2>&1; then
        file_log "INFO" "Using systemctl for $service_name $action"
        output=$(systemctl "$action" "$service_name" 2>&1)
        command_status=$?
        file_log "INFO" "systemctl $action output: $output"
        return $command_status
    fi

    # Try service command
    if command -v service >/dev/null 2>&1; then
        file_log "INFO" "Using service command for $service_name $action"
        output=$(service "$service_name" "$action" 2>&1)
        command_status=$?
        file_log "INFO" "service $action output: $output"
        return $command_status
    fi

    # Try init.d script
    if [ -x "/etc/init.d/$service_name" ]; then
        file_log "INFO" "Using init.d script for $service_name $action"
        case "$action" in
        enable)
            # Try to enable using chkconfig if available
            if command -v chkconfig >/dev/null 2>&1; then
                output=$(chkconfig "$service_name" on 2>&1)
                command_status=$?
                file_log "INFO" "chkconfig output: $output"
                return $command_status
            elif command -v update-rc.d >/dev/null 2>&1; then
                output=$(update-rc.d "$service_name" defaults 2>&1)
                command_status=$?
                file_log "INFO" "update-rc.d output: $output"
                return $command_status
            fi
            ;;
        *)
            output=$("/etc/init.d/$service_name" "$action" 2>&1)
            command_status=$?
            file_log "INFO" "init.d $action output: $output"
            return $command_status
            ;;
        esac
    fi

    file_log "ERROR" "Failed to find a service manager for [ $service_name ]"
    return 1
}

###########################################################################################
###################################### OPERATIONS #########################################

reset_root_password() {
    log "INFO" "Resetting root password"

    ROOT_PASSWORD=$(generate_password)

    if command -v pw >/dev/null 2>&1; then # FreeBSD
        output=$(printf '%s\n' "$ROOT_PASSWORD" | pw usermod root -h 0 2>&1)
        command_status=$?
    else # Linux
        output=$(printf "%s\n%s\n" "${ROOT_PASSWORD}" "${ROOT_PASSWORD}" | passwd root 2>&1)
        command_status=$?
    fi

    file_log "INFO" "$output"

    if [ $command_status -ne 0 ]; then
        ROOT_PASSWORD=""
        log "ERROR" "Failed to reset root password"
        return 1
    else
        log "SUCCESS" "Reset root password"
        log_credentials "New root password: [ $ROOT_PASSWORD ]"
    fi
}

revert_create_user() {
    log "INFO" "Removing user [ $USERNAME ]"

    # Check if the user exists before attempting to remove
    if id "$USERNAME" >/dev/null 2>&1; then
        # Remove user and its home directory
        if command -v pw >/dev/null 2>&1; then # FreeBSD
            output=$(pw userdel "$USERNAME" -r 2>&1)
        else # Linux
            output=$(userdel -r "$USERNAME" 2>&1)
        fi
        command_status=$?
        file_log "INFO" "$output"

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
    log "INFO" "Creating user [ $USERNAME ]"

    # Generate a 15-character random password
    USER_PASSWORD=$(generate_password)

    if command -v pw >/dev/null 2>&1; then
        # FreeBSD
        # No usable password until the generated one is set below
        output=$(pw useradd "$USERNAME" -m -w no 2>&1 && printf '%s\n' "$USER_PASSWORD" | pw usermod "$USERNAME" -h 0 2>&1)
        command_status=$?
    else
        # Linux
        sed -i.bak 's/^\(USERGROUPS_ENAB\s\).*/\1yes/' /etc/login.defs >/dev/null 2>&1 && rm -f /etc/login.defs.bak >/dev/null 2>&1
        output=$(useradd -m "$USERNAME" 2>&1 && printf '%s\n%s\n' "$USER_PASSWORD" "$USER_PASSWORD" | passwd "$USERNAME" 2>&1)
        command_status=$?
    fi

    file_log "INFO" "$output"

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
    log "INFO" "Granting sudo access to [ $USERNAME ]"

    if ! getent group wheel >/dev/null 2>&1 && ! getent group sudo >/dev/null 2>&1; then
        if command -v pw >/dev/null 2>&1; then # FreeBSD
            output=$(pw groupadd wheel 2>&1)
        else
            output=$(groupadd wheel 2>&1)
        fi
        command_status=$?
    fi

    if getent group wheel >/dev/null 2>&1; then
        if command -v pw >/dev/null 2>&1; then # FreeBSD
            sudoers_dir="/usr/local/etc/sudoers.d"
            output=$(pw groupmod wheel -m "$USERNAME" 2>&1)
            command_status=$?
        else # Fedora, RHEL, SUSE, Arch
            sudoers_dir="/etc/sudoers.d"
            output=$(usermod -aG wheel "$USERNAME" 2>&1)
            command_status=$?
        fi

        if [ ! -d "$sudoers_dir" ]; then
            mkdir -p "$sudoers_dir" >/dev/null
        fi

        if ! sudoers_output=$({ echo "%wheel ALL=(ALL) ALL" >"$sudoers_dir"/wheel && chmod 0440 "$sudoers_dir"/wheel; } 2>&1); then
            command_status=1
            log "ERROR" "Failed to write [ $sudoers_dir/wheel ]" "$sudoers_output"
        fi

        if command -v visudo >/dev/null 2>&1 &&
            ! sudoers_output=$(visudo -cf "$sudoers_dir"/wheel 2>&1); then
            rm -f "$sudoers_dir"/wheel
            command_status=1
            log "ERROR" "Failed to validate [ $sudoers_dir/wheel ]" "$sudoers_output"
        fi
    elif getent group sudo >/dev/null 2>&1; then # Debian, Ubuntu
        output=$(usermod -aG sudo "$USERNAME" 2>&1)
        command_status=$?
    fi

    file_log "INFO" "$output"

    if [ "$command_status" -eq 0 ]; then
        log "SUCCESS" "Granted sudo access to [ $USERNAME ]"
    else
        log "ERROR" "Failed to grant sudo access to [ $USERNAME ]"
        return 1
    fi
}

supports_pq_user_key() {
    # Exact match, because 10.4 and 10.5 have an incompatible @openssh.com variant
    ssh -Q key 2>/dev/null | grep -qx "$pq_key_algo" || return 1
    # shellcheck disable=SC2020
    sshd -T 2>/dev/null | grep -i '^pubkeyacceptedalgorithms ' |
        tr ' ,' '\n\n' | grep -qx "$pq_key_algo"
}

generate_ssh_key_pair() {
    key_type="$1"
    key_file="$2"

    file_log "INFO" "Generating $key_type SSH key for user [ $USERNAME ]"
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
    # FreeBSD: chflags, Linux: chattr
    if command -v chflags >/dev/null 2>&1; then
        lock_command="chflags schg"
        unlock_command="chflags noschg"
    else
        lock_command="chattr +i"
        unlock_command="chattr -i"
    fi

    AUTHORIZED_KEYS_UNLOCK=""
    if output=$($lock_command "$AUTHORIZED_KEYS" 2>&1); then
        AUTHORIZED_KEYS_UNLOCK="$unlock_command $AUTHORIZED_KEYS"
        file_log "INFO" "Locked [ $AUTHORIZED_KEYS ], unlock with [ $AUTHORIZED_KEYS_UNLOCK ]"
    else
        log "WARNING" "Failed to lock [ $AUTHORIZED_KEYS ] against changes" "$output"
    fi
}

generate_ssh_key() {
    log "INFO" "Generating SSH keys for [ $USERNAME ]"

    SSH_PQ_KEY_FILE=""

    user_group=$(id -gn "$USERNAME")

    # Create .ssh directory & set proper permissions
    home_dir=$(getent passwd "$USERNAME" | cut -d: -f6)
    SSH_DIR="$home_dir/.ssh"
    if [ ! -d "$home_dir" ]; then
        log "ERROR" "Failed to find the home directory of [ $USERNAME ]"
        return 1
    else
        if ! { mkdir -p "$SSH_DIR" && chown "$USERNAME:$user_group" "$SSH_DIR" && chmod 700 "$SSH_DIR"; }; then
            log "ERROR" "Failed to set up [ $SSH_DIR ]"
            return 1
        fi
        file_log "INFO" "Created [ $SSH_DIR ]"
    fi

    # Generate passphrase
    SSH_KEY_PASSPHRASE=$(generate_password)

    key_name="id_${USERNAME}_ed25519"
    SSH_KEY_FILE="$SSH_DIR/$key_name"
    AUTHORIZED_KEYS="$SSH_DIR/authorized_keys"

    # Generate the SSH key
    if ! generate_ssh_key_pair ed25519 "$SSH_KEY_FILE"; then
        return 1
    fi

    if supports_pq_user_key; then
        pq_key_name="id_${USERNAME}_mldsa44_ed25519"
        SSH_PQ_KEY_FILE="$SSH_DIR/$pq_key_name"
        if ! generate_ssh_key_pair mldsa44-ed25519 "$SSH_PQ_KEY_FILE"; then
            SSH_PQ_KEY_FILE=""
            log "WARNING" "Skipped the post-quantum SSH key, continuing with the Ed25519 key only"
        fi
    else
        log "INFO" "Skipped the post-quantum SSH key: this OpenSSH does not support it"
    fi

    # Set proper permissions on authorized_keys
    if ! output=$(chown "$USERNAME:$user_group" "$AUTHORIZED_KEYS" 2>&1); then
        log "ERROR" "Failed to change owner of [ $AUTHORIZED_KEYS ]" "$output"
        return 1
    fi
    if ! output=$(chmod 400 "$AUTHORIZED_KEYS" 2>&1); then
        log "ERROR" "Failed to set permissions of [ $AUTHORIZED_KEYS ]" "$output"
        return 1
    fi
    lock_authorized_keys

    log "SUCCESS" "Generated SSH keys for [ $USERNAME ]"
    log "INFO" "Key path: [ $SSH_KEY_FILE ]"
    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        log "INFO" "Post-quantum key path: [ $SSH_PQ_KEY_FILE ]"
    fi
    log "INFO" "Authorized keys path: [ $AUTHORIZED_KEYS ]"

    print_ssh_keys
    PRIVATE_KEYS_PRINTED=true
}

sshd_config_includes_hardening_first() {
    awk -v target="$SSHD_CONFIG_FILE" '
        BEGIN {
            folder = target
            sub(/\/[^\/]*$/, "", folder)
            base = folder
            sub(/\/[^\/]*$/, "", base)
            base = base "/"
        }
        /^[[:space:]]*(#|$)/ { next }
        {
            active = 1
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (tolower(line) !~ /^include([[:space:]]*=|[[:space:]]+)/) exit 1
            sub(/^[^[:space:]=]+[[:space:]]*=?[[:space:]]*/, "", line)
            gsub(/"/, "", line)
            n = split(line, paths, /[[:space:]]+/)
            for (i = 1; i <= n; i++) {
                path = paths[i]
                if (substr(path, 1, 1) != "/") path = base path
                if (path == folder "/*.conf" || path == target) found = 1
            }
            exit found ? 0 : 1
        }
        END { if (!active) exit 1 }
    ' "$SSHD_MAIN_CONFIG"
}

verify_ssh_hardening() {
    output=$(sshd -T -C user="$USERNAME",host=localhost,addr=127.0.0.1 2>&1)
    command_status=$?
    file_log "INFO" "$output"

    if [ $command_status -ne 0 ]; then
        log "ERROR" "Failed to check effective SSH configuration"
        return 1
    fi

    while read -r keyword expected; do
        actual=$(printf '%s\n' "$output" | awk -v keyword="$keyword" '
            tolower($1) == tolower(keyword) {
                sub(/^[^[:space:]]+[[:space:]]*/, "")
                print
                exit
            }')
        if [ "$actual" != "$expected" ]; then
            log "ERROR" "Failed to apply SSH setting [ $keyword ]: it is [ $actual ], expected [ $expected ]"
            return 1
        fi
    done <<EOF
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
MaxAuthTries 5
KbdInteractiveAuthentication no
EOF
}

harden_ssh_config() {
    log "INFO" "Hardening SSH"

    sshd_config_dir=$(dirname "$SSHD_CONFIG_FILE")
    SSH_CONFIG_BACKUP_FILE=""
    SSHD_CONFIG_BACKUP_FILE=""

    if [ ! -d "$sshd_config_dir" ]; then
        mkdir -p "$sshd_config_dir" >/dev/null 2>&1
    fi

    if [ -f "$SSHD_CONFIG_FILE" ]; then
        # Create backup with timestamps
        SSH_CONFIG_BACKUP_FILE="${SSHD_CONFIG_FILE}.bak.${TIMESTAMP}"
        if ! output=$(cp -p "$SSHD_CONFIG_FILE" "$SSH_CONFIG_BACKUP_FILE" 2>&1); then
            log "ERROR" "Failed to back up [ $SSHD_CONFIG_FILE ]" "$output"
            return 1
        fi
        file_log "INFO" "Backed up [ $SSHD_CONFIG_FILE ] to [ $SSH_CONFIG_BACKUP_FILE ]"
    fi

    cat >"$SSHD_CONFIG_FILE" <<EOF
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
MaxAuthTries 5
KbdInteractiveAuthentication no
EOF

    if [ -f "$SSHD_MAIN_CONFIG" ] && ! sshd_config_includes_hardening_first; then
        SSHD_CONFIG_BACKUP_FILE="${SSHD_MAIN_CONFIG}.bak.${TIMESTAMP}"
        if ! output=$(cp -p "$SSHD_MAIN_CONFIG" "$SSHD_CONFIG_BACKUP_FILE" 2>&1); then
            log "ERROR" "Failed to back up [ $SSHD_MAIN_CONFIG ]" "$output"
            # Never restore from a partial backup
            rm -f "$SSHD_CONFIG_BACKUP_FILE"
            SSHD_CONFIG_BACKUP_FILE=""
            revert_ssh_config_changes
            return 1
        fi
        file_log "INFO" "Backed up [ $SSHD_MAIN_CONFIG ] to [ $SSHD_CONFIG_BACKUP_FILE ]"

        sshd_config_tmp="${SSHD_MAIN_CONFIG}.tmp.${TIMESTAMP}"
        if {
            printf 'Include %s\n' "$SSHD_CONFIG_FILE"
            cat "$SSHD_MAIN_CONFIG"
        } >"$sshd_config_tmp" &&
            cat "$sshd_config_tmp" >"$SSHD_MAIN_CONFIG"; then
            rm -f "$sshd_config_tmp"
            log "INFO" "Added Include for [ $SSHD_CONFIG_FILE ] to the top of [ $SSHD_MAIN_CONFIG ]"
        else
            rm -f "$sshd_config_tmp"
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
    # Revert backup and try restarting again
    log "INFO" "Reverting SSH configuration"

    revert_status=0

    if [ -n "${SSH_CONFIG_BACKUP_FILE:-}" ]; then
        if [ -f "$SSH_CONFIG_BACKUP_FILE" ] && cp -p "$SSH_CONFIG_BACKUP_FILE" "$SSHD_CONFIG_FILE" >/dev/null 2>&1; then
            rm -f "$SSH_CONFIG_BACKUP_FILE"
            log "INFO" "Restored [ $SSHD_CONFIG_FILE ]"
        else
            log "ERROR" "Failed to restore [ $SSHD_CONFIG_FILE ]"
            revert_status=1
        fi
    else
        # If no backup exists -> we created new SSH config file; delete it to revert
        if rm -f "$SSHD_CONFIG_FILE"; then
            log "INFO" "Removed [ $SSHD_CONFIG_FILE ]"
        else
            log "ERROR" "Failed to remove [ $SSHD_CONFIG_FILE ]"
            revert_status=1
        fi
    fi

    if [ -n "${SSHD_CONFIG_BACKUP_FILE:-}" ]; then
        if [ -f "$SSHD_CONFIG_BACKUP_FILE" ] && cp -p "$SSHD_CONFIG_BACKUP_FILE" "$SSHD_MAIN_CONFIG" >/dev/null 2>&1; then
            rm -f "$SSHD_CONFIG_BACKUP_FILE"
            log "INFO" "Restored [ $SSHD_MAIN_CONFIG ]"
        else
            log "ERROR" "Failed to restore [ $SSHD_MAIN_CONFIG ]"
            revert_status=1
        fi
    fi

    # Try restarting SSH with original config
    if manage_service sshd restart >/dev/null 2>&1 || manage_service ssh restart >/dev/null 2>&1; then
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
        output=$(LC_ALL=C DEBIAN_FRONTEND=noninteractive apt-get update -y 2>&1)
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
            log "WARNING" "Waiting for another apt process to release the apt lock"
            warned=true
        fi
        sleep 10
        waited=$((waited + 10))
    done
}

zypper_status_ok() {
    # zypper exits 102 when a reboot is needed and 103 when zypper must be restarted
    case "$2" in
    0) return 0 ;;
    102 | 103)
        file_log "INFO" "zypper $1 returned $2"
        return 0
        ;;
    *) return "$2" ;;
    esac
}

install_packages() {
    log "INFO" "Installing packages (~5 minutes)"

    linux_only_packages="firewalld fail2ban"
    freebsd_only_packages=""
    common_packages="curl sudo"

    # Detect the package manager and OS
    # shellcheck source=/dev/null
    os_id=$(. /etc/os-release 2>/dev/null && echo "$ID")
    if [ -f /etc/debian_version ] || [ -f /etc/ubuntu_version ]; then # Debian/Ubuntu
        # Don't let timezone setting stop installation: make UTC server's timezone
        ln -fs /usr/share/zoneinfo/UTC /etc/localtime >/dev/null 2>&1
        log "WARNING" "Set the server timezone to UTC, so no package asks for it"
        file_log "INFO" "Installing $common_packages $linux_only_packages using apt"
        apt_get_update
        command_status=$?
        if [ $command_status -eq 0 ]; then
            # shellcheck disable=SC2086
            output="$output
$(DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 2>&1 &&
                DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 --no-install-recommends python3-systemd $common_packages $linux_only_packages 2>&1)"
            command_status=$?
        fi
    elif [ -f /etc/rocky-release ] || [ -f /etc/almalinux-release ] || [ -f /etc/centos-release ] ||
        [ "$os_id" = "rhel" ]; then # Rocky, AlmaLinux, CentOS, RHEL
        if [ "$os_id" = "rhel" ]; then
            epel_package="https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm"
        else
            epel_package="epel-release"
        fi
        file_log "INFO" "Installing $epel_package $common_packages $linux_only_packages using dnf"
        # shellcheck disable=SC2086
        output=$(dnf makecache 2>&1 && dnf upgrade -y 2>&1 && dnf install -y "$epel_package" 2>&1 && dnf install -y $common_packages $linux_only_packages 2>&1)
        command_status=$?
    elif [ -f /etc/fedora-release ]; then # Fedora
        file_log "INFO" "Installing $common_packages $linux_only_packages using dnf"
        # shellcheck disable=SC2086
        output=$(dnf makecache 2>&1 && dnf upgrade -y 2>&1 && dnf install -y $common_packages $linux_only_packages 2>&1)
        command_status=$?
    elif [ -f /etc/SuSE-release ] || [ -f /etc/SUSE-brand ] || command -v zypper >/dev/null 2>&1; then # SUSE
        file_log "INFO" "Installing $common_packages $linux_only_packages using zypper"
        output=$(zypper --non-interactive refresh 2>&1)
        command_status=$?
        if [ $command_status -eq 0 ]; then
            output="$output
$(zypper --non-interactive update -y 2>&1)"
            zypper_status_ok update $?
            command_status=$?
        fi
        if [ $command_status -eq 0 ]; then
            # shellcheck disable=SC2086
            output="$output
$(zypper --non-interactive install -y $common_packages $linux_only_packages 2>&1)"
            zypper_status_ok install $?
            command_status=$?
        fi
    elif [ -f /etc/arch-release ] || command -v pacman >/dev/null 2>&1; then # Arch Linux
        file_log "INFO" "Installing $common_packages $linux_only_packages using pacman"
        # shellcheck disable=SC2086
        output=$(pacman -Sy 2>&1 && pacman -S --noconfirm $common_packages $linux_only_packages 2>&1)
        command_status=$?
    elif [ "$(uname -s)" = "FreeBSD" ]; then # FreeBSD
        # First run bootstraps pkg, which asks a question unless ASSUME_ALWAYS_YES is set
        output=$(ASSUME_ALWAYS_YES=yes pkg update 2>&1)
        command_status=$?
        # fail2ban is packaged per Python version; take the newest from the catalogue
        freebsd_fail2ban_package=$(ASSUME_ALWAYS_YES=yes pkg rquery -g '%n' 'py3*-fail2ban' 2>/dev/null |
            sed -n 's/^py3\([0-9][0-9]*\)-fail2ban$/\1 &/p' | sort -n | tail -n 1 | cut -d' ' -f2)
        if [ $command_status -eq 0 ] && [ -n "$freebsd_fail2ban_package" ]; then
            freebsd_only_packages="$freebsd_fail2ban_package"
            file_log "INFO" "Installing $common_packages $freebsd_only_packages using pkg"
            # shellcheck disable=SC2086
            output="$output
$(ASSUME_ALWAYS_YES=yes pkg install -y $common_packages $freebsd_only_packages 2>&1)"
            command_status=$?
        elif [ $command_status -eq 0 ]; then
            log "ERROR" "Failed to find a package that matches [ py3*-fail2ban ]"
            command_status=1
        fi
    else
        log "ERROR" "Failed to detect a supported operating system"
        command_status=1
    fi

    file_log "INFO" "Applications installation output: $output"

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
        output=$(ufw disable 2>&1)
        log "WARNING" "Disabled ufw, because firewalld replaces it" "$output"
        output=$(systemctl disable --now ufw 2>&1)
        file_log "INFO" "$output"
    fi

    # Enable Firewalld
    if ! output=$(systemctl enable --now firewalld 2>&1); then
        log "ERROR" "Failed to start firewalld" "$output"
        return 1
    fi
    file_log "INFO" "Enabled firewalld: $output"

    output=$(firewall-cmd --permanent --add-service=ssh 2>&1)
    file_log "INFO" "Allow SSH: $output"

    output=$(firewall-cmd --permanent --add-service=http 2>&1)
    file_log "INFO" "Allow HTTP: $output"

    output=$(firewall-cmd --permanent --add-service=https 2>&1)
    file_log "INFO" "Allow HTTPS: $output"

    # Drop what the image opened: only ssh, http, https and dhcpv6-client stay
    services=$(firewall-cmd --permanent --list-services 2>&1)
    file_log "INFO" "Permanent services before cleanup: $services"
    removed_services=""
    for service in $services; do
        case "$service" in
        # dhcpv6-client stays: a server that gets its IPv6 address over DHCPv6
        # loses it without the client
        ssh | http | https | dhcpv6-client) ;;
        *)
            output=$(firewall-cmd --permanent --remove-service="$service" 2>&1)
            file_log "INFO" "Removed service [ $service ]: $output"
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
        output=$(firewall-cmd --permanent --remove-port="$port" 2>&1)
        file_log "INFO" "Removed port [ $port ]: $output"
    done

    # Enable Firewall
    output=$(firewall-cmd --reload 2>&1)
    file_log "INFO" "Reload firewalld service: $output"

    # Verify Firewall is active
    output=$(firewall-cmd --list-services 2>&1)
    file_log "INFO" "Active services: $output"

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
    pf_conf_backup_file=""

    # Create backup with timestamps
    if [ -f "$PF_CONF_FILE" ]; then
        pf_conf_backup_file="${PF_CONF_FILE}.bak.${TIMESTAMP}"
        output=$(mv "$PF_CONF_FILE" "$pf_conf_backup_file" 2>&1)
        file_log "INFO" "Backed up [ $PF_CONF_FILE ] to [ $pf_conf_backup_file ]"
        file_log "INFO" "$output"
    fi

    touch "$PF_CONF_FILE"
    cat >>"$PF_CONF_FILE" <<EOF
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

    output=$(manage_service pf enable && manage_service pf start)
    file_log "INFO" "$output"

    # Verify rules and load configuration
    output=$(pfctl -nf "$PF_CONF_FILE" 2>&1 && pfctl -vvf "$PF_CONF_FILE" 2>&1)
    command_status=$?
    file_log "INFO" "$output"

    # On config success, enable PF & pflog on boot
    if [ $command_status -eq 0 ]; then
        output=$(pfctl -e 2>/dev/null || true)
        file_log "INFO" "Enabled pf: $output"

        # Enable the PF firewall service on boot
        output=$(sysrc pf_enable="YES" 2>&1 && sysrc pf_rules="$PF_CONF_FILE" 2>&1)
        command_status=$?
        file_log "INFO" "$output"
        if [ $command_status -ne 0 ]; then
            log "ERROR" "Failed to enable pf at boot" "$output"
            return 1
        fi

        if ! pfctl -s info 2>&1 | grep -q "Enabled"; then
            log "ERROR" "Failed to start pf after loading [ $PF_CONF_FILE ]"
            return 1
        fi

        # Logging only, so a pflog problem is not fatal
        output=$(sysrc pflog_enable="YES" 2>&1 && sysrc pflog_logfile="/var/log/pflog" 2>&1 && service pflog start 2>&1)
        pflog_status=$?
        file_log "INFO" "$output"
        if [ $pflog_status -ne 0 ]; then
            log "WARNING" "Failed to enable packet logging with pflog" "$output"
        fi

        file_log "SUCCESS" "Configured pf"

        return 0
    else # Error in PF configuration
        log "ERROR" "Failed to load [ $PF_CONF_FILE ]"

        log "INFO" "Reverting pf configuration"

        if [ -n "$pf_conf_backup_file" ]; then
            if cp "$pf_conf_backup_file" "$PF_CONF_FILE" >/dev/null 2>&1; then
                log "INFO" "Restored [ $PF_CONF_FILE ]"
            else
                log "ERROR" "Failed to restore [ $PF_CONF_FILE ]"
            fi

            # Load original PF config
            if pfctl -vvnf "$PF_CONF_FILE" >/dev/null 2>&1 && pfctl -f "$PF_CONF_FILE" >/dev/null 2>&1; then
                log "INFO" "Restarted pf with the original configuration"
            else
                log "ERROR" "Failed to restart pf even with the original configuration"
            fi
        else
            # There was no pf.conf before: turn PF off and remove the new file
            output=$(manage_service pf stop 2>&1)
            file_log "INFO" "$output"

            output=$(sysrc pf_enable="NO" 2>&1)
            file_log "INFO" "$output"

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
    log "INFO" "Configuring firewall"

    if command -v firewall-cmd >/dev/null 2>&1; then # Linux
        configure_firewall_linux
        command_status=$?
    elif [ "$(uname -s)" = "FreeBSD" ]; then # FreeBSD
        configure_firewall_freebsd
        command_status=$?
    else
        log "ERROR" "Failed to find firewalld or pf"
        return 1
    fi

    if [ $command_status -eq 0 ]; then
        log "SUCCESS" "Configured firewall"
    else
        log "ERROR" "Failed to configure firewall"
        return 1
    fi
}

revert_fail2ban_jail_file() {
    log "INFO" "Reverting fail2ban configuration"

    if [ -f "$JAIL_LOCAL_BACKUP" ]; then
        if cp "$JAIL_LOCAL_BACKUP" "$JAIL_LOCAL" >/dev/null 2>&1; then
            log "INFO" "Restored [ $JAIL_LOCAL ]"
        else
            log "ERROR" "Failed to restore [ $JAIL_LOCAL ]"
            return 1
        fi
    else
        # If no backup exists -> we created new jail.local file; delete it to revert
        rm -f "$JAIL_LOCAL"
        log "INFO" "Removed [ $JAIL_LOCAL ]"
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

    log "WARNING" "Failed to get the public IP address, so fail2ban does not exempt it from bans"
}

fail2ban_jail_settings() {
    JAIL_LOCAL=$1
    JAIL_LOCAL_BACKUP=""

    # Backup jail.local if it exists
    if [ -f "$JAIL_LOCAL" ]; then
        JAIL_LOCAL_BACKUP="${JAIL_LOCAL}.bak.${TIMESTAMP}"
        if ! output=$(cp "$JAIL_LOCAL" "$JAIL_LOCAL_BACKUP" 2>&1); then
            log "ERROR" "Failed to back up [ $JAIL_LOCAL ]" "$output"
            JAIL_LOCAL_BACKUP=""
            return 1
        fi
        file_log "INFO" "Backed up [ $JAIL_LOCAL ] to [ $JAIL_LOCAL_BACKUP ]"
    fi

    # Get server's public IP
    file_log "INFO" "Getting the public IP address"
    get_ip
    file_log "INFO" "Public IP address [ $PUBLIC_IP ]"

    # Dummy logfile so the configuration doesn't fail when nginx/haproxy are not installed
    jail_local_dir=$(dirname "$JAIL_LOCAL")
    touch "$jail_local_dir"/emptylog && chmod 644 "$jail_local_dir"/emptylog

    file_log "INFO" "Adding jails to [ $JAIL_LOCAL ]"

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
#
[recidive]
enabled  = true
filter   = recidive
logpath  = /var/log/fail2ban.log
           $jail_local_dir/emptylog
banaction = %(banaction_allports)s
bantime  = 1w
findtime = 1d
maxretry = 3
EOF

    # FreeBSD specific ban-actions
    if [ -f "$PF_CONF_FILE" ]; then
        sed -i.bak -E 's/(^banaction = )firewallcmd.*/\1pf[actiontype=<allports>]/' "$JAIL_LOCAL"
        sed -i.bak -E 's/(^banaction_allports = )firewallcmd.*/\1pf[actiontype=<allports>]/' "$JAIL_LOCAL"
        rm "$JAIL_LOCAL".bak >/dev/null 2>&1
    fi

    file_log "INFO" "Added jails to [ $JAIL_LOCAL ]"

    # fail2ban resolves log paths when it starts, so the recidive jail watches the
    # real file only if it exists by then
    if [ ! -f /var/log/fail2ban.log ]; then
        if touch /var/log/fail2ban.log && chmod 640 /var/log/fail2ban.log; then
            # A file created by root gets the wrong label on SELinux systems
            if command -v restorecon >/dev/null 2>&1; then
                output=$(restorecon /var/log/fail2ban.log 2>&1)
                file_log "INFO" "restorecon /var/log/fail2ban.log: $output"
            fi
            file_log "INFO" "Created [ /var/log/fail2ban.log ]"
        else
            log "WARNING" "Failed to create [ /var/log/fail2ban.log ]"
        fi
    fi

    output=$(fail2ban-client -t 2>&1 && manage_service fail2ban enable && manage_service fail2ban restart)
    command_status=$?

    file_log "INFO" "$output"

    if [ $command_status -ne 0 ]; then
        log "ERROR" "Failed to start fail2ban"

        revert_fail2ban_jail_file

        return 1
    fi
}

fail2ban_freebsd_pf_conf() {
    pf_f2b_backup_file=""

    # Backup the pf configuration file
    if [ -f "$PF_CONF_FILE" ]; then
        pf_f2b_backup_file="${PF_CONF_FILE}.f2b.bak.${TIMESTAMP}"
        if ! output=$(cp "$PF_CONF_FILE" "$pf_f2b_backup_file" 2>&1); then
            log "ERROR" "Failed to back up [ $PF_CONF_FILE ]" "$output"
            return 1
        fi
        file_log "INFO" "Backed up [ $PF_CONF_FILE ] to [ $pf_f2b_backup_file ]"
    fi

    # Add fail2ban anchor to PF configuration
    if ! grep -Fq 'anchor "f2b/*"' "$PF_CONF_FILE" 2>/dev/null; then
        cat <<EOF >>"$PF_CONF_FILE"

# Fail2ban anchor: its tables and block rules live inside the anchor
anchor "f2b/*"
EOF
    fi

    # Verify rules and load configuration
    output=$(pfctl -nf "$PF_CONF_FILE" 2>&1 && pfctl -vvf "$PF_CONF_FILE" 2>&1)
    command_status=$?
    file_log "INFO" "$output"

    if [ $command_status -ne 0 ]; then
        log "ERROR" "Failed to load [ $PF_CONF_FILE ] with the fail2ban anchor"

        if [ -n "$pf_f2b_backup_file" ] && cp "$pf_f2b_backup_file" "$PF_CONF_FILE" >/dev/null 2>&1; then
            log "INFO" "Restored [ $PF_CONF_FILE ] without the fail2ban anchor"
        else
            log "ERROR" "Failed to restore [ $PF_CONF_FILE ]"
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
    log "INFO" "Configuring fail2ban"

    if command -v firewall-cmd >/dev/null 2>&1; then # Linux
        fail2ban_jail_settings "/etc/fail2ban/jail.local"
        command_status=$?
    elif [ -f "$PF_CONF_FILE" ]; then # FreeBSD
        if fail2ban_jail_settings "/usr/local/etc/fail2ban/jail.local"; then
            # Perform additional pf specific configuration
            fail2ban_freebsd_pf_conf
            command_status=$?
        else
            command_status=1
        fi
    fi

    if [ "$command_status" -eq 0 ]; then
        log "SUCCESS" "Configured fail2ban"
    else
        log "ERROR" "Failed to configure fail2ban"
        return 1
    fi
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

    if [ -n "$USERNAME" ]; then
        echo "New user: $USERNAME"
        echo "New user password: $USER_PASSWORD"
        echo
    fi

    print_ssh_keys
    delete_private_keys
    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        echo "Post-quantum SSH key next steps:"
        echo "  - Check support on your laptop: ssh -Q key | grep -x ssh-mldsa44-ed25519"
        echo "  - If it prints a line, use the post-quantum key to log in."
        echo "  - After a successful login with it, remove the Ed25519 line from ~/.ssh/authorized_keys."
        echo "    Until then, an attacker who can break Ed25519 can still log in."
        echo
    fi

    if [ -n "$AUTHORIZED_KEYS_UNLOCK" ]; then
        echo "authorized_keys is locked. Before you edit it or delete the user, run as root:"
        echo "  $AUTHORIZED_KEYS_UNLOCK"
    fi
    echo "########################################################################################"
}

main() {
    trap on_exit EXIT
    trap 'on_signal 129' HUP
    trap 'on_signal 130' INT
    trap 'on_signal 143' TERM

    parse_and_validate_args "$@"
    create_log_file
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
    START_TIME=$(date +%s)
    log "INFO" "Starting $SCRIPT_NAME v$SCRIPT_VERSION"

    # Step 1: Reset root password if requested
    if [ "$RESET_ROOT" = true ]; then
        reset_root_password
        # Continue regardless of error
    fi

    # Step 2: Create new user
    if ! create_user; then
        print_log_file_details
        return 1 # Abort on error
    fi
    if ! user_privileged_access; then
        print_log_file_details
        return 1 # Abort on error
    fi

    # Step 3: Generate SSH key for user
    if ! generate_ssh_key "$USERNAME"; then
        print_log_file_details
        return 1 # Abort on error
    fi

    # Step 4: Configure SSH
    if ! harden_ssh_config; then
        print_log_file_details
        return 1 # Abort on error
    fi

    # Step 5: Install required packages
    if ! install_packages; then
        print_log_file_details
        return 1 # Abort on error
    fi

    # Step 6: Configure Firewall
    if ! configure_firewall; then
        print_log_file_details
        return 1 # Abort on error
    fi

    # Step 7: Configure Fail2ban
    if ! configure_fail2ban; then
        print_log_file_details
        return 1 # Abort on error
    fi

    formatted_duration=$(formatted_execution_duration)
    log "SUCCESS" "Finished in $formatted_duration"

    print_log_file_details
    print_credentials_and_clean_up
    return 0
}

main "$@"
