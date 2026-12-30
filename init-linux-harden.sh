#!/bin/sh

SCRIPT_NAME=server-init-harden
SCRIPT_VERSION=3.7
TIMESTAMP=$(date '+%Y-%m-%d-%H-%M-%S')
LOG_FILE_NAME="/var/log/${SCRIPT_NAME}_${TIMESTAMP}.log"

USERNAME=""
RESET_ROOT=false
ROOT_PASSWORD=""
PQ_KEY_ALGO="ssh-mldsa44-ed25519"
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
    Creates backups of each modified configuration files
    If some operation fails, configurations are reverted

    All operations are logged to: /var/log/{SCRIPT_NAME}_TIMESTAMP.log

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
    exit 1
}

parse_and_validate_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
        -u | --username)
            # Validate username format
            case "$2" in
            "" | [!a-zA-Z]* | *[!a-zA-Z0-9_-]*)
                console_log "ERROR" "Invalid username"
                file_log "ERROR" "Invalid username. Must start with a letter and contain alphanumeric characters, hyphens, underscores."
                exit 1
                ;;
            esac

            # Check if username already exists
            if id -u "$2" >/dev/null 2>&1; then
                console_log "ERROR" "User $2 already exists"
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
            console_log "ERROR" "Unknown option: $1"
            file_log "ERROR" "Unknown option: $1"
            exit 1
            ;;
        esac
    done

    if [ -z "$USERNAME" ]; then
        console_log "ERROR" "Please provide a user name: e.g., [$0 --username jay]"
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
    Error | ERROR) printf "[\033[0;31m  FAIL  \033[0m] %s\n" "$2" ;;
    Warning | WARNING) printf "[\033[0;33m  WARN  \033[0m] %s\n" "$2" ;;
    Info | INFO) printf "[\033[0;34m  INFO  \033[0m] %s\n" "$2" ;;
    CREDENTIALS) printf "[\033[0;30m  CREDS \033[0m] %s\n" "$2" ;;
    *) printf "[     ] %s\n" "$2" ;;
    esac
}

log_credentials() {
    message="$1"
    console_log "CREDENTIALS" "$message"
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

    file_log "ERROR" "No suitable service manager found for $service_name"
    return 1
}

###########################################################################################
###################################### OPERATIONS #########################################

reset_root_password() {
    console_log "INFO" "Resetting root password..."
    file_log "INFO" "Attempting to reset root password"

    ROOT_PASSWORD=$(head -c 12 /dev/urandom | base64 | tr -dc "[:alnum:]" | head -c 15)

    if command -v pw >/dev/null 2>&1; then # FreeBSD
        output=$(printf '%s\n' "$ROOT_PASSWORD" | pw usermod root -h 0 2>&1)
        command_status=$?
    else # Linux
        output=$(printf "%s\n%s\n" "${ROOT_PASSWORD}" "${ROOT_PASSWORD}" | passwd root 2>&1)
        command_status=$?
    fi

    file_log "INFO" "$output"

    # shellcheck disable=SC2181
    if [ $command_status -ne 0 ]; then
        ROOT_PASSWORD=""
        console_log "ERROR" "Failed to reset root password"
        file_log "ERROR" "Failed to reset root password"
        return 1
    else
        console_log "SUCCESS" "Root password reset"
        file_log "SUCCESS" "Root password reset"
        log_credentials "New root password: [ $ROOT_PASSWORD ]"
    fi
}

revert_create_user() {
    console_log "INFO" "Attempting to remove user [ $USERNAME ]"
    file_log "INFO" "Attempting to remove user [ $USERNAME ]"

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
            console_log "INFO" "User [ $USERNAME ] and home directory removed"
            file_log "INFO" "User [ $USERNAME ] and home directory removed"
        else
            console_log "ERROR" "Failed to remove user [ $USERNAME ]"
            file_log "ERROR" "Failed to remove user [ $USERNAME ]"
        fi
    else
        console_log "WARNING" "No user [ $USERNAME ] found to remove"
        file_log "WARNING" "No user $USERNAME found to remove"
    fi
}

create_user() {
    console_log "INFO" "Creating user [ $USERNAME ]..."
    file_log "INFO" "Creating user [ $USERNAME ]"

    # Generate a 15-character random password
    USER_PASSWORD=$(head -c 12 /dev/urandom | base64 | tr -dc "[:alnum:]" | head -c 15)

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
        file_log "SUCCESS" "Created user [ $USERNAME ]"
        console_log "SUCCESS" "Created user [ $USERNAME ]"
        log_credentials "$USERNAME's password [ $USER_PASSWORD ]"
    else
        console_log "ERROR" "Failed to create user [ $USERNAME ]"
        file_log "ERROR" "Failed to create user [ $USERNAME ]"
        revert_create_user
        return 1
    fi
}

user_privileged_access() {
    file_log "INFO" "Granting privileged access (sudo) to [ $USERNAME ]"
    console_log "INFO" "Granting privileged access (sudo) to [ $USERNAME ]"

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
            SUDOERS_DIR="/usr/local/etc/sudoers.d"
            output=$(pw groupmod wheel -m "$USERNAME" 2>&1)
            command_status=$?
        else # Fedora, RHEL, SUSE, Arch
            SUDOERS_DIR="/etc/sudoers.d"
            output=$(usermod -aG wheel "$USERNAME" 2>&1)
            command_status=$?
        fi

        if [ ! -d "$SUDOERS_DIR" ]; then
            mkdir -p "$SUDOERS_DIR" >/dev/null
        fi

        if ! sudoers_output=$({ echo "%wheel ALL=(ALL) ALL" >"$SUDOERS_DIR"/wheel && chmod 0440 "$SUDOERS_DIR"/wheel; } 2>&1); then
            command_status=1
            file_log "ERROR" "Failed to write [ $SUDOERS_DIR/wheel ]: $sudoers_output"
        fi

        if command -v visudo >/dev/null 2>&1 &&
            ! sudoers_output=$(visudo -cf "$SUDOERS_DIR"/wheel 2>&1); then
            rm -f "$SUDOERS_DIR"/wheel
            command_status=1
            file_log "ERROR" "Invalid sudoers file [ $SUDOERS_DIR/wheel ]: $sudoers_output"
        fi
    elif getent group sudo >/dev/null 2>&1; then # Debian, Ubuntu
        output=$(usermod -aG sudo "$USERNAME" 2>&1)
        command_status=$?
    fi

    file_log "INFO" "$output"

    if [ "$command_status" -eq 0 ]; then
        file_log "SUCCESS" "[ $USERNAME ] granted privileged access"
        console_log "SUCCESS" "[ $USERNAME ] granted privileged access"
    else
        console_log "ERROR" "Failed to grant privileged access to [ $USERNAME ]"
        file_log "ERROR" "Failed to grant privileged access to [ $USERNAME ]"
        return 1
    fi
}

supports_pq_user_key() {
    # Exact match, because 10.4 and 10.5 have an incompatible @openssh.com variant
    ssh -Q key 2>/dev/null | grep -qx "$PQ_KEY_ALGO" || return 1
    # shellcheck disable=SC2020
    sshd -T 2>/dev/null | grep -i '^pubkeyacceptedalgorithms ' |
        tr ' ,' '\n\n' | grep -qx "$PQ_KEY_ALGO"
}

generate_ssh_key_pair() {
    key_type="$1"
    key_file="$2"

    file_log "INFO" "Generating $key_type SSH key for $USERNAME"
    if ! output=$(ssh-keygen -o -a 1000 -t "$key_type" -f "$key_file" -N "$SSH_KEY_PASSPHRASE" -C "$USERNAME" -q 2>&1); then
        rm -f "$key_file" "$key_file.pub"
        file_log "ERROR" "Failed to generate $key_type SSH key for user [ $USERNAME ]"
        file_log "ERROR" "$output"
        return 1
    fi
    file_log "INFO" "$key_type SSH key generated for $USERNAME"
    file_log "INFO" "To change passphrase: ssh-keygen -p -f $key_file -P"

    # Swap in a complete copy, so a failed write can't leave a partial line
    if ! { { [ ! -f "$authorized_keys" ] || cat "$authorized_keys"; } && cat "$key_file.pub"; } >"$authorized_keys.tmp" ||
        ! mv "$authorized_keys.tmp" "$authorized_keys"; then
        rm -f "$authorized_keys.tmp" "$key_file" "$key_file.pub"
        file_log "ERROR" "Failed to append public key to authorized_keys"
        return 1
    fi
    file_log "INFO" "Added public key to: $authorized_keys"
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
    if output=$($lock_command "$authorized_keys" 2>&1); then
        AUTHORIZED_KEYS_UNLOCK="$unlock_command $authorized_keys"
        file_log "INFO" "Locked $authorized_keys. To unlock: $AUTHORIZED_KEYS_UNLOCK"
    else
        console_log "WARNING" "Could not lock [ $authorized_keys ] against changes"
        file_log "WARNING" "Could not lock [ $authorized_keys ] against changes: $output"
    fi
}

generate_ssh_key() {
    console_log "INFO" "Generating SSH key for [ $USERNAME ]..."
    file_log "INFO" "Generating SSH key for [ $USERNAME ]"

    SSH_PQ_KEY_FILE=""

    user_group=$(id -gn "$USERNAME")

    # Create .ssh directory & set proper permissions
    home_dir=$(getent passwd "$USERNAME" | cut -d: -f6)
    ssh_dir="$home_dir/.ssh"
    if [ ! -d "$home_dir" ]; then
        console_log "ERROR" "Home directory not found for [ $USERNAME ]"
        file_log "ERROR" "Home directory not found for [ $USERNAME ]"
        return 1
    else
        mkdir -p "$ssh_dir" && chown "$USERNAME:$user_group" "$ssh_dir" && chmod 700 "$ssh_dir" || return 1
        file_log "INFO" "Created .ssh directory: $ssh_dir"
    fi

    # Generate passphrase
    SSH_KEY_PASSPHRASE=$(head -c 12 /dev/urandom | base64 | tr -dc "[:alnum:]" | head -c 15)

    key_name="id_${USERNAME}_ed25519"
    SSH_KEY_FILE="$ssh_dir/$key_name"
    authorized_keys="$ssh_dir/authorized_keys"

    # Generate the SSH key
    if ! generate_ssh_key_pair ed25519 "$SSH_KEY_FILE"; then
        console_log "ERROR" "Failed to generate SSH key for user [ $USERNAME ]"
        file_log "ERROR" "Failed to generate SSH key for user [ $USERNAME ]"
        return 1
    fi

    if supports_pq_user_key; then
        pq_key_name="id_${USERNAME}_mldsa44_ed25519"
        SSH_PQ_KEY_FILE="$ssh_dir/$pq_key_name"
        if ! generate_ssh_key_pair mldsa44-ed25519 "$SSH_PQ_KEY_FILE"; then
            SSH_PQ_KEY_FILE=""
            console_log "WARNING" "Post-quantum SSH key not generated; continuing with Ed25519 key only"
            file_log "WARNING" "Post-quantum SSH key not generated for [ $USERNAME ]; continuing with Ed25519 key only"
        fi
    else
        console_log "WARNING" "Post-quantum SSH key not supported; continuing with Ed25519 key only"
        file_log "WARNING" "Post-quantum SSH key not supported for [ $USERNAME ]; continuing with Ed25519 key only"
    fi

    # Set proper permissions on authorized_keys
    chown "$USERNAME:$user_group" "$authorized_keys"
    chmod 400 "$authorized_keys"
    lock_authorized_keys

    # Log the key details
    file_log "INFO" "SSH key generated for [ $USERNAME ]"
    console_log "SUCCESS" "SSH key generated for [ $USERNAME ]"
    file_log "SUCCESS" "Key path: [ $SSH_KEY_FILE ]"

    console_log "INFO" "Key path: [ $SSH_KEY_FILE ]"
    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        file_log "SUCCESS" "Post-quantum key path: [ $SSH_PQ_KEY_FILE ]"
        console_log "INFO" "Post-quantum key path: [ $SSH_PQ_KEY_FILE ]"
    fi
    console_log "INFO" "Authorized keys path: [ $authorized_keys ]"

    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        log_credentials "SSH key passphrase (both keys): [ $SSH_KEY_PASSPHRASE ]"
    else
        log_credentials "SSH key passphrase: [ $SSH_KEY_PASSPHRASE ]"
    fi
    log_credentials "Ed25519 private key content:"
    log_credentials "[$(cat "$SSH_KEY_FILE")]"
    log_credentials "Ed25519 public key content:"
    log_credentials "[$(cat "$SSH_KEY_FILE.pub")]"
    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        log_credentials "Post-quantum ML-DSA-44/Ed25519 private key content:"
        log_credentials "[$(cat "$SSH_PQ_KEY_FILE")]"
        log_credentials "Post-quantum ML-DSA-44/Ed25519 public key content:"
        log_credentials "[$(cat "$SSH_PQ_KEY_FILE.pub")]"
    fi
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
        console_log "ERROR" "Failed to check effective SSH configuration"
        file_log "ERROR" "Failed to check effective SSH configuration"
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
            console_log "ERROR" "SSH setting [ $keyword ] is [ $actual ], expected [ $expected ]"
            file_log "ERROR" "SSH setting [ $keyword ] is [ $actual ], expected [ $expected ]"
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
    console_log "INFO" "Configuring SSH hardening settings..."
    file_log "INFO" "Starting SSH configuration hardening..."

    SSHD_CONFIG_FILE="/etc/ssh/sshd_config.d/00-hardening.conf"
    SSHD_CONFIG_DIR="$(dirname "$SSHD_CONFIG_FILE")"
    SSHD_MAIN_CONFIG="/etc/ssh/sshd_config"
    SSH_CONFIG_BACKUP_FILE=""
    SSHD_CONFIG_BACKUP_FILE=""

    if [ ! -d "$SSHD_CONFIG_DIR" ]; then
        mkdir -p "$SSHD_CONFIG_DIR" >/dev/null 2>&1
    fi

    if [ -f "$SSHD_CONFIG_FILE" ]; then
        # Create backup with timestamps
        SSH_CONFIG_BACKUP_FILE="${SSHD_CONFIG_FILE}.bak.${TIMESTAMP}"
        if ! output=$(cp -p "$SSHD_CONFIG_FILE" "$SSH_CONFIG_BACKUP_FILE" 2>&1); then
            console_log "ERROR" "Failed to back up [ $SSHD_CONFIG_FILE ]"
            file_log "ERROR" "Failed to back up [ $SSHD_CONFIG_FILE ]: $output"
            return 1
        fi
        file_log "INFO" "Created backup of sshd_config at: $SSH_CONFIG_BACKUP_FILE"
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
            console_log "ERROR" "Failed to back up [ $SSHD_MAIN_CONFIG ]"
            file_log "ERROR" "Failed to back up [ $SSHD_MAIN_CONFIG ]: $output"
            # Never restore from a partial backup
            rm -f "$SSHD_CONFIG_BACKUP_FILE"
            SSHD_CONFIG_BACKUP_FILE=""
            revert_ssh_config_changes
            return 1
        fi
        file_log "INFO" "Created backup of sshd_config at: $SSHD_CONFIG_BACKUP_FILE"

        sshd_config_tmp="${SSHD_MAIN_CONFIG}.tmp.${TIMESTAMP}"
        if { printf 'Include %s\n' "$SSHD_CONFIG_FILE"; cat "$SSHD_MAIN_CONFIG"; } >"$sshd_config_tmp" &&
            cat "$sshd_config_tmp" >"$SSHD_MAIN_CONFIG"; then
            rm -f "$sshd_config_tmp"
            console_log "INFO" "Added Include for [ $SSHD_CONFIG_FILE ] to the top of $SSHD_MAIN_CONFIG"
            file_log "INFO" "Added Include for [ $SSHD_CONFIG_FILE ] to the top of $SSHD_MAIN_CONFIG"
        else
            rm -f "$sshd_config_tmp"
            console_log "ERROR" "Failed to add Include to [ $SSHD_MAIN_CONFIG ]"
            file_log "ERROR" "Failed to add Include to [ $SSHD_MAIN_CONFIG ]"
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
        console_log "SUCCESS" "SSH configuration hardening completed"
        file_log "SUCCESS" "SSH configuration hardening completed"
    else
        console_log "ERROR" "Failed to restart SSH service"
        file_log "ERROR" "Failed to restart SSH service"
        revert_ssh_config_changes
        return 1
    fi
}

revert_ssh_config_changes() {
    # Revert backup and try restarting again
    console_log "INFO" "Reverting to SSH configuration..."
    file_log "INFO" "Reverting to SSH configuration..."

    sshd_dropin_file="${SSHD_CONFIG_FILE:-/etc/ssh/sshd_config.d/00-hardening.conf}"
    sshd_main_config="${SSHD_MAIN_CONFIG:-/etc/ssh/sshd_config}"
    revert_status=0

    if [ -n "${SSH_CONFIG_BACKUP_FILE:-}" ]; then
        console_log "INFO" "Reverting SSH config using [ $SSH_CONFIG_BACKUP_FILE ]..."
        file_log "INFO" "Reverting SSH config using [ $SSH_CONFIG_BACKUP_FILE ]..."

        if [ -f "$SSH_CONFIG_BACKUP_FILE" ] && cp -p "$SSH_CONFIG_BACKUP_FILE" "$sshd_dropin_file" >/dev/null 2>&1; then
            rm -f "$SSH_CONFIG_BACKUP_FILE"
            console_log "INFO" "Restored SSH config to original version"
            file_log "INFO" "Restored SSH config to original version"
        else
            console_log "ERROR" "Failed to restore SSH config"
            file_log "ERROR" "Failed to restore SSH config"
            revert_status=1
        fi
    else
        # If no backup exists -> we created new SSH config file; delete it to revert
        console_log "INFO" "Removing SSH config..."
        file_log "INFO" "Removing SSH config..."
        if rm -f "$sshd_dropin_file"; then
            console_log "INFO" "Removed SSH config file"
            file_log "INFO" "Removed SSH config file"
        else
            console_log "ERROR" "Failed to remove SSH config file"
            file_log "ERROR" "Failed to remove SSH config file"
            revert_status=1
        fi
    fi

    if [ -n "${SSHD_CONFIG_BACKUP_FILE:-}" ]; then
        console_log "INFO" "Reverting sshd_config using [ $SSHD_CONFIG_BACKUP_FILE ]..."
        file_log "INFO" "Reverting sshd_config using [ $SSHD_CONFIG_BACKUP_FILE ]..."

        if [ -f "$SSHD_CONFIG_BACKUP_FILE" ] && cp -p "$SSHD_CONFIG_BACKUP_FILE" "$sshd_main_config" >/dev/null 2>&1; then
            rm -f "$SSHD_CONFIG_BACKUP_FILE"
            console_log "INFO" "Restored sshd_config to original version"
            file_log "INFO" "Restored sshd_config to original version"
        else
            console_log "ERROR" "Failed to restore sshd_config"
            file_log "ERROR" "Failed to restore sshd_config"
            revert_status=1
        fi
    fi

    # Try restarting SSH with original config
    if manage_service sshd restart >/dev/null 2>&1 || manage_service ssh restart >/dev/null 2>&1; then
        if [ "$revert_status" -eq 0 ]; then
            console_log "INFO" "SSH service restarted with original configuration"
            file_log "INFO" "SSH service restarted with original configuration"
        else
            console_log "WARNING" "SSH service restarted, but the original configuration was not fully restored"
            file_log "WARNING" "SSH service restarted, but the original configuration was not fully restored"
        fi
    else
        console_log "ERROR" "Failed to restart SSH service even with original configuration"
        file_log "ERROR" "Failed to restart SSH service even with original configuration"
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
            console_log "WARNING" "Waiting for another apt process to release the apt lock..."
            file_log "WARNING" "Waiting for another apt process to release the apt lock"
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
    console_log "INFO" "Installing required applications (~5 minutes)..."
    file_log "INFO" "Installing required applications..."

    LINUX_ONLY_PACKAGES="firewalld fail2ban"
    FREEBSD_ONLY_PACKAGES=""
    COMMON_PACKAGES="curl sudo"

    # Detect the package manager and OS
    if [ -f /etc/debian_version ] || [ -f /etc/ubuntu_version ]; then # Debian/Ubuntu
        # Don't let timezone setting stop installation: make UTC server's timezone
        ln -fs /usr/share/zoneinfo/UTC /etc/localtime >/dev/null 2>&1
        console_log "WARNING" "Timezone set to UTC to avoid installation interruption"
        file_log "WARNING" "Timezone set to UTC to avoid installation interruption. Change this after the script completes."
        file_log "INFO" "Installing $COMMON_PACKAGES $LINUX_ONLY_PACKAGES using apt..."
        apt_get_update
        command_status=$?
        if [ $command_status -eq 0 ]; then
            # shellcheck disable=SC2086
            output="$output
$(DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 2>&1 &&
                DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=300 --no-install-recommends python3-systemd $COMMON_PACKAGES $LINUX_ONLY_PACKAGES 2>&1)"
            command_status=$?
        fi
    elif [ -f /etc/rocky-release ] || [ -f /etc/almalinux-release ] || [ -f /etc/centos-release ]; then # Rocky, Almalinux,
        file_log "INFO" "Installing epel-release $COMMON_PACKAGES $LINUX_ONLY_PACKAGES using dnf..."
        # shellcheck disable=SC2086
        output=$(dnf makecache 2>&1 && dnf update -y 2>&1 && dnf upgrade -y 2>&1 && dnf install -y epel-release 2>&1 && dnf install -y $COMMON_PACKAGES $LINUX_ONLY_PACKAGES 2>&1)
        command_status=$?
    elif [ -f /etc/fedora-release ]; then # Fedora
        file_log "INFO" "Installing $COMMON_PACKAGES $LINUX_ONLY_PACKAGES using dnf..."
        # shellcheck disable=SC2086
        output=$(dnf makecache 2>&1 && dnf update -y 2>&1 && dnf upgrade -y 2>&1 && dnf install -y $COMMON_PACKAGES $LINUX_ONLY_PACKAGES 2>&1)
        command_status=$?
    elif [ -f /etc/SuSE-release ] || [ -f /etc/SUSE-brand ] || command -v zypper >/dev/null 2>&1; then # SUSE
        file_log "INFO" "Installing $COMMON_PACKAGES $LINUX_ONLY_PACKAGES using zypper..."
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
$(zypper --non-interactive install -y $COMMON_PACKAGES $LINUX_ONLY_PACKAGES 2>&1)"
            zypper_status_ok install $?
            command_status=$?
        fi
    elif [ -f /etc/arch-release ] || command -v pacman >/dev/null 2>&1; then # Arch Linux
        file_log "INFO" "Installing $COMMON_PACKAGES $LINUX_ONLY_PACKAGES using pacman..."
        # shellcheck disable=SC2086
        output=$(pacman -Sy 2>&1 && pacman -S --noconfirm $COMMON_PACKAGES $LINUX_ONLY_PACKAGES 2>&1)
        command_status=$?
    elif [ "$(uname -s)" = "FreeBSD" ]; then # FreeBSD
        # First run bootstraps pkg, which asks a question unless ASSUME_ALWAYS_YES is set
        output=$(ASSUME_ALWAYS_YES=yes pkg update 2>&1)
        command_status=$?
        # fail2ban is packaged per Python version; take the newest from the catalogue
        freebsd_fail2ban_package=$(ASSUME_ALWAYS_YES=yes pkg rquery -g '%n' 'py3*-fail2ban' 2>/dev/null |
            sed -n 's/^py3\([0-9][0-9]*\)-fail2ban$/\1 &/p' | sort -n | tail -n 1 | cut -d' ' -f2)
        if [ $command_status -eq 0 ] && [ -n "$freebsd_fail2ban_package" ]; then
            FREEBSD_ONLY_PACKAGES="$freebsd_fail2ban_package"
            file_log "INFO" "Installing $COMMON_PACKAGES $FREEBSD_ONLY_PACKAGES using pkg..."
            # shellcheck disable=SC2086
            output="$output
$(ASSUME_ALWAYS_YES=yes pkg install -y $COMMON_PACKAGES $FREEBSD_ONLY_PACKAGES 2>&1)"
            command_status=$?
        elif [ $command_status -eq 0 ]; then
            file_log "ERROR" "No package in the repository catalogue matches py3*-fail2ban"
            output="$output
No package in the repository catalogue matches py3*-fail2ban"
            command_status=1
        fi
    else
        file_log "ERROR" "Unsupported operating system"
        command_status=1
    fi

    file_log "INFO" "Applications installation output: $output"

    if [ $command_status -eq 0 ]; then
        file_log "SUCCESS" "Installed required applications"
        console_log "SUCCESS" "Installed required applications"
    else
        console_log "ERROR" "Failed to install applications"
        file_log "ERROR" "Failed to install applications"
        return 1
    fi
}

configure_firewall_linux() {
    # Debian/Ubuntu -> Disable ufw if active
    if command -v ufw >/dev/null 2>&1 && ufw status 2>&1 | grep -q "Status: active"; then
        file_log "INFO" "ufw installed & active. Disabling it..."
        output=$(ufw disable 2>&1)
        console_log "WARNING" "Pre-installed firewall application ufw disabled"
        file_log "WARNING" "Pre-installed firewall application ufw disabled: $output"
        output=$(systemctl disable --now ufw 2>&1)
        file_log "INFO" "$output"
    fi

    # Enable Firewalld
    if ! output=$(systemctl enable --now firewalld 2>&1); then
        console_log "ERROR" "Failed to enable and start firewalld"
        file_log "ERROR" "Failed to enable and start firewalld: $output"
        return 1
    fi
    file_log "INFO" "Enable firewalld: $output"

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
        console_log "WARNING" "Removed pre-configured firewall services:$removed_services"
        file_log "WARNING" "Removed pre-configured firewall services:$removed_services"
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
    file_log "INFO" "Active firewalls: $output"

    active_services=" $(printf '%s' "$output" | tr '\n' ' ') "
    for service in ssh http https; do
        case "$active_services" in
        *" $service "*) ;;
        *)
            console_log "ERROR" "Firewall service [ $service ] is not enabled"
            file_log "ERROR" "Firewall service [ $service ] is not enabled"
            return 1
            ;;
        esac
    done

    for service in $output; do
        case "$service" in
        ssh | http | https | dhcpv6-client) ;;
        *)
            console_log "ERROR" "Unexpected firewall service enabled: [ $service ]"
            file_log "ERROR" "Unexpected firewall service enabled: [ $service ]"
            return 1
            ;;
        esac
    done

    return 0
}

configure_firewall_freebsd() {
    PF_CONF_FILE="/etc/pf.conf"
    PF_CONF_BACKUP_FILE=""

    # Create backup with timestamps
    if [ -f "$PF_CONF_FILE" ]; then
        PF_CONF_BACKUP_FILE="${PF_CONF_FILE}.bak.${TIMESTAMP}"
        output=$(mv "$PF_CONF_FILE" "$PF_CONF_BACKUP_FILE" 2>&1)
        file_log "INFO" "Backed up existing configuration to $PF_CONF_BACKUP_FILE"
        file_log "INFO" "$output"
    fi

    touch $PF_CONF_FILE
    cat >>$PF_CONF_FILE <<EOF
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
    output=$(pfctl -nf $PF_CONF_FILE 2>&1 && pfctl -vvf $PF_CONF_FILE 2>&1)
    command_status=$?
    file_log "INFO" "$output"

    # On config success, enable PF & pflog on boot
    if [ $command_status -eq 0 ]; then
        output=$(pfctl -e 2>/dev/null || true)
        file_log "INFO" "PF Enabled: $output"

        # Enable the PF firewall service on boot
        output=$(sysrc pf_enable="YES" 2>&1 && sysrc pf_rules="$PF_CONF_FILE" 2>&1)
        command_status=$?
        file_log "INFO" "$output"
        if [ $command_status -ne 0 ]; then
            console_log "ERROR" "Failed to enable PF at boot"
            file_log "ERROR" "Failed to enable PF at boot: $output"
            return 1
        fi

        if ! pfctl -s info 2>&1 | grep -q "Enabled"; then
            console_log "ERROR" "PF is not running"
            file_log "ERROR" "PF is not running after loading [ $PF_CONF_FILE ]"
            return 1
        fi

        # Logging only, so a pflog problem is not fatal
        output=$(sysrc pflog_enable="YES" 2>&1 && sysrc pflog_logfile="/var/log/pflog" 2>&1 && service pflog start 2>&1)
        pflog_status=$?
        file_log "INFO" "$output"
        if [ $pflog_status -ne 0 ]; then
            console_log "WARNING" "PF packet logging (pflog) is not enabled"
            file_log "WARNING" "PF packet logging (pflog) is not enabled: $output"
        fi

        file_log "SUCCESS" "PF firewall configured"

        return 0
    else # Error in PF configuration
        console_log "ERROR" "PF firewall configuration failed"
        file_log "ERROR" "PF firewall configuration failed"

        console_log "INFO" "Reverting PF configuration..."
        file_log "INFO" "Reverting PF configuration..."

        if [ -n "$PF_CONF_BACKUP_FILE" ]; then
            if cp "$PF_CONF_BACKUP_FILE" "$PF_CONF_FILE" >/dev/null 2>&1; then
                console_log "INFO" "Restored [ $PF_CONF_FILE ]"
                file_log "INFO" "Restored [ $PF_CONF_FILE ]"
            else
                console_log "ERROR" "Failed to restore $PF_CONF_FILE"
                file_log "ERROR" "Failed to restore $PF_CONF_FILE"
            fi

            # Load original PF config
            if pfctl -vvnf $PF_CONF_FILE >/dev/null 2>&1 && pfctl -f $PF_CONF_FILE >/dev/null 2>&1; then
                console_log "INFO" "Restarted PF with original configuration"
                file_log "INFO" "Restarted PF with original configuration"
            else
                console_log "ERROR" "Failed to restart PF even with original configuration"
                file_log "ERROR" "Failed to restart PF even with original configuration"
            fi
        else
            # There was no pf.conf before: turn PF off and remove the new file
            output=$(manage_service pf stop 2>&1)
            file_log "INFO" "$output"

            output=$(sysrc pf_enable="NO" 2>&1)
            file_log "INFO" "$output"

            rm -f "$PF_CONF_FILE"
            console_log "INFO" "Removed [ $PF_CONF_FILE ]. PF was not in use before"
            file_log "INFO" "Removed [ $PF_CONF_FILE ]. PF was not in use before"
        fi

        return $command_status
    fi

    # TIP: Troubleshoot:
    # List defined "rules": pfctl -s rules
    # Debug rules:          pfctl -vvsr
    # Reset PF:             pfctl -F all
}

configure_firewall() {
    console_log "INFO" "Configuring firewall..."
    file_log "INFO" "Configuring firewall..."

    if command -v firewall-cmd >/dev/null 2>&1; then # Linux
        configure_firewall_linux
        command_status=$?
    elif [ "$(uname -s)" = "FreeBSD" ]; then # FreeBSD
        configure_firewall_freebsd
        command_status=$?
    else
        console_log "ERROR" "Could not find required application for firewall configuration"
        file_log "ERROR" "Could not find required application for firewall configuration"
        return 1
    fi

    if [ $command_status -eq 0 ]; then
        console_log "SUCCESS" "Firewall configured"
        file_log "SUCCESS" "Firewall configured"
    else
        console_log "ERROR" "Failed to configure firewall"
        file_log "ERROR" "Failed to configure firewall"
        return 1
    fi
}

revert_fail2ban_jail_file() {
    if [ -f "$JAIL_LOCAL_BACKUP" ]; then
        console_log "INFO" "Reverting jail.local using [ $JAIL_LOCAL_BACKUP ]..."
        file_log "INFO" "Reverting jail.local using [ $JAIL_LOCAL_BACKUP ]..."

        if cp "$JAIL_LOCAL_BACKUP" "$JAIL_LOCAL" >/dev/null 2>&1; then
            console_log "INFO" "Restored jail.local to original version"
            file_log "INFO" "Restored jail.local to original version"
        else
            console_log "ERROR" "Failed to restore jail.local"
            file_log "INFO" "Failed to restore jail.local"
            return 1
        fi
    else
        # If no backup exists -> we created new jail.local file; delete it to revert
        console_log "INFO" "Removing jail.local..."
        file_log "INFO" "Removing jail.local..."
        rm -f "$JAIL_LOCAL"
        console_log "INFO" "Removed jail.local file"
        file_log "INFO" "Removed jail.local file"
    fi

    # Try restarting fail2ban with original configuration
    if manage_service fail2ban restart; then
        console_log "INFO" "Restarted fail2ban with original configuration"
        file_log "INFO" "Restarted fail2ban with original configuration"
    else
        manage_service fail2ban disable
        console_log "ERROR" "Failed to restart fail2ban service even with original configuration"
        file_log "ERROR" "Failed to restart fail2ban service even with original configuration"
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

    console_log "WARNING" "Could not get the server's public IP address; ignoreip will hold only localhost"
    file_log "WARNING" "Could not get the server's public IP address; ignoreip will hold only localhost"
}

fail2ban_jail_settings() {
    JAIL_LOCAL=$1
    JAIL_LOCAL_BACKUP=""

    # Backup jail.local if it exists
    if [ -f "$JAIL_LOCAL" ]; then
        JAIL_LOCAL_BACKUP="${JAIL_LOCAL}.bak.${TIMESTAMP}"
        if ! output=$(cp "$JAIL_LOCAL" "$JAIL_LOCAL_BACKUP" 2>&1); then
            console_log "ERROR" "Failed to back up [ $JAIL_LOCAL ]"
            file_log "ERROR" "Failed to back up [ $JAIL_LOCAL ]: $output"
            JAIL_LOCAL_BACKUP=""
            return 1
        fi
        file_log "INFO" "Created backup of existing jail.local at $JAIL_LOCAL_BACKUP"
    fi

    # Get server's public IP
    file_log "Getting server's public IP..."
    get_ip
    file_log "INFO" "Server public IP: $PUBLIC_IP"

    # Dummy logfile so the configuration doesn't fail when nginx/haproxy are not installed
    JAIL_LOCAL_DIR=$(dirname "$JAIL_LOCAL")
    touch "$JAIL_LOCAL_DIR"/emptylog && chmod 644 "$JAIL_LOCAL_DIR"/emptylog

    file_log "INFO" "Adding jails to $JAIL_LOCAL..."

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
           $JAIL_LOCAL_DIR/emptylog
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
           $JAIL_LOCAL_DIR/emptylog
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
           $JAIL_LOCAL_DIR/emptylog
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
           $JAIL_LOCAL_DIR/emptylog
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
           $JAIL_LOCAL_DIR/emptylog
banaction = %(banaction_allports)s
bantime  = 1w
findtime = 1d
maxretry = 3
EOF

    # FreeBSD specific ban-actions
    if [ -f /etc/pf.conf ]; then
        sed -i.bak -E 's/(^banaction = )firewallcmd.*/\1pf[actiontype=<allports>]/' "$JAIL_LOCAL"
        sed -i.bak -E 's/(^banaction_allports = )firewallcmd.*/\1pf[actiontype=<allports>]/' "$JAIL_LOCAL"
        rm "$JAIL_LOCAL".bak >/dev/null 2>&1
    fi

    file_log "INFO" "Jails added to $JAIL_LOCAL"

    # fail2ban resolves log paths when it starts, so the recidive jail watches the
    # real file only if it exists by then
    if [ ! -f /var/log/fail2ban.log ]; then
        if touch /var/log/fail2ban.log && chmod 640 /var/log/fail2ban.log; then
            # A file created by root gets the wrong label on SELinux systems
            if command -v restorecon >/dev/null 2>&1; then
                output=$(restorecon /var/log/fail2ban.log 2>&1)
                file_log "INFO" "restorecon /var/log/fail2ban.log: $output"
            fi
            file_log "INFO" "Created /var/log/fail2ban.log"
        else
            console_log "WARNING" "Could not create [/var/log/fail2ban.log]"
            file_log "WARNING" "Could not create [/var/log/fail2ban.log]"
        fi
    fi

    output=$(fail2ban-client -t 2>&1 && manage_service fail2ban enable && manage_service fail2ban restart)
    command_status=$?

    file_log "INFO" "$output"

    if [ $command_status -ne 0 ]; then
        console_log "ERROR" "Failed to restart fail2ban service"
        file_log "ERROR" "Failed to restart fail2ban service"

        revert_fail2ban_jail_file

        return 1
    fi
}

fail2ban_freebsd_pf_conf() {
    PF_CONF_FILE="/etc/pf.conf"
    PF_F2B_BACKUP_FILE=""

    # Backup the pf configuration file
    if [ -f "$PF_CONF_FILE" ]; then
        PF_F2B_BACKUP_FILE="${PF_CONF_FILE}.f2b.bak.${TIMESTAMP}"
        if ! output=$(cp "$PF_CONF_FILE" "$PF_F2B_BACKUP_FILE" 2>&1); then
            console_log "ERROR" "Failed to back up [ $PF_CONF_FILE ]"
            file_log "ERROR" "Failed to back up [ $PF_CONF_FILE ]: $output"
            return 1
        fi
        file_log "INFO" "Backed up existing configuration to $PF_F2B_BACKUP_FILE"
    fi

    # Add fail2ban anchor to PF configuration
    if ! grep -Fq 'anchor "f2b/*"' "$PF_CONF_FILE" 2>/dev/null; then
        cat <<EOF >>"$PF_CONF_FILE"

# Fail2ban anchor: its tables and block rules live inside the anchor
anchor "f2b/*"
EOF
    fi

    # Verify rules and load configuration
    output=$(pfctl -nf $PF_CONF_FILE 2>&1 && pfctl -vvf $PF_CONF_FILE 2>&1)
    command_status=$?
    file_log "INFO" "$output"

    if [ $command_status -ne 0 ]; then
        console_log "ERROR" "Failed to restart pf post fail2ban. Reverting pf.config..."
        file_log "ERROR" "Failed to restart pf post fail2ban. Reverting pf.config..."

        if [ -n "$PF_F2B_BACKUP_FILE" ] && cp "$PF_F2B_BACKUP_FILE" "$PF_CONF_FILE" >/dev/null 2>&1; then
            console_log "INFO" "Restored pf.conf to the firewall rules written by this script"
            file_log "INFO" "Restored pf.conf to the firewall rules written by this script"
        else
            console_log "ERROR" "Failed to restore pf.conf"
            file_log "ERROR" "Failed to restore pf.conf"
            return 1
        fi

        # Try restarting pf with original configuration
        if pfctl -f $PF_CONF_FILE >/dev/null 2>&1; then
            console_log "INFO" "Restarted pf with original configuration"
            file_log "INFO" "Restarted pf with original configuration"
        else
            console_log "ERROR" "Failed to restart pf even with original configuration"
            file_log "ERROR" "Failed to restart pf even with original configuration"
        fi

        return 1
    fi
}

configure_fail2ban() {
    console_log "INFO" "Configuring Fail2ban..."
    file_log "INFO" "Configuring Fail2ban..."

    if command -v firewall-cmd >/dev/null 2>&1; then # Linux
        fail2ban_jail_settings "/etc/fail2ban/jail.local"
        command_status=$?
    elif [ -f /etc/pf.conf ]; then # FreeBSD
        if fail2ban_jail_settings "/usr/local/etc/fail2ban/jail.local"; then
            # Perform additional pf specific configuration
            fail2ban_freebsd_pf_conf
            command_status=$?
        else
            command_status=1
        fi
    fi

    if [ "$command_status" -eq 0 ]; then
        console_log "SUCCESS" "Configured Fail2ban"
        file_log "SUCCESS" "Configured Fail2ban"
    else
        console_log "ERROR" "Fail2ban configuration unsuccessful"
        file_log "ERROR" "Fail2ban configuration unsuccessful"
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
        console_log "ERROR" "Failed to remove the private SSH keys from [ $ssh_dir ]"
        file_log "ERROR" "Failed to remove the private SSH keys from [ $ssh_dir ]"
    elif [ "$PRIVATE_KEYS_PRINTED" = true ]; then
        console_log "WARNING" "Private SSH keys were removed from the server. The copy printed above is the only one."
        file_log "WARNING" "Private SSH keys were removed from the server on early stop"
    else
        console_log "WARNING" "Private SSH keys were removed from the server before they were printed"
        file_log "WARNING" "Private SSH keys were removed from the server before they were printed"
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

    echo "SSH private key (Ed25519):"
    cat "$SSH_KEY_FILE"
    echo

    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        echo "SSH private key (Post-quantum ML-DSA-44/Ed25519):"
        cat "$SSH_PQ_KEY_FILE"
        echo
    fi

    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        echo "SSH key passphrase (both keys): $SSH_KEY_PASSPHRASE"
    else
        echo "SSH key passphrase: $SSH_KEY_PASSPHRASE"
    fi
    echo

    echo "SSH public key location: $SSH_KEY_FILE.pub:"
    cat "$SSH_KEY_FILE.pub"
    echo

    if [ -n "$SSH_PQ_KEY_FILE" ]; then
        echo "SSH public key location: $SSH_PQ_KEY_FILE.pub:"
        cat "$SSH_PQ_KEY_FILE.pub"
        echo
    fi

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
    console_log "INFO" "Starting $SCRIPT_NAME v$SCRIPT_VERSION..."
    file_log "INFO" "Starting $SCRIPT_NAME v$SCRIPT_VERSION..."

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
        console_log "ERROR" "Failed to generate SSH key for [ $USERNAME ]"
        print_log_file_details
        return 1 # Abort on error
    fi

    # Step 4: Configure SSH
    if ! harden_ssh_config; then
        console_log "ERROR" "Failed to update ssh configuration to harden it"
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

    console_log "SUCCESS" "All Done"
    file_log "SUCCESS" "All Done"

    # Calculate and show execution time
    FORMATTED_DURATION=$(formatted_execution_duration)
    console_log "INFO" "Total execution time: [ $FORMATTED_DURATION ]"
    file_log "INFO" "Total execution time: [ $FORMATTED_DURATION ]"

    print_log_file_details
    print_credentials_and_clean_up
    return 0
}

main "$@"
