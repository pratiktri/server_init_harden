#!/bin/bash
# What a scenario can use. Each scenario runs in its own subshell and VM
# shellcheck disable=SC2034 # The scenario files use these variables

SCENARIOS=()
declare -A TITLES

NETWORK_ERRORS='403  Forbidden|Download timed out|Timeout exceeded|Could not resolve host|Curl error|Temporary failure resolving'

# $1: Name. Its function is test_NAME, with _ for -
# $2: What it shows, for the checklist
scenario() {
    [ -z "${TITLES[$1]:-}" ] || die "scenario $1 exists twice"
    SCENARIOS+=("$1")
    TITLES[$1]=$2
}

# $1: PASS or FAIL, $2: What was checked, $3: Detail when it failed
record() {
    local color=32
    [ "$1" = PASS ] || color=31
    printf '\033[%sm%s\033[0m  %s%s\n' "$color" "$1" "$2" "$([ "$1" = PASS ] || echo "  [${3:-}]")" >>"$CHECKS"
    printf '%s\t%s\t%s\n' "$1" "$2" "$(tr '\n\t`' "  '" <<<"${3:-}" | strip_terminal_codes | cut -c1-200)" >>"$RESULT"
}

# Ends the scenario when the test setup itself fails
abort() {
    record FAIL "the test could run" "$1"
    exit 1
}

# $1: image (as shipped) or packages (packages already installed)
# $2 (optional): Commands that prepare the server
# $3...: Extra QEMU arguments
start_vm() {
    local base=$IMAGE prepare=${2:-}
    [ "$1" = packages ] && base=$SNAPSHOT
    shift
    [ $# -gt 0 ] && shift
    vm_start "$VM" "$base" "$@" || abort "the VM did not start"
    vm_ssh "$VM" 'cat >/root/harden.sh' <"$SCRIPT" || abort "could not copy the script"
    [ -z "$prepare" ] || show "$prepare"
}

# Runs a command on the server and shows it in the checks
show() {
    printf '\033[1;36mroot@server:~#\033[0m %s\n' "$1" >>"$CHECKS"
    timeout 300 "$TESTS_DIR/lib/vm-ssh.sh" "$VM" "$1" </dev/null >>"$CHECKS" 2>&1
}

# Puts a command in front of the real one, to simulate a failure
# $1: Command, $2: Shell code that runs before the real command
fake() {
    local real
    real=$(vm_ssh "$VM" "export PATH=\$PATH:/sbin:/usr/sbin:/usr/local/sbin; command -v $1" </dev/null)
    [ -n "$real" ] || abort "no $1 on the server"
    printf '#!/bin/sh\n%s\nexec %s "$@"\n' "$2" "$real" |
        vm_ssh "$VM" "mkdir -p /root/w; cat >/root/w/$1; chmod +x /root/w/$1"
    show "cat /root/w/$1"
}

# $1: Mode of terminal.exp, or no-terminal, $2: Command
# Sets: EXIT_CODE, empty when the connection dropped
run_recorded() {
    local ROOT_SSH SSH_OPTIONS
    root_ssh "$VM"
    if [ "$1" = no-terminal ]; then
        printf '\033[1;36muser@laptop:~$\033[0m %s\n' "ssh root@server '$2' < init-linux-harden.sh" >"$SCREEN"
        timeout 2400 "${ROOT_SSH[@]}" "$2" <"$SCRIPT" >>"$SCREEN" 2>&1
        echo "exit code: $?" >>"$SCREEN"
    else
        printf '\033[1;36mroot@server:~#\033[0m %s\n' "$2" >"$SCREEN"
        expect "$TESTS_DIR/lib/terminal.exp" "$SCREEN" "$1" "$2" "${ROOT_SSH[@]}" >/dev/null
    fi
    EXIT_CODE=$(strip_terminal_codes <"$SCREEN" | sed -n 's/.*exit code: \([0-9]*\).*/\1/p' | tail -n 1)
    timeout 60 "${ROOT_SSH[@]}" 'cat /var/log/server-init-harden_*' </dev/null >"$SERVER_LOG" 2>/dev/null
}

# Runs the script with these arguments. RUN_MODE sets the mode of terminal.exp
harden() {
    run_recorded "${RUN_MODE:-enter}" "PATH=/root/w:\$PATH TERM=xterm-256color sh /root/harden.sh $*"
}

expect_exit() {
    if [ "$EXIT_CODE" = "$1" ]; then
        record PASS "exit code is $1"
    else
        record FAIL "exit code is $1" "it is [$EXIT_CODE]"
    fi
}

# $1: What is checked, $2: Extended regex that the terminal output must match
expect_screen() {
    if strip_terminal_codes <"$SCREEN" | grep -qE -- "$2"; then
        record PASS "$1"
    else
        record FAIL "$1" "not on the screen: $2"
    fi
}

# $1: What is checked, $2...: Local command that must succeed
check_local() {
    local what=$1 output
    shift
    if output=$("$@" 2>&1); then
        record PASS "$what"
    else
        record FAIL "$what" "$(tail -n 2 <<<"$output")"
    fi
}

# $1: VM, $2: What is checked, $3: Command that must succeed there
check_on() {
    local output status
    printf '\033[1;36mroot@%s:~#\033[0m %s\n' "$([ "$1" = "$VM" ] && echo server || echo peer)" "$3" >>"$CHECKS"
    output=$(timeout 300 "$TESTS_DIR/lib/vm-ssh.sh" "$1" "$3" </dev/null 2>&1)
    status=$?
    [ -z "$output" ] || printf '%s\n' "$output" >>"$CHECKS"
    if [ $status -eq 0 ]; then
        record PASS "$2"
    else
        record FAIL "$2" "$(tail -n 2 <<<"$output")"
    fi
}

# $1: What is checked, $2: Command that must succeed on the server
check() {
    check_on "$VM" "$1" "$2"
}

check_no_private_keys() {
    # shellcheck disable=SC2016
    check "no private keys left on the server" '[ -z "$(ls -A /home/jay/.ssh | grep -vx authorized_keys)" ]'
}

# Opens a new connection, as someone with the old root key would
root_can_log_in() {
    local SSH_OPTIONS
    ssh_options "$VM"
    ssh "${SSH_OPTIONS[@]}" -o ControlPath=none -o BatchMode=yes -i "$KEY" root@127.0.0.1 true </dev/null
}

# $1: Name. Runs the scenario, and again when only the network failed
run_scenario() {
    local try VM=$TARGET@$1 out=$RESULTS_DIR/$1 status
    local SCREEN=$out.log CHECKS=$out.checks.log SERVER_LOG=$out.server.log RESULT=$out.result
    for try in 1 2 3; do
        rm -f "$out".{log,checks.log,server.log,result} "$out"{,.checks}{,-[0-9]*}.webp
        : >"$CHECKS"
        : >"$RESULT"
        # The scenario runs in a subshell, so abort ends only this scenario
        (
            NETWORK_FAILURE_EXPECTED=false
            "test_${1//-/_}"
            [ -s "$RESULT" ] || record FAIL "the scenario checks something"
            [ "$NETWORK_FAILURE_EXPECTED" = false ]
        )
        status=$?
        vm_delete "$VM"
        vm_delete "$VM-peer"
        grep -q '^FAIL' "$RESULT" || break
        # Any other failure counts at once: a retry would hide a bug that shows up only sometimes
        if [ $status -ne 0 ] || ! grep -aqsE "$NETWORK_ERRORS" "$SERVER_LOG"; then break; fi
        [ "$try" = 3 ] || echo "RETRY  $1: network error"
    done
    # Screenshots are slow, so only of the normal run and of failures. The logs have the rest
    if [ "$SCREENSHOTS" = true ] && { [ "$1" = normal-run ] || grep -q '^FAIL' "$RESULT"; }; then
        [ ! -s "$SCREEN" ] || take_screenshots "$SCREEN"
        [ ! -s "$CHECKS" ] || take_screenshots "$CHECKS"
    fi
    if grep -q '^FAIL' "$RESULT"; then
        echo "FAIL   $1"
        awk -F'\t' '$1 == "FAIL" { print "         " $2 ": " $3 }' "$RESULT"
    else
        echo "PASS   $1 ($(grep -c '^PASS' "$RESULT") checks)"
    fi
}
