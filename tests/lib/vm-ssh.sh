#!/bin/bash
# vm-ssh.sh VM COMMAND : runs COMMAND as root in a running test VM. Useful for debugging too
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
. "$TESTS_DIR/lib/vm.sh"
vm_ssh "$1" "$2"
