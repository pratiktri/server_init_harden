#!/bin/bash
# Tests init-linux-harden.sh on one system, in throwaway QEMU VMs. See usage below
# shellcheck disable=SC2034,SC2153 # Variables are shared with the sourced files

. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
for file in image vm scenario server screenshot; do
    # shellcheck source=/dev/null
    . "$TESTS_DIR/lib/$file.sh"
done

usage() {
    cat <<EOF
Usage: tests/run.sh OS [VERSION] [OPTIONS]

  tests/run.sh ubuntu 26.04
  tests/run.sh tumbleweed --only normal-run,reboot

OS: $(cd "$TESTS_DIR/os" && printf '%s ' *.sh | sed 's/\.sh//g')

Options:
  --list          List the scenarios and exit
  --only A,B      Run only these scenarios, and don't write the checklist
  --extra FILE    Also run the scenarios in FILE, see tests/README.md
  --download      Download a missing image without asking
  -h, --help      Show this help

Environment:
  TEST_DIR        Folder for images, snapshots and VM disks (now $TEST_DIR)
                  \$TEST_DIR/local.sh is sourced when it exists, for settings of this machine
  TEST_RESULTS_DIR
                  Folder for checklists, logs and screenshots (default tests/results)
  DISKS_DIR       Folder for the VM disks, which are deleted after each test (default \$TEST_DIR/vms)
  TEST_JOBS       Scenarios at the same time (default 3)

Exit code: 0 all passed, 1 a test failed, 2 the tests could not run
EOF
}

OS="" VERSION="" ONLY="" EXTRA="" LIST=false DOWNLOAD=false
while [ $# -gt 0 ]; do
    case $1 in
    --list) LIST=true ;;
    --download) DOWNLOAD=true ;;
    --only | --extra)
        [ -n "${2:-}" ] || die "$1 needs a value"
        if [ "$1" = --only ]; then ONLY=$2; else EXTRA=$2; fi
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    -*) die "unknown option $1" ;;
    *) if [ -z "$OS" ]; then OS=$1; elif [ -z "$VERSION" ]; then VERSION=$1; else die "unexpected argument $1"; fi ;;
    esac
    shift
done

if [ -z "$OS" ]; then
    usage >&2
    exit 2
fi
[ -f "$TESTS_DIR/os/$OS.sh" ] || die "unknown OS $OS, use one of: $(cd "$TESTS_DIR/os" && printf '%s ' *.sh | sed 's/\.sh//g')"
[ "$OS" = tumbleweed ] && VERSION=""
[ -n "$VERSION" ] || [ "$OS" = tumbleweed ] || die "$OS needs a version"
TARGET=$OS${VERSION:+-$VERSION}

MEMORY=1700
mkdir -p "$TEST_DIR" || die "can't create $TEST_DIR"
TEST_DIR=$(cd "$TEST_DIR" && pwd)
export TEST_DIR
# shellcheck source=/dev/null
[ ! -f "$TEST_DIR/local.sh" ] || . "$TEST_DIR/local.sh"
# shellcheck source=/dev/null
. "$TESTS_DIR/os/$OS.sh"
DISKS_DIR=${DISKS_DIR:-$VMS_DIR}

. "$TESTS_DIR/scenarios/common.sh"
if [ "$FAMILY" = freebsd ]; then
    . "$TESTS_DIR/scenarios/freebsd.sh"
else
    . "$TESTS_DIR/scenarios/linux.sh"
    [ "$FAMILY" != apt ] || . "$TESTS_DIR/scenarios/apt.sh"
fi
STANDARD_COUNT=${#SCENARIOS[@]}
if [ -n "$EXTRA" ]; then
    [ -f "$EXTRA" ] || die "no file $EXTRA"
    # shellcheck source=/dev/null
    . "$EXTRA" || die "failed to load $EXTRA"
    [ ${#SCENARIOS[@]} -gt "$STANDARD_COUNT" ] || die "$EXTRA has no scenarios"
fi

SELECTED=("${SCENARIOS[@]}")
if [ -n "$ONLY" ]; then
    IFS=, read -r -a SELECTED <<<"$ONLY"
    for name in "${SELECTED[@]}"; do
        [ -n "${TITLES[$name]:-}" ] || die "no scenario $name, see --list"
    done
fi
if [ "$LIST" = true ]; then
    for name in "${SELECTED[@]}"; do printf '%-36s %s\n' "$name" "${TITLES[$name]}"; done
    exit 0
fi

check_requirements
find_image || download_image "$DOWNLOAD"

RESULTS_DIR=${TEST_RESULTS_DIR:-$TESTS_DIR/results}/$TARGET
mkdir -p "$RESULTS_DIR" "$VMS_DIR" "$DISKS_DIR"
exec 9>"$VMS_DIR/$TARGET.lock"
flock -n 9 || die "another run for $TARGET is active"

# Test a copy, so that edits during the run change nothing
WWW_DIR=$(mktemp -d)
SCRIPT=$WWW_DIR/harden.sh
cp "$REPO_DIR/init-linux-harden.sh" "$SCRIPT"
COMMIT=$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)
git -C "$REPO_DIR" diff --quiet HEAD -- init-linux-harden.sh 2>/dev/null || COMMIT="$COMMIT with uncommitted changes"
HTTP_PORT=$(free_port)
python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$WWW_DIR" >/dev/null 2>&1 9>&- &
HTTP_PID=$!

clean_up() {
    trap - EXIT INT TERM
    local file vm
    # shellcheck disable=SC2046
    kill $(jobs -p) 2>/dev/null
    for file in "$VMS_DIR/$TARGET@"*.pid; do
        vm=$(basename "$file" .pid)
        [ ! -f "$file" ] || vm_delete "$vm"
    done
    rm -rf "$WWW_DIR"
}
trap clean_up EXIT
trap 'exit 130' INT TERM

echo "Testing $TITLE with the script at $COMMIT"
echo "Image:   $IMAGE"
echo "Results: $RESULTS_DIR"
prepare_seed
build_snapshot 9>&-

START=$SECONDS
running=0
for name in "${SELECTED[@]}"; do
    if [ $running -ge "${TEST_JOBS:-3}" ]; then
        wait -n
        running=$((running - 1))
    fi
    run_scenario "$name" 9>&- &
    pids+=("$!")
    running=$((running + 1))
done
wait "${pids[@]}"

# $1...: Scenarios
write_checklist_items() {
    local name mark
    for name in "$@"; do
        mark=x
        ! grep -q '^FAIL' "$RESULTS_DIR/$name.result" || mark=" "
        echo "- [$mark] ${TITLES[$name]} (\`$name\`)"
        awk -F'\t' '$1 == "FAIL" { print "    - **Failed:** " $2; if ($3 != "") print "        - `" $3 "`" }' "$RESULTS_DIR/$name.result"
    done
}

failed=0
for name in "${SELECTED[@]}"; do
    [ -s "$RESULTS_DIR/$name.result" ] && ! grep -q '^FAIL' "$RESULTS_DIR/$name.result" || failed=$((failed + 1))
done

if [ -z "$ONLY" ]; then
    {
        echo "# $TITLE"
        echo
        echo "Tested on $(date +%F) with the script at \`$COMMIT\`."
        echo "Image: \`$(basename "$IMAGE")\`."
        echo "$((${#SELECTED[@]} - failed)) of ${#SELECTED[@]} scenarios passed."
        echo
        echo "## Standard Tests"
        echo
        write_checklist_items "${SCENARIOS[@]:0:STANDARD_COUNT}"
        if [ -n "$EXTRA" ]; then
            echo
            echo "## Additional Tests"
            echo
            write_checklist_items "${SCENARIOS[@]:STANDARD_COUNT}"
        fi
    } >"$RESULTS_DIR/checklist.md"
    echo "Checklist: $RESULTS_DIR/checklist.md"
fi

echo "$((${#SELECTED[@]} - failed)) of ${#SELECTED[@]} scenarios passed in $(((SECONDS - START) / 60)) minutes"
[ $failed -eq 0 ]
