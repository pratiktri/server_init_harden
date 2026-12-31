# Additional Tests

`tests/extra/` holds one file per change, with tests that the standard suite doesn't have yet.
`tests/run.sh OS VERSION --extra FILE` runs them after the standard suite.

```sh
# shellcheck shell=bash disable=SC2016
# Change: automatic time sync (commit 1a2b3c4)

scenario time-sync "The clock is synchronized after the run"
test_time_sync() {
    start_vm packages                 # or image, for a server as shipped
    harden -u jay                     # runs the script with these arguments
    expect_exit 0
    expect_screen "the step reports success" 'Enabled time sync'
    check "the clock is in sync" 'timedatectl show -p NTPSynchronized | grep yes'
}
```

- `fake COMMAND CODE` simulates a failing command, `check_server` runs all checks of a normal run.
- `tests/lib/scenario.sh` describes the other helpers, and `tests/scenarios/` has examples.
- A test that guards against a regression moves to `tests/scenarios/`.
