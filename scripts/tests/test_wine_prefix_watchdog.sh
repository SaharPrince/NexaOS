#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source "$SCRIPT_DIR/scripts/lib/wine-prefix-watchdog.sh"

TEST_ROOT="$(mktemp -d /tmp/nexaos-wine-watchdog-test.XXXXXX)"
MOCK_BIN="$TEST_ROOT/bin"
PREFIX="$TEST_ROOT/prefix"
mkdir -p -- "$MOCK_BIN" "$PREFIX"
export WATCHDOG_TEST_CHILD_PID_FILE="$TEST_ROOT/detached-child.pid"
export WATCHDOG_TEST_SHUTDOWN_LOG="$TEST_ROOT/wineserver-shutdown.log"
trap 'if [[ -s "$WATCHDOG_TEST_CHILD_PID_FILE" ]]; then kill "$(cat "$WATCHDOG_TEST_CHILD_PID_FILE")" 2>/dev/null || true; fi; rm -rf -- "$TEST_ROOT"' EXIT

cat > "$MOCK_BIN/wineserver" <<'MOCK_WINESERVER'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "${1:-}" == "-k" ]] || exit 2
printf 'shutdown\n' >> "$WATCHDOG_TEST_SHUTDOWN_LOG"
if [[ -s "$WATCHDOG_TEST_CHILD_PID_FILE" ]]; then
    child_pid="$(cat "$WATCHDOG_TEST_CHILD_PID_FILE")"
    kill -TERM "$child_pid" 2>/dev/null || true
fi
MOCK_WINESERVER
chmod 0755 "$MOCK_BIN/wineserver"

cat > "$MOCK_BIN/wineboot" <<'MOCK_WINEBOOT_SUCCESS'
#!/usr/bin/env bash
printf 'prefix-ready\n'
MOCK_WINEBOOT_SUCCESS
chmod 0755 "$MOCK_BIN/wineboot"

# A successful client must still cause wineserver cleanup, so a background
# process cannot leak into the next fixture or retain a captured output pipe.
success_output="$(
    PATH="$MOCK_BIN:/usr/bin:/bin" TMPDIR="$TEST_ROOT" \
        WATCHDOG_TEST_CHILD_PID_FILE="$WATCHDOG_TEST_CHILD_PID_FILE" \
        WATCHDOG_TEST_SHUTDOWN_LOG="$WATCHDOG_TEST_SHUTDOWN_LOG" \
        run_wine_with_prefix_watchdog "$PREFIX" 5 wineboot --init 2>&1
)"
[[ "$success_output" == *"prefix-ready"* ]]
[[ "$(wc -l < "$WATCHDOG_TEST_SHUTDOWN_LOG")" -eq 1 ]]

cat > "$MOCK_BIN/wineboot" <<'MOCK_WINEBOOT_DETACHED'
#!/usr/bin/env bash
set -Eeuo pipefail
# Model a detached wineserver descendant: it creates a new session and keeps
# the caller's stdout/stderr pipe open after the client itself is timed out.
setsid bash -c 'printf "%s\\n" "$$" > "$WATCHDOG_TEST_CHILD_PID_FILE"; exec sleep 30' &
for ((attempt = 0; attempt < 100; attempt++)); do
    [[ -s "$WATCHDOG_TEST_CHILD_PID_FILE" ]] && break
    sleep 0.01
done
[[ -s "$WATCHDOG_TEST_CHILD_PID_FILE" ]] || exit 3
# Keep the client alive to its own timeout; the detached child survives it.
sleep 30
MOCK_WINEBOOT_DETACHED
chmod 0755 "$MOCK_BIN/wineboot"

# The command client times out, while the detached child would keep command
# substitution blocked unless the prefix watchdog explicitly shuts it down.
timed_output=""
if timed_output="$(
    PATH="$MOCK_BIN:/usr/bin:/bin" TMPDIR="$TEST_ROOT" \
        WATCHDOG_TEST_CHILD_PID_FILE="$WATCHDOG_TEST_CHILD_PID_FILE" \
        WATCHDOG_TEST_SHUTDOWN_LOG="$WATCHDOG_TEST_SHUTDOWN_LOG" \
        run_wine_with_prefix_watchdog "$PREFIX" 2 wineboot --init 2>&1
)"; then
    printf 'Expected detached-client fixture to reach its timeout.\n' >&2
    exit 1
else
    status=$?
fi

[[ "$status" -eq 124 ]]
[[ "$(wc -l < "$WATCHDOG_TEST_SHUTDOWN_LOG")" -ge 2 ]]
printf 'PASS: Wine prefix watchdog bounds a timed-out client and reaps detached descendants.\n'
