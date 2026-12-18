# Shared Wine prefix watchdog for compatibility fixtures.
#
# A Wine client can exit while its detached wineserver descendants still hold
# the caller's captured stdout/stderr pipe open. A timeout around only the
# client PID therefore does not guarantee that command substitution returns.
# This helper always shuts down the selected disposable prefix after each
# bounded invocation, including after the client deadline expires.

run_wine_with_prefix_watchdog() {
    local prefix="${1:-}"
    local limit_seconds="${2:-}"
    shift 2 || return 2

    if [[ -z "$prefix" || "$prefix" != /* || "$prefix" == "/" ]]; then
        printf 'NEXAOS_WINE_WATCHDOG_INVALID_PREFIX: expected a non-root absolute prefix path.\n' >&2
        return 2
    fi
    if [[ ! "$limit_seconds" =~ ^[1-9][0-9]*$ ]]; then
        printf 'NEXAOS_WINE_WATCHDOG_INVALID_TIMEOUT: expected a positive integer number of seconds.\n' >&2
        return 2
    fi
    if [[ "$#" -eq 0 ]]; then
        printf 'NEXAOS_WINE_WATCHDOG_MISSING_COMMAND: no Wine command was supplied.\n' >&2
        return 2
    fi

    local timeout_marker
    timeout_marker="$(mktemp "${TMPDIR:-/tmp}/nexaos-wine-timeout.XXXXXX")"
    rm -f -- "$timeout_marker"

    # Stop a still-running Wine workload at the same deadline as the client.
    # wineserver -k is scoped by WINEPREFIX, so unrelated user prefixes remain
    # untouched. The explicit post-command cleanup below also handles clients
    # that returned early but left detached descendants alive.
    (
        sleep "$limit_seconds" &
        local sleeper_pid=$!
        trap 'kill "$sleeper_pid" 2>/dev/null || true; exit 0' TERM INT
        wait "$sleeper_pid"
        printf 'timeout\n' > "$timeout_marker"
        WINEPREFIX="$prefix" timeout 10s wineserver -k >/dev/null 2>&1 || true
    ) >/dev/null 2>&1 &
    local watchdog_pid=$!

    local command_status=0
    local cleanup_status=0
    timeout --signal=TERM --kill-after=5s "${limit_seconds}"s "$@" || command_status=$?

    kill -TERM "$watchdog_pid" >/dev/null 2>&1 || true
    wait "$watchdog_pid" 2>/dev/null || true

    # Always terminate this disposable prefix. This releases inherited pipes
    # even when the client exited successfully but left wineserver children.
    if WINEPREFIX="$prefix" timeout --signal=TERM --kill-after=2s 10s wineserver -k >/dev/null 2>&1; then
        :
    else
        cleanup_status=$?
    fi

    if [[ -f "$timeout_marker" ]]; then
        rm -f -- "$timeout_marker"
        printf 'NEXAOS_WINE_PROCESS_TIMEOUT: per-command limit of %ss reached; terminated processes in disposable prefix %s.\n' \
            "$limit_seconds" "$prefix" >&2
        return 124
    fi

    rm -f -- "$timeout_marker"
    if [[ "$cleanup_status" -ne 0 ]]; then
        printf 'NEXAOS_WINE_PREFIX_CLEANUP_FAILED: wineserver shutdown returned %s for disposable prefix %s.\n' \
            "$cleanup_status" "$prefix" >&2
        if [[ "$command_status" -eq 0 ]]; then
            return 125
        fi
    fi
    return "$command_status"
}
