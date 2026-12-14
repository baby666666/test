#!/bin/bash
set -euo pipefail
NL_RUN=/tmp/iktmp/nativelink
NL_BIN=/usr/ikuai/bin/nativelink
NL_SETTINGS=/etc/mnt/ikuai/nativelink/settings.json
NL_SOCKET=/tmp/iktmp/nativelink/admin.sock

# The native firmware has Bash and BusyBox flock, but no nohup. Keep all
# mutable lifecycle operations under one lock and close it in the daemon.
lock_service()
{
    umask 077
    mkdir -p "$NL_RUN"
    chmod 700 "$NL_RUN"
    exec 9>"$NL_RUN/service.lock"
    if ! flock -n 9; then
        printf '%s\n' 'NativeLink service is busy; retry after the current start/stop finishes.' >&2
        return 1
    fi
}

# Settings are only needed for a start/readiness operation. In particular a
# broken settings file must not prevent an administrator from stopping Go.
load_socket()
{
    NL_SOCKET=$(jq -e -r '.admin_socket // "/tmp/iktmp/nativelink/admin.sock"' "$NL_SETTINGS") || return 1
    [[ "$NL_SOCKET" = /* && "$NL_SOCKET" != *$'\n'* ]]
}

read_pid()
{
    pid= started= extra=
    [ -r "$NL_RUN/service.pid" ] || return 1
    read -r pid started extra < "$NL_RUN/service.pid" || return 1
    [[ "$pid" =~ ^[1-9][0-9]*$ && -z "$extra" ]] || return 1
    # A one-field PID from the earlier development helper is accepted only
    # when the executable AND serve/config arguments also identify our Go.
    [[ -z "$started" || "$started" =~ ^[0-9]+$ ]]
}

process_info()
{
    local line rest
    local -a fields
    [ -r "/proc/$pid/stat" ] || return 1
    IFS= read -r line < "/proc/$pid/stat" || return 1
    rest=${line##*) }
    read -r -a fields <<< "$rest"
    [ "${#fields[@]}" -ge 20 ] || return 1
    # A zombie has exited even if PID 1 has not reaped it yet.
    [[ "${fields[0]}" != Z && "${fields[0]}" != X ]] || return 1
    proc_started=${fields[19]}
    [[ "$proc_started" =~ ^[0-9]+$ ]] || return 1
    kill -0 "$pid" 2>/dev/null
}

same_process()
{
    process_info || return 1
    [[ -z "$started" || "$started" = "$proc_started" ]]
}

service_executable()
{
    local target executable arg0 command config_flag config_value
    target=$(readlink -f "$NL_BIN") || return 1
    executable=$(readlink "/proc/$pid/exe") || return 1
    # An upgrade can replace the pathname while the old process is stopping.
    [[ "$executable" = "$target" || "$executable" = "$target (deleted)" ]] || return 1
    {
        IFS= read -r -d '' arg0 &&
        IFS= read -r -d '' command &&
        IFS= read -r -d '' config_flag &&
        IFS= read -r -d '' config_value
    } < "/proc/$pid/cmdline" || return 1
    [[ "$command" = serve && "$config_flag" = -config && "$config_value" = "$NL_SETTINGS" ]]
}

running()
{
    read_pid && same_process && service_executable
}

wait_for_exit()
{
    local deadline=$((SECONDS + 10))
    while same_process; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            printf '%s\n' 'NativeLink is still stopping; its PID record was retained.' >&2
            return 1
        fi
        sleep 0.1
    done
    rm -f "$NL_RUN/service.pid"
}

stop_service()
{
    if ! read_pid; then
        if [ -e "$NL_RUN/service.pid" ]; then
            printf '%s\n' 'NativeLink PID record is invalid; no process was signalled.' >&2
            return 1
        fi
        return 0
    fi
    if ! same_process; then
        rm -f "$NL_RUN/service.pid"
        return 0
    fi
    if ! service_executable; then
        printf '%s\n' 'Recorded PID is not the NativeLink service; no process was signalled.' >&2
        return 1
    fi
    # Preserve the observed start time for old single-field PID records too.
    started=$proc_started
    if ! kill -TERM "$pid" 2>/dev/null; then
        same_process && return 1
    fi
    wait_for_exit
}

wait_ready()
{
    local deadline=$((SECONDS + 8))
    while [ "$SECONDS" -lt "$deadline" ]; do
        # The newly forked child may still be Bash before exec. That is not a
        # failure while its PID/start time remains alive; allow the transition.
        same_process || return 1
        if service_executable && "$NL_BIN" admin -socket "$NL_SOCKET" -timeout 1s devices >/dev/null 2>&1; then
            same_process && service_executable && return 0
        fi
        sleep 0.1
    done
    return 1
}

start_service()
{
    if [ -e "$NL_RUN/service.pid" ]; then
        if ! read_pid; then
            printf '%s\n' 'NativeLink PID record is invalid; no second service was started.' >&2
            return 1
        fi
        if same_process; then
            [ -r "$NL_SETTINGS" ] && load_socket || return 1
            if wait_ready; then return 0; fi
            printf '%s\n' 'Existing NativeLink process did not become ready; its PID record was retained.' >&2
            return 1
        fi
        rm -f "$NL_RUN/service.pid"
    fi
    # An unconfigured firmware boot is an intentional no-op.
    [ -r "$NL_SETTINGS" ] || return 0
    [ -x "$NL_BIN" ] || return 1
    load_socket || return 1
    (
        trap '' HUP
        exec 9>&-
        exec "$NL_BIN" serve -config "$NL_SETTINGS"
    ) < /dev/null > "$NL_RUN/service.log" 2>&1 &
    pid=$!
    started=
    if ! process_info; then
        wait "$pid" 2>/dev/null || true
        printf '%s\n' 'NativeLink exited during startup; inspect its service log.' >&2
        return 1
    fi
    started=$proc_started
    if ! printf '%s %s\n' "$pid" "$started" > "$NL_RUN/service.pid.$$" ||
       ! mv -f "$NL_RUN/service.pid.$$" "$NL_RUN/service.pid"; then
        rm -f "$NL_RUN/service.pid.$$"
        # This is the child this shell just created, guarded by its start time.
        if same_process; then kill -TERM "$pid" 2>/dev/null || true; fi
        wait_for_exit || true
        return 1
    fi
    if wait_ready; then return 0; fi
    # Cleanup can also cover a newly created child which never reached exec.
    # Public stop requires service_executable; this local path knows its child.
    if same_process; then kill -TERM "$pid" 2>/dev/null || true; fi
    wait_for_exit || true
    printf '%s\n' 'NativeLink did not become ready; inspect its service log.' >&2
    return 1
}

case "${1:-}" in
    start) lock_service; start_service ;;
    stop) lock_service; stop_service ;;
    status)
        if running; then printf '%s\n' running; else printf '%s\n' stopped; exit 1; fi
        ;;
    *) printf '%s\n' 'usage: nativelink_service.sh start|stop|status' >&2; exit 2 ;;
esac
