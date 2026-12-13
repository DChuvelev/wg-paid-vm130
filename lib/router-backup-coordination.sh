# Shared STEP/backup lease. Caller owns the descriptor until all work finishes.
router_coord_lock() {
    local base="$1" state="$1/state/step-backup-coordination"
    [[ -d "$state" && ! -L "$state" && -f "$state/lock" && ! -L "$state/lock" ]] || return 75
    [[ ! -v ROUTER_BACKUP_COORD_FD && ! -v ROUTER_BACKUP_COORD_KIND ]] || return 75
    [[ ! -e /proc/$$/fd/87 ]] || return 75
    exec 87<>"$state/lock"
    ROUTER_BACKUP_COORD_FD=87
    local rc
    while true; do
        if flock -n -E 75 87; then break; else rc=$?; fi
        [[ "$rc" -eq 75 ]] || return "$rc"
        echo STEP_WAITING_FOR_BACKUP_OR_STEP >&2
        sleep 2
    done
    export ROUTER_BACKUP_COORD_FD ROUTER_BACKUP_COORD_KIND=step
}
router_coord_begin() {
    local base="$1" step="$2" sha="$3"
    python3 -E -B "$base/libexec/backup_coordination.py" begin "$ROUTER_BACKUP_COORD_FD" "$step" "$sha" || return $?
    export ROUTER_BACKUP_COORD_STEP="$step"
}
router_coord_finish() {
    python3 -E -B "$1/libexec/backup_coordination.py" finish "$ROUTER_BACKUP_COORD_FD" "$2"
}
