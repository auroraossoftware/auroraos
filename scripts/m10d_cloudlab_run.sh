#!/usr/bin/env bash
# Aurora OS M10d Environment C — Isolated CloudLab Execution Wrapper (F-04)
#
# Enforces independent systemd/cgroup v2 containment for:
#   1. Test runner scope  (systemd-run --user --scope -p OOMPolicy=continue)
#   2. Watchdog scope     (separate systemd-run --user --scope -p OOMPolicy=continue)
#   3. Dedicated, explicitly provisioned, EMPTY delegated worker cgroup v2 root
#
# Never uses setsid() as a substitute for cgroup isolation.
# Never migrates foreign processes or modifies/deletes the delegated parent or siblings.
# Stores persistent diagnostic logs outside /tmp and outside the delegated worker subtree.
#
# Usage:
#   ./scripts/m10d_cloudlab_run.sh --delegated-root /sys/fs/cgroup/.../aurora-m10d-root --preflight-only
#   ./scripts/m10d_cloudlab_run.sh --delegated-root /sys/fs/cgroup/.../aurora-m10d-root -- <test-cmd> [args...]

set -euo pipefail

DELEGATED_ROOT=""
PREFLIGHT_ONLY=0
LOG_BASE="${HOME:-/tmp}/aurora-m10d-logs"
CGROUP_FS="/sys/fs/cgroup"
WATCHDOG_PID=""
WORKER_LEAF_PATTERN="aurora-worker-*"

die() {
    echo "[m10d-harness] ERROR: $*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --delegated-root)
            [[ $# -ge 2 ]] || die "Missing value for --delegated-root"
            DELEGATED_ROOT="$2"
            shift 2
            ;;
        --log-dir)
            [[ $# -ge 2 ]] || die "Missing value for --log-dir"
            LOG_BASE="$2"
            shift 2
            ;;
        --preflight-only)
            PREFLIGHT_ONLY=1
            shift
            ;;
        --)
            shift
            break
            ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *)
            die "Unrecognized argument: $1"
            ;;
    esac
done

[[ -n "$DELEGATED_ROOT" ]] || die "Explicit --delegated-root is required (automatic session selection forbidden)"
[[ "$DELEGATED_ROOT" == /* ]] || die "--delegated-root must be an absolute path: $DELEGATED_ROOT"
[[ "$DELEGATED_ROOT" != "$CGROUP_FS" ]] || die "--delegated-root cannot be the cgroup filesystem root"
[[ "$DELEGATED_ROOT" == "$CGROUP_FS"/* ]] || die "--delegated-root must reside under $CGROUP_FS"

# Reject symlinks and require canonical path equality
REAL_DELEGATED="$(realpath -e -- "$DELEGATED_ROOT" 2>/dev/null || true)"
[[ -n "$REAL_DELEGATED" ]] || die "Delegated root does not exist: $DELEGATED_ROOT"
[[ "$REAL_DELEGATED" == "$DELEGATED_ROOT" ]] || die "Delegated root must be canonical without symlinks (got '$DELEGATED_ROOT', resolved '$REAL_DELEGATED')"
[[ -d "$REAL_DELEGATED" && ! -L "$REAL_DELEGATED" ]] || die "Delegated root must be a real directory"

# Verify cgroup v2 unified hierarchy
STAT_FS="$(stat -f -c '%T' "$REAL_DELEGATED" 2>/dev/null || true)"
[[ "$STAT_FS" == "cgroup2fs" ]] || die "Delegated root filesystem is '$STAT_FS', expected cgroup2fs"

# Verify ownership and non-world-writable permissions
MY_UID="$(id -u)"
ROOT_UID="$(stat -c '%u' "$REAL_DELEGATED")"
ROOT_MODE="$(stat -c '%a' "$REAL_DELEGATED")"
if [[ "$ROOT_UID" != "0" && "$ROOT_UID" != "$MY_UID" ]]; then
    die "Delegated root owned by uid=$ROOT_UID (expected 0 or $MY_UID)"
fi
if (( (8#$ROOT_MODE & 8#002) != 0 )); then
    die "Delegated root is world-writable (mode $ROOT_MODE)"
fi

# Verify write permissions for creating per-generation leaves and enabling controllers
[[ -w "$REAL_DELEGATED" ]] || die "Delegated root $REAL_DELEGATED is not writable by uid=$MY_UID"
[[ -w "$REAL_DELEGATED/cgroup.subtree_control" ]] || die "Missing write permission on $REAL_DELEGATED/cgroup.subtree_control"

# Robust recursive empty-subtree check: direct cgroup.procs empty AND cgroup.events populated 0.
# Host/systemd delegation and controller activation on parent cgroups must already be established.
verify_delegated_root_empty() {
    local dir="$1"
    local procs_file="$dir/cgroup.procs"
    local events_file="$dir/cgroup.events"
    [[ -r "$procs_file" ]] || die "Missing or unreadable $procs_file"
    local procs_content
    procs_content="$(cat "$procs_file")"
    [[ -z "$procs_content" ]] || die "Delegated root $dir has populated cgroup.procs; refusing to run or migrate PIDs"

    [[ -r "$events_file" ]] || die "Missing or unreadable $events_file (cannot verify recursive empty state)"
    local pop_state
    pop_state="$(awk '
        $1 == "populated" {
            pop_count++
            if (NF != 2 || ($2 != "0" && $2 != "1")) {
                err = "MALFORMED_POPULATED"
                exit 0
            }
            if (pop_count > 1) {
                err = "DUPLICATE_POPULATED"
                exit 0
            }
            val = $2
        }
        $1 == "frozen" {
            frozen_count++
            if (NF != 2 || ($2 != "0" && $2 != "1")) {
                err = "MALFORMED_FROZEN"
                exit 0
            }
            if (frozen_count > 1) {
                err = "DUPLICATE_FROZEN"
                exit 0
            }
        }
        END {
            if (err != "") {
                print err
            } else if (pop_count == 0) {
                print "MISSING_POPULATED"
            } else {
                print val
            }
        }
    ' "$events_file")"
    case "$pop_state" in
        0) ;;
        1) die "Delegated root $dir is recursively populated (cgroup.events populated 1); refusing populated descendant hierarchy" ;;
        *) die "Invalid cgroup.events state ('$pop_state') in $events_file; failing closed" ;;
    esac
}

verify_delegated_root_empty "$REAL_DELEGATED"

# Verify required controllers are available/delegated
CONTROLLERS_FILE="$REAL_DELEGATED/cgroup.controllers"
[[ -f "$CONTROLLERS_FILE" ]] || die "Missing $CONTROLLERS_FILE"
CONTROLLERS="$(cat "$CONTROLLERS_FILE")"
for ctrl in cpu memory pids; do
    if [[ " $CONTROLLERS " != *" $ctrl "* ]]; then
        die "Required controller '$ctrl' missing from $CONTROLLERS_FILE ($CONTROLLERS)"
    fi
done

# Verify runner is NOT inside the delegated root
read_pid_cgroup() {
    local pid="$1"
    local line
    line="$(grep '^0::' "/proc/$pid/cgroup" 2>/dev/null || true)"
    [[ -n "$line" ]] || return 1
    echo "${CGROUP_FS}${line#0::}"
}

SELF_CG="$(read_pid_cgroup "$$" || true)"
[[ -n "$SELF_CG" ]] || die "Unable to read cgroup v2 membership for current process $$"
if [[ "$SELF_CG" == "$REAL_DELEGATED" || "$SELF_CG" == "$REAL_DELEGATED"/* ]]; then
    die "Current process $$ resides inside delegated root ($SELF_CG); refusing to share OOM scope"
fi

# Require systemd-run --user for independent runner and watchdog scopes
command -v systemd-run >/dev/null 2>&1 || die "systemd-run unavailable; independent runner/watchdog scopes required for Environment C"
command -v systemctl >/dev/null 2>&1 || die "systemctl unavailable; systemd user manager required for Environment C"

# Ensure persistent log directory is outside /tmp and outside delegated root
if [[ "$LOG_BASE" == /tmp || "$LOG_BASE" == /tmp/* ]]; then
    die "Persistent log directory must not reside under /tmp ($LOG_BASE)"
fi
mkdir -p "$LOG_BASE"
REAL_LOG_BASE="$(realpath -e -- "$LOG_BASE")"
if [[ "$REAL_LOG_BASE" == "$REAL_DELEGATED" || "$REAL_LOG_BASE" == "$REAL_DELEGATED"/* ]]; then
    die "Persistent log directory must not reside inside delegated root ($REAL_LOG_BASE)"
fi

if [[ "$PREFLIGHT_ONLY" -eq 1 ]]; then
    echo "[m10d-harness] PREFLIGHT OK: delegated_root=$REAL_DELEGATED controllers='$CONTROLLERS' runner_cg=$SELF_CG log_base=$REAL_LOG_BASE"
    exit 0
fi

[[ $# -ge 1 ]] || die "Missing test command after '--'"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_LOG_DIR="$REAL_LOG_BASE/$TS"
mkdir -p "$RUN_LOG_DIR"
chmod 700 "$RUN_LOG_DIR"
META_LOG="$RUN_LOG_DIR/harness-meta.log"
RUNNER_LOG="$RUN_LOG_DIR/runner.log"
WATCHDOG_LOG="$RUN_LOG_DIR/watchdog.log"

cleanup_worker_leaves() {
    # Remove ONLY exact per-generation aurora-worker-* leaf directories directly inside $REAL_DELEGATED.
    # Never delete $REAL_DELEGATED itself or any unrelated sibling cgroup.
    local entry real_entry base
    for entry in "$REAL_DELEGATED"/$WORKER_LEAF_PATTERN; do
        [[ -e "$entry" ]] || continue
        [[ -d "$entry" && ! -L "$entry" ]] || continue
        real_entry="$(realpath -e -- "$entry" 2>/dev/null || true)"
        [[ -n "$real_entry" ]] || continue
        [[ "$(dirname -- "$real_entry")" == "$REAL_DELEGATED" ]] || continue
        base="$(basename -- "$real_entry")"
        [[ "$base" == aurora-worker-* ]] || continue
        if [[ -w "$real_entry/cgroup.kill" ]]; then
            echo 1 > "$real_entry/cgroup.kill" 2>/dev/null || true
        fi
        local attempt
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            rmdir -- "$real_entry" 2>/dev/null && break
            sleep 0.05
        done
    done
}

on_exit() {
    local rc=$?
    if [[ -n "${WATCHDOG_UNIT:-}" ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl --user stop "${WATCHDOG_UNIT}.scope" >/dev/null 2>&1 || true
    fi
    if [[ -n "$WATCHDOG_PID" ]]; then
        kill "$WATCHDOG_PID" 2>/dev/null || true
        wait "$WATCHDOG_PID" 2>/dev/null || true
    fi
    cleanup_worker_leaves
    echo "[m10d-harness] EXIT rc=$rc logs=$RUN_LOG_DIR" | tee -a "$META_LOG"
    exit "$rc"
}
trap on_exit EXIT INT TERM

# Launch independent watchdog in its own transient systemd user scope with OOMPolicy=continue.
WATCHDOG_UNIT="aurora-m10d-watchdog-${TS}-$$"
RUNNER_UNIT="aurora-m10d-runner-${TS}-$$"

systemd-run --user --scope --unit="$WATCHDOG_UNIT" \
    -p OOMPolicy=continue \
    bash -c '
        set -euo pipefail
        delegated="$1"
        wlog="$2"
        echo "WATCHDOG_START pid=$$ cg=$(cat /proc/self/cgroup)" >> "$wlog"
        while true; do
            sleep 2
            for entry in "$delegated"/aurora-worker-*; do
                [[ -d "$entry" && ! -L "$entry" ]] || continue
                if [[ -r "$entry/memory.events" ]]; then
                    echo "$(date -u +%H:%M:%SZ) $entry $(tr "\n" " " < "$entry/memory.events")" >> "$wlog"
                fi
            done
        done
    ' _ "$REAL_DELEGATED" "$WATCHDOG_LOG" &
WATCHDOG_PID=$!

# Wait up to 5s for watchdog to enter its dedicated transient scope
WATCHDOG_CG=""
for _ in $(seq 1 50); do
    kill -0 "$WATCHDOG_PID" 2>/dev/null || die "Watchdog exited prematurely during scope startup"
    WATCHDOG_CG="$(read_pid_cgroup "$WATCHDOG_PID" || true)"
    if [[ -n "$WATCHDOG_CG" && "$WATCHDOG_CG" != "$SELF_CG" ]]; then
        break
    fi
    sleep 0.1
done
[[ -n "$WATCHDOG_CG" ]] || die "Unable to verify watchdog cgroup membership (pid=$WATCHDOG_PID)"
if [[ "$WATCHDOG_CG" == "$SELF_CG" ]]; then
    die "Watchdog pid=$WATCHDOG_PID failed to leave parent cgroup ($SELF_CG)"
fi
if [[ "$WATCHDOG_CG" == "$REAL_DELEGATED" || "$WATCHDOG_CG" == "$REAL_DELEGATED"/* ]]; then
    die "Watchdog pid=$WATCHDOG_PID resides inside delegated root ($WATCHDOG_CG)"
fi
WD_OOM_POLICY="$(systemctl --user show -p OOMPolicy --value "${WATCHDOG_UNIT}.scope" 2>/dev/null || true)"
[[ "$WD_OOM_POLICY" == "continue" ]] || die "Watchdog scope OOMPolicy is '$WD_OOM_POLICY', expected 'continue'"

echo "timestamp=$TS" > "$META_LOG"
echo "delegated_root=$REAL_DELEGATED" >> "$META_LOG"
echo "controllers=$CONTROLLERS" >> "$META_LOG"
echo "watchdog_pid=$WATCHDOG_PID watchdog_cg=$WATCHDOG_CG watchdog_oom_policy=$WD_OOM_POLICY" >> "$META_LOG"

# Re-verify delegated root identity and recursive emptiness immediately before launching runner.
RECHECK_REAL="$(realpath -e -- "$DELEGATED_ROOT" 2>/dev/null || true)"
[[ "$RECHECK_REAL" == "$REAL_DELEGATED" ]] || die "Delegated root identity changed before launch ($DELEGATED_ROOT -> $RECHECK_REAL)"
verify_delegated_root_empty "$REAL_DELEGATED"

# Execute the test runner inside its own separate transient systemd user scope with OOMPolicy=continue.
AURORA_M10D_DELEGATED_ROOT="$REAL_DELEGATED" \
AURORA_M10D_LOG_DIR="$RUN_LOG_DIR" \
systemd-run --user --scope --unit="$RUNNER_UNIT" \
    -p OOMPolicy=continue \
    bash -c '
        set -euo pipefail
        delegated="$1"
        watchdog_cg="$2"
        parent_cg="$3"
        runner_unit="$4"
        meta="$5"
        shift 5
        runner_cg_line="$(grep "^0::" /proc/self/cgroup)"
        runner_cg="/sys/fs/cgroup${runner_cg_line#0::}"
        runner_oom="$(systemctl --user show -p OOMPolicy --value "${runner_unit}.scope" 2>/dev/null || true)"
        echo "runner_pid=$$ runner_cg=$runner_cg runner_oom_policy=$runner_oom" >> "$meta"
        if [[ "$runner_cg" == "$delegated" || "$runner_cg" == "$delegated"/* ]]; then
            echo "RUNNER INSIDE DELEGATED ROOT: $runner_cg" >&2
            exit 98
        fi
        if [[ "$runner_cg" == "$watchdog_cg" ]]; then
            echo "RUNNER SHARES WATCHDOG CGROUP: $runner_cg" >&2
            exit 99
        fi
        if [[ "$runner_cg" == "$parent_cg" ]]; then
            echo "RUNNER FAILED TO LEAVE PARENT CGROUP: $runner_cg" >&2
            exit 97
        fi
        if [[ "$runner_oom" != "continue" ]]; then
            echo "RUNNER OOMPolicy is '\''$runner_oom'\'', expected '\''continue'\''" >&2
            exit 96
        fi
        exec "$@"
    ' _ "$REAL_DELEGATED" "$WATCHDOG_CG" "$SELF_CG" "$RUNNER_UNIT" "$META_LOG" "$@" 2>&1 | tee "$RUNNER_LOG"
