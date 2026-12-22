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
LOCK_DIR="${AURORA_M10D_LOCK_DIR:-}"
CGROUP_FS="/sys/fs/cgroup"
WATCHDOG_PID=""
WORKER_LEAF_PATTERN="aurora-worker-*"
EXPECTED_UID="$(id -u)"
EXPECTED_GID="$(id -g)"
ON_EXIT_RAN=0
SIGNAL_RC=0
RUNNER_LAUNCHED=0
ACTIVE_RUNNER_WRAPPER_PID=""
RUN_LOG_DIR=""
META_LOG=""
RUNNER_UNIT=""
WATCHDOG_UNIT=""
LOCK_MODE=""
LOCK_FD=""
LOCK_FILE=""
LOCK_OWNER_FILE=""
LOCK_TOKEN=""
LOCK_DEV_INO=""
LOCK_FS_TYPE=""
PRE_LAUNCH_LEAVES_FILE=""
PRE_LAUNCH_LEAVES_STATUS="NOT_CAPTURED"
PRE_LAUNCH_DESCENDANTS_FILE=""
PRE_LAUNCH_DESCENDANTS_STATUS="NOT_CAPTURED"

# Strict /proc/<pid>/status credential check: all 4 UID fields == expected_uid,
# all 4 GID fields == expected_gid, and Groups: line present and empty.
read -r -d '' CRED_CHECK_AWK <<'EOF' || true
$1 == "Uid:" {
    uid_seen++
    uid_val = $2 " " $3 " " $4 " " $5
    if (NF != 5 || $2 != exp_uid || $3 != exp_uid || $4 != exp_uid || $5 != exp_uid) {
        msg = "UID_MISMATCH(" uid_val ",expected=" exp_uid ")"
        err = (err == "" ? msg : err "; " msg)
    }
}
$1 == "Gid:" {
    gid_seen++
    gid_val = $2 " " $3 " " $4 " " $5
    if (NF != 5 || $2 != exp_gid || $3 != exp_gid || $4 != exp_gid || $5 != exp_gid) {
        msg = "GID_MISMATCH(" gid_val ",expected=" exp_gid ")"
        err = (err == "" ? msg : err "; " msg)
    }
}
$1 == "Groups:" {
    groups_seen++
    groups_raw = ""
    for (i = 2; i <= NF; i++) {
        groups_raw = (groups_raw == "" ? $i : groups_raw " " $i)
    }
    if (NF != 1) {
        msg = "GROUPS_NONEMPTY(" groups_raw ")"
        err = (err == "" ? msg : err "; " msg)
    }
}
END {
    if (uid_seen != 1) {
        print "FAIL MISSING_OR_DUP_UID(count=" uid_seen ")"
    } else if (gid_seen != 1) {
        print "FAIL MISSING_OR_DUP_GID(count=" gid_seen ")"
    } else if (groups_seen != 1) {
        print "FAIL MISSING_OR_DUP_GROUPS(count=" groups_seen ")"
    } else if (err != "") {
        print "FAIL " err
    } else {
        print "OK uid=" uid_val " gid=" gid_val " groups=<empty>"
    }
}
EOF

verify_self_creds() {
    local role="$1"
    local exp_uid="$2"
    local exp_gid="$3"
    local target_pid="$4"
    local status_file="/proc/${target_pid}/status"
    local res
    [[ "$target_pid" =~ ^[0-9]+$ ]] || die "Invalid target PID '$target_pid' for $role credential check"
    [[ -r "$status_file" ]] || die "Unreadable status file '$status_file' for $role credential check"
    res="$(awk -v exp_uid="$exp_uid" -v exp_gid="$exp_gid" "$CRED_CHECK_AWK" "$status_file")"
    if [[ "$res" != OK\ * ]]; then
        die "Credential check failed for $role (pid=$target_pid status=$status_file): $res"
    fi
    echo "$res checked_pid=$target_pid"
}

# Strict cgroup.events parser returning "0", "1", or an error token.
read -r -d '' EVENTS_POPULATED_AWK <<'EOF' || true
$1 == "populated" {
    pop_count++
    if (NF != 2 || ($2 != "0" && $2 != "1")) {
        err = "MALFORMED_POPULATED"
    } else if (pop_count > 1) {
        err = "DUPLICATE_POPULATED"
    } else {
        val = $2
    }
}
$1 == "frozen" {
    frozen_count++
    if (NF != 2 || ($2 != "0" && $2 != "1")) {
        err = "MALFORMED_FROZEN"
    } else if (frozen_count > 1) {
        err = "DUPLICATE_FROZEN"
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
EOF

read_cgroup_populated_state() {
    local events_file="$1"
    [[ -r "$events_file" ]] || { echo "UNREADABLE"; return 0; }
    awk "$EVENTS_POPULATED_AWK" "$events_file"
}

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
        --lock-dir)
            [[ $# -ge 2 ]] || die "Missing value for --lock-dir"
            LOCK_DIR="$2"
            shift 2
            ;;
        --expected-uid)
            [[ $# -ge 2 ]] || die "Missing value for --expected-uid"
            EXPECTED_UID="$2"
            shift 2
            ;;
        --expected-gid)
            [[ $# -ge 2 ]] || die "Missing value for --expected-gid"
            EXPECTED_GID="$2"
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

[[ "$EXPECTED_UID" =~ ^[0-9]+$ ]] || die "--expected-uid must be a non-negative integer: $EXPECTED_UID"
[[ "$EXPECTED_GID" =~ ^[0-9]+$ ]] || die "--expected-gid must be a non-negative integer: $EXPECTED_GID"
HARNESS_PID="$BASHPID"
HARNESS_CREDS="$(verify_self_creds "harness" "$EXPECTED_UID" "$EXPECTED_GID" "$HARNESS_PID")"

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
    pop_state="$(read_cgroup_populated_state "$events_file")"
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

# Canonical-parent validation for LOG_BASE BEFORE any directory creation.
# Never uses `mkdir -p` or walks upward past missing/symlinked/`..` components.
validate_and_ensure_log_base() {
    local requested_log_base="$1"
    local real_delegated="$2"
    local cgroup_fs="$3"
    local tmp_fs="${4:-/tmp}"

    [[ "$requested_log_base" == /* ]] || { echo "[m10d-harness] ERROR: Persistent log directory must be an absolute path: $requested_log_base" >&2; return 1; }
    local normalized="${requested_log_base%/}"
    [[ -n "$normalized" ]] || { echo "[m10d-harness] ERROR: Persistent log directory cannot be filesystem root" >&2; return 1; }

    local parent_raw base_name real_cgroup_fs real_tmp_fs
    parent_raw="$(dirname -- "$normalized")"
    base_name="$(basename -- "$normalized")"
    if [[ -z "$base_name" || "$base_name" == "." || "$base_name" == ".." || "$base_name" == "/" ]]; then
        echo "[m10d-harness] ERROR: Invalid basename '$base_name' in log base path: $requested_log_base" >&2
        return 1
    fi

    real_cgroup_fs="$cgroup_fs"
    if [[ -e "$cgroup_fs" ]]; then
        real_cgroup_fs="$(realpath -e -- "$cgroup_fs" 2>/dev/null || echo "$cgroup_fs")"
    fi
    real_tmp_fs="$tmp_fs"
    if [[ -e "$tmp_fs" ]]; then
        real_tmp_fs="$(realpath -e -- "$tmp_fs" 2>/dev/null || echo "$tmp_fs")"
    fi

    check_log_path_safe() {
        local p="$1"
        if [[ "$p" == "$tmp_fs" || "$p" == "$tmp_fs"/* || "$p" == "$real_tmp_fs" || "$p" == "$real_tmp_fs"/* ]]; then
            echo "[m10d-harness] ERROR: Persistent log directory must not reside under $tmp_fs ($p)" >&2
            return 1
        fi
        if [[ "$p" == "$cgroup_fs" || "$p" == "$cgroup_fs"/* || "$p" == "$real_cgroup_fs" || "$p" == "$real_cgroup_fs"/* ]]; then
            echo "[m10d-harness] ERROR: Persistent log directory must not reside under $cgroup_fs ($p)" >&2
            return 1
        fi
        if [[ "$p" == "$real_delegated" || "$p" == "$real_delegated"/* ]]; then
            echo "[m10d-harness] ERROR: Persistent log directory must not reside inside delegated root ($p)" >&2
            return 1
        fi
        return 0
    }

    local real_parent
    real_parent="$(realpath -e -- "$parent_raw" 2>/dev/null || true)"
    if [[ -z "$real_parent" || ! -d "$real_parent" ]]; then
        echo "[m10d-harness] ERROR: Immediate parent directory for log base must already exist and be a real directory: $parent_raw" >&2
        return 1
    fi
    check_log_path_safe "$real_parent" || return 1

    local candidate="${real_parent%/}/${base_name}"
    check_log_path_safe "$candidate" || return 1

    if [[ -L "$normalized" || -L "$candidate" ]]; then
        echo "[m10d-harness] ERROR: Persistent log directory must not be a symlink: $candidate" >&2
        return 1
    fi
    if [[ -e "$normalized" || -e "$candidate" ]]; then
        if [[ ! -d "$candidate" || -L "$candidate" ]]; then
            echo "[m10d-harness] ERROR: Existing log base path is not a real directory: $candidate" >&2
            return 1
        fi
    else
        mkdir -m 700 -- "$candidate" || { echo "[m10d-harness] ERROR: Failed creating log base directory: $candidate" >&2; return 1; }
    fi

    local real_log_base
    real_log_base="$(realpath -e -- "$candidate" 2>/dev/null || true)"
    if [[ -z "$real_log_base" || "$real_log_base" != "$candidate" || ! -d "$real_log_base" || -L "$real_log_base" ]]; then
        echo "[m10d-harness] ERROR: Log base failed canonical verification (got '$real_log_base', expected '$candidate')" >&2
        return 1
    fi
    check_log_path_safe "$real_log_base" || return 1
    printf '%s\n' "$real_log_base"
}

REAL_LOG_BASE="$(validate_and_ensure_log_base "$LOG_BASE" "$REAL_DELEGATED" "$CGROUP_FS" "/tmp")" || exit 1

# ---------------------------------------------------------------------------
# Pass A: Exclusive delegated-root flock locking (shared with batch runner)
# ---------------------------------------------------------------------------
validate_and_ensure_lock_dir() {
    local requested_lock_dir="$1"
    local real_delegated="$2"
    local cgroup_fs="$3"
    local tmp_fs="${4:-/tmp}"

    [[ "$requested_lock_dir" == /* ]] || { echo "[m10d-harness] ERROR: Lock directory must be an absolute path: $requested_lock_dir" >&2; return 1; }
    local normalized="${requested_lock_dir%/}"
    [[ -n "$normalized" ]] || { echo "[m10d-harness] ERROR: Lock directory cannot be filesystem root" >&2; return 1; }

    local parent_raw base_name real_cgroup_fs real_tmp_fs
    parent_raw="$(dirname -- "$normalized")"
    base_name="$(basename -- "$normalized")"
    if [[ -z "$base_name" || "$base_name" == "." || "$base_name" == ".." || "$base_name" == "/" ]]; then
        echo "[m10d-harness] ERROR: Invalid basename '$base_name' in lock dir: $requested_lock_dir" >&2
        return 1
    fi

    real_cgroup_fs="$cgroup_fs"
    [[ -e "$cgroup_fs" ]] && real_cgroup_fs="$(realpath -e -- "$cgroup_fs" 2>/dev/null || echo "$cgroup_fs")"
    real_tmp_fs="$tmp_fs"
    [[ -e "$tmp_fs" ]] && real_tmp_fs="$(realpath -e -- "$tmp_fs" 2>/dev/null || echo "$tmp_fs")"

    check_lock_path_safe() {
        local p="$1"
        if [[ "$p" == "$tmp_fs" || "$p" == "$tmp_fs"/* || "$p" == "$real_tmp_fs" || "$p" == "$real_tmp_fs"/* ]]; then
            echo "[m10d-harness] ERROR: Lock directory must not reside under $tmp_fs ($p)" >&2
            return 1
        fi
        if [[ "$p" == "$cgroup_fs" || "$p" == "$cgroup_fs"/* || "$p" == "$real_cgroup_fs" || "$p" == "$real_cgroup_fs"/* ]]; then
            echo "[m10d-harness] ERROR: Lock directory must not reside under $cgroup_fs ($p)" >&2
            return 1
        fi
        if [[ "$p" == "$real_delegated" || "$p" == "$real_delegated"/* ]]; then
            echo "[m10d-harness] ERROR: Lock directory must not reside inside delegated root ($p)" >&2
            return 1
        fi
        return 0
    }

    local real_parent
    if [[ "$LOCK_DIR_DEFAULT" -eq 1 && ! -e "$parent_raw" && ! -L "$parent_raw" ]]; then
        local gp_raw real_gp
        gp_raw="$(dirname -- "$parent_raw")"
        real_gp="$(realpath -e -- "$gp_raw" 2>/dev/null || true)"
        [[ -n "$real_gp" && -d "$real_gp" ]] || { echo "[m10d-harness] ERROR: Default lock ancestor missing: $gp_raw" >&2; return 1; }
        check_lock_path_safe "$real_gp" || return 1
        local gp_child="${real_gp%/}/$(basename -- "$parent_raw")"
        check_lock_path_safe "$gp_child" || return 1
        mkdir -m 700 -- "$gp_child" || { echo "[m10d-harness] ERROR: Failed creating default lock parent: $gp_child" >&2; return 1; }
    fi

    real_parent="$(realpath -e -- "$parent_raw" 2>/dev/null || true)"
    if [[ -z "$real_parent" || ! -d "$real_parent" ]]; then
        echo "[m10d-harness] ERROR: Immediate parent directory for lock dir must exist and be a real directory: $parent_raw" >&2
        return 1
    fi
    check_lock_path_safe "$real_parent" || return 1

    local candidate="${real_parent%/}/${base_name}"
    check_lock_path_safe "$candidate" || return 1

    if [[ -L "$normalized" || -L "$candidate" ]]; then
        echo "[m10d-harness] ERROR: Lock directory must not be a symlink: $candidate" >&2
        return 1
    fi
    if [[ -e "$normalized" || -e "$candidate" ]]; then
        if [[ ! -d "$candidate" || -L "$candidate" ]]; then
            echo "[m10d-harness] ERROR: Existing lock path is not a real directory: $candidate" >&2
            return 1
        fi
    else
        mkdir -m 700 -- "$candidate" || { echo "[m10d-harness] ERROR: Failed creating lock directory: $candidate" >&2; return 1; }
    fi

    local real_lock_dir dir_uid dir_mode my_uid
    real_lock_dir="$(realpath -e -- "$candidate" 2>/dev/null || true)"
    if [[ -z "$real_lock_dir" || "$real_lock_dir" != "$candidate" || ! -d "$real_lock_dir" || -L "$real_lock_dir" ]]; then
        echo "[m10d-harness] ERROR: Lock directory failed canonical verification: $candidate" >&2
        return 1
    fi
    check_lock_path_safe "$real_lock_dir" || return 1

    my_uid="$(id -u)"
    dir_uid="$(stat -c '%u' -- "$real_lock_dir")"
    dir_mode="$(stat -c '%a' -- "$real_lock_dir")"
    if [[ "$dir_uid" != "$my_uid" ]]; then
        echo "[m10d-harness] ERROR: Lock directory owned by uid=$dir_uid (expected effective uid=$my_uid): $real_lock_dir" >&2
        return 1
    fi
    if [[ "$dir_mode" != "700" ]]; then
        echo "[m10d-harness] ERROR: Lock directory must have exact private mode 0700 (got $dir_mode): $real_lock_dir" >&2
        return 1
    fi
    printf '%s\n' "$real_lock_dir"
}

check_lock_fs_and_selftest() {
    local real_lock_dir="$1"
    local fs_type
    fs_type="$(stat -f -c '%T' -- "$real_lock_dir" 2>/dev/null || true)"
    case "$fs_type" in
        ext2/ext3|ext4|xfs|btrfs|zfs|f2fs|jfs|reiserfs)
            ;;
        *)
            echo "[m10d-harness] ERROR: Unsupported or non-local lock filesystem '$fs_type' at $real_lock_dir (refusing NFS/tmpfs/FUSE/unknown)" >&2
            return 1
            ;;
    esac

    command -v flock >/dev/null 2>&1 || { echo "[m10d-harness] ERROR: flock binary unavailable" >&2; return 1; }
    command -v python3 >/dev/null 2>&1 || { echo "[m10d-harness] ERROR: python3 unavailable for safe O_NOFOLLOW lock operations" >&2; return 1; }

    local selftest_file="${real_lock_dir}/.selftest-${BASHPID}-$(date -u +%s%N)"
    python3 -c '
import fcntl, os, subprocess, sys
path = sys.argv[1]
fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    rc_locked = subprocess.call(["flock", "-n", path, "true"])
    if rc_locked == 0:
        sys.stderr.write("flock self-test failed: contender acquired held lock\n")
        sys.exit(1)
    fcntl.flock(fd, fcntl.LOCK_UN)
    rc_unlocked = subprocess.call(["flock", "-n", path, "true"])
    if rc_unlocked != 0:
        sys.stderr.write("flock self-test failed: contender failed after unlock\n")
        sys.exit(1)
finally:
    os.close(fd)
    try:
        os.unlink(path)
    except OSError:
        pass
' "$selftest_file" || return 1

    printf '%s\n' "$fs_type"
}

derive_lock_path() {
    local real_lock_dir="$1"
    local real_delegated="$2"
    local digest
    digest="$(printf '%s' "$real_delegated" | sha256sum | awk '{print $1}')"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s/delegated-%s.lock\n' "$real_lock_dir" "$digest"
}

verify_lock_file_attrs() {
    local lock_file="$1"
    local my_uid file_uid file_mode
    [[ -f "$lock_file" && ! -L "$lock_file" ]] || { echo "[m10d-harness] ERROR: Lock file must be a regular non-symlink file: $lock_file" >&2; return 1; }
    my_uid="$(id -u)"
    file_uid="$(stat -c '%u' -- "$lock_file")"
    file_mode="$(stat -c '%a' -- "$lock_file")"
    if [[ "$file_uid" != "$my_uid" ]]; then
        echo "[m10d-harness] ERROR: Lock file owned by uid=$file_uid (expected effective uid=$my_uid): $lock_file" >&2
        return 1
    fi
    if [[ "$file_mode" != "600" ]]; then
        echo "[m10d-harness] ERROR: Lock file must have exact private mode 0600 (got $file_mode): $lock_file" >&2
        return 1
    fi
    return 0
}

refuse_quarantined_owner_marker() {
    local owner_file="$1"
    local real_delegated="$2"
    local reason="${3:-existing owner metadata marker}"
    echo "[m10d-harness] ERROR: QUARANTINED — refusing to acquire delegated-root lock for $real_delegated ($reason): $owner_file" >&2
    if [[ -L "$owner_file" ]]; then
        echo "[m10d-harness] Owner marker is a symlink (not following or modifying)." >&2
    elif [[ -f "$owner_file" && -r "$owner_file" ]]; then
        echo "[m10d-harness] Owner marker summary (read-only):" >&2
        sed -n '1,12p' -- "$owner_file" 2>/dev/null | sed 's/^/  /' >&2 || true
    else
        echo "[m10d-harness] Owner marker is unreadable or not a regular file (malformed/quarantined)." >&2
    fi
    echo "[m10d-harness] Manual inspection and recovery required: confirm no active Aurora runner, watchdog, or worker scopes/processes remain, inspect delegated root state, and remove $owner_file manually only after verifying quiescence. Do not expect automatic recovery." >&2
}

write_lock_owner_metadata_safe() {
    local owner_file="$1"
    local token="$2"
    local real_delegated="$3"
    local role="$4"
    local owner_pid="$5"
    local dev_ino="$6"
    local ts="$7"
    local tmp_owner="${owner_file}.tmp.${owner_pid}.$(date -u +%s%N)"

    [[ ! -e "$owner_file" && ! -L "$owner_file" ]] || return 1
    python3 - "$tmp_owner" "$owner_file" "$token" "$real_delegated" "$role" "$owner_pid" "$dev_ino" "$ts" <<'PY'
import os, sys
tmp_path, dest_path, token, root, role, pid, dev_ino, ts = sys.argv[1:]
content = (
    f"token={token}\n"
    f"delegated_root={root}\n"
    f"owner_role={role}\n"
    f"owner_pid={pid}\n"
    f"lock_dev_ino={dev_ino}\n"
    f"acquired_at={ts}\n"
).encode("utf-8")
fd = os.open(tmp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
try:
    os.write(fd, content)
    os.fsync(fd)
finally:
    os.close(fd)
if os.path.lexists(dest_path):
    os.unlink(tmp_path)
    raise FileExistsError("owner metadata already exists (refusing to overwrite)")
try:
    os.link(tmp_path, dest_path)
    os.chmod(dest_path, 0o600)
finally:
    if os.path.lexists(tmp_path):
        os.unlink(tmp_path)
PY
}

acquire_delegated_lock() {
    local role="$1"
    local lock_file="$2"
    local real_delegated="$3"
    local owner_file="${lock_file}.owner"

    # Persistent fail-closed quarantine: refuse BEFORE attempting flock if .owner already exists.
    if [[ -e "$owner_file" || -L "$owner_file" ]]; then
        refuse_quarantined_owner_marker "$owner_file" "$real_delegated" "pre-existing owner marker before lock acquisition"
        exit 1
    fi

    python3 -c '
import os, sys
path = sys.argv[1]
fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
os.close(fd)
' "$lock_file" || die "Failed creating/opening lock file safely (O_NOFOLLOW): $lock_file"

    verify_lock_file_attrs "$lock_file" || die "Lock file attribute verification failed: $lock_file"
    exec 9<>"$lock_file"
    local path_id fd_id
    path_id="$(stat -c '%d:%i:%u:%a' -- "$lock_file")"
    fd_id="$(stat -Lc '%d:%i:%u:%a' -- "/proc/${BASHPID}/fd/9")"
    if [[ -L "$lock_file" || "$path_id" != "$fd_id" ]]; then
        exec 9>&-
        die "Lock file identity changed during open (possible symlink swap): $lock_file"
    fi

    if ! flock -n 9; then
        exec 9>&-
        die "Delegated root lock already held by another process: $lock_file (root=$real_delegated)"
    fi

    # Re-check quarantine marker while holding flock before creating owner metadata.
    if [[ -e "$owner_file" || -L "$owner_file" ]]; then
        refuse_quarantined_owner_marker "$owner_file" "$real_delegated" "owner marker present after acquiring flock"
        exec 9>&-
        exit 1
    fi

    local token ts dev_ino
    token="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
    [[ -n "$token" ]] || die "Failed generating lock ownership token"
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    dev_ino="$(stat -c '%d:%i' -- "$lock_file")"
    if ! write_lock_owner_metadata_safe "$owner_file" "$token" "$real_delegated" "$role" "$BASHPID" "$dev_ino" "$ts"; then
        exec 9>&-
        if [[ -e "$owner_file" || -L "$owner_file" ]]; then
            refuse_quarantined_owner_marker "$owner_file" "$real_delegated" "owner marker appeared during creation"
            exit 1
        fi
        die "Failed writing lock owner metadata safely: $owner_file"
    fi
    local created_uid created_mode my_uid
    my_uid="$(id -u)"
    created_uid="$(stat -c '%u' -- "$owner_file")"
    created_mode="$(stat -c '%a' -- "$owner_file")"
    if [[ -L "$owner_file" || "$created_uid" != "$my_uid" || "$created_mode" != "600" ]]; then
        exec 9>&-
        die "Lock owner metadata failed post-write permission verification (uid=$created_uid mode=$created_mode): $owner_file"
    fi

    LOCK_MODE="acquired"
    LOCK_FD="9"
    LOCK_FILE="$lock_file"
    LOCK_OWNER_FILE="$owner_file"
    LOCK_TOKEN="$token"
    LOCK_DEV_INO="$dev_ino"
}

verify_inherited_lock() {
    local lock_file="$1"
    local real_delegated="$2"
    local inh_fd="${AURORA_M10D_LOCK_FD:-}"
    local inh_token="${AURORA_M10D_LOCK_TOKEN:-}"
    local inh_file="${AURORA_M10D_LOCK_FILE:-}"
    local owner_file="${lock_file}.owner"

    [[ "$inh_fd" =~ ^[0-9]+$ ]] && (( inh_fd >= 3 )) || die "Invalid inherited AURORA_M10D_LOCK_FD='$inh_fd'"
    [[ -n "$inh_token" ]] || die "Missing inherited AURORA_M10D_LOCK_TOKEN"
    [[ "$inh_file" == "$lock_file" ]] || die "Inherited lock file '$inh_file' does not match canonical lock path '$lock_file' for $real_delegated"
    [[ -e "/proc/${BASHPID}/fd/${inh_fd}" ]] || die "Inherited lock FD $inh_fd is not open in harness process"

    verify_lock_file_attrs "$lock_file" || die "Inherited lock file attribute check failed: $lock_file"
    [[ -f "$owner_file" && ! -L "$owner_file" && -r "$owner_file" ]] || die "Missing or invalid lock owner file: $owner_file"

    local owner_uid owner_mode my_uid
    my_uid="$(id -u)"
    owner_uid="$(stat -c '%u' -- "$owner_file")"
    owner_mode="$(stat -c '%a' -- "$owner_file")"
    [[ "$owner_uid" == "$my_uid" ]] || die "Lock owner file owned by uid=$owner_uid (expected effective uid=$my_uid)"
    [[ "$owner_mode" == "600" ]] || die "Lock owner file must have exact private mode 0600 (got $owner_mode)"

    local path_id fd_id owner_token owner_root owner_dev_ino cur_dev_ino
    path_id="$(stat -c '%d:%i:%u:%a' -- "$lock_file")"
    fd_id="$(stat -Lc '%d:%i:%u:%a' -- "/proc/${BASHPID}/fd/${inh_fd}")"
    [[ "$path_id" == "$fd_id" ]] || die "Inherited FD $inh_fd does not refer to canonical lock file $lock_file"

    cur_dev_ino="$(stat -c '%d:%i' -- "$lock_file")"
    owner_token="$(awk -F= '$1 == "token" { print substr($0, 7); exit }' "$owner_file")"
    owner_root="$(awk -F= '$1 == "delegated_root" { print substr($0, 16); exit }' "$owner_file")"
    owner_dev_ino="$(awk -F= '$1 == "lock_dev_ino" { print substr($0, 14); exit }' "$owner_file")"
    [[ "$owner_token" == "$inh_token" ]] || die "Inherited lock token mismatch"
    [[ "$owner_root" == "$real_delegated" ]] || die "Inherited lock root mismatch (owner='$owner_root', requested='$real_delegated')"
    [[ "$owner_dev_ino" == "$cur_dev_ino" ]] || die "Inherited lock dev:inode mismatch (owner='$owner_dev_ino', actual='$cur_dev_ino')"

    # Prove the open file description genuinely holds an exclusive kernel flock:
    # a fresh independent open + non-blocking flock MUST fail.
    if flock -n "$lock_file" true 2>/dev/null; then
        die "Inherited lock verification failed: fresh flock probe succeeded (lock is NOT actually held!)"
    fi

    LOCK_MODE="inherited"
    LOCK_FD="$inh_fd"
    LOCK_FILE="$lock_file"
    LOCK_OWNER_FILE="$owner_file"
    LOCK_TOKEN="$inh_token"
    LOCK_DEV_INO="$cur_dev_ino"
}

release_owned_lock_if_acquired() {
    if [[ "$LOCK_MODE" == "acquired" && -n "$LOCK_FD" ]]; then
        if [[ -n "$LOCK_OWNER_FILE" && -f "$LOCK_OWNER_FILE" && ! -L "$LOCK_OWNER_FILE" ]]; then
            rm -f -- "$LOCK_OWNER_FILE" 2>/dev/null || true
        fi
        eval "exec ${LOCK_FD}>&-" 2>/dev/null || true
        LOCK_MODE=""
    fi
}

LOCK_DIR_DEFAULT=0
if [[ -z "$LOCK_DIR" ]]; then
    LOCK_DIR_DEFAULT=1
    if [[ -n "${XDG_STATE_HOME:-}" ]]; then
        LOCK_DIR="${XDG_STATE_HOME%/}/aurora-m10d-locks"
    else
        [[ -n "${HOME:-}" ]] || die "HOME and XDG_STATE_HOME unset; pass explicit --lock-dir"
        LOCK_DIR="${HOME%/}/.local/state/aurora-m10d-locks"
    fi
fi

REAL_LOCK_DIR="$(validate_and_ensure_lock_dir "$LOCK_DIR" "$REAL_DELEGATED" "$CGROUP_FS" "/tmp")" || exit 1
LOCK_FS_TYPE="$(check_lock_fs_and_selftest "$REAL_LOCK_DIR")" || exit 1
CANON_LOCK_FILE="$(derive_lock_path "$REAL_LOCK_DIR" "$REAL_DELEGATED")" || die "Failed deriving canonical lock path"

if [[ -n "${AURORA_M10D_LOCK_TOKEN:-}" || -n "${AURORA_M10D_LOCK_FD:-}" || -n "${AURORA_M10D_LOCK_FILE:-}" ]]; then
    verify_inherited_lock "$CANON_LOCK_FILE" "$REAL_DELEGATED"
else
    acquire_delegated_lock "harness" "$CANON_LOCK_FILE" "$REAL_DELEGATED"
    on_early_signal() {
        local sig_rc="$1"
        trap '' INT TERM
        echo "[m10d-harness] Received signal (rc=$sig_rc) before scope launch; releasing owned lock and exiting" >&2
        release_owned_lock_if_acquired
        exit "$sig_rc"
    }
    trap 'release_owned_lock_if_acquired' EXIT
    trap 'on_early_signal 130' INT
    trap 'on_early_signal 143' TERM
fi

# Strict initial delegated-root admission: reject any pre-existing descendant directories
# or pre-existing aurora-worker-* entries (fail closed on scan/stat/control-char errors).
check_safe_manifest_paths_py='
import os, stat, sys
mode = sys.argv[1]
root = sys.argv[2]
data = sys.stdin.buffer.read()
parts = data.split(b"\0")
if parts and parts[-1] == b"":
    parts.pop()
records = []
for raw in parts:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        sys.stderr.write("ERROR: non-UTF-8 path in delegated root\n")
        sys.exit(2)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        sys.stderr.write(f"ERROR: control character in path: {s!r}\n")
        sys.exit(2)
    if mode == "rel":
        records.append(s)
    elif mode == "devino_abs":
        st = os.lstat(s)
        records.append(f"{st.st_dev}:{st.st_ino}\t{s}")
    else:
        records.append(s)
records.sort()
for r in records:
    sys.stdout.write(r + "\n")
'

record_delegated_descendants() {
    local out_file="$1"
    local tmp_file="${out_file}.tmp.$$"
    [[ -d "$REAL_DELEGATED" && ! -L "$REAL_DELEGATED" ]] || return 1
    rm -f "$tmp_file"
    if ! (
        set -euo pipefail
        find "$REAL_DELEGATED" -mindepth 1 -type d -printf '%P\0' \
            | python3 -c "$check_safe_manifest_paths_py" rel "$REAL_DELEGATED" > "$tmp_file"
    ); then
        rm -f "$tmp_file"
        return 1
    fi
    if ! mv -f -- "$tmp_file" "$out_file"; then
        rm -f "$tmp_file"
        return 1
    fi
    return 0
}

record_pre_launch_worker_leaves() {
    local out_file="$1"
    local tmp_file="${out_file}.tmp.$$"
    [[ -d "$REAL_DELEGATED" && ! -L "$REAL_DELEGATED" ]] || return 1
    rm -f "$tmp_file"
    if ! (
        set -euo pipefail
        find "$REAL_DELEGATED" -mindepth 1 -maxdepth 1 -name "$WORKER_LEAF_PATTERN" -print0 \
            | python3 -c "$check_safe_manifest_paths_py" devino_abs "$REAL_DELEGATED" > "$tmp_file"
    ); then
        rm -f "$tmp_file"
        return 1
    fi
    if ! mv -f -- "$tmp_file" "$out_file"; then
        rm -f "$tmp_file"
        return 1
    fi
    return 0
}

record_pre_cleanup_worker_leaves() {
    local out_file="$1"
    local tmp_file="${out_file}.tmp.$$"
    [[ -d "$REAL_DELEGATED" && ! -L "$REAL_DELEGATED" ]] || return 1
    rm -f "$tmp_file"
    if ! (
        set -euo pipefail
        find "$REAL_DELEGATED" -mindepth 1 -maxdepth 1 -name "$WORKER_LEAF_PATTERN" -print0 \
            | python3 -c "$check_safe_manifest_paths_py" abs "$REAL_DELEGATED" > "$tmp_file"
    ); then
        rm -f "$tmp_file"
        return 1
    fi
    if ! mv -f -- "$tmp_file" "$out_file"; then
        rm -f "$tmp_file"
        return 1
    fi
    return 0
}

if [[ "$PREFLIGHT_ONLY" -eq 1 ]]; then
    PF_DESC_TMP="$(mktemp "$REAL_LOG_BASE/.pf-desc.XXXXXX")"
    PF_LEAF_TMP="$(mktemp "$REAL_LOG_BASE/.pf-leaf.XXXXXX")"
    if ! record_delegated_descendants "$PF_DESC_TMP"; then
        rm -f "$PF_DESC_TMP" "$PF_LEAF_TMP"
        die "Preflight descendant scan failed for $REAL_DELEGATED"
    fi
    if [[ -s "$PF_DESC_TMP" ]]; then
        PF_FOUND="$(tr '\n' ',' < "$PF_DESC_TMP" | sed 's/,$//')"
        rm -f "$PF_DESC_TMP" "$PF_LEAF_TMP"
        die "Delegated root has pre-existing descendant cgroup directories: $PF_FOUND"
    fi
    if ! record_pre_launch_worker_leaves "$PF_LEAF_TMP"; then
        rm -f "$PF_DESC_TMP" "$PF_LEAF_TMP"
        die "Preflight worker-leaf scan failed for $REAL_DELEGATED"
    fi
    if [[ -s "$PF_LEAF_TMP" ]]; then
        PF_LEAVES="$(tr '\n' ',' < "$PF_LEAF_TMP" | sed 's/,$//')"
        rm -f "$PF_DESC_TMP" "$PF_LEAF_TMP"
        die "Delegated root has pre-existing aurora-worker-* entries: $PF_LEAVES"
    fi
    rm -f "$PF_DESC_TMP" "$PF_LEAF_TMP"
    echo "[m10d-harness] PREFLIGHT OK: delegated_root=$REAL_DELEGATED controllers='$CONTROLLERS' runner_cg=$SELF_CG log_base=$REAL_LOG_BASE lock_mode=$LOCK_MODE lock_file=$LOCK_FILE lock_fs=$LOCK_FS_TYPE creds='$HARNESS_CREDS'"
    release_owned_lock_if_acquired
    exit 0
fi

[[ $# -ge 1 ]] || die "Missing test command after '--'"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_ID="${TS}-$$"
RUN_LOG_DIR="$REAL_LOG_BASE/$TS"
mkdir -p "$RUN_LOG_DIR"
chmod 700 "$RUN_LOG_DIR"
META_LOG="$RUN_LOG_DIR/harness-meta.log"
RUNNER_LOG="$RUN_LOG_DIR/runner.log"
WATCHDOG_LOG="$RUN_LOG_DIR/watchdog.log"
WATCHDOG_CRED_FILE="$RUN_LOG_DIR/watchdog-creds.status"
WATCHDOG_INFO_FILE="$RUN_LOG_DIR/watchdog-identity.status"
PRE_CLEANUP_DIAG="$RUN_LOG_DIR/pre-cleanup-diagnostics.log"
POST_CLEANUP_DIAG="$RUN_LOG_DIR/post-cleanup-diagnostics.log"
PRE_LAUNCH_LEAVES_FILE="$RUN_LOG_DIR/pre-launch-worker-leaves.txt"
PRE_LAUNCH_DESCENDANTS_FILE="$RUN_LOG_DIR/pre-launch-descendants.txt"
PRE_CLEANUP_LEAVES_FILE="$RUN_LOG_DIR/pre-cleanup-worker-leaves.txt"
PRE_CLEANUP_DESCENDANTS_FILE="$RUN_LOG_DIR/pre-cleanup-descendants.txt"
POST_CLEANUP_DESCENDANTS_FILE="$RUN_LOG_DIR/post-cleanup-descendants.txt"
CLEANUP_ACTIONS_LOG="$RUN_LOG_DIR/harness-cleanup-actions.log"

snapshot_cgroup_diagnostics() {
    local out_file="$1"
    local phase="$2"
    {
        echo "=== m10d-harness diagnostics phase=$phase ts=$(date -u +%Y%m%dT%H%M%SZ) ==="
        echo "delegated_root=$REAL_DELEGATED"
        if [[ -d "$REAL_DELEGATED" ]]; then
            echo "--- delegated cgroup.procs ---"
            cat "$REAL_DELEGATED/cgroup.procs" 2>&1 || true
            echo "--- delegated cgroup.events ---"
            cat "$REAL_DELEGATED/cgroup.events" 2>&1 || true
            echo "--- delegated cgroup.controllers ---"
            cat "$REAL_DELEGATED/cgroup.controllers" 2>&1 || true
            echo "--- delegated cgroup.subtree_control ---"
            cat "$REAL_DELEGATED/cgroup.subtree_control" 2>&1 || true
            echo "--- delegated descendants (all depths, directories only) ---"
            while IFS= read -r d; do
                [[ -n "$d" ]] || continue
                echo "DESCENDANT: $d"
                echo "  cgroup.events: $(tr '\n' ' ' < "$d/cgroup.events" 2>/dev/null || echo '<unreadable>')"
                echo "  cgroup.procs:  $(tr '\n' ' ' < "$d/cgroup.procs" 2>/dev/null || echo '<unreadable>')"
            done < <(find "$REAL_DELEGATED" -mindepth 1 -type d 2>/dev/null | LC_ALL=C sort || true)
        else
            echo "ERROR: delegated_root missing"
        fi
        local parent_cg
        parent_cg="$(dirname -- "$REAL_DELEGATED")"
        echo "--- parent entries ($parent_cg) ---"
        find "$parent_cg" -mindepth 1 -maxdepth 1 -type d 2>&1 | sort || true
        echo "--- test-owned systemd user scopes ---"
        systemctl --user list-units --all --no-pager --no-legend \
            'aurora-worker-*.scope' 'aurora-m10d-runner-*.scope' 'aurora-m10d-watchdog-*.scope' 2>&1 || true
    } > "$out_file"
}

cleanup_worker_leaves() {
    # Remove ONLY exact, ownership-verified per-generation aurora-worker-* leaf directories
    # directly inside $REAL_DELEGATED that were NOT present in the pre-launch snapshot
    # (checked by BOTH path and dev:inode). Perform ZERO deletions if the pre-launch
    # ownership baseline is absent, failed, malformed, or unreadable.
    local ts found_count=0 interventions_count=0 dirty_count=0
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    if [[ -n "$RUN_LOG_DIR" && -d "$RUN_LOG_DIR" ]]; then
        printf '# harness-cleanup-actions run_id=%s ts=%s delegated_root=%s\n' "$RUN_ID" "$ts" "$REAL_DELEGATED" > "$CLEANUP_ACTIONS_LOG"
    fi
    log_action() {
        if [[ -n "$RUN_LOG_DIR" && -d "$RUN_LOG_DIR" ]]; then
            printf '%s\n' "$1" >> "$CLEANUP_ACTIONS_LOG"
        fi
    }

    if [[ "$PRE_LAUNCH_LEAVES_STATUS" != "OK" || -z "$PRE_LAUNCH_LEAVES_FILE" || ! -f "$PRE_LAUNCH_LEAVES_FILE" || -L "$PRE_LAUNCH_LEAVES_FILE" || ! -r "$PRE_LAUNCH_LEAVES_FILE" ]]; then
        dirty_count=$((dirty_count + 1))
        log_action "SKIPPED_NO_PRELAUNCH_BASELINE path=$REAL_DELEGATED"
        local done_ts
        done_ts="$(date -u +%Y%m%dT%H%M%SZ)"
        log_action "COMPLETE run_id=$RUN_ID ts=$done_ts observed_found=0 interventions=0 dirty=$dirty_count"
        return 0
    fi

    declare -A pre_paths=()
    declare -A pre_devinos=()
    local bline bdevino bpath
    while IFS= read -r bline; do
        [[ -n "$bline" ]] || continue
        if [[ "$bline" != *$'\t'* ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_MALFORMED_PRELAUNCH_BASELINE path=$REAL_DELEGATED"
            local done_ts
            done_ts="$(date -u +%Y%m%dT%H%M%SZ)"
            log_action "COMPLETE run_id=$RUN_ID ts=$done_ts observed_found=0 interventions=0 dirty=$dirty_count"
            return 0
        fi
        bdevino="${bline%%$'\t'*}"
        bpath="${bline#*$'\t'}"
        if [[ ! "$bdevino" =~ ^[0-9]+:[0-9]+$ || -z "$bpath" ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_MALFORMED_PRELAUNCH_BASELINE path=$REAL_DELEGATED"
            local done_ts
            done_ts="$(date -u +%Y%m%dT%H%M%SZ)"
            log_action "COMPLETE run_id=$RUN_ID ts=$done_ts observed_found=0 interventions=0 dirty=$dirty_count"
            return 0
        fi
        pre_devinos["$bdevino"]=1
        pre_paths["$bpath"]=1
    done < "$PRE_LAUNCH_LEAVES_FILE"

    local entry real_entry base pop_state attempt cur_dev_ino
    for entry in "$REAL_DELEGATED"/$WORKER_LEAF_PATTERN; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        if [[ ! -d "$entry" || -L "$entry" ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_NON_DIR_OR_SYMLINK path=$entry"
            continue
        fi
        real_entry="$(realpath -e -- "$entry" 2>/dev/null || true)"
        if [[ -z "$real_entry" ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_UNRESOLVABLE path=$entry"
            continue
        fi
        if [[ "$(dirname -- "$real_entry")" != "$REAL_DELEGATED" ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_OUTSIDE_DELEGATED_ROOT path=$real_entry"
            continue
        fi
        base="$(basename -- "$real_entry")"
        if [[ "$base" != aurora-worker-* ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_NAME_MISMATCH path=$real_entry"
            continue
        fi

        cur_dev_ino="$(stat -c '%d:%i' -- "$real_entry" 2>/dev/null || true)"
        if [[ ! "$cur_dev_ino" =~ ^[0-9]+:[0-9]+$ ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_UNSTATABLE_LEAF path=$real_entry"
            continue
        fi
        if [[ -n "${pre_paths[$real_entry]+x}" || -n "${pre_devinos[$cur_dev_ino]+x}" ]]; then
            dirty_count=$((dirty_count + 1))
            log_action "SKIPPED_PREEXISTING_LEAF path=$real_entry id=$cur_dev_ino"
            continue
        fi

        pop_state="$(read_cgroup_populated_state "$real_entry/cgroup.events")"
        found_count=$((found_count + 1))
        log_action "FOUND path=$real_entry populated=$pop_state"

        case "$pop_state" in
            0)
                ;;
            1)
                if [[ -L "$real_entry/cgroup.kill" || ! -w "$real_entry/cgroup.kill" ]]; then
                    dirty_count=$((dirty_count + 1))
                    log_action "SKIPPED_POPULATED_NO_WRITABLE_CGROUP_KILL path=$real_entry"
                    continue
                fi
                if echo 1 > "$real_entry/cgroup.kill" 2>/dev/null; then
                    interventions_count=$((interventions_count + 1))
                    log_action "CGROUP_KILL_WRITTEN path=$real_entry"
                else
                    dirty_count=$((dirty_count + 1))
                    log_action "CGROUP_KILL_FAILED path=$real_entry"
                    continue
                fi
                local cleared=0
                for attempt in $(seq 1 20); do
                    pop_state="$(read_cgroup_populated_state "$real_entry/cgroup.events")"
                    if [[ "$pop_state" == "0" ]]; then
                        cleared=1
                        break
                    fi
                    sleep 0.05
                done
                if [[ "$cleared" -eq 1 ]]; then
                    interventions_count=$((interventions_count + 1))
                    log_action "POPULATED_CLEARED path=$real_entry"
                else
                    dirty_count=$((dirty_count + 1))
                    log_action "SKIPPED_STILL_POPULATED path=$real_entry state=$pop_state"
                    continue
                fi
                ;;
            *)
                dirty_count=$((dirty_count + 1))
                log_action "SKIPPED_UNVERIFIED_EVENTS_STATE path=$real_entry state=$pop_state"
                continue
                ;;
        esac

        local removed=0
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            if rmdir -- "$real_entry" 2>/dev/null; then
                removed=1
                break
            fi
            sleep 0.05
        done
        if [[ "$removed" -eq 1 ]]; then
            interventions_count=$((interventions_count + 1))
            log_action "RMDIR_OK path=$real_entry"
        else
            dirty_count=$((dirty_count + 1))
            log_action "RMDIR_FAILED path=$real_entry"
        fi
    done

    if [[ "$found_count" -eq 0 && "$dirty_count" -eq 0 ]]; then
        log_action "# no aurora-worker-* entries present before harness cleanup"
    fi
    local done_ts
    done_ts="$(date -u +%Y%m%dT%H%M%SZ)"
    log_action "COMPLETE run_id=$RUN_ID ts=$done_ts observed_found=$found_count interventions=$interventions_count dirty=$dirty_count"
}

stop_and_verify_scope_quiescent() {
    local unit_base="$1"
    [[ -n "$unit_base" ]] || return 0
    local unit="${unit_base}.scope"
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl --user stop "$unit" >/dev/null 2>&1 || true
    local attempt props load_state active_state
    for attempt in $(seq 1 50); do
        if ! props="$(systemctl --user show -p LoadState,ActiveState "$unit" 2>/dev/null)"; then
            return 1
        fi
        load_state="$(awk -F= '$1 == "LoadState" { print substr($0, 11); exit }' <<< "$props")"
        active_state="$(awk -F= '$1 == "ActiveState" { print substr($0, 13); exit }' <<< "$props")"
        if [[ "$load_state" == "not-found" || "$active_state" == "inactive" || "$active_state" == "failed" ]]; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

check_no_active_worker_scopes() {
    command -v systemctl >/dev/null 2>&1 || return 1
    local raw active
    if ! raw="$(systemctl --user list-units --all --no-pager --no-legend 'aurora-worker-*.scope' 2>/dev/null)"; then
        return 1
    fi
    if [[ -z "$raw" ]]; then
        return 0
    fi
    active="$(printf '%s\n' "$raw" | awk 'NF > 0 && $3 != "inactive" && $3 != "failed" { print $0 }')"
    [[ -z "$active" ]]
}

on_signal() {
    local sig_rc="$1"
    SIGNAL_RC="$sig_rc"
    trap '' INT TERM
    echo "[m10d-harness] Received signal (rc=$sig_rc); stopping scopes and running orderly cleanup" >&2
    on_exit "$sig_rc"
}

on_exit() {
    local rc="${1:-$?}"
    if [[ "$ON_EXIT_RAN" -eq 1 ]]; then
        return
    fi
    ON_EXIT_RAN=1
    trap '' INT TERM
    if [[ "$SIGNAL_RC" -ne 0 ]]; then
        rc="$SIGNAL_RC"
    fi

    local pre_leaves_status="FAILED"
    local pre_desc_status="FAILED"
    local post_desc_status="FAILED"
    local runner_quiescent="OK"
    local wd_quiescent="OK"
    local worker_scopes_quiescent="OK"
    local scopes_quiescent="OK"
    local lock_release_status="NOT_APPLICABLE"

    # Capture diagnostics and exact pre-cleanup leaves BEFORE stopping scopes or cleaning up.
    # Record explicit OK/FAILED status; never let evidence-capture failures block safe teardown.
    if [[ -n "$RUN_LOG_DIR" && -d "$RUN_LOG_DIR" ]]; then
        if record_pre_cleanup_worker_leaves "$PRE_CLEANUP_LEAVES_FILE"; then
            pre_leaves_status="OK"
        else
            echo "[m10d-harness] WARNING: failed recording pre-cleanup worker leaves" >&2
        fi
        if record_delegated_descendants "$PRE_CLEANUP_DESCENDANTS_FILE"; then
            pre_desc_status="OK"
        else
            echo "[m10d-harness] WARNING: failed recording pre-cleanup descendants" >&2
        fi
        snapshot_cgroup_diagnostics "$PRE_CLEANUP_DIAG" "pre-cleanup-rc=$rc" || true
    fi

    # Stop BOTH runner and watchdog scopes and verify quiescence BEFORE leaf cleanup or lock release.
    if [[ "$RUNNER_LAUNCHED" -eq 1 && -n "${RUNNER_UNIT:-}" ]]; then
        if ! stop_and_verify_scope_quiescent "$RUNNER_UNIT"; then
            runner_quiescent="FAILED"
            echo "[m10d-harness] ERROR: runner scope ${RUNNER_UNIT}.scope could not be verified quiescent" >&2
        fi
    fi
    if [[ -n "${WATCHDOG_UNIT:-}" ]]; then
        if ! stop_and_verify_scope_quiescent "$WATCHDOG_UNIT"; then
            wd_quiescent="FAILED"
            echo "[m10d-harness] ERROR: watchdog scope ${WATCHDOG_UNIT}.scope could not be verified quiescent" >&2
        fi
    fi
    if [[ -n "$WATCHDOG_PID" ]]; then
        kill "$WATCHDOG_PID" 2>/dev/null || true
        wait "$WATCHDOG_PID" 2>/dev/null || true
    fi
    if [[ -n "$ACTIVE_RUNNER_WRAPPER_PID" ]]; then
        kill -TERM "$ACTIVE_RUNNER_WRAPPER_PID" 2>/dev/null || true
        wait "$ACTIVE_RUNNER_WRAPPER_PID" 2>/dev/null || true
    fi
    if [[ "$RUNNER_LAUNCHED" -eq 1 || -n "${WATCHDOG_UNIT:-}" ]]; then
        if ! check_no_active_worker_scopes; then
            worker_scopes_quiescent="FAILED"
            echo "[m10d-harness] ERROR: active aurora-worker-*.scope units remain or query failed" >&2
        fi
    fi

    if [[ "$runner_quiescent" != "OK" || "$wd_quiescent" != "OK" || "$worker_scopes_quiescent" != "OK" ]]; then
        scopes_quiescent="FAILED"
        if [[ "$rc" -eq 0 ]]; then
            rc=1
        fi
    fi

    if [[ "$scopes_quiescent" == "OK" ]]; then
        cleanup_worker_leaves
    else
        # Do not delete/kill leaves while scopes are not verified quiescent; emit dirty action log.
        local q_ts
        q_ts="$(date -u +%Y%m%dT%H%M%SZ)"
        if [[ -n "$RUN_LOG_DIR" && -d "$RUN_LOG_DIR" ]]; then
            {
                printf '# harness-cleanup-actions run_id=%s ts=%s delegated_root=%s\n' "$RUN_ID" "$q_ts" "$REAL_DELEGATED"
                printf 'SKIPPED_SCOPES_NOT_QUIESCENT path=%s\n' "$REAL_DELEGATED"
                printf 'COMPLETE run_id=%s ts=%s observed_found=0 interventions=0 dirty=1\n' "$RUN_ID" "$q_ts"
            } > "$CLEANUP_ACTIONS_LOG"
        fi
    fi

    if [[ "$LOCK_MODE" == "inherited" ]]; then
        lock_release_status="NOT_OWNER_INHERITED"
    elif [[ "$LOCK_MODE" == "acquired" ]]; then
        if [[ "$scopes_quiescent" == "OK" ]]; then
            release_owned_lock_if_acquired
            lock_release_status="OK"
        else
            # Do NOT claim clean release or delete .owner when quiescence could not be established.
            lock_release_status="UNQUIESCED_SCOPES_OWNER_RETAINED"
            if [[ -n "$LOCK_OWNER_FILE" && -f "$LOCK_OWNER_FILE" && ! -L "$LOCK_OWNER_FILE" ]]; then
                echo "state=UNQUIESCED_EXIT" >> "$LOCK_OWNER_FILE" 2>/dev/null || true
            fi
            echo "[m10d-harness] ERROR: refusing clean lock release because scopes_quiescent=FAILED" >&2
        fi
    fi

    if [[ -n "$RUN_LOG_DIR" && -d "$RUN_LOG_DIR" ]]; then
        if record_delegated_descendants "$POST_CLEANUP_DESCENDANTS_FILE"; then
            post_desc_status="OK"
        else
            echo "[m10d-harness] WARNING: failed recording post-cleanup descendants" >&2
        fi
        snapshot_cgroup_diagnostics "$POST_CLEANUP_DIAG" "post-cleanup-rc=$rc" || true
        if [[ -n "$META_LOG" ]]; then
            local pre_leaves_count="FAILED"
            local post_desc_count="FAILED"
            local observed_found_count="FAILED"
            local interventions_count="FAILED"
            local dirty_actions_count="FAILED"
            if [[ "$pre_leaves_status" == "OK" && -r "$PRE_CLEANUP_LEAVES_FILE" ]]; then
                pre_leaves_count="$(awk '{c++} END {print c+0}' "$PRE_CLEANUP_LEAVES_FILE" 2>/dev/null || echo 'FAILED')"
            fi
            if [[ "$post_desc_status" == "OK" && -r "$POST_CLEANUP_DESCENDANTS_FILE" ]]; then
                post_desc_count="$(awk '{c++} END {print c+0}' "$POST_CLEANUP_DESCENDANTS_FILE" 2>/dev/null || echo 'FAILED')"
            fi
            if [[ -r "$CLEANUP_ACTIONS_LOG" ]]; then
                observed_found_count="$(awk '$1 == "FOUND" { c++ } END { print c+0 }' "$CLEANUP_ACTIONS_LOG" 2>/dev/null || echo 'FAILED')"
                interventions_count="$(awk '$1 == "CGROUP_KILL_WRITTEN" || $1 == "POPULATED_CLEARED" || $1 == "RMDIR_OK" { c++ } END { print c+0 }' "$CLEANUP_ACTIONS_LOG" 2>/dev/null || echo 'FAILED')"
                dirty_actions_count="$(awk '/^#/ || /^[[:space:]]*$/ { next } $1 == "FOUND" || $1 == "CGROUP_KILL_WRITTEN" || $1 == "POPULATED_CLEARED" || $1 == "RMDIR_OK" || $1 == "COMPLETE" { next } { c++ } END { print c+0 }' "$CLEANUP_ACTIONS_LOG" 2>/dev/null || echo 'FAILED')"
            fi
            {
                echo "pre_launch_worker_leaves_status=$PRE_LAUNCH_LEAVES_STATUS"
                echo "pre_launch_descendants_status=$PRE_LAUNCH_DESCENDANTS_STATUS"
                echo "pre_cleanup_worker_leaves_status=$pre_leaves_status"
                echo "pre_cleanup_worker_leaves_count=$pre_leaves_count"
                echo "pre_cleanup_descendants_status=$pre_desc_status"
                echo "post_cleanup_descendants_status=$post_desc_status"
                echo "post_cleanup_descendants_count=$post_desc_count"
                echo "harness_observed_found_count=$observed_found_count"
                echo "harness_interventions_count=$interventions_count"
                echo "harness_dirty_actions_count=$dirty_actions_count"
                echo "runner_quiescent=$runner_quiescent"
                echo "watchdog_quiescent=$wd_quiescent"
                echo "worker_scopes_quiescent=$worker_scopes_quiescent"
                echo "scopes_quiescent=$scopes_quiescent"
                echo "lock_release_status=$lock_release_status"
            } >> "$META_LOG"
            echo "[m10d-harness] EXIT rc=$rc logs=$RUN_LOG_DIR" | tee -a "$META_LOG"
        fi
    fi
    exit "$rc"
}
trap 'on_exit $?' EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

# Capture strict pre-launch baselines under the held exclusive lock BEFORE launching any scope.
if record_delegated_descendants "$PRE_LAUNCH_DESCENDANTS_FILE"; then
    PRE_LAUNCH_DESCENDANTS_STATUS="OK"
else
    PRE_LAUNCH_DESCENDANTS_STATUS="FAILED"
    die "Failed capturing pre-launch descendant manifest for $REAL_DELEGATED"
fi
if [[ -s "$PRE_LAUNCH_DESCENDANTS_FILE" ]]; then
    die "Delegated root has pre-existing descendant cgroup directories: $(tr '\n' ',' < "$PRE_LAUNCH_DESCENDANTS_FILE" | sed 's/,$//')"
fi
if record_pre_launch_worker_leaves "$PRE_LAUNCH_LEAVES_FILE"; then
    PRE_LAUNCH_LEAVES_STATUS="OK"
else
    PRE_LAUNCH_LEAVES_STATUS="FAILED"
    die "Failed capturing pre-launch worker-leaf manifest for $REAL_DELEGATED"
fi
if [[ -s "$PRE_LAUNCH_LEAVES_FILE" ]]; then
    die "Delegated root has pre-existing aurora-worker-* entries: $(tr '\n' ',' < "$PRE_LAUNCH_LEAVES_FILE" | sed 's/,$//')"
fi

# Launch independent watchdog in its own transient systemd user scope with OOMPolicy=continue.
# NOTE: This watchdog loop is strictly READ-ONLY telemetry (reads memory.events only); it never
# kills processes, writes cgroup.kill/cgroup.procs, or removes cgroup directories.
# Explicitly strip lock env vars and close lock FD 9 so child scopes never retain the lock.
WATCHDOG_UNIT="aurora-m10d-watchdog-${TS}-$$"
RUNNER_UNIT="aurora-m10d-runner-${TS}-$$"

env -u AURORA_M10D_LOCK_FD -u AURORA_M10D_LOCK_TOKEN -u AURORA_M10D_LOCK_FILE \
systemd-run --user --scope --unit="$WATCHDOG_UNIT" \
    -p OOMPolicy=continue \
    bash -c '
        set -euo pipefail
        delegated="$1"
        wlog="$2"
        cred_file="$3"
        info_file="$4"
        exp_uid="$5"
        exp_gid="$6"
        cred_awk="$7"
        wd_unit="$8"
        parent_cg="$9"
        cgroup_fs="${10}"
        closed_lock_fd="${11}"
        wd_pid="$BASHPID"
        if [[ -e "/proc/${wd_pid}/fd/${closed_lock_fd}" ]]; then
            echo "[m10d-harness] Watchdog inherited lock FD $closed_lock_fd" >&2
            exit 93
        fi
        if [[ -n "${AURORA_M10D_LOCK_FD:-}${AURORA_M10D_LOCK_TOKEN:-}${AURORA_M10D_LOCK_FILE:-}" ]]; then
            echo "[m10d-harness] Watchdog inherited lock environment variables" >&2
            exit 93
        fi
        wd_status_file="/proc/${wd_pid}/status"
        wd_cred="$(awk -v exp_uid="$exp_uid" -v exp_gid="$exp_gid" "$cred_awk" "$wd_status_file") checked_pid=${wd_pid}"
        printf "%s\n" "$wd_cred" > "$cred_file"

        wd_cg_line="$(grep "^0::" "/proc/${wd_pid}/cgroup")"
        wd_cg="${cgroup_fs}${wd_cg_line#0::}"
        wd_unit_cg_rel=""
        for _ in $(seq 1 50); do
            wd_unit_cg_rel="$(systemctl --user show -p ControlGroup --value "${wd_unit}.scope" 2>/dev/null || true)"
            if [[ -n "$wd_unit_cg_rel" ]]; then
                break
            fi
            sleep 0.05
        done
        wd_unit_cg="${cgroup_fs}${wd_unit_cg_rel}"
        wd_oom="$(systemctl --user show -p OOMPolicy --value "${wd_unit}.scope" 2>/dev/null || true)"

        write_info() {
            local st="$1"
            local reason="$2"
            local tmp="${info_file}.tmp"
            {
                echo "status=$st"
                echo "reason=$reason"
                echo "wd_pid=$wd_pid"
                echo "wd_unit=${wd_unit}.scope"
                echo "wd_cg=$wd_cg"
                echo "wd_unit_cg_rel=$wd_unit_cg_rel"
                echo "wd_unit_cg=$wd_unit_cg"
                echo "wd_oom_policy=$wd_oom"
                echo "wd_creds=$wd_cred"
            } > "$tmp"
            mv -f "$tmp" "$info_file"
        }

        echo "WATCHDOG_START pid=${wd_pid} unit=${wd_unit}.scope cg=${wd_cg} unit_cg=${wd_unit_cg} oom_policy=${wd_oom} creds=\"$wd_cred\"" >> "$wlog"

        if [[ "$wd_cred" != OK\ * ]]; then
            write_info "FAIL" "credential verification failed: $wd_cred"
            echo "[m10d-harness] Watchdog credential verification failed (pid=$wd_pid status=$wd_status_file): $wd_cred" >&2
            exit 95
        fi
        if [[ -z "$wd_unit_cg_rel" || "$wd_unit_cg_rel" != /* ]]; then
            write_info "FAIL" "missing or invalid scope ControlGroup property: '\''$wd_unit_cg_rel'\''"
            echo "[m10d-harness] Watchdog scope ControlGroup invalid: '\''$wd_unit_cg_rel'\''" >&2
            exit 94
        fi
        if [[ "$wd_cg" != "$wd_unit_cg" ]]; then
            write_info "FAIL" "actual watchdog cgroup ($wd_cg) != scope ControlGroup ($wd_unit_cg)"
            echo "[m10d-harness] Watchdog cgroup mismatch: proc=$wd_cg unit=$wd_unit_cg" >&2
            exit 94
        fi
        if [[ "$wd_cg" == "$parent_cg" ]]; then
            write_info "FAIL" "watchdog failed to leave parent cgroup ($parent_cg)"
            echo "[m10d-harness] Watchdog failed to leave parent cgroup ($parent_cg)" >&2
            exit 97
        fi
        if [[ "$wd_cg" == "$delegated" || "$wd_cg" == "$delegated"/* ]]; then
            write_info "FAIL" "watchdog resides inside delegated root ($wd_cg)"
            echo "[m10d-harness] Watchdog resides inside delegated root ($wd_cg)" >&2
            exit 98
        fi
        if [[ "$wd_oom" != "continue" ]]; then
            write_info "FAIL" "watchdog OOMPolicy is '\''$wd_oom'\'', expected '\''continue'\''"
            echo "[m10d-harness] Watchdog OOMPolicy is '\''$wd_oom'\'', expected '\''continue'\''" >&2
            exit 96
        fi

        write_info "OK" "verified"
        while true; do
            sleep 2
            for entry in "$delegated"/aurora-worker-*; do
                [[ -d "$entry" && ! -L "$entry" ]] || continue
                if [[ -r "$entry/memory.events" ]]; then
                    echo "$(date -u +%H:%M:%SZ) $entry $(tr "\n" " " < "$entry/memory.events")" >> "$wlog"
                fi
            done
        done
    ' _ "$REAL_DELEGATED" "$WATCHDOG_LOG" "$WATCHDOG_CRED_FILE" "$WATCHDOG_INFO_FILE" "$EXPECTED_UID" "$EXPECTED_GID" "$CRED_CHECK_AWK" "$WATCHDOG_UNIT" "$SELF_CG" "$CGROUP_FS" "$LOCK_FD" 9>&- &
WATCHDOG_PID=$!

# Wait up to 5s for the actual watchdog Bash process inside the scope to publish verified identity.
WD_INFO_STATUS=""
for _ in $(seq 1 50); do
    if [[ -s "$WATCHDOG_INFO_FILE" ]]; then
        WD_INFO_STATUS="$(awk -F= '$1 == "status" { print substr($0, 8); exit }' "$WATCHDOG_INFO_FILE")"
        if [[ -n "$WD_INFO_STATUS" ]]; then
            break
        fi
    fi
    kill -0 "$WATCHDOG_PID" 2>/dev/null || die "Watchdog exited prematurely during scope startup (info='$(cat "$WATCHDOG_INFO_FILE" 2>/dev/null || true)' cred_status='$(cat "$WATCHDOG_CRED_FILE" 2>/dev/null || true)')"
    sleep 0.1
done
[[ -s "$WATCHDOG_INFO_FILE" ]] || die "Watchdog did not publish identity/cgroup verification file ($WATCHDOG_INFO_FILE)"

WD_INFO_REASON="$(awk -F= '$1 == "reason" { print substr($0, 8); exit }' "$WATCHDOG_INFO_FILE")"
WD_ACTUAL_PID="$(awk -F= '$1 == "wd_pid" { print substr($0, 8); exit }' "$WATCHDOG_INFO_FILE")"
WATCHDOG_CG="$(awk -F= '$1 == "wd_cg" { print substr($0, 7); exit }' "$WATCHDOG_INFO_FILE")"
WD_UNIT_CG="$(awk -F= '$1 == "wd_unit_cg" { print substr($0, 12); exit }' "$WATCHDOG_INFO_FILE")"
WD_OOM_POLICY="$(awk -F= '$1 == "wd_oom_policy" { print substr($0, 15); exit }' "$WATCHDOG_INFO_FILE")"
WD_CREDS="$(awk -F= '$1 == "wd_creds" { print substr($0, 10); exit }' "$WATCHDOG_INFO_FILE")"

[[ "$WD_INFO_STATUS" == "OK" ]] || die "Watchdog self-verification failed: $WD_INFO_REASON"
[[ "$WD_ACTUAL_PID" =~ ^[0-9]+$ ]] || die "Invalid actual watchdog PID '$WD_ACTUAL_PID'"
[[ -n "$WATCHDOG_CG" && "$WATCHDOG_CG" == "$WD_UNIT_CG" ]] || die "Watchdog cgroup ($WATCHDOG_CG) != scope ControlGroup ($WD_UNIT_CG)"
if [[ "$WATCHDOG_CG" == "$SELF_CG" ]]; then
    die "Watchdog pid=$WD_ACTUAL_PID failed to leave parent cgroup ($SELF_CG)"
fi
if [[ "$WATCHDOG_CG" == "$REAL_DELEGATED" || "$WATCHDOG_CG" == "$REAL_DELEGATED"/* ]]; then
    die "Watchdog pid=$WD_ACTUAL_PID resides inside delegated root ($WATCHDOG_CG)"
fi
[[ "$WD_CREDS" == OK\ * ]] || die "Watchdog credential verification failed: $WD_CREDS"
[[ "$WD_OOM_POLICY" == "continue" ]] || die "Watchdog scope OOMPolicy is '$WD_OOM_POLICY', expected 'continue'"

# Re-verify actual watchdog Bash PID membership and systemd scope ControlGroup from parent harness.
PARENT_READ_WD_CG="$(read_pid_cgroup "$WD_ACTUAL_PID" || true)"
PARENT_READ_WD_UNIT_REL="$(systemctl --user show -p ControlGroup --value "${WATCHDOG_UNIT}.scope" 2>/dev/null || true)"
PARENT_READ_WD_UNIT_CG="${CGROUP_FS}${PARENT_READ_WD_UNIT_REL}"
[[ -n "$PARENT_READ_WD_UNIT_REL" && "$PARENT_READ_WD_CG" == "$PARENT_READ_WD_UNIT_CG" && "$PARENT_READ_WD_CG" == "$WATCHDOG_CG" ]] \
    || die "Parent cross-check failed for watchdog pid=$WD_ACTUAL_PID: proc_cg='$PARENT_READ_WD_CG' unit_cg='$PARENT_READ_WD_UNIT_CG' reported_cg='$WATCHDOG_CG'"

echo "run_id=$RUN_ID" > "$META_LOG"
echo "timestamp=$TS" >> "$META_LOG"
echo "delegated_root=$REAL_DELEGATED" >> "$META_LOG"
echo "parent_cg=$SELF_CG" >> "$META_LOG"
echo "lock_mode=$LOCK_MODE lock_file=$LOCK_FILE lock_dev_ino=$LOCK_DEV_INO lock_fs=$LOCK_FS_TYPE" >> "$META_LOG"
echo "controllers=$CONTROLLERS" >> "$META_LOG"
echo "expected_uid=$EXPECTED_UID expected_gid=$EXPECTED_GID" >> "$META_LOG"
echo "harness_creds=$HARNESS_CREDS" >> "$META_LOG"
echo "watchdog_launcher_pid=$WATCHDOG_PID watchdog_pid=$WD_ACTUAL_PID watchdog_unit=${WATCHDOG_UNIT}.scope watchdog_cg=$WATCHDOG_CG watchdog_unit_cg=$WD_UNIT_CG watchdog_oom_policy=$WD_OOM_POLICY" >> "$META_LOG"
echo "watchdog_creds=$WD_CREDS" >> "$META_LOG"

# Re-verify delegated root identity and recursive emptiness immediately before launching runner.
RECHECK_REAL="$(realpath -e -- "$DELEGATED_ROOT" 2>/dev/null || true)"
[[ "$RECHECK_REAL" == "$REAL_DELEGATED" ]] || die "Delegated root identity changed before launch ($DELEGATED_ROOT -> $RECHECK_REAL)"
verify_delegated_root_empty "$REAL_DELEGATED"

# Execute the test runner inside its own separate transient systemd user scope with OOMPolicy=continue.
# Explicitly strip lock env vars and close lock FD 9 so test/worker children never retain the lock.
RUNNER_EXIT_FILE="$RUN_LOG_DIR/.runner-rc"
rm -f "$RUNNER_EXIT_FILE"
RUNNER_LAUNCHED=1
(
    set +e
    AURORA_M10D_DELEGATED_ROOT="$REAL_DELEGATED" \
    AURORA_M10D_LOG_DIR="$RUN_LOG_DIR" \
    env -u AURORA_M10D_LOCK_FD -u AURORA_M10D_LOCK_TOKEN -u AURORA_M10D_LOCK_FILE \
    systemd-run --user --scope --unit="$RUNNER_UNIT" \
        -p OOMPolicy=continue \
        bash -c '
            set -euo pipefail
            delegated="${1%/}"
            watchdog_cg="${2%/}"
            parent_cg="${3%/}"
            runner_unit="$4"
            meta="$5"
            exp_uid="$6"
            exp_gid="$7"
            cred_awk="$8"
            cgroup_fs="$9"
            closed_lock_fd="${10}"
            shift 10
            runner_pid="$BASHPID"
            fail_runner() {
                local code="$1"
                local reason="$2"
                echo "runner_status=FAIL reason=\"$reason\"" >> "$meta"
                echo "$reason" >&2
                exit "$code"
            }
            if [[ -e "/proc/${runner_pid}/fd/${closed_lock_fd}" ]]; then
                fail_runner 93 "RUNNER INHERITED LOCK FD $closed_lock_fd"
            fi
            if [[ -n "${AURORA_M10D_LOCK_FD:-}${AURORA_M10D_LOCK_TOKEN:-}${AURORA_M10D_LOCK_FILE:-}" ]]; then
                fail_runner 93 "RUNNER INHERITED LOCK ENVIRONMENT VARIABLES"
            fi
            runner_status_file="/proc/${runner_pid}/status"
            runner_cg_line="$(grep "^0::" "/proc/${runner_pid}/cgroup")"
            runner_cg="${cgroup_fs}${runner_cg_line#0::}"
            runner_cg="${runner_cg%/}"
            runner_unit_cg_rel=""
            for _ in $(seq 1 50); do
                runner_unit_cg_rel="$(systemctl --user show -p ControlGroup --value "${runner_unit}.scope" 2>/dev/null || true)"
                if [[ -n "$runner_unit_cg_rel" ]]; then
                    break
                fi
                sleep 0.05
            done
            runner_unit_cg="${cgroup_fs}${runner_unit_cg_rel}"
            runner_unit_cg="${runner_unit_cg%/}"
            runner_oom="$(systemctl --user show -p OOMPolicy --value "${runner_unit}.scope" 2>/dev/null || true)"
            runner_cred="$(awk -v exp_uid="$exp_uid" -v exp_gid="$exp_gid" "$cred_awk" "$runner_status_file") checked_pid=${runner_pid}"
            echo "runner_pid=${runner_pid} runner_unit=${runner_unit}.scope runner_cg=$runner_cg runner_unit_cg=$runner_unit_cg runner_oom_policy=$runner_oom" >> "$meta"
            echo "runner_creds=$runner_cred" >> "$meta"
            if [[ -z "$watchdog_cg" || -z "$parent_cg" || -z "$delegated" ]]; then
                fail_runner 94 "RUNNER ISOLATION INPUT EMPTY (watchdog_cg='\''$watchdog_cg'\'' parent_cg='\''$parent_cg'\'' delegated='\''$delegated'\'')"
            fi
            if [[ -z "$runner_unit_cg_rel" || "$runner_unit_cg_rel" != /* ]]; then
                fail_runner 94 "RUNNER SCOPE CONTROLGROUP INVALID: '\''$runner_unit_cg_rel'\''"
            fi
            if [[ "$runner_cg" != "$runner_unit_cg" ]]; then
                fail_runner 94 "RUNNER CGROUP MISMATCH: proc=$runner_cg unit=$runner_unit_cg"
            fi
            if [[ "$runner_cg" == "$delegated" || "$runner_cg" == "$delegated"/* ]]; then
                fail_runner 98 "RUNNER INSIDE DELEGATED ROOT: $runner_cg"
            fi
            if [[ "$runner_cg" == "$watchdog_cg" || "$runner_cg" == "$watchdog_cg"/* || "$watchdog_cg" == "$runner_cg"/* ]]; then
                fail_runner 99 "RUNNER SHARES WATCHDOG CGROUP: $runner_cg vs $watchdog_cg"
            fi
            if [[ "$runner_cg" == "$parent_cg" ]]; then
                fail_runner 97 "RUNNER FAILED TO LEAVE PARENT CGROUP: $runner_cg"
            fi
            if [[ "$runner_oom" != "continue" ]]; then
                fail_runner 96 "RUNNER OOMPolicy is '\''$runner_oom'\'', expected '\''continue'\''"
            fi
            if [[ "$runner_cred" != OK\ * ]]; then
                fail_runner 95 "RUNNER CREDENTIAL VERIFICATION FAILED: $runner_cred"
            fi
            echo "runner_status=OK" >> "$meta"
            exec "$@"
        ' _ "$REAL_DELEGATED" "$WATCHDOG_CG" "$SELF_CG" "$RUNNER_UNIT" "$META_LOG" "$EXPECTED_UID" "$EXPECTED_GID" "$CRED_CHECK_AWK" "$CGROUP_FS" "$LOCK_FD" "$@" 9>&- 2>&1 | tee "$RUNNER_LOG"
    printf '%s\n' "${PIPESTATUS[0]}" > "$RUNNER_EXIT_FILE"
) &
ACTIVE_RUNNER_WRAPPER_PID=$!
set +e
wait "$ACTIVE_RUNNER_WRAPPER_PID"
set -e
ACTIVE_RUNNER_WRAPPER_PID=""
if [[ -s "$RUNNER_EXIT_FILE" ]]; then
    RUNNER_RC="$(cat "$RUNNER_EXIT_FILE")"
    [[ "$RUNNER_RC" =~ ^[0-9]+$ ]] || RUNNER_RC=1
else
    RUNNER_RC=1
fi
exit "$RUNNER_RC"
