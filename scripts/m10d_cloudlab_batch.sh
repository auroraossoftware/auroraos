#!/usr/bin/env bash
# Aurora OS M10d Environment C — Sequential CloudLab Live-Test Batch Runner
#
# Runs the 6 remaining authorized Environment C live tests sequentially via
# ./scripts/m10d_cloudlab_run.sh (independent OOMPolicy=continue runner & watchdog
# scopes with strict inside-scope Bash PID UID/GID/empty-Groups verification):
#   1. adv_e4_direct_launcher_wtermsig_verification
#   2. adv_e4_live_five_cycle_abnormal_teardown_and_cleanup
#   3. test_gate4c_host_live_delegated_strict_production_containment_and_stress
#   4. test_host_live_delegated_subtree_containment_and_cleanup
#   5. test_gate4c_host_live_systemd_strict_production_containment_and_stress
#   6. test_host_live_systemd_strict_scope_and_limits_enforcement
#
# Does NOT rerun ADV-E1 or ADV-E3.
# Distinguishes three cleanup outcomes using pre-cleanup evidence + cleanup-action log:
#   - CLEAN:              test left no unexpected resources.
#   - CLEANED_BY_HARNESS: harness had to remove resources left by the test (fails invariant).
#   - DIRTY:              resources remain or invariants/evidence failed after cleanup.
# Stops immediately on first unexpected test failure or cleanup/invariant failure.
# Never automatically retries failed tests.
# Never uses broad global pgrep or removes unrelated cgroups/processes.
#
# Usage:
#   # 1. Generate build-provenance manifest (does NOT run tests):
#   ./scripts/m10d_cloudlab_batch.sh --write-provenance /path/to/build-provenance.manifest
#
#   # 2. Run the 6-test sequential batch (requires verified manifest + exclusive lock):
#   AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1 \
#   ./scripts/m10d_cloudlab_batch.sh \
#     --delegated-root /sys/fs/cgroup/.../aurora-m10d-root \
#     --provenance-manifest /path/to/build-provenance.manifest \
#     [--lock-dir /path/on/local/fs/outside/tmp/and/cgroup] \
#     [--log-dir /path/outside/tmp/and/delegated-root] \
#     [--expected-uid <uid>] \
#     [--expected-gid <gid>]

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
HARNESS="$SCRIPT_DIR/m10d_cloudlab_run.sh"
CGROUP_FS="/sys/fs/cgroup"

DELEGATED_ROOT=""
LOG_DIR=""
LOCK_DIR="${AURORA_M10D_LOCK_DIR:-}"
LOCK_DIR_DEFAULT=0
LOCK_MODE=""
LOCK_FD=""
LOCK_FILE=""
LOCK_OWNER_FILE=""
LOCK_TOKEN=""
LOCK_DEV_INO=""
LOCK_FS_TYPE=""
ACTIVE_HARNESS_PID=""
BATCH_SIGNAL_RC=0
BATCH_EXIT_RAN=0
WRITE_PROVENANCE_PATH=""
PROVENANCE_MANIFEST=""
EXPECTED_UID="$(id -u)"
EXPECTED_GID="$(id -g)"
BATCH_TS="$(date -u +%Y%m%dT%H%M%SZ)"
BATCH_ID="batch-${BATCH_TS}-$$"
declare -A TEST_BINS=()

# Exact ordered test matrix: "target|test_name|backend|short_label"
TESTS=(
    "m10d_env_c_live_cgroup_tests|adv_e4_direct_launcher_wtermsig_verification|delegated|adv-e4-direct-wtermsig"
    "m10d_env_c_live_cgroup_tests|adv_e4_live_five_cycle_abnormal_teardown_and_cleanup|delegated|adv-e4-five-cycle"
    "m10c_end_to_end_sandbox_tests|test_gate4c_host_live_delegated_strict_production_containment_and_stress|delegated|gate4c-delegated"
    "supervisor_sandbox_lifecycle_tests|test_host_live_delegated_subtree_containment_and_cleanup|delegated|lifecycle-delegated"
    "m10c_end_to_end_sandbox_tests|test_gate4c_host_live_systemd_strict_production_containment_and_stress|systemd|gate4c-systemd"
    "supervisor_sandbox_lifecycle_tests|test_host_live_systemd_strict_scope_and_limits_enforcement|systemd|lifecycle-systemd"
)

die() {
    echo "[m10d-batch] ERROR: $*" >&2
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
            LOG_DIR="$2"
            shift 2
            ;;
        --lock-dir)
            [[ $# -ge 2 ]] || die "Missing value for --lock-dir"
            LOCK_DIR="$2"
            shift 2
            ;;
        --write-provenance)
            [[ $# -ge 2 ]] || die "Missing value for --write-provenance"
            WRITE_PROVENANCE_PATH="$2"
            shift 2
            ;;
        --provenance-manifest)
            [[ $# -ge 2 ]] || die "Missing value for --provenance-manifest"
            PROVENANCE_MANIFEST="$2"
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
        -h|--help)
            sed -n '2,36p' "$0"
            exit 0
            ;;
        *)
            die "Unrecognized argument: $1"
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Pass B helper: build-provenance manifest generation & verification
# Note: This is a working-tree/artifact integrity manifest, NOT a
# reproducible-build attestation.
# ---------------------------------------------------------------------------
write_provenance_manifest() {
    local repo_root="$1"
    local out_path="$2"
    [[ "$out_path" == /* ]] || die "--write-provenance must be an absolute path: $out_path"
    local norm="${out_path%/}"
    local parent_raw base_name real_parent
    parent_raw="$(dirname -- "$norm")"
    base_name="$(basename -- "$norm")"
    [[ -n "$base_name" && "$base_name" != "." && "$base_name" != ".." && "$base_name" != "/" ]] || die "Invalid provenance filename: $out_path"
    real_parent="$(realpath -e -- "$parent_raw" 2>/dev/null || true)"
    [[ -n "$real_parent" && -d "$real_parent" ]] || die "Immediate parent for --write-provenance must exist: $parent_raw"
    [[ "$real_parent" != "$CGROUP_FS" && "$real_parent" != "$CGROUP_FS"/* ]] || die "Provenance manifest must not reside under $CGROUP_FS"
    local dest="${real_parent%/}/${base_name}"
    [[ ! -L "$dest" ]] || die "Provenance manifest target must not be a symlink: $dest"

    command -v cargo >/dev/null 2>&1 || die "cargo not found in PATH"
    command -v python3 >/dev/null 2>&1 || die "python3 not found in PATH"
    command -v git >/dev/null 2>&1 || die "git not found in PATH"

    local tmp_out="${dest}.tmp.$$"
    rm -f "$tmp_out"

    # Resolve exact 3 integration test executable paths unambiguously via Cargo JSON metadata.
    local resolved_bins_file="${tmp_out}.bins"
    rm -f "$resolved_bins_file"
    if ! python3 - "$repo_root" "$resolved_bins_file" <<'PY'
import json, os, subprocess, sys
repo_root, out_bins = sys.argv[1], sys.argv[2]
targets = [
    "m10d_env_c_live_cgroup_tests",
    "m10c_end_to_end_sandbox_tests",
    "supervisor_sandbox_lifecycle_tests",
]
resolved = []
for tgt in targets:
    proc = subprocess.run(
        ["cargo", "test", "--no-run", "--offline", "--message-format=json", "-p", "aurora-ai", "--test", tgt],
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(f"ERROR: cargo test --no-run failed for {tgt}:\n{proc.stderr}\n")
        sys.exit(1)
    hits = []
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (
            msg.get("reason") == "compiler-artifact"
            and msg.get("target", {}).get("name") == tgt
            and msg.get("profile", {}).get("test") is True
            and msg.get("executable")
        ):
            hits.append(msg["executable"])
    unique_hits = sorted(set(hits))
    if len(unique_hits) != 1:
        sys.stderr.write(f"ERROR: expected exactly 1 test executable for {tgt}, got {unique_hits}\n")
        sys.exit(1)
    exe = unique_hits[0]
    if not os.path.isfile(exe) or os.path.islink(exe) or not os.access(exe, os.X_OK):
        sys.stderr.write(f"ERROR: test executable invalid for {tgt}: {exe}\n")
        sys.exit(1)
    resolved.append((tgt, os.path.realpath(exe)))

with open(out_bins, "w", encoding="utf-8") as f:
    for tgt, path in resolved:
        f.write(f"{tgt}\t{path}\n")
PY
    then
        rm -f "$tmp_out" "$resolved_bins_file"
        die "Failed resolving exact integration test executables"
    fi

    if ! python3 - "$repo_root" "$resolved_bins_file" "$tmp_out" <<'PY'
import hashlib, os, subprocess, sys, datetime

repo_root, bins_file, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def git_bytes(*args):
    return subprocess.check_output(["git", "-C", repo_root, *args])

def cmd_line(*args):
    try:
        return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True).splitlines()[0].strip()
    except Exception:
        return "<unavailable>"

def collect_source_files():
    paths = []
    for p in ["Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml", ".cargo/config.toml", ".cargo/config"]:
        full = os.path.join(repo_root, p)
        if os.path.isfile(full):
            paths.append(p)
    for crate in ["aurora-ai", "aurora-protocol", "aurora-worker-launcher"]:
        cm = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(os.path.join(repo_root, cm)):
            paths.append(cm)
        src_dir = os.path.join(repo_root, "crates", crate, "src")
        if os.path.isdir(src_dir):
            for dp, dns, fns in os.walk(src_dir):
                dns.sort()
                for fn in sorted(fns):
                    if fn.endswith(".rs"):
                        rel = os.path.relpath(os.path.join(dp, fn), repo_root)
                        paths.append(rel)
    for rel in [
        "crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs",
        "crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs",
        "crates/aurora-ai/tests/supervisor_sandbox_lifecycle_tests.rs",
        "worker/Makefile",
        "worker/aurora_seal.c",
        "worker/__init__.py",
        "worker/bootstrap.py",
        "worker/main.py",
        "worker/protocol.py",
        "scripts/m10d_cloudlab_run.sh",
        "scripts/m10d_cloudlab_batch.sh",
    ]:
        full = os.path.join(repo_root, rel)
        if not os.path.isfile(full) or os.path.islink(full):
            sys.stderr.write(f"ERROR: required source input missing or symlink: {rel}\n")
            sys.exit(1)
        paths.append(rel)
    return sorted(set(paths))

def untracked_sources_hash():
    raw = git_bytes("ls-files", "--others", "--exclude-standard", "-z", "--", "crates", "worker", "scripts")
    entries = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        rel = item.decode("utf-8")
        if "__pycache__/" in rel or rel.endswith(".pyc") or rel.startswith("target/"):
            continue
        full = os.path.join(repo_root, rel)
        if os.path.isfile(full) and not os.path.islink(full):
            entries.append(f"{sha256_file(full)}  {rel}\n")
    entries.sort()
    return sha256_bytes("".join(entries).encode("utf-8"))

git_head = git_bytes("rev-parse", "HEAD").decode("utf-8").strip()
staged_sha = sha256_bytes(git_bytes("diff", "--cached"))
unstaged_sha = sha256_bytes(git_bytes("diff"))
untracked_sha = untracked_sources_hash()

src_files = collect_source_files()
test_bins = []
with open(bins_file, "r", encoding="utf-8") as f:
    for line in f:
        line = line.rstrip("\n")
        if not line:
            continue
        tgt, exe = line.split("\t", 1)
        test_bins.append((tgt, exe))

fixed_artifacts = [
    os.path.join(repo_root, "target/debug/aurora-worker-launcher"),
    os.path.join(repo_root, "target/debug/aurora-dummy-probe"),
    os.path.join(repo_root, "worker/aurora_seal.so"),
    os.path.join(repo_root, "worker/__init__.py"),
    os.path.join(repo_root, "worker/bootstrap.py"),
    os.path.join(repo_root, "worker/main.py"),
    os.path.join(repo_root, "worker/protocol.py"),
]
for path in fixed_artifacts:
    if not os.path.isfile(path) or os.path.islink(path):
        sys.stderr.write(f"ERROR: required artifact missing or symlink: {path}\n")
        sys.exit(1)
for path in [fixed_artifacts[0], fixed_artifacts[1]]:
    if not os.access(path, os.X_OK):
        sys.stderr.write(f"ERROR: required binary not executable: {path}\n")
        sys.exit(1)

ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
lines = [
    "manifest_format=aurora-m10d-build-provenance-v1",
    f"generated_at={ts}",
    f"repo_root={os.path.realpath(repo_root)}",
    f"git_head={git_head}",
    f"git_staged_diff_sha256={staged_sha}",
    f"git_unstaged_diff_sha256={unstaged_sha}",
    f"git_untracked_sources_sha256={untracked_sha}",
    f"toolchain_rustc={cmd_line('rustc', '--version')}",
    f"toolchain_cargo={cmd_line('cargo', '--version')}",
    f"toolchain_python3={cmd_line('python3', '--version')}",
    f"toolchain_gcc={cmd_line('gcc', '--version')}",
]
for rel in src_files:
    lines.append(f"src_sha256 {sha256_file(os.path.join(repo_root, rel))} {rel}")
for tgt, exe in test_bins:
    lines.append(f"test_bin {tgt} {exe}")
for path in fixed_artifacts + [exe for _, exe in test_bins]:
    lines.append(f"artifact_sha256 {sha256_file(path)} {os.path.realpath(path)}")

with open(out_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
os.chmod(out_path, 0o600)
PY
    then
        rm -f "$tmp_out" "$resolved_bins_file"
        die "Failed generating build-provenance manifest"
    fi
    rm -f "$resolved_bins_file"
    mv -f -- "$tmp_out" "$dest"
    echo "[m10d-batch] WROTE PROVENANCE MANIFEST: $dest"
}

verify_provenance_manifest() {
    local repo_root="$1"
    local manifest_path="$2"
    local out_bins_file="$3"
    [[ -f "$manifest_path" && ! -L "$manifest_path" && -r "$manifest_path" ]] || die "Provenance manifest missing, symlink, or unreadable: $manifest_path"

    if ! python3 - "$repo_root" "$manifest_path" "$out_bins_file" <<'PY'
import hashlib, os, subprocess, sys

repo_root, manifest_path, out_bins = sys.argv[1], sys.argv[2], sys.argv[3]

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def git_bytes(*args):
    return subprocess.check_output(["git", "-C", repo_root, *args])

def collect_source_files():
    paths = []
    for p in ["Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml", ".cargo/config.toml", ".cargo/config"]:
        full = os.path.join(repo_root, p)
        if os.path.isfile(full):
            paths.append(p)
    for crate in ["aurora-ai", "aurora-protocol", "aurora-worker-launcher"]:
        cm = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(os.path.join(repo_root, cm)):
            paths.append(cm)
        src_dir = os.path.join(repo_root, "crates", crate, "src")
        if os.path.isdir(src_dir):
            for dp, dns, fns in os.walk(src_dir):
                dns.sort()
                for fn in sorted(fns):
                    if fn.endswith(".rs"):
                        rel = os.path.relpath(os.path.join(dp, fn), repo_root)
                        paths.append(rel)
    for rel in [
        "crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs",
        "crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs",
        "crates/aurora-ai/tests/supervisor_sandbox_lifecycle_tests.rs",
        "worker/Makefile",
        "worker/aurora_seal.c",
        "worker/__init__.py",
        "worker/bootstrap.py",
        "worker/main.py",
        "worker/protocol.py",
        "scripts/m10d_cloudlab_run.sh",
        "scripts/m10d_cloudlab_batch.sh",
    ]:
        full = os.path.join(repo_root, rel)
        if not os.path.isfile(full) or os.path.islink(full):
            sys.stderr.write(f"ERROR: required source input missing or symlink: {rel}\n")
            sys.exit(1)
        paths.append(rel)
    return sorted(set(paths))

def untracked_sources_hash():
    raw = git_bytes("ls-files", "--others", "--exclude-standard", "-z", "--", "crates", "worker", "scripts")
    entries = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        rel = item.decode("utf-8")
        if "__pycache__/" in rel or rel.endswith(".pyc") or rel.startswith("target/"):
            continue
        full = os.path.join(repo_root, rel)
        if os.path.isfile(full) and not os.path.islink(full):
            entries.append(f"{sha256_file(full)}  {rel}\n")
    entries.sort()
    return sha256_bytes("".join(entries).encode("utf-8"))

kv = {}
src_hashes = {}
test_bins = {}
art_hashes = {}
with open(manifest_path, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, 1):
        line = raw.rstrip("\n")
        if not line:
            continue
        if line.startswith("src_sha256 "):
            parts = line.split(" ", 2)
            if len(parts) != 3:
                sys.stderr.write(f"ERROR: malformed src_sha256 line {lineno}\n")
                sys.exit(1)
            src_hashes[parts[2]] = parts[1]
        elif line.startswith("test_bin "):
            parts = line.split(" ", 2)
            if len(parts) != 3:
                sys.stderr.write(f"ERROR: malformed test_bin line {lineno}\n")
                sys.exit(1)
            if parts[1] in test_bins:
                sys.stderr.write(f"ERROR: duplicate test_bin entry for {parts[1]}\n")
                sys.exit(1)
            test_bins[parts[1]] = parts[2]
        elif line.startswith("artifact_sha256 "):
            parts = line.split(" ", 2)
            if len(parts) != 3:
                sys.stderr.write(f"ERROR: malformed artifact_sha256 line {lineno}\n")
                sys.exit(1)
            art_hashes[parts[2]] = parts[1]
        elif "=" in line:
            k, v = line.split("=", 1)
            kv[k] = v
        else:
            sys.stderr.write(f"ERROR: unrecognized manifest line {lineno}: {line}\n")
            sys.exit(1)

if kv.get("manifest_format") != "aurora-m10d-build-provenance-v1":
    sys.stderr.write(f"ERROR: invalid manifest_format: {kv.get('manifest_format')}\n")
    sys.exit(1)

cur_head = git_bytes("rev-parse", "HEAD").decode("utf-8").strip()
cur_staged = sha256_bytes(git_bytes("diff", "--cached"))
cur_unstaged = sha256_bytes(git_bytes("diff"))
cur_untracked = untracked_sources_hash()

for label, expected, actual in [
    ("git_head", kv.get("git_head"), cur_head),
    ("git_staged_diff_sha256", kv.get("git_staged_diff_sha256"), cur_staged),
    ("git_unstaged_diff_sha256", kv.get("git_unstaged_diff_sha256"), cur_unstaged),
    ("git_untracked_sources_sha256", kv.get("git_untracked_sources_sha256"), cur_untracked),
]:
    if expected != actual:
        sys.stderr.write(f"ERROR: provenance mismatch for {label}: manifest={expected} actual={actual}\n")
        sys.exit(1)

cur_src_files = collect_source_files()
if sorted(src_hashes.keys()) != cur_src_files:
    missing = sorted(set(src_hashes.keys()) - set(cur_src_files))
    extra = sorted(set(cur_src_files) - set(src_hashes.keys()))
    sys.stderr.write(f"ERROR: source file set mismatch: missing={missing} extra={extra}\n")
    sys.exit(1)
for rel in cur_src_files:
    actual = sha256_file(os.path.join(repo_root, rel))
    if src_hashes[rel] != actual:
        sys.stderr.write(f"ERROR: source hash mismatch for {rel}: manifest={src_hashes[rel]} actual={actual}\n")
        sys.exit(1)

required_targets = [
    "m10d_env_c_live_cgroup_tests",
    "m10c_end_to_end_sandbox_tests",
    "supervisor_sandbox_lifecycle_tests",
]
if sorted(test_bins.keys()) != sorted(required_targets):
    sys.stderr.write(f"ERROR: test_bin target set mismatch: {sorted(test_bins.keys())}\n")
    sys.exit(1)

required_fixed = [
    os.path.realpath(os.path.join(repo_root, p))
    for p in [
        "target/debug/aurora-worker-launcher",
        "target/debug/aurora-dummy-probe",
        "worker/aurora_seal.so",
        "worker/__init__.py",
        "worker/bootstrap.py",
        "worker/main.py",
        "worker/protocol.py",
    ]
]
expected_arts = set(required_fixed) | set(test_bins.values())
if set(art_hashes.keys()) != expected_arts:
    sys.stderr.write("ERROR: artifact_sha256 set does not match required runtime + test binaries\n")
    sys.exit(1)

for path, exp_hash in sorted(art_hashes.items()):
    if not os.path.isfile(path) or os.path.islink(path):
        sys.stderr.write(f"ERROR: artifact missing or symlink: {path}\n")
        sys.exit(1)
    actual = sha256_file(path)
    if actual != exp_hash:
        sys.stderr.write(f"ERROR: artifact hash mismatch for {path}: manifest={exp_hash} actual={actual}\n")
        sys.exit(1)

for tgt in required_targets:
    exe = test_bins[tgt]
    if not os.access(exe, os.X_OK):
        sys.stderr.write(f"ERROR: test binary not executable: {exe}\n")
        sys.exit(1)
for bpath in required_fixed[:2]:
    if not os.access(bpath, os.X_OK):
        sys.stderr.write(f"ERROR: runtime binary not executable: {bpath}\n")
        sys.exit(1)

with open(out_bins, "w", encoding="utf-8") as f:
    for tgt in required_targets:
        f.write(f"{tgt}\t{test_bins[tgt]}\n")
PY
    then
        die "Build-provenance manifest verification failed: $manifest_path"
    fi
}

if [[ -n "$WRITE_PROVENANCE_PATH" ]]; then
    write_provenance_manifest "$REPO_ROOT" "$WRITE_PROVENANCE_PATH"
    exit 0
fi

# ---------------------------------------------------------------------------
# Argument & opt-in checks (fail closed before touching logs or cgroups)
# ---------------------------------------------------------------------------
[[ -x "$HARNESS" ]] || die "Harness script not executable: $HARNESS"
[[ "${AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS:-}" == "1" ]] || die "Refusing to run live batch without AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"
[[ -n "$PROVENANCE_MANIFEST" ]] || die "Explicit --provenance-manifest is required for live batch execution"
[[ "$EXPECTED_UID" =~ ^[0-9]+$ ]] || die "--expected-uid must be a non-negative integer: $EXPECTED_UID"
[[ "$EXPECTED_GID" =~ ^[0-9]+$ ]] || die "--expected-gid must be a non-negative integer: $EXPECTED_GID"
[[ -n "$DELEGATED_ROOT" ]] || die "Explicit --delegated-root is required"
[[ "$DELEGATED_ROOT" == /* ]] || die "--delegated-root must be an absolute path: $DELEGATED_ROOT"
[[ "$DELEGATED_ROOT" != "$CGROUP_FS" ]] || die "--delegated-root cannot be the cgroup filesystem root"
[[ "$DELEGATED_ROOT" == "$CGROUP_FS"/* ]] || die "--delegated-root must reside under $CGROUP_FS"

# Validate canonical log path BEFORE creating any directory.
# Rejects /tmp, anywhere under $cgroup_fs (default /sys/fs/cgroup), inside $real_delegated,
# or any already-existing path/symlink. Creates the validated directory atomically with 0700.
validate_and_create_batch_log_dir() {
    local requested_log_dir="$1"
    local using_default="$2"
    local real_delegated="$3"
    local cgroup_fs="$4"
    local tmp_fs="${5:-/tmp}"

    [[ "$requested_log_dir" == /* ]] || { echo "[m10d-batch] ERROR: --log-dir must be an absolute path: $requested_log_dir" >&2; return 1; }
    local normalized="${requested_log_dir%/}"
    [[ -n "$normalized" ]] || { echo "[m10d-batch] ERROR: --log-dir cannot be filesystem root" >&2; return 1; }

    local parent_raw base_name real_cgroup_fs real_tmp_fs
    parent_raw="$(dirname -- "$normalized")"
    base_name="$(basename -- "$normalized")"
    if [[ -z "$base_name" || "$base_name" == "." || "$base_name" == ".." || "$base_name" == "/" ]]; then
        echo "[m10d-batch] ERROR: Invalid basename '$base_name' in --log-dir: $requested_log_dir" >&2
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

    check_path_safe() {
        local p="$1"
        if [[ "$p" == "$tmp_fs" || "$p" == "$tmp_fs"/* || "$p" == "$real_tmp_fs" || "$p" == "$real_tmp_fs"/* ]]; then
            echo "[m10d-batch] ERROR: Persistent log directory must not reside under $tmp_fs: $p" >&2
            return 1
        fi
        if [[ "$p" == "$cgroup_fs" || "$p" == "$cgroup_fs"/* || "$p" == "$real_cgroup_fs" || "$p" == "$real_cgroup_fs"/* ]]; then
            echo "[m10d-batch] ERROR: Persistent log directory must not reside under $cgroup_fs: $p" >&2
            return 1
        fi
        if [[ "$p" == "$real_delegated" || "$p" == "$real_delegated"/* ]]; then
            echo "[m10d-batch] ERROR: Persistent log directory must not reside inside delegated root: $p" >&2
            return 1
        fi
        return 0
    }

    local real_parent=""
    local create_default_parent=0
    if [[ "$using_default" -eq 1 ]]; then
        local home_dir real_home default_parent
        home_dir="$(dirname -- "$parent_raw")"
        real_home="$(realpath -e -- "$home_dir" 2>/dev/null || true)"
        if [[ -z "$real_home" || ! -d "$real_home" ]]; then
            echo "[m10d-batch] ERROR: Default HOME directory does not exist or cannot be resolved: $home_dir" >&2
            return 1
        fi
        check_path_safe "$real_home" || return 1
        default_parent="${real_home%/}/$(basename -- "$parent_raw")"
        if [[ -e "$default_parent" || -L "$default_parent" ]]; then
            if [[ ! -d "$default_parent" || -L "$default_parent" ]]; then
                echo "[m10d-batch] ERROR: Default log parent must be a real directory (not symlink/file): $default_parent" >&2
                return 1
            fi
            real_parent="$(realpath -e -- "$default_parent" 2>/dev/null || true)"
            [[ -n "$real_parent" ]] || { echo "[m10d-batch] ERROR: Cannot resolve default log parent: $default_parent" >&2; return 1; }
        else
            real_parent="$default_parent"
            create_default_parent=1
        fi
        check_path_safe "$real_parent" || return 1
    else
        real_parent="$(realpath -e -- "$parent_raw" 2>/dev/null || true)"
        if [[ -z "$real_parent" || ! -d "$real_parent" ]]; then
            echo "[m10d-batch] ERROR: Parent directory for explicit --log-dir must already exist: $parent_raw" >&2
            return 1
        fi
        check_path_safe "$real_parent" || return 1
    fi

    local candidate="${real_parent%/}/${base_name}"
    check_path_safe "$candidate" || return 1

    if [[ -e "$normalized" || -L "$normalized" || -e "$candidate" || -L "$candidate" ]]; then
        echo "[m10d-batch] ERROR: Batch log directory already exists (refusing to reuse): $candidate" >&2
        return 1
    fi

    if [[ "$create_default_parent" -eq 1 ]]; then
        mkdir -m 700 -- "$real_parent" || { echo "[m10d-batch] ERROR: Failed creating default log parent: $real_parent" >&2; return 1; }
    fi
    mkdir -m 700 -- "$candidate" || { echo "[m10d-batch] ERROR: Failed creating fresh batch log directory atomically: $candidate" >&2; return 1; }

    local real_created
    real_created="$(realpath -e -- "$candidate" 2>/dev/null || true)"
    if [[ -z "$real_created" || "$real_created" != "$candidate" || ! -d "$real_created" || -L "$real_created" ]]; then
        echo "[m10d-batch] ERROR: Created log directory failed canonical verification (got '$real_created', expected '$candidate')" >&2
        return 1
    fi
    check_path_safe "$real_created" || return 1
    printf '%s\n' "$real_created"
}

USING_DEFAULT_LOG_DIR=0
if [[ -z "$LOG_DIR" ]]; then
    [[ -n "${HOME:-}" ]] || die "HOME is unset; pass explicit --log-dir outside /tmp and /sys/fs/cgroup"
    USING_DEFAULT_LOG_DIR=1
    LOG_DIR="${HOME%/}/aurora-m10d-logs/$BATCH_ID"
fi
[[ "$LOG_DIR" == /* ]] || die "--log-dir must be an absolute path: $LOG_DIR"

# Validate delegated root path canonicalization early (does NOT reject populated parent).
REAL_DELEGATED="$(realpath -e -- "$DELEGATED_ROOT" 2>/dev/null || true)"
[[ -n "$REAL_DELEGATED" ]] || die "Delegated root does not exist: $DELEGATED_ROOT"
[[ "$REAL_DELEGATED" == "$DELEGATED_ROOT" ]] || die "Delegated root must be canonical without symlinks (got '$DELEGATED_ROOT', resolved '$REAL_DELEGATED')"
[[ -d "$REAL_DELEGATED" && ! -L "$REAL_DELEGATED" ]] || die "Delegated root must be a real directory"
PARENT_CG="$(dirname -- "$REAL_DELEGATED")"

REAL_LOG_DIR="$(validate_and_create_batch_log_dir "$LOG_DIR" "$USING_DEFAULT_LOG_DIR" "$REAL_DELEGATED" "$CGROUP_FS" "/tmp")" || exit 1

SUMMARY_TSV="$REAL_LOG_DIR/summary.tsv"
SUMMARY_TXT="$REAL_LOG_DIR/summary.txt"
PREFLIGHT_LOG="$REAL_LOG_DIR/preflight.log"
BASELINE_DELEGATED_DESC="$REAL_LOG_DIR/baseline-delegated-descendants.txt"
BASELINE_PARENT="$REAL_LOG_DIR/baseline-parent-entries.txt"
BASELINE_PARENT_EXT="$REAL_LOG_DIR/baseline-parent-ext-siblings.txt"
FINAL_DIAG="$REAL_LOG_DIR/final-diagnostics.txt"

# ---------------------------------------------------------------------------
# Helpers: version parsing, cgroup events, cleanup classification, diagnostics
# ---------------------------------------------------------------------------

# Strictly parses the systemd user-manager Version property (single-line only).
# Accepts e.g. "255", "255.4-1ubuntu8.19", "253.7-1", "256~rc1",
# "255 (255.4-1ubuntu8.19)", or "systemd 255 (255.4-1ubuntu8.19)".
# Prints the major integer on stdout and returns 0, or returns non-zero.
parse_systemd_manager_major() {
    local raw="$1"
    # Reject empty or multi-line values.
    [[ -n "$raw" ]] || return 1
    local line_count
    line_count="$(printf '%s\n' "$raw" | wc -l)"
    [[ "$line_count" -eq 1 ]] || return 1
    # Trim leading/trailing horizontal whitespace.
    local trimmed
    trimmed="$(printf '%s' "$raw" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ -n "$trimmed" ]] || return 1

    if [[ "$trimmed" =~ ^systemd[[:space:]]+([0-9]+)([.~+[:space:]-].*)?$ ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
        return 0
    fi
    if [[ "$trimmed" =~ ^([0-9]+)([.~+[:space:]-].*)?$ ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
        return 0
    fi
    return 1
}

parse_events_populated() {
    local events_file="$1"
    [[ -r "$events_file" ]] || { echo "UNREADABLE"; return 0; }
    awk '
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
    ' "$events_file"
}

# Consistent cgroup-directory descendant manifest: directories only (-type d),
# relative paths under $dir, full recursive depth, control-char rejected, sorted.
# Fail closed: writes to a temp file, checks find+validator status, and renames only on success.
SAFE_MANIFEST_PY='
import sys
mode = sys.argv[1]
data = sys.stdin.buffer.read()
parts = data.split(b"\0")
if parts and parts[-1] == b"":
    parts.pop()
records = []
for raw in parts:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        sys.stderr.write("ERROR: non-UTF-8 path encountered\n")
        sys.exit(2)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        sys.stderr.write(f"ERROR: control character in path: {s!r}\n")
        sys.exit(2)
    records.append(s)
records.sort()
for r in records:
    sys.stdout.write(r + "\n")
'

list_cgroup_descendants() {
    local dir="$1"
    local out_file="$2"
    local tmp_file="${out_file}.tmp.$$"
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    rm -f "$tmp_file"
    if ! (
        set -euo pipefail
        find "$dir" -mindepth 1 -type d -printf '%P\0' \
            | python3 -c "$SAFE_MANIFEST_PY" rel > "$tmp_file"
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

list_direct_dirs() {
    local dir="$1"
    local out_file="$2"
    local tmp_file="${out_file}.tmp.$$"
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    rm -f "$tmp_file"
    if ! (
        set -euo pipefail
        find "$dir" -mindepth 1 -maxdepth 1 -type d -printf '%f\0' \
            | python3 -c "$SAFE_MANIFEST_PY" name > "$tmp_file"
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

list_ext_siblings() {
    local dir="$1"
    local out_file="$2"
    local tmp_file="${out_file}.tmp.$$"
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    rm -f "$tmp_file"
    if ! (
        set -euo pipefail
        find "$dir" -mindepth 1 -maxdepth 1 -type d -name 'adv-e4-ext-sibling-*' -printf '%f\0' \
            | python3 -c "$SAFE_MANIFEST_PY" name > "$tmp_file"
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

# ---------------------------------------------------------------------------
# Pass A: Exclusive delegated-root flock locking (shared with harness)
# ---------------------------------------------------------------------------
validate_and_ensure_lock_dir() {
    local requested_lock_dir="$1"
    local real_delegated="$2"
    local cgroup_fs="$3"
    local tmp_fs="${4:-/tmp}"

    [[ "$requested_lock_dir" == /* ]] || { echo "[m10d-batch] ERROR: Lock directory must be an absolute path: $requested_lock_dir" >&2; return 1; }
    local normalized="${requested_lock_dir%/}"
    [[ -n "$normalized" ]] || { echo "[m10d-batch] ERROR: Lock directory cannot be filesystem root" >&2; return 1; }

    local parent_raw base_name real_cgroup_fs real_tmp_fs
    parent_raw="$(dirname -- "$normalized")"
    base_name="$(basename -- "$normalized")"
    if [[ -z "$base_name" || "$base_name" == "." || "$base_name" == ".." || "$base_name" == "/" ]]; then
        echo "[m10d-batch] ERROR: Invalid basename '$base_name' in lock dir: $requested_lock_dir" >&2
        return 1
    fi

    real_cgroup_fs="$cgroup_fs"
    [[ -e "$cgroup_fs" ]] && real_cgroup_fs="$(realpath -e -- "$cgroup_fs" 2>/dev/null || echo "$cgroup_fs")"
    real_tmp_fs="$tmp_fs"
    [[ -e "$tmp_fs" ]] && real_tmp_fs="$(realpath -e -- "$tmp_fs" 2>/dev/null || echo "$tmp_fs")"

    check_lock_path_safe() {
        local p="$1"
        if [[ "$p" == "$tmp_fs" || "$p" == "$tmp_fs"/* || "$p" == "$real_tmp_fs" || "$p" == "$real_tmp_fs"/* ]]; then
            echo "[m10d-batch] ERROR: Lock directory must not reside under $tmp_fs ($p)" >&2
            return 1
        fi
        if [[ "$p" == "$cgroup_fs" || "$p" == "$cgroup_fs"/* || "$p" == "$real_cgroup_fs" || "$p" == "$real_cgroup_fs"/* ]]; then
            echo "[m10d-batch] ERROR: Lock directory must not reside under $cgroup_fs ($p)" >&2
            return 1
        fi
        if [[ "$p" == "$real_delegated" || "$p" == "$real_delegated"/* ]]; then
            echo "[m10d-batch] ERROR: Lock directory must not reside inside delegated root ($p)" >&2
            return 1
        fi
        return 0
    }

    if [[ "$LOCK_DIR_DEFAULT" -eq 1 && ! -e "$parent_raw" && ! -L "$parent_raw" ]]; then
        local gp_raw real_gp gp_child
        gp_raw="$(dirname -- "$parent_raw")"
        real_gp="$(realpath -e -- "$gp_raw" 2>/dev/null || true)"
        [[ -n "$real_gp" && -d "$real_gp" ]] || { echo "[m10d-batch] ERROR: Default lock ancestor missing: $gp_raw" >&2; return 1; }
        check_lock_path_safe "$real_gp" || return 1
        gp_child="${real_gp%/}/$(basename -- "$parent_raw")"
        check_lock_path_safe "$gp_child" || return 1
        mkdir -m 700 -- "$gp_child" || { echo "[m10d-batch] ERROR: Failed creating default lock parent: $gp_child" >&2; return 1; }
    fi

    local real_parent
    real_parent="$(realpath -e -- "$parent_raw" 2>/dev/null || true)"
    if [[ -z "$real_parent" || ! -d "$real_parent" ]]; then
        echo "[m10d-batch] ERROR: Immediate parent directory for lock dir must exist and be a real directory: $parent_raw" >&2
        return 1
    fi
    check_lock_path_safe "$real_parent" || return 1

    local candidate="${real_parent%/}/${base_name}"
    check_lock_path_safe "$candidate" || return 1

    if [[ -L "$normalized" || -L "$candidate" ]]; then
        echo "[m10d-batch] ERROR: Lock directory must not be a symlink: $candidate" >&2
        return 1
    fi
    if [[ -e "$normalized" || -e "$candidate" ]]; then
        if [[ ! -d "$candidate" || -L "$candidate" ]]; then
            echo "[m10d-batch] ERROR: Existing lock path is not a real directory: $candidate" >&2
            return 1
        fi
    else
        mkdir -m 700 -- "$candidate" || { echo "[m10d-batch] ERROR: Failed creating lock directory: $candidate" >&2; return 1; }
    fi

    local real_lock_dir dir_uid dir_mode my_uid
    real_lock_dir="$(realpath -e -- "$candidate" 2>/dev/null || true)"
    if [[ -z "$real_lock_dir" || "$real_lock_dir" != "$candidate" || ! -d "$real_lock_dir" || -L "$real_lock_dir" ]]; then
        echo "[m10d-batch] ERROR: Lock directory failed canonical verification: $candidate" >&2
        return 1
    fi
    check_lock_path_safe "$real_lock_dir" || return 1

    my_uid="$(id -u)"
    dir_uid="$(stat -c '%u' -- "$real_lock_dir")"
    dir_mode="$(stat -c '%a' -- "$real_lock_dir")"
    if [[ "$dir_uid" != "$my_uid" ]]; then
        echo "[m10d-batch] ERROR: Lock directory owned by uid=$dir_uid (expected effective uid=$my_uid): $real_lock_dir" >&2
        return 1
    fi
    if [[ "$dir_mode" != "700" ]]; then
        echo "[m10d-batch] ERROR: Lock directory must have exact private mode 0700 (got $dir_mode): $real_lock_dir" >&2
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
            echo "[m10d-batch] ERROR: Unsupported or non-local lock filesystem '$fs_type' at $real_lock_dir (refusing NFS/tmpfs/FUSE/unknown)" >&2
            return 1
            ;;
    esac

    command -v flock >/dev/null 2>&1 || { echo "[m10d-batch] ERROR: flock binary unavailable" >&2; return 1; }
    command -v python3 >/dev/null 2>&1 || { echo "[m10d-batch] ERROR: python3 unavailable for safe O_NOFOLLOW lock operations" >&2; return 1; }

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

refuse_quarantined_owner_marker() {
    local owner_file="$1"
    local real_delegated="$2"
    local reason="${3:-existing owner metadata marker}"
    echo "[m10d-batch] ERROR: QUARANTINED — refusing to acquire delegated-root lock for $real_delegated ($reason): $owner_file" >&2
    if [[ -L "$owner_file" ]]; then
        echo "[m10d-batch] Owner marker is a symlink (not following or modifying)." >&2
    elif [[ -f "$owner_file" && -r "$owner_file" ]]; then
        echo "[m10d-batch] Owner marker summary (read-only):" >&2
        sed -n '1,12p' -- "$owner_file" 2>/dev/null | sed 's/^/  /' >&2 || true
    else
        echo "[m10d-batch] Owner marker is unreadable or not a regular file (malformed/quarantined)." >&2
    fi
    echo "[m10d-batch] Manual inspection and recovery required: confirm no active Aurora runner, watchdog, or worker scopes/processes remain, inspect delegated root state, and remove $owner_file manually only after verifying quiescence. Do not expect automatic recovery." >&2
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

acquire_batch_lock() {
    local lock_file="$1"
    local real_delegated="$2"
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

    local my_uid file_uid file_mode
    [[ -f "$lock_file" && ! -L "$lock_file" ]] || die "Lock file must be a regular non-symlink file: $lock_file"
    my_uid="$(id -u)"
    file_uid="$(stat -c '%u' -- "$lock_file")"
    file_mode="$(stat -c '%a' -- "$lock_file")"
    [[ "$file_uid" == "$my_uid" ]] || die "Lock file owned by uid=$file_uid (expected effective uid=$my_uid)"
    [[ "$file_mode" == "600" ]] || die "Lock file must have exact private mode 0600 (got $file_mode)"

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
    if ! write_lock_owner_metadata_safe "$owner_file" "$token" "$real_delegated" "batch" "$BASHPID" "$dev_ino" "$ts"; then
        exec 9>&-
        if [[ -e "$owner_file" || -L "$owner_file" ]]; then
            refuse_quarantined_owner_marker "$owner_file" "$real_delegated" "owner marker appeared during creation"
            exit 1
        fi
        die "Failed writing lock owner metadata safely: $owner_file"
    fi
    local created_uid created_mode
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

verify_batch_scopes_quiescent() {
    local attempt scopes
    for attempt in $(seq 1 50); do
        if ! scopes="$(list_active_test_owned_scopes 2>/dev/null)"; then
            return 1
        fi
        if [[ -z "$scopes" ]]; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

on_batch_signal() {
    local sig_rc="$1"
    BATCH_SIGNAL_RC="$sig_rc"
    trap '' INT TERM
    echo "[m10d-batch] Received termination signal (rc=$sig_rc); forwarding to active harness and aborting batch" >&2
    on_batch_exit "$sig_rc"
}

on_batch_exit() {
    local rc="${1:-$?}"
    if [[ "$BATCH_EXIT_RAN" -eq 1 ]]; then
        return
    fi
    BATCH_EXIT_RAN=1
    trap '' INT TERM
    if [[ "$BATCH_SIGNAL_RC" -ne 0 ]]; then
        rc="$BATCH_SIGNAL_RC"
    fi

    if [[ -n "$ACTIVE_HARNESS_PID" ]] && kill -0 "$ACTIVE_HARNESS_PID" 2>/dev/null; then
        kill -TERM "$ACTIVE_HARNESS_PID" 2>/dev/null || true
        wait "$ACTIVE_HARNESS_PID" 2>/dev/null || true
    fi
    ACTIVE_HARNESS_PID=""

    local batch_scopes_quiescent="OK"
    if ! verify_batch_scopes_quiescent; then
        batch_scopes_quiescent="FAILED"
        echo "[m10d-batch] ERROR: test-owned systemd scopes could not be verified quiescent before lock release" >&2
        if [[ "$rc" -eq 0 ]]; then
            rc=1
        fi
    fi

    if [[ -n "${SUMMARY_TXT:-}" && -n "${REAL_LOG_DIR:-}" && -d "${REAL_LOG_DIR:-}" && "$BATCH_SIGNAL_RC" -ne 0 ]]; then
        {
            echo "================================================================================"
            echo "Aurora OS M10d Environment C CloudLab Batch ABORTED BY SIGNAL (rc=$rc)"
            echo "================================================================================"
            echo "Batch ID:               $BATCH_ID"
            echo "Delegated Root:         $REAL_DELEGATED"
            echo "Log Directory:          $REAL_LOG_DIR"
            echo "Overall Result:         FAIL (ABORTED_BY_SIGNAL)"
            echo "Scopes Quiescent:       $batch_scopes_quiescent"
            echo "================================================================================"
        } | tee -a "$SUMMARY_TXT" >&2 || true
    fi

    if [[ "$batch_scopes_quiescent" == "OK" ]]; then
        release_owned_lock_if_acquired
    else
        if [[ -n "$LOCK_OWNER_FILE" && -f "$LOCK_OWNER_FILE" && ! -L "$LOCK_OWNER_FILE" ]]; then
            echo "state=UNQUIESCED_EXIT" >> "$LOCK_OWNER_FILE" 2>/dev/null || true
        fi
        echo "[m10d-batch] ERROR: refusing clean lock release because scopes_quiescent=FAILED" >&2
    fi
    exit "$rc"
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

# ---------------------------------------------------------------------------
# Pass B helper: backend-aware cgroup.subtree_control snapshot & invariant
# ---------------------------------------------------------------------------
read_subtree_control_tokens() {
    local cg_root="$1"
    local out_file="$2"
    local ctrl_file="${cg_root}/cgroup.subtree_control"
    local tmp_file="${out_file}.tmp.$$"
    [[ -d "$cg_root" && ! -L "$cg_root" && -f "$ctrl_file" && ! -L "$ctrl_file" && -r "$ctrl_file" ]] || return 1
    rm -f "$tmp_file"
    if ! python3 - "$ctrl_file" "$tmp_file" <<'PY'
import re, sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as f:
    raw = f.read()
tokens = raw.split()
for tok in tokens:
    if not re.match(r"^[a-z0-9_]+$", tok):
        sys.stderr.write(f"ERROR: malformed controller token {tok!r} in {src}\n")
        sys.exit(2)
with open(dst, "w", encoding="utf-8") as f:
    for tok in sorted(set(tokens)):
        f.write(tok + "\n")
PY
    then
        rm -f "$tmp_file"
        return 1
    fi
    if ! mv -f -- "$tmp_file" "$out_file"; then
        rm -f "$tmp_file"
        return 1
    fi
    return 0
}

verify_subtree_control_invariant() {
    local backend="$1"
    local before_file="$2"
    local after_file="$3"
    [[ -f "$before_file" && -r "$before_file" && -f "$after_file" && -r "$after_file" ]] || {
        echo "subtree_control evidence file missing or unreadable"
        return 1
    }

    local removed added
    if ! removed="$(compare_sorted_manifests -23 "$before_file" "$after_file" 2>/dev/null)"; then
        echo "subtree_control comm failed (before vs after removed)"
        return 1
    fi
    if ! added="$(compare_sorted_manifests -13 "$before_file" "$after_file" 2>/dev/null)"; then
        echo "subtree_control comm failed (before vs after added)"
        return 1
    fi

    case "$backend" in
        delegated)
            if [[ -n "$removed" ]]; then
                echo "delegated subtree_control dropped pre-existing controllers: $(tr '\n' ',' <<< "$removed" | sed 's/,$//')"
                return 1
            fi
            local req
            for req in cpu memory pids; do
                if ! grep -qx "$req" "$after_file"; then
                    echo "delegated subtree_control missing required controller '$req' after test"
                    return 1
                fi
            done
            if [[ -n "$added" ]]; then
                local tok
                while IFS= read -r tok; do
                    [[ -n "$tok" ]] || continue
                    case "$tok" in
                        cpu|memory|pids) ;;
                        *)
                            echo "delegated subtree_control gained unexpected controller: $tok"
                            return 1
                            ;;
                    esac
                done <<< "$added"
            fi
            return 0
            ;;
        systemd)
            if [[ -n "$removed" || -n "$added" ]]; then
                echo "systemd test modified delegated root subtree_control (removed=[$(tr '\n' ',' <<< "$removed" | sed 's/,$//')] added=[$(tr '\n' ',' <<< "$added" | sed 's/,$//')])"
                return 1
            fi
            return 0
            ;;
        *)
            echo "unknown backend '$backend' for subtree_control check"
            return 1
            ;;
    esac
}

# Fail-closed wrapper around `LC_ALL=C comm`.
# Checks readability and returns non-zero on any comparison error; never treats a failed
# comparison as empty/equal output.
compare_sorted_manifests() {
    local mode="$1"
    local left_file="$2"
    local right_file="$3"
    [[ -f "$left_file" && -r "$left_file" && -f "$right_file" && -r "$right_file" ]] || return 1
    LC_ALL=C comm "$mode" "$left_file" "$right_file"
}

# Diagnostic-only best-effort scope listing (never used for authoritative invariants).
list_test_owned_scopes_diagnostic() {
    systemctl --user list-units --all --no-pager --no-legend \
        'aurora-worker-*.scope' 'aurora-m10d-runner-*.scope' 'aurora-m10d-watchdog-*.scope' 2>/dev/null || true
}

# Authoritative query for active test-owned systemd user scopes.
# Separates systemctl execution from filtering so a failed query returns non-zero.
# Returns 0 with empty stdout ONLY when systemctl succeeds and no matching active scopes exist.
list_active_test_owned_scopes() {
    local units_raw
    if ! units_raw="$(systemctl --user list-units --all --no-pager --no-legend \
        'aurora-worker-*.scope' 'aurora-m10d-runner-*.scope' 'aurora-m10d-watchdog-*.scope' 2>&1)"; then
        printf '%s\n' "$units_raw" >&2
        return 1
    fi
    if [[ -z "$units_raw" ]]; then
        return 0
    fi
    printf '%s\n' "$units_raw" | awk 'NF > 0 && $3 != "inactive" { print $0 }'
}

# Strict semantic parser & integrity validator for harness-cleanup-actions.log:
#   - Must be readable and non-empty.
#   - Must contain exactly one valid header as the FIRST non-blank record:
#       # harness-cleanup-actions run_id=<id> ts=<ts> delegated_root=<root>
#     matching optional expected_root and expected_run_id when provided.
#   - Must contain exactly one valid completion record as the FINAL non-comment/non-blank line:
#       COMPLETE run_id=<id> ts=<ts> observed_found=<N> interventions=<M> dirty=<K>
#     whose run_id and counts match the header and actual parsed records.
#   - Rejects headers appearing after actions or after COMPLETE, and rejects records after COMPLETE.
#   - "FOUND path=<p> populated=<v>": observation only (does NOT count as cleanup action).
#   - "CGROUP_KILL_WRITTEN path=<p>", "POPULATED_CLEARED path=<p>", "RMDIR_OK path=<p>":
#     actual successful harness intervention -> triggers CLEANED_BY_HARNESS.
#   - "SKIPPED_*", "*_FAILED", malformed lines, or unrecognized actions -> triggers DIRTY.
# Prints: "<interventions_count>|<dirty_count>|<dirty_detail>"
parse_cleanup_actions() {
    local actions_file="$1"
    local expected_root="${2:-}"
    local expected_run_id="${3:-}"
    if [[ ! -f "$actions_file" || ! -r "$actions_file" ]]; then
        echo "0|1|UNREADABLE_ACTION_LOG"
        return 1
    fi
    if [[ ! -s "$actions_file" ]]; then
        echo "0|1|EMPTY_ACTION_LOG"
        return 0
    fi
    awk -v exp_root="$expected_root" -v exp_run_id="$expected_run_id" '
        function add_dirty(tok) {
            dirty++
            detail = (detail == "" ? tok : detail "," tok)
        }
        /^[[:space:]]*$/ { next }
        /^# harness-cleanup-actions / {
            header_count++
            if (complete_count > 0) {
                add_dirty("HEADER_AFTER_COMPLETE")
                record_after_complete = 1
            } else if (seen_action_record) {
                add_dirty("HEADER_AFTER_ACTION")
            } else if (first_nonblank_seen) {
                add_dirty("HEADER_NOT_FIRST")
            }
            first_nonblank_seen = 1
            if (NF != 5 || $3 !~ /^run_id=.+/ || $4 !~ /^ts=.+/ || $5 !~ /^delegated_root=.+/) {
                add_dirty("MALFORMED_HEADER")
            } else {
                hdr_run_id = substr($3, 8)
                hdr_root = substr($5, 16)
                if (exp_root != "" && hdr_root != exp_root) {
                    add_dirty("HEADER_ROOT_MISMATCH")
                }
                if (exp_run_id != "" && hdr_run_id != exp_run_id) {
                    add_dirty("HEADER_RUN_ID_MISMATCH")
                }
            }
            next
        }
        /^#/ {
            if (!first_nonblank_seen) {
                first_nonblank_seen = 1
                add_dirty("HEADER_NOT_FIRST")
            }
            next
        }
        {
            if (!first_nonblank_seen) {
                first_nonblank_seen = 1
                add_dirty("HEADER_NOT_FIRST")
            }
            if (complete_count > 0) {
                record_after_complete = 1
            }
            seen_action_record = 1
            action = $1
            if (action == "FOUND") {
                if (NF != 3 || $2 !~ /^path=.+/ || $3 !~ /^populated=.+/) {
                    add_dirty("MALFORMED_FOUND")
                } else {
                    found++
                }
            } else if (action == "CGROUP_KILL_WRITTEN" || action == "POPULATED_CLEARED" || action == "RMDIR_OK") {
                if (NF != 2 || $2 !~ /^path=.+/) {
                    add_dirty("MALFORMED_" action)
                } else {
                    interventions++
                }
            } else if (action == "COMPLETE") {
                complete_count++
                if (NF != 6 || $2 !~ /^run_id=.+/ || $3 !~ /^ts=.+/ || $4 !~ /^observed_found=[0-9]+$/ || $5 !~ /^interventions=[0-9]+$/ || $6 !~ /^dirty=[0-9]+$/) {
                    add_dirty("MALFORMED_COMPLETE")
                } else {
                    complete_valid = 1
                    cmp_run_id = substr($2, 8)
                    cmp_found = substr($4, 16) + 0
                    cmp_interv = substr($5, 15) + 0
                    cmp_dirty = substr($6, 7) + 0
                }
            } else if (action ~ /^SKIPPED_/ || action ~ /_FAILED$/) {
                action_dirty++
                add_dirty(action)
            } else {
                action_dirty++
                add_dirty("UNRECOGNIZED_" action)
            }
        }
        END {
            if (header_count == 0) {
                add_dirty("MISSING_HEADER")
            } else if (header_count > 1) {
                add_dirty("DUPLICATE_HEADER")
            }
            if (complete_count == 0) {
                add_dirty("MISSING_COMPLETE")
            } else if (complete_count > 1) {
                add_dirty("DUPLICATE_COMPLETE")
            } else {
                if (record_after_complete) {
                    add_dirty("RECORD_AFTER_COMPLETE")
                }
                if (complete_valid) {
                    if (hdr_run_id != "" && cmp_run_id != hdr_run_id) {
                        add_dirty("COMPLETE_RUN_ID_MISMATCH")
                    }
                    if (cmp_found != (found+0)) {
                        add_dirty("COMPLETE_FOUND_COUNT_MISMATCH")
                    }
                    if (cmp_interv != (interventions+0)) {
                        add_dirty("COMPLETE_INTERV_COUNT_MISMATCH")
                    }
                    if (cmp_dirty != (action_dirty+0)) {
                        add_dirty("COMPLETE_DIRTY_COUNT_MISMATCH")
                    }
                }
            }
            print (interventions+0) "|" (dirty+0) "|" detail
        }
    ' "$actions_file"
}

# Pure evidence classifier distinguishing:
#   - CLEAN:              post-cleanup invariants pass, manifests valid & complete,
#                         cleanup-action log header + COMPLETE valid, no baseline descendant removed,
#                         no SKIPPED_*/_FAILED/malformed/unrecognized actions,
#                         no unexpected pre-cleanup leaves/descendants, and no harness intervention.
#   - CLEANED_BY_HARNESS: post-cleanup invariants pass and no dirty actions/integrity errors,
#                         BUT pre-cleanup manifests show unexpected leaves/descendants OR harness
#                         performed a successful intervention (CGROUP_KILL_WRITTEN / POPULATED_CLEARED / RMDIR_OK).
#   - DIRTY:              post-cleanup invariants failed, evidence missing/unreadable/incomplete,
#                         comparison failed, baseline descendant removed, missing/invalid header or
#                         COMPLETE record, or any SKIPPED_*/_FAILED/malformed/unrecognized action.
# Note: The watchdog in scripts/m10d_cloudlab_run.sh is strictly read-only telemetry
#       (reads memory.events only); it cannot kill or remove cgroups.
# Prints: "<STATUS>|<reason>"
classify_cleanup_outcome() {
    local post_ok="$1"                 # 0 if post-cleanup invariants passed, else non-zero
    local pre_leaves_file="$2"         # pre-cleanup-worker-leaves.txt
    local pre_desc_file="$3"           # pre-cleanup-descendants.txt
    local cleanup_actions_file="$4"    # harness-cleanup-actions.log
    local baseline_desc_file="$5"      # baseline-delegated-descendants.txt
    local expected_root="${6:-}"
    local expected_run_id="${7:-}"

    if [[ "$post_ok" -ne 0 ]]; then
        echo "DIRTY|post-cleanup invariants failed"
        return 0
    fi

    if [[ ! -f "$pre_leaves_file" || ! -r "$pre_leaves_file" \
        || ! -f "$pre_desc_file" || ! -r "$pre_desc_file" \
        || ! -f "$cleanup_actions_file" || ! -r "$cleanup_actions_file" \
        || ! -f "$baseline_desc_file" || ! -r "$baseline_desc_file" ]]; then
        echo "DIRTY|missing or unreadable pre-cleanup or harness cleanup-action evidence files"
        return 0
    fi

    local action_summary interventions_count dirty_actions_count dirty_detail
    if ! action_summary="$(parse_cleanup_actions "$cleanup_actions_file" "$expected_root" "$expected_run_id")"; then
        echo "DIRTY|cleanup action log parser failed"
        return 0
    fi
    IFS='|' read -r interventions_count dirty_actions_count dirty_detail <<< "$action_summary"

    local missing_pre_desc new_pre_desc pre_leaves_count
    if ! missing_pre_desc="$(compare_sorted_manifests -23 "$baseline_desc_file" "$pre_desc_file" 2>/dev/null)"; then
        echo "DIRTY|comm comparison failed (baseline vs pre-cleanup missing)"
        return 0
    fi
    if ! new_pre_desc="$(compare_sorted_manifests -13 "$baseline_desc_file" "$pre_desc_file" 2>/dev/null)"; then
        echo "DIRTY|comm comparison failed (baseline vs pre-cleanup new)"
        return 0
    fi
    if ! pre_leaves_count="$(awk '{c++} END {print c+0}' "$pre_leaves_file" 2>/dev/null)"; then
        echo "DIRTY|failed reading pre-cleanup worker leaves manifest"
        return 0
    fi

    local dirty_reasons=()
    if [[ -n "$missing_pre_desc" ]]; then
        dirty_reasons+=("baseline_descendants_missing_pre_cleanup=$(tr '\n' ',' <<< "$missing_pre_desc" | sed 's/,$//')")
    fi
    if (( dirty_actions_count > 0 )); then
        dirty_reasons+=("harness_dirty_actions=${dirty_actions_count}(${dirty_detail})")
    fi
    if [[ "${#dirty_reasons[@]}" -gt 0 ]]; then
        local joined_dirty
        joined_dirty="$(IFS=';'; printf '%s' "${dirty_reasons[*]}")"
        echo "DIRTY|${joined_dirty}"
        return 0
    fi

    local harness_reasons=()
    if (( interventions_count > 0 )); then
        harness_reasons+=("harness_interventions=${interventions_count}")
    fi
    if (( pre_leaves_count > 0 )); then
        harness_reasons+=("pre_cleanup_worker_leaves=${pre_leaves_count}")
    fi
    if [[ -n "$new_pre_desc" ]]; then
        harness_reasons+=("pre_cleanup_unexpected_descendants=$(tr '\n' ',' <<< "$new_pre_desc" | sed 's/,$//')")
    fi
    if [[ "${#harness_reasons[@]}" -gt 0 ]]; then
        local joined_harness
        joined_harness="$(IFS=';'; printf '%s' "${harness_reasons[*]}")"
        echo "CLEANED_BY_HARNESS|${joined_harness}"
        return 0
    fi

    echo "CLEAN|test left no unexpected resources and harness performed no cleanup intervention"
}

capture_diagnostics() {
    local out_file="$1"
    local label="$2"
    {
        echo "=== m10d-batch diagnostics label=$label ts=$(date -u +%Y%m%dT%H%M%SZ) ==="
        echo "delegated_root=$REAL_DELEGATED"
        echo "parent_cg=$PARENT_CG"
        if [[ -d "$REAL_DELEGATED" ]]; then
            echo "--- delegated_root/cgroup.procs ---"
            cat "$REAL_DELEGATED/cgroup.procs" 2>&1 || true
            echo "--- delegated_root/cgroup.events ---"
            cat "$REAL_DELEGATED/cgroup.events" 2>&1 || true
            echo "--- delegated_root/cgroup.controllers ---"
            cat "$REAL_DELEGATED/cgroup.controllers" 2>&1 || true
            echo "--- delegated_root/cgroup.subtree_control ---"
            cat "$REAL_DELEGATED/cgroup.subtree_control" 2>&1 || true
            echo "--- delegated_root descendants (all depths, directories only) ---"
            while IFS= read -r d; do
                [[ -n "$d" ]] || continue
                echo "DESCENDANT: $d"
                echo "  cgroup.events: $(tr '\n' ' ' < "$d/cgroup.events" 2>/dev/null || echo '<unreadable>')"
                echo "  cgroup.procs:  $(tr '\n' ' ' < "$d/cgroup.procs" 2>/dev/null || echo '<unreadable>')"
            done < <(find "$REAL_DELEGATED" -mindepth 1 -type d 2>/dev/null | LC_ALL=C sort)
        else
            echo "ERROR: delegated_root does not exist!"
        fi

        echo "--- parent_cg direct directories ---"
        find "$PARENT_CG" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>&1 | sort || true

        echo "--- parent_cg external sentinel pattern (adv-e4-ext-sibling-*) ---"
        local found_ext=0
        for ext in "$PARENT_CG"/adv-e4-ext-sibling-*; do
            [[ -e "$ext" || -L "$ext" ]] || continue
            found_ext=1
            echo "EXT_SENTINEL: $ext"
            echo "  cgroup.events: $(tr '\n' ' ' < "$ext/cgroup.events" 2>/dev/null || echo '<unreadable>')"
            echo "  cgroup.procs:  $(tr '\n' ' ' < "$ext/cgroup.procs" 2>/dev/null || echo '<unreadable>')"
        done
        if [[ "$found_ext" -eq 0 ]]; then
            echo "(none)"
        fi

        echo "--- test-owned systemd user scopes (diagnostic best-effort) ---"
        local units
        units="$(list_test_owned_scopes_diagnostic)"
        if [[ -z "$units" ]]; then
            echo "(none)"
        else
            printf '%s\n' "$units"
            while IFS= read -r line; do
                local unit
                unit="$(awk '{print $1}' <<< "$line")"
                [[ -n "$unit" ]] || continue
                local cg_rel
                cg_rel="$(systemctl --user show -p ControlGroup --value "$unit" 2>/dev/null || true)"
                if [[ -n "$cg_rel" && -d "${CGROUP_FS}${cg_rel}" ]]; then
                    echo "  SCOPE_CG $unit -> ${CGROUP_FS}${cg_rel} procs=[$(tr '\n' ' ' < "${CGROUP_FS}${cg_rel}/cgroup.procs" 2>/dev/null || echo '<unreadable>')]"
                fi
            done <<< "$units"
        fi
    } > "$out_file"
}

check_post_test_invariants() {
    local run_subdir="$1"
    local issues=()

    if [[ ! -d "$REAL_DELEGATED" || -L "$REAL_DELEGATED" ]]; then
        issues+=("delegated_root missing or became symlink: $REAL_DELEGATED")
    else
        local procs pop
        procs="$(cat "$REAL_DELEGATED/cgroup.procs" 2>/dev/null || echo 'UNREADABLE')"
        if [[ -n "$procs" ]]; then
            issues+=("delegated_root/cgroup.procs non-empty: [$procs]")
        fi
        pop="$(parse_events_populated "$REAL_DELEGATED/cgroup.events")"
        if [[ "$pop" != "0" ]]; then
            issues+=("delegated_root/cgroup.events populated state='$pop' (expected '0')")
        fi

        # Verify complete descendant tree (all depths, directories only) matches baseline (fail closed).
        local cur_del
        cur_del="$(mktemp "$REAL_LOG_DIR/.cur-del.XXXXXX")"
        if ! list_cgroup_descendants "$REAL_DELEGATED" "$cur_del"; then
            rm -f "$cur_del"
            issues+=("live descendant scan failed for delegated_root: $REAL_DELEGATED")
        else
            local missing_del new_del
            if ! missing_del="$(compare_sorted_manifests -23 "$BASELINE_DELEGATED_DESC" "$cur_del" 2>/dev/null)"; then
                issues+=("comm comparison failed (baseline vs live delegated descendants missing)")
            elif [[ -n "$missing_del" ]]; then
                issues+=("baseline descendants missing from delegated_root: $(tr '\n' ',' <<< "$missing_del" | sed 's/,$//')")
            fi
            if ! new_del="$(compare_sorted_manifests -13 "$BASELINE_DELEGATED_DESC" "$cur_del" 2>/dev/null)"; then
                issues+=("comm comparison failed (baseline vs live delegated descendants new)")
            elif [[ -n "$new_del" ]]; then
                issues+=("unexpected/leftover descendants in delegated_root: $(tr '\n' ',' <<< "$new_del" | sed 's/,$//')")
            fi
            rm -f "$cur_del"
        fi
    fi

    # Verify all baseline parent siblings remain intact and no new adv-e4-ext-sibling-* leaked (fail closed).
    local cur_par
    cur_par="$(mktemp "$REAL_LOG_DIR/.cur-par.XXXXXX")"
    if ! list_direct_dirs "$PARENT_CG" "$cur_par"; then
        rm -f "$cur_par"
        issues+=("live parent directory scan failed for parent_cg: $PARENT_CG")
    else
        local missing_par
        if ! missing_par="$(compare_sorted_manifests -23 "$BASELINE_PARENT" "$cur_par" 2>/dev/null)"; then
            issues+=("comm comparison failed (baseline vs live parent siblings)")
        elif [[ -n "$missing_par" ]]; then
            issues+=("baseline sibling entries missing from parent_cg ($PARENT_CG): $(tr '\n' ',' <<< "$missing_par" | sed 's/,$//')")
        fi
        rm -f "$cur_par"
    fi

    local cur_ext
    cur_ext="$(mktemp "$REAL_LOG_DIR/.cur-ext.XXXXXX")"
    if ! list_ext_siblings "$PARENT_CG" "$cur_ext"; then
        rm -f "$cur_ext"
        issues+=("live adv-e4-ext-sibling-* scan failed for parent_cg: $PARENT_CG")
    else
        local new_ext
        if ! new_ext="$(compare_sorted_manifests -13 "$BASELINE_PARENT_EXT" "$cur_ext" 2>/dev/null)"; then
            issues+=("comm comparison failed (baseline vs live adv-e4-ext-sibling-*)")
        elif [[ -n "$new_ext" ]]; then
            issues+=("leftover adv-e4-ext-sibling-* under parent_cg: $(tr '\n' ',' <<< "$new_ext" | sed 's/,$//')")
        fi
        rm -f "$cur_ext"
    fi

    # Verify no leftover test-owned systemd scopes (authoritative fail-closed query).
    local leftover_scopes
    if ! leftover_scopes="$(list_active_test_owned_scopes 2>&1)"; then
        issues+=("systemd user scope query failed (cannot verify zero leftover active scopes): $(tr '\n' ';' <<< "$leftover_scopes")")
    elif [[ -n "$leftover_scopes" ]]; then
        issues+=("leftover test-owned systemd user scopes: $(tr '\n' ';' <<< "$leftover_scopes")")
    fi

    # Verify required harness logs, manifest statuses, exact PID-to-ControlGroup matches, credentials, and OOMPolicy.
    if [[ -z "$run_subdir" || ! -f "$run_subdir/harness-meta.log" || ! -r "$run_subdir/harness-meta.log" ]]; then
        issues+=("missing or unreadable harness-meta.log in test log directory '${run_subdir:-<none>}'")
    else
        local meta="$run_subdir/harness-meta.log"
        if ! grep -qE '^run_id=[^[:space:]]+$' "$meta"; then
            issues+=("run_id missing from $meta")
        fi
        for st_key in pre_launch_worker_leaves_status pre_launch_descendants_status pre_cleanup_worker_leaves_status pre_cleanup_descendants_status post_cleanup_descendants_status; do
            if ! grep -qE "^${st_key}=OK$" "$meta"; then
                issues+=("${st_key}=OK missing from $meta (manifest collection failed or incomplete)")
            fi
        done
        if ! grep -qE '^runner_status=OK$' "$meta"; then
            issues+=("runner_status=OK missing from $meta")
        fi
        if ! grep -qE '^scopes_quiescent=OK$' "$meta"; then
            issues+=("scopes_quiescent=OK missing from $meta")
        fi
        if ! grep -qE '^lock_mode=inherited ' "$meta"; then
            issues+=("lock_mode=inherited missing from $meta")
        fi
        local meta_lock_file meta_parent_cg
        meta_lock_file="$(awk '{for(i=1;i<=NF;i++) if($i~/^lock_file=/){print substr($i,11); exit}}' "$meta")"
        if [[ -z "$meta_lock_file" || "$meta_lock_file" != "$LOCK_FILE" ]]; then
            issues+=("lock_file ('$meta_lock_file') does not match batch lock file ('$LOCK_FILE')")
        fi
        meta_parent_cg="$(awk -F= '$1 == "parent_cg" { print substr($0, 11); exit }' "$meta")"
        meta_parent_cg="${meta_parent_cg%/}"
        if [[ -z "$meta_parent_cg" || "$meta_parent_cg" != /* ]]; then
            issues+=("parent_cg missing or invalid in $meta: '$meta_parent_cg'")
        fi
        if ! grep -qE '^watchdog_creds=OK .* checked_pid=[0-9]+$' "$meta"; then
            issues+=("watchdog_creds=OK with checked_pid missing from $meta")
        fi
        if ! grep -qE '^runner_creds=OK .* checked_pid=[0-9]+$' "$meta"; then
            issues+=("runner_creds=OK with checked_pid missing from $meta")
        fi
        if ! grep -qE '(^|[[:space:]])watchdog_oom_policy=continue([[:space:]]|$)' "$meta"; then
            issues+=("watchdog_oom_policy=continue missing from $meta")
        fi
        if ! grep -qE '(^|[[:space:]])runner_oom_policy=continue([[:space:]]|$)' "$meta"; then
            issues+=("runner_oom_policy=continue missing from $meta")
        fi
        local wd_cg wd_unit_cg rn_cg rn_unit_cg del_norm
        del_norm="${REAL_DELEGATED%/}"
        wd_cg="$(awk '{for(i=1;i<=NF;i++) if($i~/^watchdog_cg=/){print substr($i,13); exit}}' "$meta")"
        wd_unit_cg="$(awk '{for(i=1;i<=NF;i++) if($i~/^watchdog_unit_cg=/){print substr($i,18); exit}}' "$meta")"
        rn_cg="$(awk '{for(i=1;i<=NF;i++) if($i~/^runner_cg=/){print substr($i,11); exit}}' "$meta")"
        rn_unit_cg="$(awk '{for(i=1;i<=NF;i++) if($i~/^runner_unit_cg=/){print substr($i,16); exit}}' "$meta")"
        wd_cg="${wd_cg%/}"; wd_unit_cg="${wd_unit_cg%/}"; rn_cg="${rn_cg%/}"; rn_unit_cg="${rn_unit_cg%/}"
        if [[ -z "$wd_cg" || "$wd_cg" != "$wd_unit_cg" ]]; then
            issues+=("watchdog_cg ('$wd_cg') does not match watchdog_unit_cg ('$wd_unit_cg') in $meta")
        fi
        if [[ -z "$rn_cg" || "$rn_cg" != "$rn_unit_cg" ]]; then
            issues+=("runner_cg ('$rn_cg') does not match runner_unit_cg ('$rn_unit_cg') in $meta")
        fi
        if [[ -n "$wd_cg" && -n "$rn_cg" && ( "$wd_cg" == "$rn_cg" || "$rn_cg" == "$wd_cg"/* || "$wd_cg" == "$rn_cg"/* ) ]]; then
            issues+=("runner_cg ('$rn_cg') is not distinct from watchdog_cg ('$wd_cg') in $meta")
        fi
        if [[ -n "$meta_parent_cg" && -n "$wd_cg" && "$wd_cg" == "$meta_parent_cg" ]]; then
            issues+=("watchdog_cg ('$wd_cg') failed to leave parent_cg ('$meta_parent_cg')")
        fi
        if [[ -n "$meta_parent_cg" && -n "$rn_cg" && "$rn_cg" == "$meta_parent_cg" ]]; then
            issues+=("runner_cg ('$rn_cg') failed to leave parent_cg ('$meta_parent_cg')")
        fi
        if [[ -n "$wd_cg" && ( "$wd_cg" == "$del_norm" || "$wd_cg" == "$del_norm"/* ) ]]; then
            issues+=("watchdog_cg ('$wd_cg') resides inside delegated root ('$del_norm')")
        fi
        if [[ -n "$rn_cg" && ( "$rn_cg" == "$del_norm" || "$rn_cg" == "$del_norm"/* ) ]]; then
            issues+=("runner_cg ('$rn_cg') resides inside delegated root ('$del_norm')")
        fi
        for required_log in pre-launch-worker-leaves.txt pre-launch-descendants.txt pre-cleanup-diagnostics.log pre-cleanup-worker-leaves.txt pre-cleanup-descendants.txt harness-cleanup-actions.log post-cleanup-diagnostics.log post-cleanup-descendants.txt watchdog-identity.status; do
            if [[ ! -f "$run_subdir/$required_log" || ! -r "$run_subdir/$required_log" ]]; then
                issues+=("missing or unreadable required harness evidence file: $run_subdir/$required_log")
            fi
        done
        if [[ -f "$run_subdir/pre-launch-worker-leaves.txt" && -s "$run_subdir/pre-launch-worker-leaves.txt" ]]; then
            issues+=("pre-launch-worker-leaves.txt was non-empty in $run_subdir")
        fi
        if [[ -f "$run_subdir/post-cleanup-descendants.txt" && -r "$run_subdir/post-cleanup-descendants.txt" ]]; then
            local post_missing post_new
            if ! post_missing="$(compare_sorted_manifests -23 "$BASELINE_DELEGATED_DESC" "$run_subdir/post-cleanup-descendants.txt" 2>/dev/null)"; then
                issues+=("comm comparison failed (baseline vs post-cleanup-descendants.txt missing)")
            elif [[ -n "$post_missing" ]]; then
                issues+=("post-cleanup-descendants.txt missing baseline descendants: $(tr '\n' ',' <<< "$post_missing" | sed 's/,$//')")
            fi
            if ! post_new="$(compare_sorted_manifests -13 "$BASELINE_DELEGATED_DESC" "$run_subdir/post-cleanup-descendants.txt" 2>/dev/null)"; then
                issues+=("comm comparison failed (baseline vs post-cleanup-descendants.txt new)")
            elif [[ -n "$post_new" ]]; then
                issues+=("post-cleanup-descendants.txt has unexpected descendants: $(tr '\n' ',' <<< "$post_new" | sed 's/,$//')")
            fi
        fi
    fi

    if [[ "${#issues[@]}" -gt 0 ]]; then
        printf '%s\n' "${issues[@]}"
        return 1
    fi
    return 0
}

describe_outcome() {
    local test_rc="$1"
    local cleanup_status="$2"
    if [[ "$test_rc" -eq 0 && "$cleanup_status" == "CLEAN" ]]; then
        echo "test_passed_and_self_cleaned"
    elif [[ "$test_rc" -eq 0 && "$cleanup_status" == "CLEANED_BY_HARNESS" ]]; then
        echo "test_passed_but_harness_had_to_clean_up"
    elif [[ "$test_rc" -eq 0 && "$cleanup_status" == "DIRTY" ]]; then
        echo "test_passed_but_resources_or_invariants_dirty"
    elif [[ "$test_rc" -ne 0 && "$cleanup_status" == "CLEAN" ]]; then
        echo "test_failed_and_self_cleaned"
    elif [[ "$test_rc" -ne 0 && "$cleanup_status" == "CLEANED_BY_HARNESS" ]]; then
        echo "test_failed_harness_recovered_leftovers"
    else
        echo "test_failed_and_resources_or_invariants_dirty"
    fi
}

# ---------------------------------------------------------------------------
# Acquire exclusive batch lock across ALL 6 tests before preflight runs
# ---------------------------------------------------------------------------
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
acquire_batch_lock "$CANON_LOCK_FILE" "$REAL_DELEGATED"
trap 'on_batch_exit $?' EXIT
trap 'on_batch_signal 130' INT
trap 'on_batch_signal 143' TERM

# ---------------------------------------------------------------------------
# Initial batch preflight (before ANY test runs)
# ---------------------------------------------------------------------------
{
    echo "[m10d-batch] START batch_id=$BATCH_ID ts=$BATCH_TS"
    echo "[m10d-batch] repo_root=$REPO_ROOT"
    echo "[m10d-batch] delegated_root=$REAL_DELEGATED parent_cg=$PARENT_CG"
    echo "[m10d-batch] log_dir=$REAL_LOG_DIR"
    echo "[m10d-batch] lock_file=$LOCK_FILE lock_dev_ino=$LOCK_DEV_INO lock_fs=$LOCK_FS_TYPE"
    echo "[m10d-batch] provenance_manifest=$PROVENANCE_MANIFEST"
    echo "[m10d-batch] expected_uid=$EXPECTED_UID expected_gid=$EXPECTED_GID"

    # 1. Verify harness preflight (inherits batch's held exclusive lock via FD 9 + token).
    AURORA_M10D_LOCK_FD="$LOCK_FD" \
    AURORA_M10D_LOCK_TOKEN="$LOCK_TOKEN" \
    AURORA_M10D_LOCK_FILE="$LOCK_FILE" \
    "$HARNESS" \
        --delegated-root "$REAL_DELEGATED" \
        --log-dir "$REAL_LOG_DIR/00-preflight" \
        --lock-dir "$REAL_LOCK_DIR" \
        --expected-uid "$EXPECTED_UID" \
        --expected-gid "$EXPECTED_GID" \
        --preflight-only

    # 2. Verify user D-Bus reachability and actual systemd USER-MANAGER Version >= 253.
    #    Do NOT rely on `systemctl --version`, which reports the installed client version.
    command -v systemctl >/dev/null 2>&1 || die "systemctl not found"
    if ! MANAGER_VERSION_RAW="$(systemctl --user show --property=Version --value 2>&1)"; then
        die "Failed querying systemd user-manager Version property over D-Bus: $MANAGER_VERSION_RAW"
    fi
    echo "[m10d-batch] systemd_user_manager_version_raw=$MANAGER_VERSION_RAW"
    if ! SYSTEMD_MANAGER_MAJOR="$(parse_systemd_manager_major "$MANAGER_VERSION_RAW")"; then
        die "Unable to parse systemd user-manager major version from Version property: '$MANAGER_VERSION_RAW'"
    fi
    echo "[m10d-batch] systemd_user_manager_major=$SYSTEMD_MANAGER_MAJOR"
    if (( SYSTEMD_MANAGER_MAJOR < 253 )); then
        die "systemd user-manager version $SYSTEMD_MANAGER_MAJOR ('$MANAGER_VERSION_RAW') is below required >= 253"
    fi
    # Secondary D-Bus manager query confirms unit-manager RPC responds cleanly.
    if ! systemctl --user list-units --all --no-pager --no-legend 'aurora-worker-*.scope' >/dev/null 2>&1; then
        die "systemd user-manager D-Bus RPC unreachable for list-units check"
    fi
    echo "[m10d-batch] systemd_user_dbus_reachable=OK"

    # 3. Verify no pre-existing test-owned systemd scopes are active (fail closed on query error).
    if ! PRE_SCOPES="$(list_active_test_owned_scopes 2>&1)"; then
        die "Failed querying active test-owned systemd user scopes during preflight: $PRE_SCOPES"
    fi
    if [[ -n "$PRE_SCOPES" ]]; then
        die "Pre-existing active test-owned systemd user scopes found: $PRE_SCOPES"
    fi

    # 4. Verify build-provenance manifest & exact 3 test executable paths (no Cargo rebuilds!).
    VERIFIED_BINS_FILE="$REAL_LOG_DIR/verified-test-bins.tsv"
    verify_provenance_manifest "$REPO_ROOT" "$PROVENANCE_MANIFEST" "$VERIFIED_BINS_FILE"
    cp -- "$PROVENANCE_MANIFEST" "$REAL_LOG_DIR/build-provenance.verified"
    echo "[m10d-batch] build_provenance=OK"
    cat "$VERIFIED_BINS_FILE"

    # 5. Snapshot complete baseline descendant tree (MUST be empty!), subtree_control, and parent siblings.
    list_cgroup_descendants "$REAL_DELEGATED" "$BASELINE_DELEGATED_DESC" \
        || die "Failed capturing baseline descendant manifest for $REAL_DELEGATED"
    if [[ -s "$BASELINE_DELEGATED_DESC" ]]; then
        die "Strict initial admission rejected pre-existing descendant cgroups in $REAL_DELEGATED: $(tr '\n' ',' < "$BASELINE_DELEGATED_DESC" | sed 's/,$//')"
    fi
    read_subtree_control_tokens "$REAL_DELEGATED" "$REAL_LOG_DIR/baseline-subtree-control.txt" \
        || die "Failed capturing baseline cgroup.subtree_control for $REAL_DELEGATED"
    list_direct_dirs "$PARENT_CG" "$BASELINE_PARENT" \
        || die "Failed capturing baseline parent sibling manifest for $PARENT_CG"
    list_ext_siblings "$PARENT_CG" "$BASELINE_PARENT_EXT" \
        || die "Failed capturing baseline adv-e4-ext-sibling-* manifest for $PARENT_CG"
    echo "[m10d-batch] baseline_delegated_descendants=0"
    echo "[m10d-batch] baseline_subtree_control=[$(tr '\n' ' ' < "$REAL_LOG_DIR/baseline-subtree-control.txt")]"
    echo "[m10d-batch] baseline_parent_entries=$(wc -l < "$BASELINE_PARENT")"
    echo "[m10d-batch] PREFLIGHT OK"
} 2>&1 | tee "$PREFLIGHT_LOG"

# Load verified exact test executable paths in the parent shell (not inside the tee subshell).
while IFS=$'\t' read -r tgt exe; do
    [[ -n "$tgt" && -n "$exe" ]] || continue
    TEST_BINS["$tgt"]="$exe"
done < "$REAL_LOG_DIR/verified-test-bins.tsv"
for req_tgt in m10d_env_c_live_cgroup_tests m10c_end_to_end_sandbox_tests supervisor_sandbox_lifecycle_tests; do
    [[ -n "${TEST_BINS[$req_tgt]:-}" && -x "${TEST_BINS[$req_tgt]}" ]] || die "Missing verified test executable for $req_tgt"
done

printf 'index\ttest_name\ttarget\tbackend\tbatch_status\texit_code\tcleanup\toutcome\tduration_s\tlog_dir\n' > "$SUMMARY_TSV"

# ---------------------------------------------------------------------------
# Sequential execution (no retries; immediate stop on first failure)
# ---------------------------------------------------------------------------
BATCH_FAILED=0
BATCH_EXIT_RC=0
STOP_REASON=""

cd -- "$REPO_ROOT"

total="${#TESTS[@]}"
for i in "${!TESTS[@]}"; do
    idx=$(( i + 1 ))
    printf -v idx_pad '%02d' "$idx"
    IFS='|' read -r target test_name backend short_label <<< "${TESTS[$i]}"

    if [[ "$BATCH_FAILED" -eq 1 || "$BATCH_SIGNAL_RC" -ne 0 ]]; then
        printf '%s\t%s\t%s\t%s\tSKIPPED\t-\tSKIPPED\tnot_executed\t0\t-\n' \
            "$idx_pad" "$test_name" "$target" "$backend" >> "$SUMMARY_TSV"
        continue
    fi

    test_log_base="$REAL_LOG_DIR/${idx_pad}-${short_label}"
    mkdir -m 700 -- "$test_log_base"
    test_bin="${TEST_BINS[$target]}"

    pre_sc_file="$test_log_base/pre-test-subtree-control.txt"
    post_sc_file="$test_log_base/post-test-subtree-control.txt"
    pre_sc_ok=1
    if ! read_subtree_control_tokens "$REAL_DELEGATED" "$pre_sc_file"; then
        pre_sc_ok=0
    fi

    echo ""
    echo "[m10d-batch] [$idx_pad/$total] START $test_name (target=$target backend=$backend bin=$test_bin)"
    start_epoch="$(date +%s)"

    if [[ "$pre_sc_ok" -eq 0 ]]; then
        test_rc=1
        invariant_err="failed reading pre-test cgroup.subtree_control for $REAL_DELEGATED"
        post_ok=1
        run_subdir=""
        printf '%s\n' "$invariant_err" > "$test_log_base/batch-invariant-failures.txt"
    else
        # Invoke harness in background and wait so INT/TERM traps fire immediately
        # and forward termination to the active harness before waiting for cleanup.
        AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1 \
        AURORA_M10D_LOCK_FD="$LOCK_FD" \
        AURORA_M10D_LOCK_TOKEN="$LOCK_TOKEN" \
        AURORA_M10D_LOCK_FILE="$LOCK_FILE" \
        "$HARNESS" \
            --delegated-root "$REAL_DELEGATED" \
            --log-dir "$test_log_base" \
            --lock-dir "$REAL_LOCK_DIR" \
            --expected-uid "$EXPECTED_UID" \
            --expected-gid "$EXPECTED_GID" \
            -- "$test_bin" --exact "$test_name" --ignored --test-threads=1 --nocapture &
        ACTIVE_HARNESS_PID=$!
        set +e
        wait "$ACTIVE_HARNESS_PID"
        test_rc=$?
        set -e
        ACTIVE_HARNESS_PID=""
        if [[ "$BATCH_SIGNAL_RC" -ne 0 ]]; then
            BATCH_FAILED=1
            BATCH_EXIT_RC="$BATCH_SIGNAL_RC"
            STOP_REASON="Aborted by signal (rc=$BATCH_SIGNAL_RC)"
            printf '%s\t%s\t%s\t%s\tFAIL\t%s\tDIRTY\taborted_by_signal\t0\t%s\n' \
                "$idx_pad" "$test_name" "$target" "$backend" "$BATCH_SIGNAL_RC" "$test_log_base" >> "$SUMMARY_TSV"
            continue
        fi

        run_subdir="$(find "$test_log_base" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n 1 || true)"
        diag_file="$test_log_base/batch-post-test-diagnostics.txt"
        capture_diagnostics "$diag_file" "${idx_pad}-${short_label}-rc=${test_rc}"

        post_ok=0
        invariant_err=""
        if ! invariant_err="$(check_post_test_invariants "$run_subdir")"; then
            post_ok=1
        fi
        if ! read_subtree_control_tokens "$REAL_DELEGATED" "$post_sc_file"; then
            post_ok=1
            invariant_err="${invariant_err:+${invariant_err}$'\n'}failed reading post-test cgroup.subtree_control for $REAL_DELEGATED"
        else
            if ! sc_err="$(verify_subtree_control_invariant "$backend" "$pre_sc_file" "$post_sc_file")"; then
                post_ok=1
                invariant_err="${invariant_err:+${invariant_err}$'\n'}${sc_err}"
            fi
        fi
        if [[ "$post_ok" -ne 0 ]]; then
            printf '%s\n' "$invariant_err" > "$test_log_base/batch-invariant-failures.txt"
        fi
    fi

    end_epoch="$(date +%s)"
    duration_s=$(( end_epoch - start_epoch ))

    run_id=""
    if [[ -n "$run_subdir" && -r "$run_subdir/harness-meta.log" ]]; then
        run_id="$(awk -F= '$1 == "run_id" { print substr($0, 8); exit }' "$run_subdir/harness-meta.log" || true)"
    fi
    classification="$(classify_cleanup_outcome \
        "$post_ok" \
        "${run_subdir:+$run_subdir/pre-cleanup-worker-leaves.txt}" \
        "${run_subdir:+$run_subdir/pre-cleanup-descendants.txt}" \
        "${run_subdir:+$run_subdir/harness-cleanup-actions.log}" \
        "$BASELINE_DELEGATED_DESC" \
        "$REAL_DELEGATED" \
        "$run_id")"
    cleanup_status="${classification%%|*}"
    cleanup_detail="${classification#*|}"
    outcome="$(describe_outcome "$test_rc" "$cleanup_status")"
    printf '%s\n' "$classification" > "$test_log_base/batch-cleanup-classification.txt"

    batch_status="PASS"
    if [[ "$test_rc" -ne 0 || "$cleanup_status" != "CLEAN" ]]; then
        batch_status="FAIL"
        BATCH_FAILED=1
        if [[ "$test_rc" -ne 0 ]]; then
            BATCH_EXIT_RC="$test_rc"
            STOP_REASON="Test '$test_name' failed (exit_code=$test_rc cleanup=$cleanup_status outcome=$outcome)"
        else
            BATCH_EXIT_RC=1
            STOP_REASON="Cleanup invariant failed after '$test_name' (cleanup=$cleanup_status detail=$cleanup_detail)"
        fi
        echo "[m10d-batch] [$idx_pad/$total] FAIL $test_name rc=$test_rc cleanup=$cleanup_status outcome=$outcome logs=${run_subdir:-$test_log_base}" >&2
        echo "[m10d-batch] Cleanup classification detail: $cleanup_detail" >&2
        if [[ -n "$invariant_err" ]]; then
            echo "[m10d-batch] Post-cleanup invariant failures:" >&2
            while IFS= read -r inv_line; do
                [[ -n "$inv_line" ]] || continue
                echo "  - $inv_line" >&2
            done <<< "$invariant_err"
        fi
    else
        echo "[m10d-batch] [$idx_pad/$total] PASS $test_name rc=0 cleanup=CLEAN outcome=$outcome duration=${duration_s}s logs=${run_subdir:-$test_log_base}"
    fi

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$idx_pad" "$test_name" "$target" "$backend" "$batch_status" "$test_rc" "$cleanup_status" "$outcome" "$duration_s" "${run_subdir:-$test_log_base}" >> "$SUMMARY_TSV"
done

# ---------------------------------------------------------------------------
# Final diagnostics & summary
# ---------------------------------------------------------------------------
capture_diagnostics "$FINAL_DIAG" "final"

OVERALL="PASS"
if [[ "$BATCH_FAILED" -ne 0 ]]; then
    OVERALL="FAIL"
fi

{
    echo "================================================================================"
    echo "Aurora OS M10d Environment C CloudLab Batch Summary"
    echo "================================================================================"
    echo "Batch ID:       $BATCH_ID"
    echo "Delegated Root: $REAL_DELEGATED"
    echo "Log Directory:  $REAL_LOG_DIR"
    echo "Expected Creds: uid=$EXPECTED_UID gid=$EXPECTED_GID groups=<empty>"
    echo "Overall Result: $OVERALL"
    if [[ -n "$STOP_REASON" ]]; then
        echo "Stop Reason:    $STOP_REASON"
    fi
    echo "--------------------------------------------------------------------------------"
    if command -v column >/dev/null 2>&1; then
        column -t -s $'\t' "$SUMMARY_TSV"
    else
        cat "$SUMMARY_TSV"
    fi
    echo "--------------------------------------------------------------------------------"
    echo "Final Diagnostics: $FINAL_DIAG"
    echo "delegated_root/cgroup.procs:  [$(tr '\n' ' ' < "$REAL_DELEGATED/cgroup.procs" 2>/dev/null || echo '<unreadable>')]"
    echo "delegated_root/cgroup.events: [$(tr '\n' ' ' < "$REAL_DELEGATED/cgroup.events" 2>/dev/null || echo '<unreadable>')]"
    echo "================================================================================"
} | tee "$SUMMARY_TXT"

exit "$BATCH_EXIT_RC"
