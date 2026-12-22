//! Aurora OS M10d — Environment C Live Strict Delegated Cgroup v2 Tests (`#[ignore]`)
//!
//! Covers:
//! - `adv_e1_live_populated_root_refused_without_migration` (ADV-E1: direct & recursive `populated 1`,
//!   plus empty-descendant acceptance without disturbing the empty child directory)
//! - `adv_e3_phase_b_live_tmpfs_scratch_quota_enospc` (ADV-E3 Phase B: actual `/tmp` `statvfs` & `ENOSPC`)
//! - `adv_e4_live_five_cycle_abnormal_teardown_and_cleanup` (ADV-E4: 5-cycle abnormal teardown with
//!   external sibling sentinel outside `$AURORA_M10D_DELEGATED_ROOT`)
//! - `adv_e4_direct_launcher_wtermsig_verification` (ADV-E4 companion: direct `Command` spawn of
//!   `aurora-worker-launcher --mode production` verifying exact `status.code()` and
//!   `ExitStatusExt::signal()` for `os._exit(137)`, Seccomp `SIGSYS`, and external `SIGKILL`)
//!
//! Every test is `#[ignore]`, refuses to run without BOTH:
//!   - `AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1`
//!   - `AURORA_M10D_DELEGATED_ROOT=<absolute empty dedicated cgroup2fs directory>`
//!
//! Always execute via `./scripts/m10d_cloudlab_run.sh` on a dedicated CloudLab VM so the
//! runner and watchdog remain in independent `systemd-run --user --scope -p OOMPolicy=continue`
//! scopes outside `$AURORA_M10D_DELEGATED_ROOT`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aurora_ai::cgroup::{parse_cgroup_events_populated, CgroupError, DelegatedCgroupBackend};
use aurora_ai::{
    CallerIdentity, CapabilityDispatcher, CgroupLimits, LinuxProcFsProcessProvider,
    LinuxProcMeminfoMemoryProvider, LinuxProcStatCpuProvider, PolicyEngine, SandboxMode,
    SandboxedLocalFileProvider, SupervisorConfig, SupervisorError, WorkerStatus, WorkerSupervisor,
};
use aurora_worker_launcher::sync::{
    decode_sync_header, decode_sync_payload, SyncMessage, BOOT_ACK_SEALED, BOOT_PRE_SEAL_READY,
    BOOT_RELEASE_SEAL, MAX_SYNC_PAYLOAD_BYTES, SYNC_HEADER_BYTES,
};
use aurora_worker_launcher::GATE_CONTINUE;

static SEQ: AtomicU64 = AtomicU64::new(1);

const REQUIRED_BUNDLE_FILES: [&str; 5] = [
    "__init__.py",
    "bootstrap.py",
    "aurora_seal.so",
    "main.py",
    "protocol.py",
];

fn unique_tag(prefix: &str) -> String {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}-{}-{n}-{nanos}", std::process::id())
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn find_bin(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    if let Some(deps) = exe.parent() {
        let p = deps.join(name);
        if p.exists() {
            return p;
        }
        if let Some(target) = deps.parent() {
            let p2 = target.join(name);
            if p2.exists() {
                return p2;
            }
        }
    }
    let fallback = repo_root().join("target/debug").join(name);
    assert!(
        fallback.exists(),
        "Required binary '{name}' not found at {}",
        fallback.display()
    );
    fallback
}

fn require_destructive_opt_in() {
    assert_eq!(
        std::env::var("AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS").as_deref(),
        Ok("1"),
        "Refusing destructive live cgroup test without AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"
    );
}

fn require_explicit_delegated_root(backend: &DelegatedCgroupBackend) -> PathBuf {
    let raw = std::env::var("AURORA_M10D_DELEGATED_ROOT").expect(
        "AURORA_M10D_DELEGATED_ROOT must be set to an explicit dedicated empty cgroup v2 directory",
    );
    assert!(
        !raw.trim().is_empty(),
        "AURORA_M10D_DELEGATED_ROOT must not be empty"
    );
    let path = PathBuf::from(&raw);
    assert!(
        path.is_absolute(),
        "AURORA_M10D_DELEGATED_ROOT must be an absolute path, got: {raw}"
    );
    let validated = backend
        .discover_delegated_root(Some(&path))
        .unwrap_or_else(|e| {
            panic!("Explicit AURORA_M10D_DELEGATED_ROOT '{raw}' failed validation: {e}")
        });
    assert_ne!(validated, Path::new("/sys/fs/cgroup"));
    validated
}

fn read_proc_cgroup_v2_rel(pid: u32) -> String {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap_or_else(|e| panic!("failed reading /proc/{pid}/cgroup: {e}"));
    raw.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap_or_else(|| panic!("no cgroup v2 '0::' entry in /proc/{pid}/cgroup: {raw}"))
        .trim()
        .to_string()
}

fn read_events_populated(cg_dir: &Path) -> bool {
    let events_path = cg_dir.join("cgroup.events");
    let raw = fs::read_to_string(&events_path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", events_path.display()));
    parse_cgroup_events_populated(&raw, &events_path)
        .unwrap_or_else(|e| panic!("invalid {}: {e}", events_path.display()))
}

fn pid_exists(pid: u32) -> bool {
    let ret = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if ret == 0 {
        return true;
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    errno != libc::ESRCH
}

fn list_dir_names(dir: &Path) -> HashSet<String> {
    fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed reading dir {}: {e}", dir.display()))
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect()
}

fn assert_no_worker_leaves(delegated_root: &Path, context: &str) {
    let leftover: Vec<String> = list_dir_names(delegated_root)
        .into_iter()
        .filter(|name| name.starts_with("aurora-worker-"))
        .collect();
    assert!(
        leftover.is_empty(),
        "[{context}] leftover aurora-worker-* leaves in {}: {leftover:?}",
        delegated_root.display()
    );
}

fn assert_siblings_intact(parent: &Path, expected: &HashSet<String>, context: &str) {
    let current = list_dir_names(parent);
    for entry in expected {
        assert!(
            current.contains(entry),
            "[{context}] pre-existing entry '{entry}' missing from {}",
            parent.display()
        );
    }
}

/// RAII guard for a disposable child cgroup containing a harmless `sleep` sentinel process.
/// Removes ONLY its own sentinel process and its own child cgroup directory on drop.
struct SentinelCgroup {
    cg_dir: PathBuf,
    child: Option<Child>,
}

impl SentinelCgroup {
    fn try_spawn(parent: &Path, prefix: &str) -> Result<Self, String> {
        let cg_dir = parent.join(unique_tag(prefix));
        fs::create_dir(&cg_dir)
            .map_err(|e| format!("failed creating sentinel cgroup {}: {e}", cg_dir.display()))?;
        let child = Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                let _ = fs::remove_dir(&cg_dir);
                format!("failed spawning harmless sleep sentinel: {e}")
            })?;
        let pid = child.id();
        if let Err(e) = fs::write(cg_dir.join("cgroup.procs"), pid.to_string()) {
            let mut c = child;
            let _ = c.kill();
            let _ = c.wait();
            let _ = fs::remove_dir(&cg_dir);
            return Err(format!(
                "failed attaching sentinel PID {pid} to {}: {e}",
                cg_dir.display()
            ));
        }
        Ok(Self {
            cg_dir,
            child: Some(child),
        })
    }

    fn spawn(parent: &Path, prefix: &str) -> Self {
        Self::try_spawn(parent, prefix).unwrap_or_else(|e| panic!("{e}"))
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("sentinel active").id()
    }

    fn path(&self) -> &Path {
        &self.cg_dir
    }

    fn name(&self) -> String {
        self.cg_dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string()
    }
}

impl Drop for SentinelCgroup {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        for _ in 0..20 {
            if !self.cg_dir.exists() || fs::remove_dir(&self.cg_dir).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

/// RAII guard for an empty disposable cgroup directory (never touches anything else).
struct EmptyChildCgroup {
    cg_dir: PathBuf,
}

impl EmptyChildCgroup {
    fn create(parent: &Path, prefix: &str) -> Self {
        let cg_dir = parent.join(unique_tag(prefix));
        fs::create_dir(&cg_dir)
            .unwrap_or_else(|e| panic!("failed creating empty cgroup {}: {e}", cg_dir.display()));
        Self { cg_dir }
    }

    fn path(&self) -> &Path {
        &self.cg_dir
    }
}

impl Drop for EmptyChildCgroup {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.cg_dir);
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(unique_tag(prefix));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StagedEnvCBundle {
    root: TempDir,
}

impl StagedEnvCBundle {
    fn new(tag: &str, main_py: &str) -> Self {
        let root = TempDir::new(&format!("aurora-m10d-envc-{tag}"));
        let worker_dir = root.path.join("worker");
        fs::create_dir(&worker_dir).unwrap();
        fs::set_permissions(&worker_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let src_worker = repo_root().join("worker");
        for name in REQUIRED_BUNDLE_FILES {
            let dst = worker_dir.join(name);
            fs::copy(src_worker.join(name), &dst).unwrap();
            let mode = if name == "aurora_seal.so" {
                0o755
            } else {
                0o644
            };
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode)).unwrap();
        }
        let main_dst = worker_dir.join("main.py");
        fs::write(&main_dst, main_py).unwrap();
        fs::set_permissions(&main_dst, fs::Permissions::from_mode(0o644)).unwrap();
        Self { root }
    }

    fn app_dir(&self) -> &Path {
        &self.root.path
    }
}

fn build_strict_delegated_config(
    bundle: &StagedEnvCBundle,
    sandbox_dir: &Path,
    delegated_root: &Path,
    limits: CgroupLimits,
) -> SupervisorConfig {
    SupervisorConfig::default()
        .with_sandbox_mode(SandboxMode::Strict)
        .with_launcher_path(find_bin("aurora-worker-launcher"))
        .with_app_dir(bundle.app_dir())
        .with_demo_sandbox_path(sandbox_dir)
        .with_socket_path(sandbox_dir.join("unused.sock"))
        .with_delegated_cgroup_root(delegated_root.to_path_buf())
        .with_cgroup_limits(limits)
        .with_handshake_timeout(Duration::from_secs(10))
        .with_socket_timeout(Duration::from_secs(5))
        .with_turn_timeout(Duration::from_secs(30))
        .with_signal_handling(false)
}

fn dispatcher_all_grants(sandbox_dir: &Path, caller: &CallerIdentity) -> CapabilityDispatcher {
    let mut engine = PolicyEngine::new_mvp(sandbox_dir.to_path_buf());
    engine.grant_all_mvp(caller);
    CapabilityDispatcher::new_with_all_capability_providers(
        engine,
        Arc::new(LinuxProcStatCpuProvider::new()),
        Arc::new(LinuxProcMeminfoMemoryProvider::new()),
        Arc::new(LinuxProcFsProcessProvider::new()),
        Arc::new(SandboxedLocalFileProvider::new(sandbox_dir).unwrap()),
    )
}

/// Minimal post-Stage-2 disposable worker for Environment C live checks.
/// Uses only syscalls permitted by the Stage 2 default-deny allowlist (no `fsync`).
const LIVE_ENV_C_MAIN_PY: &str = r##"
import ctypes
import errno
import json
import os
import socket
import sys
import time

WORKER_VERSION = "0.1.0-envc"
CURRENT_PROTOCOL_VERSION = 1

_libc = ctypes.CDLL(None, use_errno=True)
_syscall = _libc.syscall
_syscall.restype = ctypes.c_long

def send_complete(wfile, tid, payload):
    msg = {
        "type": "complete_turn",
        "protocol_version": CURRENT_PROTOCOL_VERSION,
        "turn_id": tid,
        "status": "success",
        "response_text": payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True),
    }
    wfile.write((json.dumps(msg) + "\n").encode("utf-8"))
    wfile.flush()

def cmd_tmpfs_quota(limit_mb):
    vfs = os.statvfs("/tmp")
    statvfs_bytes = vfs.f_blocks * vfs.f_frsize
    path = "/tmp/m10d_quota_probe.bin"
    chunk = b"\xA5" * (1024 * 1024)  # 1 MiB
    written = 0
    err_num = 0
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        for _ in range(limit_mb + 8):  # strictly bounded past quota
            view = memoryview(chunk)
            off = 0
            while off < len(view):
                n = os.write(fd, view[off:])
                if n <= 0:
                    raise OSError(errno.EIO, "zero-byte write")
                off += n
                written += n
    except OSError as ex:
        err_num = ex.errno or -1
    finally:
        os.close(fd)
        try:
            os.unlink(path)
        except OSError:
            pass
    return {
        "statvfs_bytes": statvfs_bytes,
        "written_bytes": written,
        "errno": err_num,
    }

def main(argv=None):
    del argv
    sock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        old_stdin = sys.stdin
        if old_stdin is not None:
            try:
                old_stdin.close()
            except Exception:
                pass
        devnull = os.open(os.devnull, os.O_RDONLY)
        if devnull != 0:
            os.dup2(devnull, 0)
            os.close(devnull)
        sys.stdin = open(0, "r", closefd=False)
    except BaseException:
        try:
            sock.close()
        except Exception:
            pass
        raise
    rfile = sock.makefile("rb")
    wfile = sock.makefile("wb")
    try:
        raw = rfile.readline(524289)
        if not raw:
            return 1
        req = json.loads(raw.decode("utf-8"))
        if req.get("type") != "handshake":
            return 1
        resp = {
            "type": "handshake_response",
            "protocol_version": CURRENT_PROTOCOL_VERSION,
            "status": "ready",
            "worker_version": WORKER_VERSION,
        }
        wfile.write((json.dumps(resp) + "\n").encode("utf-8"))
        wfile.flush()

        while True:
            raw = rfile.readline(524289)
            if not raw:
                return 0
            req = json.loads(raw.decode("utf-8"))
            if req.get("type") != "request_turn":
                continue
            tid = req["turn_id"]
            prompt = req["prompt"]

            if prompt.startswith("envc:tmpfs_quota_mb:"):
                mb = int(prompt.split(":")[2])
                send_complete(wfile, tid, cmd_tmpfs_quota(mb))
            elif prompt == "envc:exit_137":
                os._exit(137)
            elif prompt == "envc:sigsys_kcmp":
                _syscall(312, os.getpid(), os.getpid(), 0, 0, 0)  # SYS_kcmp -> SIGSYS
                send_complete(wfile, tid, "unexpected-kcmp-return")
            elif prompt == "envc:sigsys_mount":
                empty = ctypes.create_string_buffer(b"/tmp/none")
                _syscall(165, ctypes.addressof(empty), ctypes.addressof(empty), 0, 0, 0)  # SYS_mount -> SIGSYS
                send_complete(wfile, tid, "unexpected-mount-return")
            elif prompt == "envc:sleep":
                time.sleep(30.0)
                send_complete(wfile, tid, "woke")
            elif prompt == "envc:oom_96mb":
                chunks = []
                for _ in range(96):
                    buf = bytearray(1024 * 1024)
                    for off in range(0, len(buf), 4096):
                        buf[off] = 0x5A
                    chunks.append(buf)
                send_complete(wfile, tid, f"unexpected-alloc={len(chunks)}")
            else:
                send_complete(wfile, tid, "ok")
    finally:
        rfile.close()
        wfile.close()
        sock.close()

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
"##;

// ============================================================================
// ADV-E1: Live Direct & Recursive Populated-Root Refusal (Zero Migration)
// ============================================================================

#[test]
#[ignore = "Host-dependent (CloudLab VM only): requires AURORA_M10D_DELEGATED_ROOT and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn adv_e1_live_populated_root_refused_without_migration() {
    require_destructive_opt_in();
    let backend = DelegatedCgroupBackend::new();
    let delegated_root = require_explicit_delegated_root(&backend);
    assert!(
        !read_events_populated(&delegated_root),
        "ADV-E1 requires initially unpopulated delegated root"
    );

    // 1. An existing EMPTY child directory must NOT be mistaken for a populated subtree.
    {
        let empty_child = EmptyChildCgroup::create(&delegated_root, "adv-e1-empty");
        assert!(!read_events_populated(&delegated_root));
        let accepted = backend
            .discover_delegated_root(Some(&delegated_root))
            .expect("Empty descendant must NOT cause delegated root rejection");
        assert_eq!(accepted, delegated_root);
        assert!(
            empty_child.path().exists(),
            "Existing empty descendant must remain untouched"
        );
    }

    let siblings_before = list_dir_names(&delegated_root);
    let subtree_ctrl_before =
        fs::read_to_string(delegated_root.join("cgroup.subtree_control")).unwrap_or_default();

    // 2. Spawn harmless sentinel inside a disposable descendant under the REAL delegated root.
    //    delegated_root/cgroup.procs stays EMPTY while delegated_root/cgroup.events reports `populated 1`.
    let sentinel = SentinelCgroup::spawn(&delegated_root, "adv-e1-populated-desc");
    let sentinel_pid = sentinel.pid();
    let expected_rel = sentinel
        .path()
        .strip_prefix("/sys/fs/cgroup")
        .map(|p| format!("/{}", p.display()))
        .unwrap();
    assert_eq!(read_proc_cgroup_v2_rel(sentinel_pid), expected_rel);
    assert!(
        fs::read_to_string(delegated_root.join("cgroup.procs"))
            .unwrap()
            .trim()
            .is_empty(),
        "Precondition: delegated root direct cgroup.procs must remain empty"
    );
    assert!(
        read_events_populated(&delegated_root),
        "Precondition: delegated root cgroup.events must report populated 1"
    );
    let children_while_populated = list_dir_names(&delegated_root);

    // 3. discover_delegated_root(Some(actual_delegated_root)) MUST fail closed.
    let disc_err = backend
        .discover_delegated_root(Some(&delegated_root))
        .expect_err("discover_delegated_root MUST reject root with populated descendant");
    assert!(
        matches!(disc_err, CgroupError::Unavailable(_))
            && disc_err.to_string().contains("populated"),
        "Expected Unavailable('populated') from discover_delegated_root, got: {disc_err}"
    );

    // 4. prepare_subtree(actual_delegated_root) MUST independently refuse before changing controllers.
    let prep_err = backend
        .prepare_subtree(&delegated_root)
        .expect_err("prepare_subtree MUST reject root with populated descendant");
    assert!(
        matches!(prep_err, CgroupError::Unavailable(_))
            && prep_err.to_string().contains("populated"),
        "Expected Unavailable('populated') from prepare_subtree, got: {prep_err}"
    );

    // 5. Sentinel stayed alive & un-migrated; no supervisor/ or extra dir; subtree_control unchanged.
    assert!(
        pid_exists(sentinel_pid),
        "Sentinel PID {sentinel_pid} must remain alive"
    );
    assert_eq!(
        read_proc_cgroup_v2_rel(sentinel_pid),
        expected_rel,
        "Sentinel PID {sentinel_pid} MUST NOT be migrated"
    );
    assert!(
        !delegated_root.join("supervisor").exists(),
        "No supervisor/ leaf may be created"
    );
    assert_eq!(
        list_dir_names(&delegated_root),
        children_while_populated,
        "No unexpected child cgroups may be created during refused operations"
    );
    let subtree_ctrl_after =
        fs::read_to_string(delegated_root.join("cgroup.subtree_control")).unwrap_or_default();
    assert_eq!(
        subtree_ctrl_after, subtree_ctrl_before,
        "Rejected prepare_subtree() must not alter delegated root's cgroup.subtree_control"
    );

    // 6. Clean up only the test-created sentinel and verify root returns to populated 0.
    drop(sentinel);
    for _ in 0..40 {
        if !read_events_populated(&delegated_root) {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !read_events_populated(&delegated_root),
        "Delegated root must return to populated 0 after sentinel cleanup"
    );
    assert_siblings_intact(&delegated_root, &siblings_before, "ADV-E1");
    let recheck = backend
        .discover_delegated_root(Some(&delegated_root))
        .expect("Delegated root must remain valid and empty after ADV-E1 cleanup");
    assert_eq!(recheck, delegated_root);
}

// ============================================================================
// ADV-E3 Phase B: Actual Mounted /tmp Scratch tmpfs Quota Enforcement (ENOSPC)
// ============================================================================

#[test]
#[ignore = "Host-dependent (CloudLab VM only): requires AURORA_M10D_DELEGATED_ROOT and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn adv_e3_phase_b_live_tmpfs_scratch_quota_enospc() {
    require_destructive_opt_in();
    let backend = DelegatedCgroupBackend::new();
    let delegated_root = require_explicit_delegated_root(&backend);
    let siblings_before = list_dir_names(&delegated_root);

    let bundle = StagedEnvCBundle::new("e3b-tmpfs", LIVE_ENV_C_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-e3b-sb");
    let caller = CallerIdentity::principal("envc-e3b");
    let quota_bytes: u64 = 32 * 1024 * 1024;
    let limits = CgroupLimits {
        // High memory_max (192 MiB) so 32 MiB tmpfs fills and returns ENOSPC rather than OOM.
        memory_max: 192 * 1024 * 1024,
        memory_swap_max: 0,
        cpu_quota_us: 100_000,
        cpu_period_us: 100_000,
        pids_max: 32,
        tmpfs_scratch_bytes: quota_bytes,
    };

    let cfg = build_strict_delegated_config(&bundle, &sb.path, &delegated_root, limits);
    let mut sup = WorkerSupervisor::with_dispatcher(cfg, dispatcher_all_grants(&sb.path, &caller));
    sup.start()
        .expect("Strict delegated launch for ADV-E3 Phase B failed");
    assert_eq!(sup.poll_status().unwrap(), WorkerStatus::Running);
    let cg_dir = sup.active_cgroup_dir().unwrap().to_path_buf();
    let sandbox_root = sup.active_sandbox_root().unwrap().to_path_buf();
    assert_eq!(cg_dir.parent().unwrap(), delegated_root);

    let turn = sup
        .execute_turn(&caller, "envc:tmpfs_quota_mb:32")
        .expect("tmpfs quota write must return ENOSPC cleanly rather than OOM/SIGKILL");
    let v: serde_json::Value = serde_json::from_str(&turn.response_text).unwrap();
    let statvfs_bytes = v["statvfs_bytes"].as_u64().unwrap();
    let written_bytes = v["written_bytes"].as_u64().unwrap();
    let err_num = v["errno"].as_i64().unwrap();
    println!(
        "[ADV-E3-B] statvfs_bytes={statvfs_bytes} written_bytes={written_bytes} errno={err_num}"
    );
    assert_eq!(
        statvfs_bytes, quota_bytes,
        "Mounted /tmp statvfs capacity must equal configured tmpfs_scratch_bytes"
    );
    assert_eq!(
        err_num,
        libc::ENOSPC as i64,
        "Expected ENOSPC ({}) writing past 32 MiB tmpfs, got errno={err_num} ({})",
        libc::ENOSPC,
        turn.response_text
    );
    assert!(
        written_bytes > 0 && written_bytes <= quota_bytes,
        "Expected bounded write <= {quota_bytes}, got {written_bytes}"
    );

    sup.shutdown().unwrap();
    let oom_kills = sup
        .last_cgroup_telemetry()
        .and_then(|t| t.oom_kill_count)
        .unwrap_or(0);
    assert_eq!(
        oom_kills, 0,
        "ADV-E3 Phase B must trigger ENOSPC, not cgroup OOM (oom_kill_count={oom_kills})"
    );
    assert!(!cg_dir.exists(), "Worker leaf cgroup must be removed");
    assert!(
        !sandbox_root.exists(),
        "Sandbox root {} must be removed",
        sandbox_root.display()
    );
    assert_no_worker_leaves(&delegated_root, "ADV-E3-B");
    assert_siblings_intact(&delegated_root, &siblings_before, "ADV-E3-B");
    assert!(delegated_root.exists());
    assert!(!read_events_populated(&delegated_root));
}

// ============================================================================
// ADV-E4: Five-Cycle Abnormal Teardown & External Sibling Preservation
// ============================================================================

#[derive(Clone, Copy, Debug)]
enum AbnormalCycleKind {
    Exit137,
    SigsysKcmp,
    SigkillExternal,
    OomKill,
    SigsysMountRepeat,
}

impl AbnormalCycleKind {
    fn label(self) -> &'static str {
        match self {
            Self::Exit137 => "exit_137",
            Self::SigsysKcmp => "sigsys_kcmp",
            Self::SigkillExternal => "sigkill_external",
            Self::OomKill => "oom_kill",
            Self::SigsysMountRepeat => "sigsys_mount_repeat",
        }
    }
}

/// External sentinel placed strictly OUTSIDE `$AURORA_M10D_DELEGATED_ROOT`.
/// Prefers a disposable sibling cgroup under `delegated_root.parent()`; falls back safely to
/// a harmless sleep child in the runner's own external scope if the common parent is not writable.
enum ExternalSentinel {
    SiblingCgroup(SentinelCgroup),
    RunnerScope {
        child: Child,
        expected_cg_rel: String,
    },
}

impl ExternalSentinel {
    fn spawn_outside(delegated_root: &Path) -> Self {
        if let Some(common_parent) = delegated_root.parent() {
            if common_parent != Path::new("/sys/fs/cgroup") {
                if let Ok(cg) = SentinelCgroup::try_spawn(common_parent, "adv-e4-ext-sibling") {
                    println!(
                        "[ADV-E4] External sentinel in sibling cgroup {} (pid={})",
                        cg.path().display(),
                        cg.pid()
                    );
                    return Self::SiblingCgroup(cg);
                }
            }
        }
        let child = Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed spawning runner-scope external sentinel");
        let expected_cg_rel = read_proc_cgroup_v2_rel(child.id());
        let expected_abs =
            PathBuf::from("/sys/fs/cgroup").join(expected_cg_rel.trim_start_matches('/'));
        assert!(
            !expected_abs.starts_with(delegated_root),
            "External sentinel MUST reside outside delegated root"
        );
        println!(
            "[ADV-E4] Common parent not writable; external sentinel in runner scope {expected_cg_rel} (pid={})",
            child.id()
        );
        Self::RunnerScope {
            child,
            expected_cg_rel,
        }
    }

    fn verify_unchanged(&self, delegated_root: &Path, context: &str) {
        match self {
            Self::SiblingCgroup(cg) => {
                let pid = cg.pid();
                let expected_rel = cg
                    .path()
                    .strip_prefix("/sys/fs/cgroup")
                    .map(|p| format!("/{}", p.display()))
                    .unwrap();
                assert!(
                    cg.path().exists(),
                    "[{context}] external sibling cgroup {} disappeared",
                    cg.path().display()
                );
                assert!(
                    pid_exists(pid),
                    "[{context}] external sibling sentinel PID {pid} terminated"
                );
                assert_eq!(
                    read_proc_cgroup_v2_rel(pid),
                    expected_rel,
                    "[{context}] external sibling sentinel PID {pid} moved cgroups"
                );
            }
            Self::RunnerScope {
                child,
                expected_cg_rel,
            } => {
                let pid = child.id();
                assert!(
                    pid_exists(pid),
                    "[{context}] runner-scope external sentinel PID {pid} terminated"
                );
                let cur_rel = read_proc_cgroup_v2_rel(pid);
                assert_eq!(
                    &cur_rel, expected_cg_rel,
                    "[{context}] runner-scope external sentinel PID {pid} moved cgroups"
                );
                let cur_abs = PathBuf::from("/sys/fs/cgroup").join(cur_rel.trim_start_matches('/'));
                assert!(!cur_abs.starts_with(delegated_root));
            }
        }
    }

    fn sibling_name(&self) -> Option<String> {
        match self {
            Self::SiblingCgroup(cg) => Some(cg.name()),
            Self::RunnerScope { .. } => None,
        }
    }
}

impl Drop for ExternalSentinel {
    fn drop(&mut self) {
        if let Self::RunnerScope { child, .. } = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
#[ignore = "Host-dependent (CloudLab VM only): requires AURORA_M10D_DELEGATED_ROOT and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn adv_e4_live_five_cycle_abnormal_teardown_and_cleanup() {
    require_destructive_opt_in();
    let backend = DelegatedCgroupBackend::new();
    let delegated_root = require_explicit_delegated_root(&backend);
    assert!(!read_events_populated(&delegated_root));

    let delegated_entries_before = list_dir_names(&delegated_root);
    // Keep external sentinel strictly OUTSIDE $AURORA_M10D_DELEGATED_ROOT so the delegated root
    // remains recursively empty (`populated 0`) before every cycle.
    let ext_sentinel = ExternalSentinel::spawn_outside(&delegated_root);
    let common_parent = delegated_root.parent().map(Path::to_path_buf);
    let mut parent_siblings_before = common_parent
        .as_deref()
        .map(list_dir_names)
        .unwrap_or_default();
    if let Some(name) = ext_sentinel.sibling_name() {
        parent_siblings_before.insert(name);
    }

    let bundle = StagedEnvCBundle::new("e4-5cycle", LIVE_ENV_C_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-e4-sb");
    let caller = CallerIdentity::principal("envc-e4");

    let cycles = [
        AbnormalCycleKind::Exit137,
        AbnormalCycleKind::SigsysKcmp,
        AbnormalCycleKind::SigkillExternal,
        AbnormalCycleKind::OomKill,
        AbnormalCycleKind::SigsysMountRepeat,
    ];
    assert_eq!(cycles.len(), 5);

    for (idx, kind) in cycles.iter().copied().enumerate() {
        let cycle_label = format!("cycle-{}/{}", idx + 1, kind.label());
        let limits = match kind {
            AbnormalCycleKind::OomKill => CgroupLimits {
                memory_max: 32 * 1024 * 1024,
                memory_swap_max: 0,
                cpu_quota_us: 100_000,
                cpu_period_us: 100_000,
                pids_max: 32,
                tmpfs_scratch_bytes: 16 * 1024 * 1024,
            },
            _ => CgroupLimits {
                memory_max: 128 * 1024 * 1024,
                memory_swap_max: 0,
                cpu_quota_us: 100_000,
                cpu_period_us: 100_000,
                pids_max: 32,
                tmpfs_scratch_bytes: 32 * 1024 * 1024,
            },
        };

        let cfg = build_strict_delegated_config(&bundle, &sb.path, &delegated_root, limits);
        let mut sup =
            WorkerSupervisor::with_dispatcher(cfg, dispatcher_all_grants(&sb.path, &caller));
        sup.start()
            .unwrap_or_else(|e| panic!("[{cycle_label}] strict delegated start failed: {e}"));
        let pl = sup.worker_pid().expect("launcher PID missing");
        let pw = sup.confined_worker_pid().expect("worker PID missing");
        let cg_dir = sup.active_cgroup_dir().unwrap().to_path_buf();
        let sandbox_root = sup.active_sandbox_root().unwrap().to_path_buf();

        let err = match kind {
            AbnormalCycleKind::Exit137 => sup
                .execute_turn(&caller, "envc:exit_137")
                .expect_err("exit_137 must fail turn"),
            AbnormalCycleKind::SigsysKcmp => sup
                .execute_turn(&caller, "envc:sigsys_kcmp")
                .expect_err("SIGSYS kcmp must fail turn"),
            AbnormalCycleKind::SigkillExternal => {
                let killer = thread::spawn(move || {
                    thread::sleep(Duration::from_millis(200));
                    unsafe { libc::kill(pw as libc::pid_t, libc::SIGKILL) };
                });
                let res = sup
                    .execute_turn(&caller, "envc:sleep")
                    .expect_err("external SIGKILL must fail turn");
                killer.join().unwrap();
                res
            }
            AbnormalCycleKind::OomKill => sup
                .execute_turn(&caller, "envc:oom_96mb")
                .expect_err("96 MiB dirty alloc under 32 MiB limit must OOM"),
            AbnormalCycleKind::SigsysMountRepeat => sup
                .execute_turn(&caller, "envc:sigsys_mount")
                .expect_err("SIGSYS mount repeat must fail turn"),
        };

        println!("[ADV-E4 {cycle_label}] err={err:?}");
        match kind {
            AbnormalCycleKind::Exit137 => {
                assert!(
                    matches!(
                        err,
                        SupervisorError::WorkerTerminatedDuringTurn {
                            exit_code: Some(137),
                            ..
                        }
                    ),
                    "[{cycle_label}] expected WIFEXITED exit_code=Some(137), got {err:?}"
                );
            }
            AbnormalCycleKind::SigsysKcmp
            | AbnormalCycleKind::SigkillExternal
            | AbnormalCycleKind::SigsysMountRepeat => {
                // WorkerSupervisor drops WTERMSIG; exact WTERMSIG proof lives in companion test
                // `adv_e4_direct_launcher_wtermsig_verification`.
                assert!(
                    matches!(
                        err,
                        SupervisorError::WorkerTerminatedDuringTurn {
                            exit_code: None,
                            ..
                        }
                    ),
                    "[{cycle_label}] expected signal termination (exit_code=None), got {err:?}"
                );
            }
            AbnormalCycleKind::OomKill => {
                assert!(
                    matches!(err, SupervisorError::WorkerTerminatedDuringTurn { .. }),
                    "[{cycle_label}] expected WorkerTerminatedDuringTurn on OOM, got {err:?}"
                );
                let oom_kills = sup
                    .last_cgroup_telemetry()
                    .and_then(|t| t.oom_kill_count)
                    .unwrap_or(0);
                assert!(
                    oom_kills >= 1,
                    "[{cycle_label}] expected oom_kill_count >= 1, got {oom_kills}"
                );
            }
        }

        sup.shutdown()
            .unwrap_or_else(|e| panic!("[{cycle_label}] shutdown failed: {e}"));

        // Per-cycle leak checks: exact leaf, sandbox root, PIDs, external sentinel, parent.
        assert!(
            !cg_dir.exists(),
            "[{cycle_label}] worker leaf {} still exists after teardown",
            cg_dir.display()
        );
        assert!(
            !sandbox_root.exists(),
            "[{cycle_label}] sandbox_root {} still exists after teardown",
            sandbox_root.display()
        );
        assert!(
            !pid_exists(pl),
            "[{cycle_label}] orphan launcher PID {pl} still alive"
        );
        assert!(
            !pid_exists(pw),
            "[{cycle_label}] orphan worker PID {pw} still alive"
        );
        assert_no_worker_leaves(&delegated_root, &cycle_label);
        assert_siblings_intact(&delegated_root, &delegated_entries_before, &cycle_label);
        if let Some(ref parent) = common_parent {
            assert_siblings_intact(parent, &parent_siblings_before, &cycle_label);
        }
        ext_sentinel.verify_unchanged(&delegated_root, &cycle_label);
        assert!(
            delegated_root.exists(),
            "[{cycle_label}] delegated parent disappeared!"
        );
        assert!(
            !read_events_populated(&delegated_root),
            "[{cycle_label}] delegated parent not back to populated 0 after teardown"
        );
    }

    drop(ext_sentinel);
    let _ = backend
        .discover_delegated_root(Some(&delegated_root))
        .expect("Delegated root must remain valid and empty after all 5 cycles");
}

// ============================================================================
// ADV-E4 Companion: Direct-Launcher Exact WTERMSIG Verification
// ============================================================================

fn make_pipe_staged() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let r = stage_fd_above_9(unsafe { OwnedFd::from_raw_fd(fds[0]) });
    let w = stage_fd_above_9(unsafe { OwnedFd::from_raw_fd(fds[1]) });
    (r, w)
}

fn stage_fd_above_9(fd: OwnedFd) -> OwnedFd {
    if fd.as_raw_fd() >= 10 {
        return fd;
    }
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    assert!(dup >= 10, "fcntl(F_DUPFD_CLOEXEC, 10) failed");
    drop(fd);
    unsafe { OwnedFd::from_raw_fd(dup) }
}

fn stage_stream_above_9(stream: UnixStream) -> UnixStream {
    let fd = stage_fd_above_9(OwnedFd::from(stream));
    UnixStream::from(fd)
}

fn read_sync_msg(fd: &OwnedFd) -> Option<SyncMessage> {
    let mut f = unsafe { File::from_raw_fd(libc::dup(fd.as_raw_fd())) };
    let mut hdr = [0u8; SYNC_HEADER_BYTES];
    match f.read(&mut hdr) {
        Ok(0) => return None,
        Ok(n) => {
            assert_eq!(n, SYNC_HEADER_BYTES, "truncated sync header ({n} bytes)");
        }
        Err(e) => panic!("sync header read failed: {e}"),
    }
    let (msg_type, payload_len) = decode_sync_header(&hdr).unwrap();
    let mut payload = vec![0u8; payload_len.min(MAX_SYNC_PAYLOAD_BYTES)];
    f.read_exact(&mut payload).unwrap();
    Some(decode_sync_payload(msg_type, &payload).unwrap())
}

struct DirectLauncherGuard {
    child: Option<Child>,
    worker_pid: Option<u32>,
    worker_cg: PathBuf,
    sandbox_root: PathBuf,
}

impl DirectLauncherGuard {
    fn wait(mut self) -> std::process::ExitStatus {
        let status = self
            .child
            .take()
            .expect("launcher child active")
            .wait()
            .expect("wait on launcher failed");
        self.cleanup_dirs();
        status
    }

    fn cleanup_dirs(&self) {
        if self.worker_cg.exists() {
            let kill_file = self.worker_cg.join("cgroup.kill");
            if kill_file.exists() {
                let _ = fs::write(&kill_file, "1");
            }
            for _ in 0..20 {
                if !self.worker_cg.exists() || fs::remove_dir(&self.worker_cg).is_ok() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
        let _ = fs::remove_dir(&self.sandbox_root);
    }
}

impl Drop for DirectLauncherGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(pw) = self.worker_pid {
            let _ = unsafe { libc::kill(pw as libc::pid_t, libc::SIGKILL) };
        }
        self.cleanup_dirs();
    }
}

/// Spawns `aurora-worker-launcher --mode production --strict` directly (no shell intermediary),
/// completes FD 4 cgroup gate, FD 3 sync, FD 5 two-phase seal barrier, and FD 0 IPC handshake,
/// sends `prompt`, and returns the direct `ExitStatus` from `child.wait()`.
fn run_direct_launcher_turn_status(
    delegated_root: &Path,
    bundle: &StagedEnvCBundle,
    tag: &str,
    prompt: &str,
    kill_worker_external: bool,
) -> std::process::ExitStatus {
    let backend = DelegatedCgroupBackend::new();
    backend
        .prepare_subtree(delegated_root)
        .expect("prepare_subtree failed for direct launcher WTERMSIG test");

    let sandbox_root = std::env::temp_dir().join(unique_tag(&format!("aurora-m10d-wsig-{tag}")));
    fs::create_dir(&sandbox_root).unwrap();
    fs::set_permissions(&sandbox_root, fs::Permissions::from_mode(0o700)).unwrap();

    let worker_cg = delegated_root.join(format!(
        "aurora-worker-{}-wsig-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&worker_cg).unwrap();
    fs::write(
        worker_cg.join("memory.max"),
        (128 * 1024 * 1024).to_string(),
    )
    .unwrap();
    fs::write(worker_cg.join("memory.swap.max"), "0").unwrap();
    fs::write(worker_cg.join("memory.oom.group"), "1").unwrap();
    fs::write(worker_cg.join("cpu.max"), "100000 100000").unwrap();
    fs::write(worker_cg.join("pids.max"), "32").unwrap();

    let (ipc_parent, ipc_child) = UnixStream::pair().unwrap();
    let ipc_parent = stage_stream_above_9(ipc_parent);
    let ipc_child = stage_stream_above_9(ipc_child);
    let (sync_r, sync_w) = make_pipe_staged();
    let (gate_r, gate_w) = make_pipe_staged();
    let (err_r, err_w) = make_pipe_staged();
    let (ack_parent, ack_child) = UnixStream::pair().unwrap();
    let ack_parent = stage_stream_above_9(ack_parent);
    let ack_child = stage_stream_above_9(ack_child);

    let mut cmd = Command::new(find_bin("aurora-worker-launcher"));
    cmd.args([
        "--mode",
        "production",
        "--strict",
        "--sandbox-root",
        sandbox_root.to_str().unwrap(),
        "--app-dir",
        bundle.app_dir().to_str().unwrap(),
        "--sync-fd",
        "3",
        "--cgroup-gate-fd",
        "4",
        "--boot-ack-fd",
        "5",
        "--tmpfs-scratch-bytes",
        &(32 * 1024 * 1024).to_string(),
    ]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    cmd.process_group(0);

    let ipc_c = ipc_child.as_raw_fd();
    let err_c = err_w.as_raw_fd();
    let sync_c = sync_w.as_raw_fd();
    let gate_c = gate_r.as_raw_fd();
    let ack_c = ack_child.as_raw_fd();
    unsafe {
        cmd.pre_exec(move || {
            for (src, dst) in [(ipc_c, 0), (err_c, 2), (sync_c, 3), (gate_c, 4), (ack_c, 5)] {
                if libc::dup2(src, dst) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let child = cmd
        .spawn()
        .expect("direct aurora-worker-launcher spawn failed");
    drop((ipc_child, sync_w, gate_r, err_w, ack_child, err_r));
    let pl_pid = child.id();
    let mut guard = DirectLauncherGuard {
        child: Some(child),
        worker_pid: None,
        worker_cg: worker_cg.clone(),
        sandbox_root,
    };

    // Place paused launcher Pl into worker_cg before releasing FD 4 gate.
    fs::write(worker_cg.join("cgroup.procs"), pl_pid.to_string()).unwrap();
    {
        let mut gf = File::from(gate_w);
        gf.write_all(&[GATE_CONTINUE]).unwrap();
    }

    // FD 3 sync: WORKER_FORKED -> SANDBOX_READY -> clean EOF
    let pw = match read_sync_msg(&sync_r) {
        Some(SyncMessage::WorkerForked { worker_pid }) => worker_pid,
        other => panic!("expected WORKER_FORKED, got {other:?}"),
    };
    guard.worker_pid = Some(pw);
    match read_sync_msg(&sync_r) {
        Some(SyncMessage::SandboxReady { status_code: 0, .. }) => {}
        other => panic!("expected SANDBOX_READY(0), got {other:?}"),
    }
    assert!(read_sync_msg(&sync_r).is_none(), "expected FD 3 EOF");
    drop(sync_r);

    // FD 5 two-phase seal barrier: 0x01 -> 0x02 -> 0x03 -> EOF
    let mut ack_stream = ack_parent;
    ack_stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut b = [0u8; 1];
    ack_stream.read_exact(&mut b).unwrap();
    assert_eq!(b[0], BOOT_PRE_SEAL_READY);
    ack_stream.write_all(&[BOOT_RELEASE_SEAL]).unwrap();
    ack_stream.read_exact(&mut b).unwrap();
    assert_eq!(b[0], BOOT_ACK_SEALED);
    assert_eq!(ack_stream.read(&mut b).unwrap(), 0, "expected FD 5 EOF");
    drop(ack_stream);

    // FD 0 IPC handshake + trigger turn
    let mut ipc_w = ipc_parent;
    ipc_w
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    ipc_w
        .write_all(br#"{"type":"handshake","protocol_version":1,"daemon_version":"0.1.0-test"}"#)
        .unwrap();
    ipc_w.write_all(b"\n").unwrap();
    let mut line_buf = [0u8; 4096];
    let n = ipc_w.read(&mut line_buf).unwrap();
    let hs_line = std::str::from_utf8(&line_buf[..n]).unwrap();
    assert!(
        hs_line.contains("\"ready\""),
        "expected handshake_response ready, got {hs_line:?}"
    );

    let req = format!(
        "{{\"type\":\"request_turn\",\"protocol_version\":1,\"turn_id\":\"wsig-1\",\"prompt\":\"{prompt}\",\"available_capabilities\":[]}}\n"
    );
    ipc_w.write_all(req.as_bytes()).unwrap();
    if kill_worker_external {
        thread::sleep(Duration::from_millis(200));
        unsafe { libc::kill(pw as libc::pid_t, libc::SIGKILL) };
    }
    drop(ipc_w);

    guard.wait()
}

#[test]
#[ignore = "Host-dependent (CloudLab VM only): requires AURORA_M10D_DELEGATED_ROOT and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn adv_e4_direct_launcher_wtermsig_verification() {
    require_destructive_opt_in();
    let backend = DelegatedCgroupBackend::new();
    let delegated_root = require_explicit_delegated_root(&backend);
    let bundle = StagedEnvCBundle::new("e4-wtermsig", LIVE_ENV_C_MAIN_PY);

    // 1. Normal exit with code 137 -> code() == Some(137), signal() == None
    let st_exit = run_direct_launcher_turn_status(
        &delegated_root,
        &bundle,
        "exit137",
        "envc:exit_137",
        false,
    );
    println!(
        "[ADV-E4:direct exit_137] status={st_exit:?} code={:?} signal={:?}",
        st_exit.code(),
        st_exit.signal()
    );
    assert_eq!(st_exit.code(), Some(137));
    assert_eq!(st_exit.signal(), None);

    // 2. Stage 2 Seccomp SIGSYS -> code() == None, signal() == Some(SIGSYS)
    let st_sigsys = run_direct_launcher_turn_status(
        &delegated_root,
        &bundle,
        "sigsys",
        "envc:sigsys_kcmp",
        false,
    );
    println!(
        "[ADV-E4:direct sigsys] status={st_sigsys:?} code={:?} signal={:?}",
        st_sigsys.code(),
        st_sigsys.signal()
    );
    assert_eq!(st_sigsys.code(), None);
    assert_eq!(st_sigsys.signal(), Some(libc::SIGSYS));

    // 3. External SIGKILL -> code() == None, signal() == Some(SIGKILL)
    let st_sigkill =
        run_direct_launcher_turn_status(&delegated_root, &bundle, "sigkill", "envc:sleep", true);
    println!(
        "[ADV-E4:direct sigkill] status={st_sigkill:?} code={:?} signal={:?}",
        st_sigkill.code(),
        st_sigkill.signal()
    );
    assert_eq!(st_sigkill.code(), None);
    assert_eq!(st_sigkill.signal(), Some(libc::SIGKILL));

    assert_no_worker_leaves(&delegated_root, "ADV-E4:direct");
    assert!(
        !read_events_populated(&delegated_root),
        "Delegated root must return to populated 0 after direct launcher WTERMSIG checks"
    );
}
