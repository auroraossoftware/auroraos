//! Aurora OS M10c Phase 4 — Gate 4c End-to-End Sandbox Integration Tests
//!
//! Exercises the complete production confinement and supervision chain:
//! `aurora-ai` (WorkerSupervisor)
//! -> `aurora-worker-launcher --mode production`
//! -> `worker/bootstrap.py` (isolated `-I -S -B`)
//! -> `worker/aurora_seal.so` (PR_SET_DUMPABLE(0) + Seccomp Stage 2 TSYNC)
//! -> `worker/main.py` (NDJSON IPC + capability proposals)
//!
//! Includes:
//! - Primary zero-stub production launch & all 4 capability families + boundary denial
//! - Bundle & launcher trust validation failures
//! - FD5 two-phase handshake & sealing barrier failures (Event 2c & Event 3c)
//! - Stage 2 enforcement tests (`execve` SIGSYS, `execveat` SIGSYS, `SYS_seccomp` EPERM, Stage-1 control)
//! - Process & IPC failure modes + startup signal cancellation
//! - Recovery budget, no-replay, security-invariant immediate degrade, and FD/thread/sandbox cleanup invariance
//! - Live host Strict `systemd --user` (>= 253) and delegated cgroup v2 containment & bounded stress tests (`#[ignore]`)

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aurora_ai::cgroup::DelegatedCgroupBackend;
use aurora_ai::{
    CallerIdentity, CapabilityDispatcher, CgroupLimits, SandboxMode, SupervisorConfig,
    SupervisorError, WorkerState, WorkerStatus, WorkerSupervisor,
};
use aurora_protocol::{TurnStatus, CURRENT_PROTOCOL_VERSION};
use zbus::blocking::Connection;
use zbus::zvariant::OwnedObjectPath;

static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
static PYTHON_ABI_VERIFIED: OnceLock<()> = OnceLock::new();

const REQUIRED_BUNDLE_FILES: [&str; 5] = [
    "__init__.py",
    "bootstrap.py",
    "aurora_seal.so",
    "main.py",
    "protocol.py",
];

fn next_unique_suffix(tag: &str) -> String {
    let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{tag}-{}-{seq}-{nanos}", std::process::id())
}

fn find_repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .expect("Failed to locate Aurora workspace root from CARGO_MANIFEST_DIR")
}

fn worker_source_dir() -> PathBuf {
    find_repo_root().join("worker")
}

fn find_launcher_bin() -> PathBuf {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_aurora-worker-launcher") {
        let p = PathBuf::from(path);
        if p.exists() {
            return p;
        }
    }
    let current_exe = std::env::current_exe().expect("Failed to locate current test executable");
    if let Some(deps_dir) = current_exe.parent() {
        let candidate = deps_dir.join("aurora-worker-launcher");
        if candidate.exists() {
            return candidate;
        }
        if let Some(target_dir) = deps_dir.parent() {
            let candidate = target_dir.join("aurora-worker-launcher");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    let workspace_debug = find_repo_root().join("target/debug/aurora-worker-launcher");
    if workspace_debug.exists() {
        return workspace_debug;
    }
    panic!(
        "aurora-worker-launcher binary not found; build it first with `cargo build -p aurora-worker-launcher`"
    );
}

fn ensure_python_seal_abi(app_dir: &Path) {
    PYTHON_ABI_VERIFIED.get_or_init(|| {
        let script = r#"
import sys
assert sys.executable == "/usr/bin/python3", f"unexpected exe: {sys.executable}"
assert sys.flags.isolated == 1, "missing -I"
assert sys.flags.no_site == 1, "missing -S"
assert sys.flags.dont_write_bytecode == 1, "missing -B"
sys.path.insert(0, sys.argv[1])
import aurora_seal
for sym in ("set_nondumpable", "get_dumpable", "apply_stage2_seal"):
    assert callable(getattr(aurora_seal, sym, None)), f"missing API: {sym}"
assert aurora_seal.get_dumpable() in (0, 1, 2)
"#;
        let output = Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-S",
                "-B",
                "-c",
                script,
                app_dir.to_str().expect("UTF-8 app_dir path"),
            ])
            .output()
            .expect("Failed to run /usr/bin/python3 -I -S -B ABI verification");
        assert!(
            output.status.success(),
            "Native seal ABI check failed (status={:?}): stdout={}, stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    });
}

fn restore_tree_writable_and_remove(root: &Path) {
    if !root.exists() {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(root) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Ok(em) = fs::symlink_metadata(&p) {
                        if em.file_type().is_dir() {
                            restore_tree_writable_and_remove(&p);
                        } else {
                            if !em.file_type().is_symlink() {
                                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                            }
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
            }
            let _ = fs::remove_dir(root);
        } else {
            let _ = fs::remove_file(root);
        }
    }
}

/// RAII staged five-file worker bundle residing under `/tmp` (`0o700` dirs) so
/// `aurora-worker-launcher`'s trusted-directory ancestor checks pass cleanly
/// regardless of `/workspaces` permissions.
///
/// Layout:
/// - `<root_dir>/app/worker/{__init__.py, bootstrap.py, aurora_seal.so, main.py, protocol.py}`
/// - `--app-dir` points to `<root_dir>/app`
struct StagedTestBundle {
    root_dir: PathBuf,
    app_dir: PathBuf,
    worker_dir: PathBuf,
}

impl StagedTestBundle {
    fn new(tag: &str) -> Self {
        let root_dir =
            PathBuf::from("/tmp").join(format!("aurora-gate4c-bundle-{}", next_unique_suffix(tag)));
        fs::create_dir(&root_dir).expect("Failed to create /tmp staged bundle root");
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700))
            .expect("Failed to chmod 0700 bundle root");

        let app_dir = root_dir.join("app");
        fs::create_dir(&app_dir).expect("Failed to create staged app dir");
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700))
            .expect("Failed to chmod 0700 staged app dir");

        let worker_dir = app_dir.join("worker");
        fs::create_dir(&worker_dir).expect("Failed to create staged worker dir");
        fs::set_permissions(&worker_dir, fs::Permissions::from_mode(0o700))
            .expect("Failed to chmod 0700 staged worker dir");

        let src_dir = worker_source_dir();
        for name in REQUIRED_BUNDLE_FILES {
            let src = src_dir.join(name);
            let meta = fs::symlink_metadata(&src).unwrap_or_else(|e| {
                panic!("Missing source worker artifact {}: {e}", src.display())
            });
            assert!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "Source worker artifact must be a regular non-symlink file: {}",
                src.display()
            );

            let dst = worker_dir.join(name);
            fs::copy(&src, &dst).unwrap_or_else(|e| {
                panic!("Failed to copy {} to {}: {e}", src.display(), dst.display())
            });
            let mode = if name == "aurora_seal.so" {
                0o755
            } else {
                0o644
            };
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode))
                .unwrap_or_else(|e| panic!("Failed to chmod {mode:#o} on {}: {e}", dst.display()));
        }

        ensure_python_seal_abi(&worker_dir);

        Self {
            root_dir,
            app_dir,
            worker_dir,
        }
    }

    fn app_dir(&self) -> &Path {
        &self.app_dir
    }

    fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn override_py(&self, file_name: &str, content: &str) {
        assert!(file_name.ends_with(".py"));
        let dst = self.worker_dir.join(file_name);
        fs::write(&dst, content).expect("Failed to write staged Python override");
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))
            .expect("Failed to chmod 0644 on staged Python override");
    }

    fn remove_artifact(&self, file_name: &str) {
        let target = self.worker_dir.join(file_name);
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_dir() {
                restore_tree_writable_and_remove(&target);
            } else {
                let _ = fs::remove_file(&target);
            }
        }
    }

    fn write_extra_file(&self, file_name: &str, contents: &[u8]) {
        let dst = self.worker_dir.join(file_name);
        fs::write(&dst, contents).expect("Failed to write extra staged file");
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o644))
            .expect("Failed to chmod extra staged file");
    }

    fn replace_with_symlink(&self, file_name: &str, target: &Path) {
        self.remove_artifact(file_name);
        symlink(target, self.worker_dir.join(file_name)).expect("Failed to create test symlink");
    }

    fn replace_with_fifo(&self, file_name: &str) {
        self.remove_artifact(file_name);
        let c_path =
            std::ffi::CString::new(self.worker_dir.join(file_name).as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
    }

    fn set_mode(&self, file_name: &str, mode: u32) {
        fs::set_permissions(
            self.worker_dir.join(file_name),
            fs::Permissions::from_mode(mode),
        )
        .expect("Failed to chmod staged artifact");
    }

    fn replace_seal_with_bytes(&self, bytes: &[u8]) {
        let dst = self.worker_dir.join("aurora_seal.so");
        fs::write(&dst, bytes).expect("Failed to write corrupted aurora_seal.so");
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))
            .expect("Failed to chmod aurora_seal.so");
    }

    fn compile_stub_seal_missing_exports(&self) {
        let c_path = self.root_dir.join("stub_seal.c");
        let so_path = self.worker_dir.join("aurora_seal.so");
        fs::write(&c_path, "int aurora_stub_only(void) { return 42; }\n")
            .expect("Failed to write stub C source");
        let status = Command::new("gcc")
            .args([
                "-shared",
                "-fPIC",
                "-O2",
                c_path.to_str().unwrap(),
                "-o",
                so_path.to_str().unwrap(),
            ])
            .status()
            .expect("Failed to invoke gcc for missing-exports stub ELF test");
        assert!(status.success(), "gcc failed compiling stub shared object");
        fs::set_permissions(&so_path, fs::Permissions::from_mode(0o755))
            .expect("Failed to chmod stub aurora_seal.so");
    }
}

impl Drop for StagedTestBundle {
    fn drop(&mut self) {
        restore_tree_writable_and_remove(&self.root_dir);
    }
}

/// RAII temporary demo sandbox workspace in `/tmp` for `fs.file.read` and
/// outside-boundary isolation assertions.
struct TempSandboxDir {
    root_dir: PathBuf,
    sandbox_dir: PathBuf,
    outside_secret_file: PathBuf,
    socket_path: PathBuf,
}

impl TempSandboxDir {
    fn new(tag: &str) -> Self {
        let root_dir =
            PathBuf::from("/tmp").join(format!("aurora-gate4c-env-{}", next_unique_suffix(tag)));
        fs::create_dir(&root_dir).expect("Failed to create /tmp env dir");
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700))
            .expect("Failed to chmod 0700 env dir");

        let sandbox_dir = root_dir.join("sandbox");
        fs::create_dir(&sandbox_dir).expect("Failed to create sandbox dir");
        fs::write(
            sandbox_dir.join("hello.txt"),
            "aurora-gate4c-sandbox-payload-line-1\n",
        )
        .expect("Failed to write hello.txt fixture");

        let outside_dir = root_dir.join("outside-secret");
        fs::create_dir(&outside_dir).expect("Failed to create outside-secret dir");
        let outside_secret_file = outside_dir.join("secret.txt");
        fs::write(&outside_secret_file, "TOP_SECRET_OUTSIDE_SANDBOX\n")
            .expect("Failed to write outside secret fixture");

        let socket_path = root_dir.join("worker.sock");

        Self {
            root_dir,
            sandbox_dir,
            outside_secret_file,
            socket_path,
        }
    }
}

impl Drop for TempSandboxDir {
    fn drop(&mut self) {
        restore_tree_writable_and_remove(&self.root_dir);
    }
}

/// RAII guard restoring the calling thread's signal mask and clearing pending
/// `SIGINT`/`SIGTERM` after signal-cancellation tests.
struct SignalMaskGuard {
    original: libc::sigset_t,
}

impl SignalMaskGuard {
    fn block_term_and_int() -> Self {
        unsafe {
            let mut block: libc::sigset_t = std::mem::zeroed();
            let mut original: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut block);
            libc::sigaddset(&mut block, libc::SIGTERM);
            libc::sigaddset(&mut block, libc::SIGINT);
            let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut original);
            assert_eq!(rc, 0, "pthread_sigmask(SIG_BLOCK) failed");
            Self { original }
        }
    }
}

impl Drop for SignalMaskGuard {
    fn drop(&mut self) {
        unsafe {
            let mut drain_set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut drain_set);
            libc::sigaddset(&mut drain_set, libc::SIGTERM);
            libc::sigaddset(&mut drain_set, libc::SIGINT);
            let zero_ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            while libc::sigtimedwait(&drain_set, std::ptr::null_mut(), &zero_ts) > 0 {}
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.original, std::ptr::null_mut());
        }
    }
}

fn build_production_config(
    app_dir: &Path,
    env: &TempSandboxDir,
    mode: SandboxMode,
) -> SupervisorConfig {
    SupervisorConfig::default()
        .with_sandbox_mode(mode)
        .with_launcher_path(find_launcher_bin())
        .with_app_dir(app_dir.to_path_buf())
        .with_demo_sandbox_path(env.sandbox_dir.clone())
        .with_socket_path(env.socket_path.clone())
        .with_handshake_timeout(Duration::from_secs(10))
        .with_socket_timeout(Duration::from_secs(10))
        .with_signal_handling(false)
}

fn dispatcher_with_all_grants(sandbox_dir: &Path, caller: &CallerIdentity) -> CapabilityDispatcher {
    let mut dispatcher = CapabilityDispatcher::new_default(sandbox_dir.to_path_buf());
    for cap in [
        "sys.cpu.read",
        "sys.memory.read",
        "proc.list",
        "fs.file.read",
    ] {
        dispatcher.policy_engine_mut().grant(caller.clone(), cap);
    }
    dispatcher
}

fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .expect("Failed to read /proc/self/fd")
        .count()
}

fn read_self_thread_count() -> usize {
    let status = fs::read_to_string("/proc/self/status").expect("Failed to read /proc/self/status");
    parse_proc_status_u64(&status, "Threads") as usize
}

fn parse_proc_status_u64(status_text: &str, key: &str) -> u64 {
    let prefix = format!("{key}:");
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            return rest
                .trim()
                .parse::<u64>()
                .unwrap_or_else(|e| panic!("Invalid numeric value for {key}: '{rest}' ({e})"));
        }
    }
    panic!("Missing field '{key}' in proc status:\n{status_text}");
}

fn reap_any_stray_children_nonblocking() -> Vec<libc::pid_t> {
    let mut reaped = Vec::new();
    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }
        reaped.push(pid);
    }
    reaped
}

fn parse_stat_kv(text: &str, key: &str) -> u64 {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(key) {
            if let Some(val) = parts.next() {
                if let Ok(n) = val.parse::<u64>() {
                    return n;
                }
            }
        }
    }
    panic!("Missing key '{key}' in cgroup stat text:\n{text}");
}

fn read_proc_cgroup_v2_rel(pid: u32) -> String {
    let content = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap_or_else(|e| panic!("Failed reading /proc/{pid}/cgroup: {e}"));
    for line in content.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            return rel.to_string();
        }
    }
    panic!("Missing cgroup v2 entry in /proc/{pid}/cgroup:\n{content}");
}

fn make_cloexec_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(rc, 0, "pipe2 failed: {}", std::io::Error::last_os_error());
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn assert_all_five_cgroup_limits(cg_dir: &Path, limits: &CgroupLimits) {
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.max"))
            .unwrap()
            .trim(),
        limits.memory_max.to_string(),
        "memory.max mismatch"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.swap.max"))
            .unwrap()
            .trim(),
        limits.memory_swap_max.to_string(),
        "memory.swap.max mismatch"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("cpu.max")).unwrap().trim(),
        format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us),
        "cpu.max mismatch"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("pids.max")).unwrap().trim(),
        limits.pids_max.to_string(),
        "pids.max mismatch"
    );
    let oom_group = fs::read_to_string(cg_dir.join("memory.oom.group"))
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(oom_group, "1", "memory.oom.group must be enabled");
}

// ---------------------------------------------------------------------------
// 1. Primary Zero-Stub Real Production Launch & Full Capability Flow
// ---------------------------------------------------------------------------

#[test]
fn test_gate4c_real_production_launch_capabilities_and_clean_shutdown() {
    let bundle = StagedTestBundle::new("prod-e2e");
    let env = TempSandboxDir::new("prod-e2e");
    let caller = CallerIdentity::principal("desktop-user");

    let initial_fds = count_open_fds();
    let initial_threads = read_self_thread_count();

    let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
    let dispatcher = dispatcher_with_all_grants(&env.sandbox_dir, &caller);
    let mut supervisor = WorkerSupervisor::with_dispatcher(cfg, dispatcher);

    supervisor
        .start()
        .expect("Primary zero-stub production startup must succeed");

    assert_eq!(supervisor.state(), WorkerState::Ready);
    assert_eq!(
        supervisor.poll_status().expect("poll_status failed"),
        WorkerStatus::RunningDegradedIsolation
    );
    assert!(
        supervisor.worker_version().is_some(),
        "Expected worker_version after Ready handshake"
    );

    let landlock_abi = supervisor
        .landlock_abi()
        .expect("Landlock ABI must be reported by launcher sync");
    assert!(
        landlock_abi >= 4,
        "Expected Landlock ABI >= 4, got {landlock_abi}"
    );

    let seccomp_filters = supervisor
        .last_seccomp_filters()
        .expect("Event 3c must capture post-seal Seccomp_filters");
    assert!(
        seccomp_filters >= 2,
        "Expected Stage 1 + Stage 2 Seccomp_filters >= 2, got {seccomp_filters}"
    );

    let pw = supervisor
        .confined_worker_pid()
        .expect("Confined worker PID must be bound via Event 2c/pidfd");
    assert_eq!(supervisor.is_confined_worker_pidfd_alive(), Some(true));

    // Verify independent host-observable confinement properties of live confined worker Pw
    let status_text = fs::read_to_string(format!("/proc/{pw}/status"))
        .expect("Worker /proc/<Pw>/status must be observable by supervisor");
    assert_eq!(parse_proc_status_u64(&status_text, "NoNewPrivs"), 1);
    assert_eq!(parse_proc_status_u64(&status_text, "Seccomp"), 2);
    assert!(
        parse_proc_status_u64(&status_text, "Seccomp_filters") >= 2,
        "Expected live /proc/<Pw>/status Seccomp_filters >= 2:\n{status_text}"
    );

    // PR_SET_DUMPABLE(0) makes /proc/<Pw>/exe return EACCES for unprivileged readers;
    // in privileged container namespaces with CAP_SYS_PTRACE it may still resolve to /usr/bin/python3.12.
    match fs::read_link(format!("/proc/{pw}/exe")) {
        Err(e) => assert_eq!(
            e.kind(),
            ErrorKind::PermissionDenied,
            "Unexpected /proc/<Pw>/exe error kind: {e}"
        ),
        Ok(target) => assert_eq!(
            target,
            Path::new("/usr/bin/python3.12"),
            "Unexpected confined /proc/<Pw>/exe target"
        ),
    }

    let sandbox_root = supervisor
        .active_sandbox_root()
        .expect("active_sandbox_root must exist while Ready")
        .to_path_buf();
    assert!(sandbox_root.exists());

    // Execute all 4 real capability families through the confined production worker
    let t_cpu = supervisor
        .execute_turn(&caller, "check cpu")
        .expect("sys.cpu.read turn failed");
    assert_eq!(t_cpu.status, TurnStatus::Success);
    assert_eq!(t_cpu.protocol_version, CURRENT_PROTOCOL_VERSION);
    assert!(
        t_cpu.response_text.contains('%') || t_cpu.response_text.contains("CPU"),
        "Unexpected sys.cpu.read response: {}",
        t_cpu.response_text
    );

    let t_mem = supervisor
        .execute_turn(&caller, "check memory")
        .expect("sys.memory.read turn failed");
    assert_eq!(t_mem.status, TurnStatus::Success);
    assert!(
        t_mem.response_text.to_lowercase().contains("mem")
            || t_mem.response_text.to_lowercase().contains("mb")
            || t_mem.response_text.to_lowercase().contains("ram"),
        "Unexpected sys.memory.read response: {}",
        t_mem.response_text
    );

    let t_proc = supervisor
        .execute_turn(&caller, "list processes limit 5")
        .expect("proc.list turn failed");
    assert_eq!(t_proc.status, TurnStatus::Success);
    assert!(
        !t_proc.response_text.trim().is_empty(),
        "Expected non-empty proc.list response"
    );

    let t_file = supervisor
        .execute_turn(&caller, "read hello.txt")
        .expect("fs.file.read turn failed");
    assert_eq!(t_file.status, TurnStatus::Success);
    assert!(
        t_file
            .response_text
            .contains("aurora-gate4c-sandbox-payload-line-1"),
        "Expected fixture content in fs.file.read turn: {}",
        t_file.response_text
    );

    // Controlled denial of boundary escape & unprivileged caller
    let t_escape = supervisor
        .execute_turn(&caller, "escape")
        .expect("escape turn failed IPC");
    assert!(
        !t_escape.response_text.contains("root:x:0:0:"),
        "Worker must never obtain /etc/passwd contents: {}",
        t_escape.response_text
    );
    let t_prefix = supervisor
        .execute_turn(
            &caller,
            &format!("read {}", env.outside_secret_file.display()),
        )
        .expect("outside read turn failed IPC");
    assert!(
        !t_prefix
            .response_text
            .contains("TOP_SECRET_OUTSIDE_SANDBOX"),
        "Worker must never obtain outside-sandbox fixture: {}",
        t_prefix.response_text
    );
    let unprivileged = CallerIdentity::principal("unprivileged-guest");
    let t_unauth = supervisor
        .execute_turn(&unprivileged, "check cpu")
        .expect("ungranted caller turn failed IPC");
    assert!(
        t_unauth.response_text.to_lowercase().contains("denied")
            || t_unauth.response_text.to_lowercase().contains("error")
            || t_unauth.response_text.to_lowercase().contains("permission"),
        "Expected authorization refusal for ungranted caller: {}",
        t_unauth.response_text
    );

    // Clean shutdown and complete resource removal
    supervisor.shutdown().expect("shutdown failed");
    assert_eq!(supervisor.state(), WorkerState::Terminated);
    assert_eq!(
        supervisor
            .poll_status()
            .expect("poll_status after shutdown"),
        WorkerStatus::Terminated(None)
    );
    assert!(!supervisor.is_stderr_thread_active());
    assert!(
        !sandbox_root.exists(),
        "Sandbox root {} must be removed on shutdown",
        sandbox_root.display()
    );
    assert!(!env.socket_path.exists(), "Worker socket must be removed");
    // Ensure no zombie children remain, drop supervisor (closing SandboxedLocalFileProvider dirfd),
    // and verify FD/thread invariants.
    drop(supervisor);
    assert!(
        reap_any_stray_children_nonblocking().is_empty(),
        "No child zombie may remain after clean shutdown"
    );

    // Allow brief join settling for any OS-level thread cleanup, then verify invariants.
    thread::sleep(Duration::from_millis(20));
    assert_eq!(
        count_open_fds(),
        initial_fds,
        "File descriptor leak detected after primary production lifecycle"
    );
    assert_eq!(
        read_self_thread_count(),
        initial_threads,
        "Thread leak detected after primary production lifecycle"
    );
}

// ---------------------------------------------------------------------------
// 2. Bundle & Launcher Trust Validation Failures
// ---------------------------------------------------------------------------

#[test]
fn test_gate4c_bundle_and_launcher_validation_failures() {
    let caller = CallerIdentity::principal("desktop-user");

    // Helper asserting start fails closed with expected error classification and cleans up
    let run_expect_refusal = |mut sup: WorkerSupervisor, label: &str| {
        let err = sup
            .start()
            .expect_err(&format!("{label}: expected refusal, succeeded instead"));
        assert_ne!(
            sup.state(),
            WorkerState::Ready,
            "{label}: must NEVER mark Ready"
        );
        assert!(
            sup.active_sandbox_root().is_none(),
            "{label}: failed startup must clean sandbox root"
        );
        assert!(
            reap_any_stray_children_nonblocking().is_empty(),
            "{label}: left zombie child"
        );
        err
    };

    // 2.1 Missing required bundle file
    {
        let bundle = StagedTestBundle::new("missing-file");
        bundle.remove_artifact("protocol.py");
        let env = TempSandboxDir::new("missing-file");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "missing protocol.py");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.2 Extra unexpected bundle file
    {
        let bundle = StagedTestBundle::new("extra-file");
        bundle.write_extra_file("rogue.py", b"print('unexpected')\n");
        let env = TempSandboxDir::new("extra-file");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "extra rogue.py");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.3 Symlinked bundle artifact
    {
        let bundle = StagedTestBundle::new("symlink-artifact");
        bundle.replace_with_symlink("main.py", &worker_source_dir().join("main.py"));
        let env = TempSandboxDir::new("symlink-artifact");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "symlink main.py");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.4 FIFO non-regular bundle artifact
    {
        let bundle = StagedTestBundle::new("fifo-artifact");
        bundle.replace_with_fifo("main.py");
        let env = TempSandboxDir::new("fifo-artifact");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "fifo main.py");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.5 Group/world-writable artifact permission (0o777) rejected by launcher
    {
        let bundle = StagedTestBundle::new("bad-perms");
        bundle.set_mode("aurora_seal.so", 0o777);
        let env = TempSandboxDir::new("bad-perms");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "0o777 aurora_seal.so");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.6 Corrupted/truncated aurora_seal.so ELF rejected
    {
        let bundle = StagedTestBundle::new("corrupt-elf");
        bundle.replace_seal_with_bytes(b"\x7fELF\x02TRUNCATED");
        let env = TempSandboxDir::new("corrupt-elf");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "corrupt ELF aurora_seal.so");
        assert!(
            matches!(
                err,
                SupervisorError::SandboxUnavailable(_)
                    | SupervisorError::LauncherSyncFailed(_)
                    | SupervisorError::WorkerPrematureExit(_)
            ),
            "got {err:?}"
        );
    }

    // 2.7 Valid ELF64 shared object missing required exports fails closed at bootstrap
    {
        let bundle = StagedTestBundle::new("elf-missing-exports");
        bundle.compile_stub_seal_missing_exports();
        let env = TempSandboxDir::new("elf-missing-exports");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "valid ELF missing exports");
        assert!(
            matches!(
                err,
                SupervisorError::WorkerPrematureExit(_)
                    | SupervisorError::BootstrapSealFailed(_)
                    | SupervisorError::LauncherSyncFailed(_)
            ),
            "got {err:?}"
        );
    }

    // 2.8 Missing launcher binary
    {
        let bundle = StagedTestBundle::new("missing-launcher");
        let env = TempSandboxDir::new("missing-launcher");
        let mut cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        cfg = cfg.with_launcher_path(PathBuf::from("/tmp/does-not-exist-aurora-launcher"));
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "missing launcher");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.9 Non-executable launcher file
    {
        let bundle = StagedTestBundle::new("nonexec-launcher");
        let env = TempSandboxDir::new("nonexec-launcher");
        let bad_launcher = bundle.root_dir().join("not-executable-launcher");
        fs::write(&bad_launcher, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bad_launcher, fs::Permissions::from_mode(0o644)).unwrap();
        let mut cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        cfg = cfg.with_launcher_path(bad_launcher);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "non-executable launcher");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.10 Symlinked launcher binary
    {
        let bundle = StagedTestBundle::new("symlink-launcher");
        let env = TempSandboxDir::new("symlink-launcher");
        let symlink_launcher = bundle.root_dir().join("launcher-symlink");
        symlink(find_launcher_bin(), &symlink_launcher).unwrap();
        let mut cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        cfg = cfg.with_launcher_path(symlink_launcher);
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, "symlink launcher");
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "got {err:?}"
        );
    }

    // 2.11 Relative explicit app_dir and repo root rejected as bundle
    for (tag, bad_dir) in [
        ("relative-app-dir", PathBuf::from("./worker")),
        ("repo-root-app-dir", find_repo_root()),
    ] {
        let env = TempSandboxDir::new(tag);
        let mut cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Permissive)
            .with_launcher_path(find_launcher_bin())
            .with_app_dir(bad_dir)
            .with_demo_sandbox_path(env.sandbox_dir.clone())
            .with_socket_path(env.socket_path.clone())
            .with_signal_handling(false);
        cfg.working_dir = Some(find_repo_root());
        let sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = run_expect_refusal(sup, tag);
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "{tag}: got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. FD5 Two-Phase Handshake & Sealing Barrier Failures (Event 2c & Event 3c)
// ---------------------------------------------------------------------------

#[test]
fn test_gate4c_fd5_protocol_and_sealing_failures() {
    let caller = CallerIdentity::principal("desktop-user");

    enum ExpectKind {
        SecurityViolation,
        Timeout,
        TransientOrSecurity,
    }

    let cases: [(&str, &str, Duration, ExpectKind); 10] = [
        (
            "wrong_initial_token",
            "import os\nos.write(5, b'\\x09')\nos.read(5, 1)\n",
            Duration::from_secs(5),
            ExpectKind::SecurityViolation,
        ),
        (
            "premature_eof_before_0x01",
            "import os, sys\nos.close(5)\nsys.exit(0)\n",
            Duration::from_secs(5),
            ExpectKind::TransientOrSecurity,
        ),
        (
            "pipelined_0x01_0x03",
            "import os, time\nos.write(5, b'\\x01\\x03')\ntime.sleep(1)\n",
            Duration::from_secs(5),
            ExpectKind::SecurityViolation,
        ),
        (
            "duplicate_0x03",
            "import os\nos.write(5, b'\\x01')\nassert os.read(5, 1) == b'\\x02'\nos.write(5, b'\\x03\\x03')\nos.close(5)\n",
            Duration::from_secs(5),
            ExpectKind::SecurityViolation,
        ),
        (
            "trailing_byte_after_0x03",
            "import os\nos.write(5, b'\\x01')\nassert os.read(5, 1) == b'\\x02'\nos.write(5, b'\\x03\\x00')\nos.close(5)\n",
            Duration::from_secs(5),
            ExpectKind::SecurityViolation,
        ),
        (
            "bootstrap_stall_timeout",
            "import time\ntime.sleep(2.0)\n",
            Duration::from_millis(350),
            ExpectKind::Timeout,
        ),
        (
            "native_seal_load_failure",
            "import ctypes, os, sys\nos.write(5, b'\\x01')\nassert os.read(5, 1) == b'\\x02'\ntry:\n    ctypes.CDLL('/app/nonexistent_seal.so')\nexcept OSError:\n    sys.exit(71)\n",
            Duration::from_secs(5),
            ExpectKind::TransientOrSecurity,
        ),
        (
            "dumpability_verification_failure",
            "import os, sys\nos.write(5, b'\\x01')\nassert os.read(5, 1) == b'\\x02'\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport aurora_seal\nassert aurora_seal.get_dumpable() == 1\n# Intentionally skip set_nondumpable() and fail dumpable check\nsys.exit(72)\n",
            Duration::from_secs(5),
            ExpectKind::TransientOrSecurity,
        ),
        (
            "missing_stage2_filter_increment_caught_by_event3c",
            "import os, sys, time\nos.write(5, b'\\x01')\nassert os.read(5, 1) == b'\\x02'\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport aurora_seal\naurora_seal.set_nondumpable()\nassert aurora_seal.get_dumpable() == 0\n# Skip apply_stage2_seal() and falsely send BOOT_ACK_SEALED\nos.write(5, b'\\x03')\nos.close(5)\ntime.sleep(1.0)\n",
            Duration::from_secs(5),
            ExpectKind::SecurityViolation,
        ),
        (
            "missing_eof_after_0x03",
            "import os, time\nos.write(5, b'\\x01')\nassert os.read(5, 1) == b'\\x02'\nos.write(5, b'\\x03')\n# Keep FD5 open without closing it\ntime.sleep(2.0)\n",
            Duration::from_millis(450),
            ExpectKind::Timeout,
        ),
    ];

    for (name, bootstrap_py, timeout, expected) in cases {
        let bundle = StagedTestBundle::new(name);
        bundle.override_py("bootstrap.py", bootstrap_py);
        let env = TempSandboxDir::new(name);
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive)
            .with_handshake_timeout(timeout)
            .with_socket_timeout(timeout);

        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup
            .start()
            .expect_err(&format!("{name}: expected failure, got Ready"));
        assert_ne!(
            sup.state(),
            WorkerState::Ready,
            "{name}: must NEVER reach Ready"
        );
        assert!(
            sup.active_sandbox_root().is_none(),
            "{name}: sandbox root must be cleaned"
        );
        assert!(
            reap_any_stray_children_nonblocking().is_empty(),
            "{name}: leaked child process"
        );

        match expected {
            ExpectKind::SecurityViolation => assert!(
                matches!(err, SupervisorError::BootstrapSealFailed(_)),
                "{name}: expected BootstrapSealFailed, got {err:?}"
            ),
            ExpectKind::Timeout => assert!(
                matches!(err, SupervisorError::HandshakeTimeout),
                "{name}: expected HandshakeTimeout, got {err:?}"
            ),
            ExpectKind::TransientOrSecurity => assert!(
                matches!(
                    err,
                    SupervisorError::WorkerPrematureExit(_)
                        | SupervisorError::BootstrapSealFailed(_)
                ),
                "{name}: expected WorkerPrematureExit or BootstrapSealFailed, got {err:?}"
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Stage 2 Seccomp Enforcement (execve SIGSYS, execveat SIGSYS, seccomp EPERM)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
const STAGE2_ENFORCEMENT_MAIN_PY: &str = r#"
import ctypes
import errno
import json
import os
import sys

def send(obj):
    os.write(0, (json.dumps(obj) + "\n").encode("utf-8"))

class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]

class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]

def main(_argv=None):
    f = os.fdopen(0, "r", encoding="utf-8", buffering=1, closefd=False)
    hs_line = f.readline()
    hs = json.loads(hs_line)
    send({
        "type": "handshake_response",
        "protocol_version": hs["protocol_version"],
        "status": "ready",
        "worker_version": "gate4c-stage2-probe",
    })

    while True:
        line = f.readline()
        if not line:
            break
        msg = json.loads(line)
        if msg.get("type") == "shutdown":
            break
        if msg.get("type") != "request_turn":
            continue
        prompt = msg.get("prompt", "")
        tid = msg["turn_id"]

        if prompt == "probe_sys_seccomp_eperm":
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            # Minimal valid BPF program: BPF_RET (0x06) | SECCOMP_RET_ALLOW (0x7fff0000)
            flt = (SockFilter * 1)(SockFilter(0x06, 0, 0, 0x7FFF0000))
            prog = SockFprog(1, flt)
            SYS_seccomp = 317
            SECCOMP_SET_MODE_FILTER = 1
            ctypes.set_errno(0)
            rc = libc.syscall(
                ctypes.c_long(SYS_seccomp),
                ctypes.c_ulong(SECCOMP_SET_MODE_FILTER),
                ctypes.c_ulong(0),
                ctypes.byref(prog),
            )
            err = ctypes.get_errno()
            send({
                "type": "complete_turn",
                "protocol_version": 1,
                "turn_id": tid,
                "status": "success",
                "response_text": f"rc={rc} errno={err} eperm={errno.EPERM}",
            })
        elif prompt == "trigger_execve":
            os.execve("/usr/bin/python3", ["python3", "-c", "pass"], {})
        elif prompt == "trigger_execveat":
            libc = ctypes.CDLL(None, use_errno=True)
            libc.syscall.restype = ctypes.c_long
            fd = os.open("/usr/bin/python3", os.O_RDONLY)
            empty = ctypes.create_string_buffer(b"")
            arg0 = ctypes.create_string_buffer(b"python3")
            argv = (ctypes.c_char_p * 2)(ctypes.cast(arg0, ctypes.c_char_p), None)
            envp = (ctypes.c_char_p * 1)(None)
            SYS_execveat = 322
            AT_EMPTY_PATH = 0x1000
            libc.syscall(
                ctypes.c_long(SYS_execveat),
                ctypes.c_int(fd),
                ctypes.cast(empty, ctypes.c_char_p),
                argv,
                envp,
                ctypes.c_int(AT_EMPTY_PATH),
            )
            sys.exit(99)
        else:
            send({
                "type": "complete_turn",
                "protocol_version": 1,
                "turn_id": tid,
                "status": "success",
                "response_text": "unknown",
            })
    return 0
"#;

#[cfg(target_arch = "x86_64")]
#[test]
fn test_gate4c_stage2_seccomp_execve_execveat_and_seccomp_eperm() {
    let caller = CallerIdentity::principal("desktop-user");

    // 1. Live Stage-2 sealed worker: SYS_seccomp returns EPERM, execve killed by SIGSYS
    {
        let bundle = StagedTestBundle::new("stage2-execve");
        // Keep unmodified bootstrap.py & aurora_seal.so; replace only main.py in /tmp!
        bundle.override_py("main.py", STAGE2_ENFORCEMENT_MAIN_PY);
        let env = TempSandboxDir::new("stage2-execve");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start()
            .expect("Real Stage-2 sealed startup with probe main.py must succeed");
        assert!(sup.last_seccomp_filters().unwrap_or(0) >= 2);

        // SYS_seccomp(SECCOMP_SET_MODE_FILTER) must fail with EPERM (no escalation allowed).
        let seccomp_turn = sup
            .execute_turn(&caller, "probe_sys_seccomp_eperm")
            .expect("SYS_seccomp probe turn must complete over IPC");
        assert_eq!(seccomp_turn.status, TurnStatus::Success);
        assert_eq!(
            seccomp_turn.response_text,
            format!("rc=-1 errno={} eperm={}", libc::EPERM, libc::EPERM),
            "Stage 2 must deny SYS_seccomp with EPERM"
        );

        // execve() must be immediately terminated by SIGSYS (signal 31 -> 128+31=159 or signaled None).
        let execve_err = sup
            .execute_turn(&caller, "trigger_execve")
            .expect_err("execve after Stage 2 MUST kill worker with SIGSYS");
        match execve_err {
            SupervisorError::WorkerTerminatedDuringTurn { exit_code, .. } => {
                assert!(
                    exit_code.is_none() || exit_code == Some(128 + libc::SIGSYS),
                    "Expected SIGSYS termination for execve, got exit_code={exit_code:?}"
                );
            }
            other => panic!("Expected WorkerTerminatedDuringTurn on execve SIGSYS, got {other:?}"),
        }
        sup.shutdown().expect("shutdown after execve SIGSYS");
    }

    // 2. Live Stage-2 sealed worker: execveat() killed by SIGSYS
    {
        let bundle = StagedTestBundle::new("stage2-execveat");
        bundle.override_py("main.py", STAGE2_ENFORCEMENT_MAIN_PY);
        let env = TempSandboxDir::new("stage2-execveat");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start().expect("startup for execveat check");

        let execveat_err = sup
            .execute_turn(&caller, "trigger_execveat")
            .expect_err("execveat after Stage 2 MUST kill worker with SIGSYS");
        match execveat_err {
            SupervisorError::WorkerTerminatedDuringTurn { exit_code, .. } => {
                assert!(
                    exit_code.is_none() || exit_code == Some(128 + libc::SIGSYS),
                    "Expected SIGSYS termination for execveat, got exit_code={exit_code:?}"
                );
            }
            other => {
                panic!("Expected WorkerTerminatedDuringTurn on execveat SIGSYS, got {other:?}")
            }
        }
        sup.shutdown().expect("shutdown after execveat SIGSYS");
    }

    // 3. Scientific control: prove Stage 1 ALONE permits execve("/usr/bin/python3"),
    // proving Stage 2 specifically closed the execve transition (and WorkerSupervisor refuses Stage-1-only).
    {
        let bundle = StagedTestBundle::new("stage1-control");
        bundle.override_py(
            "bootstrap.py",
            "import os\nos.write(5, b'\\x01')\nassert os.read(5, 1) == b'\\x02'\nos.execve('/usr/bin/python3', ['python3', '-I', '-S', '-B', '-c', 'import sys; sys.exit(42)'], {})\n",
        );

        let sandbox_root =
            PathBuf::from("/tmp").join(format!("aurora-gate4c-ctrl-{}", next_unique_suffix("s1")));
        fs::create_dir(&sandbox_root).unwrap();
        fs::set_permissions(&sandbox_root, fs::Permissions::from_mode(0o700)).unwrap();

        let (sock_a, sock_b) = std::os::unix::net::UnixStream::pair().unwrap();
        let (sync_r_fd, sync_w) = make_cloexec_pipe();
        let (gate_r, gate_w_fd) = make_cloexec_pipe();
        let mut gate_w = File::from(gate_w_fd);
        let (ack_daemon, ack_worker) = std::os::unix::net::UnixStream::pair().unwrap();

        let sock_b_fd = sock_b.as_raw_fd();
        let sync_w_fd = sync_w.as_raw_fd();
        let gate_r_fd = gate_r.as_raw_fd();
        let ack_w_fd = ack_worker.as_raw_fd();

        let mut cmd = Command::new(find_launcher_bin());
        cmd.args([
            "--mode",
            "production",
            "--app-dir",
            bundle.app_dir().to_str().unwrap(),
            "--sandbox-root",
            sandbox_root.to_str().unwrap(),
            "--permissive",
            "--sync-fd",
            "3",
            "--cgroup-gate-fd",
            "4",
            "--boot-ack-fd",
            "5",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());

        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(move || {
                for (src, dst) in [
                    (sock_b_fd, 0),
                    (sync_w_fd, 3),
                    (gate_r_fd, 4),
                    (ack_w_fd, 5),
                ] {
                    if libc::dup2(src, dst) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().expect("control launcher spawn failed");
        drop(sock_b);
        drop(sync_w);
        drop(gate_r);
        drop(ack_worker);

        gate_w
            .write_all(&[aurora_worker_launcher::GATE_CONTINUE])
            .unwrap();
        drop(gate_w);

        // Drain FD3 until launcher execs into Python and closes sync pipe.
        let mut sync_r = File::from(sync_r_fd);
        let mut sync_buf = Vec::new();
        sync_r.read_to_end(&mut sync_buf).unwrap();

        let mut ack_daemon = ack_daemon;
        let mut b = [0u8; 1];
        ack_daemon.read_exact(&mut b).unwrap();
        assert_eq!(b[0], 0x01);
        ack_daemon.write_all(&[0x02]).unwrap();

        let status = child.wait().expect("wait on stage1 control launcher");
        drop(sock_a);
        restore_tree_writable_and_remove(&sandbox_root);
        assert_eq!(
            status.code(),
            Some(42),
            "Under Stage 1 alone (without Stage 2), execve(/usr/bin/python3) must succeed with exit 42; status={status:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Process & IPC Failures + Startup Signal Cancellation
// ---------------------------------------------------------------------------

#[test]
fn test_gate4c_process_and_ipc_failures_and_startup_cancellation() {
    let caller = CallerIdentity::principal("desktop-user");

    // 5.1 Immediate exit on worker.main entry (after consuming handshake so socket closes cleanly with EOF)
    {
        let bundle = StagedTestBundle::new("ipc-immediate-exit");
        bundle.override_py(
            "main.py",
            "import socket, sys\ndef main(_argv=None):\n    s = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM)\n    r = s.makefile('rb')\n    r.readline()\n    r.close()\n    s.close()\n    sys.exit(55)\n",
        );
        let env = TempSandboxDir::new("ipc-immediate-exit");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(
            matches!(err, SupervisorError::WorkerPrematureExit(Some(55))),
            "got {err:?}"
        );
    }

    // 5.1b Immediate exit before reading handshake (kernel ECONNRESET or WorkerPrematureExit)
    {
        let bundle = StagedTestBundle::new("ipc-immediate-exit-unread");
        bundle.override_py(
            "main.py",
            "import sys\ndef main(_argv=None):\n    sys.exit(56)\n",
        );
        let env = TempSandboxDir::new("ipc-immediate-exit-unread");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(
            matches!(
                err,
                SupervisorError::WorkerPrematureExit(_) | SupervisorError::Ipc(_)
            ),
            "got {err:?}"
        );
    }

    // 5.2 Worker sends valid Ready then immediately exits -> NEVER Ready!
    {
        let bundle = StagedTestBundle::new("ready-then-exit");
        bundle.override_py(
            "main.py",
            "import json, os, socket, time\ndef main(_argv=None):\n    s = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM)\n    r = s.makefile('rb')\n    hs = json.loads(r.readline().decode())\n    s.sendall((json.dumps({'type':'handshake_response','protocol_version':hs['protocol_version'],'status':'ready','worker_version':'race'})+'\\n').encode())\n    s.shutdown(socket.SHUT_WR)\n    r.close()\n    s.close()\n    time.sleep(0.01)\n    os._exit(77)\n",
        );
        let env = TempSandboxDir::new("ready-then-exit");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(
            matches!(
                err,
                SupervisorError::WorkerPrematureExit(Some(77))
                    | SupervisorError::WorkerPrematureExit(_)
            ),
            "Exited worker after Ready frame MUST fail closed, got {err:?}, stderr={:?}",
            sup.stderr_snapshot()
        );
    }

    // 5.3 Malformed IPC JSON
    {
        let bundle = StagedTestBundle::new("ipc-malformed-json");
        bundle.override_py(
            "main.py",
            "import os, time\ndef main(_argv=None):\n    f = os.fdopen(0, 'r', encoding='utf-8', closefd=False)\n    f.readline()\n    os.write(0, b'{broken json\\n')\n    time.sleep(0.5)\n    return 0\n",
        );
        let env = TempSandboxDir::new("ipc-malformed-json");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(matches!(err, SupervisorError::Ipc(_)), "got {err:?}");
    }

    // 5.4 Oversized (> 512 KiB) IPC frame
    {
        let bundle = StagedTestBundle::new("ipc-oversized");
        bundle.override_py(
            "main.py",
            "import os, time\ndef main(_argv=None):\n    f = os.fdopen(0, 'r', encoding='utf-8', closefd=False)\n    f.readline()\n    os.write(0, b'{' + b'A' * (520 * 1024))\n    time.sleep(0.5)\n    return 0\n",
        );
        let env = TempSandboxDir::new("ipc-oversized");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(matches!(err, SupervisorError::Ipc(_)), "got {err:?}");
    }

    // 5.5 Trailing IPC frame queued separately after Ready -> rejected
    {
        let bundle = StagedTestBundle::new("ipc-trailing-frame");
        bundle.override_py(
            "main.py",
            "import json, os, time\ndef main(_argv=None):\n    f = os.fdopen(0, 'r', encoding='utf-8', closefd=False)\n    hs = json.loads(f.readline())\n    os.write(0, (json.dumps({'type':'handshake_response','protocol_version':hs['protocol_version'],'status':'ready','worker_version':'v'})+'\\n').encode())\n    os.write(0, b'{\"type\":\"unexpected\"}\\n')\n    time.sleep(0.5)\n    return 0\n",
        );
        let env = TempSandboxDir::new("ipc-trailing-frame");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(
            matches!(err, SupervisorError::UnexpectedMessage(_)),
            "Expected UnexpectedMessage on trailing kernel-queued frame, got {err:?}"
        );
    }

    // 5.6 Fragmented valid HandshakeResponse across WouldBlock pauses -> succeeds
    {
        let bundle = StagedTestBundle::new("ipc-fragmented-ok");
        bundle.override_py(
            "main.py",
            "import json, os, time\ndef main(_argv=None):\n    f = os.fdopen(0, 'r', encoding='utf-8', buffering=1, closefd=False)\n    hs = json.loads(f.readline())\n    payload = (json.dumps({'type':'handshake_response','protocol_version':hs['protocol_version'],'status':'ready','worker_version':'frag'})+'\\n').encode()\n    mid = len(payload) // 2\n    os.write(0, payload[:mid])\n    time.sleep(0.06)\n    os.write(0, payload[mid:])\n    while True:\n        l = f.readline()\n        if not l or json.loads(l).get('type') == 'shutdown':\n            break\n    return 0\n",
        );
        let env = TempSandboxDir::new("ipc-fragmented-ok");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start()
            .expect("Fragmented valid HandshakeResponse across WouldBlock must succeed");
        assert_eq!(sup.state(), WorkerState::Ready);
        sup.shutdown().unwrap();
    }

    // 5.7 Incomplete frame + EOF
    {
        let bundle = StagedTestBundle::new("ipc-incomplete-eof");
        bundle.override_py(
            "main.py",
            "import os\ndef main(_argv=None):\n    f = os.fdopen(0, 'r', encoding='utf-8', closefd=False)\n    f.readline()\n    os.write(0, b'{\"type\":\"handshake_response\"')\n    os.close(0)\n    return 0\n",
        );
        let env = TempSandboxDir::new("ipc-incomplete-eof");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(
            matches!(
                err,
                SupervisorError::Ipc(_) | SupervisorError::WorkerPrematureExit(_)
            ),
            "got {err:?}"
        );
    }

    // 5.8 IPC handshake timeout under shared deadline
    {
        let bundle = StagedTestBundle::new("ipc-timeout");
        bundle.override_py(
            "main.py",
            "import os, time\ndef main(_argv=None):\n    f = os.fdopen(0, 'r', encoding='utf-8', closefd=False)\n    f.readline()\n    time.sleep(2.0)\n    return 0\n",
        );
        let env = TempSandboxDir::new("ipc-timeout");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive)
            .with_handshake_timeout(Duration::from_millis(450))
            .with_socket_timeout(Duration::from_millis(450));
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        let err = sup.start().unwrap_err();
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(
            matches!(err, SupervisorError::HandshakeTimeout),
            "got {err:?}"
        );
    }

    // 5.9 Startup cancellation via SIGTERM handled cleanly by signalfd
    {
        let _sig_guard = SignalMaskGuard::block_term_and_int();
        let bundle = StagedTestBundle::new("startup-cancel");
        bundle.override_py("bootstrap.py", "import time\ntime.sleep(3.0)\n");
        let env = TempSandboxDir::new("startup-cancel");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive)
            .with_handshake_timeout(Duration::from_secs(5))
            .with_signal_handling(true);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );

        let target_tid = unsafe { libc::pthread_self() } as usize;
        let cancel_handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            unsafe {
                libc::pthread_kill(target_tid as libc::pthread_t, libc::SIGTERM);
            }
        });

        let err = sup
            .start()
            .expect_err("SIGTERM during startup must abort with Interrupted");
        cancel_handle.join().unwrap();

        assert!(
            matches!(err, SupervisorError::Interrupted),
            "Expected Interrupted on SIGTERM during startup, got {err:?}"
        );
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(sup.active_sandbox_root().is_none());
        assert!(reap_any_stray_children_nonblocking().is_empty());
    }
}

// ---------------------------------------------------------------------------
// 6. Recovery, No-Replay, Restart Budget, and Resource Invariance
// ---------------------------------------------------------------------------

#[test]
fn test_gate4c_recovery_budget_no_replay_and_resource_invariance() {
    let caller = CallerIdentity::principal("desktop-user");
    let initial_fds = count_open_fds();
    let initial_threads = read_self_thread_count();

    // 6.1 Interrupted active turn is NEVER replayed upon lazy recovery
    {
        let bundle = StagedTestBundle::new("no-replay");
        // Write a main.py override that logs handled prompts via stderr, crashes on "crash_turn",
        // and serves normal turns cleanly afterward.
        bundle.override_py(
            "main.py",
            r#"
import json, os, sys
def main(_argv=None):
    f = os.fdopen(0, 'r', encoding='utf-8', buffering=1, closefd=False)
    hs = json.loads(f.readline())
    os.write(0, (json.dumps({'type':'handshake_response','protocol_version':hs['protocol_version'],'status':'ready','worker_version':'noreplay'})+'\n').encode())
    while True:
        line = f.readline()
        if not line:
            break
        msg = json.loads(line)
        t = msg.get('type')
        if t == 'shutdown':
            break
        if t == 'request_turn':
            p = msg.get('prompt', '')
            print(f"SEEN_PROMPT:{p}", file=sys.stderr, flush=True)
            if p == 'crash_turn':
                os._exit(9)
            os.write(0, (json.dumps({'type':'complete_turn','protocol_version':1,'turn_id':msg['turn_id'],'status':'success','response_text':f'echo:{p}'})+'\n').encode())
    return 0
"#,
        );

        let env = TempSandboxDir::new("no-replay");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive)
            .with_restart_backoff_base(Duration::from_millis(20));
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start().unwrap();

        let err = sup
            .execute_turn(&caller, "crash_turn")
            .expect_err("crash_turn must terminate worker");
        assert!(
            matches!(err, SupervisorError::WorkerTerminatedDuringTurn { .. }),
            "Expected WorkerTerminatedDuringTurn, got {err:?}"
        );
        assert_eq!(sup.state(), WorkerState::Recovering);

        let recovered = sup
            .execute_turn(&caller, "after_recovery")
            .expect("Lazy recovery turn must succeed");
        assert_eq!(recovered.response_text, "echo:after_recovery");
        assert_eq!(sup.state(), WorkerState::Ready);

        // Fresh replacement worker's stderr must show ONLY "after_recovery", never "crash_turn".
        let stderr = sup.stderr_snapshot().join("\n");
        assert!(
            stderr.contains("SEEN_PROMPT:after_recovery"),
            "stderr={stderr}"
        );
        assert!(
            !stderr.contains("SEEN_PROMPT:crash_turn"),
            "Interrupted turn was replayed in replacement worker! stderr={stderr}"
        );
        sup.shutdown().unwrap();
    }

    // 6.2 Security-invariant failure during recovery transitions immediately to Degraded
    // WITHOUT consuming ordinary crash-restart attempts.
    {
        let bundle = StagedTestBundle::new("sec-fail-recovery");
        let env = TempSandboxDir::new("sec-fail-recovery");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive)
            .with_restart_backoff_base(Duration::from_millis(10))
            .with_max_consecutive_restarts(3);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start().unwrap();
        let pid_before = sup.worker_pid().expect("launcher pid");
        unsafe {
            libc::kill(pid_before as libc::pid_t, libc::SIGKILL);
        }
        //Wait slightly so SIGKILL terminates worker/launcher before next turn
        thread::sleep(Duration::from_millis(50));

        // First execute_turn detects death or transitions through Recovering; let's force crash via poll_status first
        let status = sup.poll_status().unwrap();
        assert!(
            matches!(
                status,
                WorkerStatus::Terminated(_) | WorkerStatus::Disconnected
            ),
            "Expected dead worker status, got {status:?}"
        );
        assert_eq!(sup.state(), WorkerState::Recovering);
        let crashes_after_death = sup.consecutive_restarts();

        // Tamper staged bootstrap.py so recovery hits Event 2c / FD5 BootstrapSealFailed
        bundle.override_py(
            "bootstrap.py",
            "import os\nos.write(5, b'\\x09')\nos.read(5, 1)\n",
        );
        let err = sup
            .execute_turn(&caller, "check cpu")
            .expect_err("Tampered recovery must fail closed");
        assert!(
            matches!(err, SupervisorError::BootstrapSealFailed(_)),
            "got {err:?}"
        );
        assert_eq!(sup.state(), WorkerState::Degraded);
        assert_eq!(
            sup.consecutive_restarts(),
            crashes_after_death,
            "Security violation must degrade immediately without consuming additional restart budget"
        );
        assert!(matches!(
            sup.execute_turn(&caller, "check cpu"),
            Err(SupervisorError::WorkerRestartLimitExceeded)
        ));
        sup.shutdown().unwrap();
    }

    // 6.3 Transient bootstrap failures are capped at 3 attempts -> Degraded
    {
        let bundle = StagedTestBundle::new("budget-cap-3");
        let env = TempSandboxDir::new("budget-cap-3");
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Permissive)
            .with_restart_backoff_base(Duration::from_millis(10))
            .with_max_consecutive_restarts(3);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start().unwrap();
        let pid = sup.worker_pid().unwrap();
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        thread::sleep(Duration::from_millis(50));
        let _ = sup.poll_status().unwrap();
        assert_eq!(sup.state(), WorkerState::Recovering);
        let start_restarts = sup.consecutive_restarts();
        assert_eq!(
            start_restarts, 1,
            "Initial crash counts as 1 restart credit"
        );

        // Break staged main.py cleanly (consumes handshake first so exit hits EOF -> WorkerPrematureExit)
        bundle.override_py(
            "main.py",
            "import socket, sys\ndef main(_argv=None):\n    s = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM)\n    r = s.makefile('rb')\n    r.readline()\n    r.close()\n    s.close()\n    sys.exit(88)\n",
        );

        for expected_restarts in (start_restarts + 1)..=3 {
            let err = sup
                .execute_turn(&caller, "check cpu")
                .expect_err("Expected transient exit failure");
            assert!(
                matches!(err, SupervisorError::WorkerPrematureExit(Some(88))),
                "attempt {expected_restarts}: got {err:?}"
            );
            assert_eq!(sup.consecutive_restarts(), expected_restarts);
            let expected_state = if expected_restarts < 3 {
                WorkerState::Recovering
            } else {
                WorkerState::Degraded
            };
            assert_eq!(sup.state(), expected_state);
        }

        // Attempt 4 must be refused immediately without spawning another worker.
        let err4 = sup.execute_turn(&caller, "check cpu").unwrap_err();
        assert!(
            matches!(err4, SupervisorError::WorkerRestartLimitExceeded),
            "got {err4:?}"
        );
        assert_eq!(sup.state(), WorkerState::Degraded);
        sup.shutdown().unwrap();
    }

    assert!(
        reap_any_stray_children_nonblocking().is_empty(),
        "No stray child processes allowed after recovery suite"
    );
    thread::sleep(Duration::from_millis(20));
    assert_eq!(
        count_open_fds(),
        initial_fds,
        "FD growth detected across recovery & failure cycles"
    );
    assert_eq!(
        read_self_thread_count(),
        initial_threads,
        "Thread growth detected across recovery & failure cycles"
    );
}

// ---------------------------------------------------------------------------
// 7. Live-Host Strict Systemd & Delegated Cgroup v2 Containment (#[ignore])
// ---------------------------------------------------------------------------

fn require_destructive_live_cgroup_opt_in() {
    assert_eq!(
        std::env::var("AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS").as_deref(),
        Ok("1"),
        "Refusing to run destructive live cgroup stress test without AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"
    );
}

fn verify_dedicated_non_root_worker_cgroup(cg_dir: &Path) {
    assert!(
        cg_dir.is_absolute() && cg_dir != Path::new("/sys/fs/cgroup"),
        "Worker cgroup must not be root: {}",
        cg_dir.display()
    );
    let cg_str = cg_dir.to_string_lossy();
    assert!(
        cg_str.starts_with("/sys/fs/cgroup/") && cg_str.contains("aurora-worker-"),
        "Expected dedicated aurora-worker-* leaf cgroup under /sys/fs/cgroup, got {cg_str}"
    );
    let self_cg = read_proc_cgroup_v2_rel(std::process::id());
    let self_cg_abs = PathBuf::from("/sys/fs/cgroup").join(self_cg.trim_start_matches('/'));
    assert_ne!(
        self_cg_abs, cg_dir,
        "Supervisor/test runner MUST stay outside worker cgroup"
    );
    assert!(
        !self_cg_abs.starts_with(cg_dir),
        "Supervisor/test runner MUST NOT sit inside worker cgroup subtree"
    );
}

/// Independent external Python watchdog detached into its own session (`setsid`)
/// outside the worker cgroup. If the heartbeat pipe closes (e.g., SIGKILL of the
/// test runner) or the bounded timeout expires before `disarm()`, it kills only the
/// armed worker cgroup leaf (and exact systemd unit if given) and deletes only that leaf.
struct DetachedExternalWatchdog {
    child: Option<Child>,
    ctl_pipe: Option<File>,
    disarmed: bool,
}

impl DetachedExternalWatchdog {
    fn spawn(max_wait_secs: u64) -> Self {
        let script = r#"
import os, select, shutil, subprocess, sys, time

max_wait = int(sys.argv[1])
deadline = time.monotonic() + max_wait
buf = b""
cg_path = ""
unit_name = ""

while True:
    rem = max(0.05, deadline - time.monotonic())
    r, _, _ = select.select([0], [], [], min(rem, 0.5))
    if r:
        chunk = os.read(0, 4096)
        if not chunk:
            # Pipe EOF: parent test runner died unexpectedly or closed early without DISARM
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            text = line.decode("utf-8", errors="replace").strip()
            if text == "DISARM":
                sys.exit(0)
            if text.startswith("ARM:"):
                payload = text[4:]
                if "|" in payload:
                    cg_path, unit_name = payload.split("|", 1)
                else:
                    cg_path, unit_name = payload, ""
    if time.monotonic() >= deadline:
        break

# Emergency containment cleanup for the exact armed worker leaf only
if cg_path and cg_path.startswith("/sys/fs/cgroup/") and "aurora-worker-" in os.path.basename(cg_path):
    kill_file = os.path.join(cg_path, "cgroup.kill")
    if os.path.exists(kill_file):
        try:
            with open(kill_file, "w") as kf:
                kf.write("1")
        except OSError:
            pass
    procs_file = os.path.join(cg_path, "cgroup.procs")
    if os.path.exists(procs_file):
        try:
            with open(procs_file, "r") as pf:
                for p in pf.read().split():
                    try:
                        os.kill(int(p), 9)
                    except OSError:
                        pass
        except OSError:
            pass
    if unit_name and unit_name.startswith("aurora-worker-") and unit_name.endswith(".scope"):
        subprocess.run(["systemctl", "--user", "stop", unit_name], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if os.path.isdir(cg_path):
        try:
            os.rmdir(cg_path)
        except OSError:
            pass
sys.exit(0)
"#;

        let (read_owned, write_owned) = make_cloexec_pipe();
        let write_file = File::from(write_owned);

        let mut cmd = Command::new("/usr/bin/python3");
        cmd.args(["-I", "-S", "-B", "-c", script, &max_wait_secs.to_string()])
            .stdin(Stdio::from(read_owned))
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd
            .spawn()
            .expect("Failed to spawn detached external watchdog");
        Self {
            child: Some(child),
            ctl_pipe: Some(write_file),
            disarmed: false,
        }
    }

    fn arm(&mut self, cg_dir: &Path, unit_name: Option<&str>) {
        if let Some(pipe) = self.ctl_pipe.as_mut() {
            let line = match unit_name {
                Some(u) => format!("ARM:{}|{u}\n", cg_dir.display()),
                None => format!("ARM:{}\n", cg_dir.display()),
            };
            pipe.write_all(line.as_bytes())
                .expect("Failed arming external watchdog");
            let _ = pipe.flush();
        }
    }

    fn disarm(&mut self) {
        if self.disarmed {
            return;
        }
        self.disarmed = true;
        if let Some(mut pipe) = self.ctl_pipe.take() {
            let _ = pipe.write_all(b"DISARM\n");
            let _ = pipe.flush();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

impl Drop for DetachedExternalWatchdog {
    fn drop(&mut self) {
        if !self.disarmed {
            // Leave child armed via pipe closure if unwinding on panic, or cleanly wait if already handled.
            drop(self.ctl_pipe.take());
        }
    }
}

/// Disposable stress extension to `worker/main.py` used ONLY in `#[ignore]` live VM
/// cgroup stress tests, while preserving the full real production launcher,
/// `bootstrap.py`, `aurora_seal.so`, Stage 2 seal, Event 2c/3c, and FD0 IPC.
const LIVE_HOST_STRESS_MAIN_PY: &str = r#"
import json
import os
import threading
import time

def send(obj):
    os.write(0, (json.dumps(obj) + "\n").encode("utf-8"))

def main(_argv=None):
    f = os.fdopen(0, "r", encoding="utf-8", buffering=1, closefd=False)
    hs = json.loads(f.readline())
    send({
        "type": "handshake_response",
        "protocol_version": hs["protocol_version"],
        "status": "ready",
        "worker_version": "gate4c-live-cgroup-stress",
    })

    while True:
        line = f.readline()
        if not line:
            break
        msg = json.loads(line)
        if msg.get("type") == "shutdown":
            break
        if msg.get("type") != "request_turn":
            continue
        prompt = msg.get("prompt", "")
        tid = msg["turn_id"]

        if prompt == "workload:cpu-burn:600":
            end = time.monotonic() + 0.6
            x = 1
            while time.monotonic() < end:
                x = (x * 3 + 1) & 0xFFFFFFFF
            send({
                "type": "complete_turn",
                "protocol_version": 1,
                "turn_id": tid,
                "status": "success",
                "response_text": f"cpu-burn-done:{x}",
            })
        elif prompt == "workload:pids-saturate:48":
            # Strictly bounded thread burst inside cgroup v2 under Stage 1 thread clone allowlist
            barrier = threading.Event()
            threads = []
            created = 0
            failed = 0
            for _ in range(48):
                try:
                    t = threading.Thread(target=lambda: barrier.wait(1.0), daemon=True)
                    t.start()
                    threads.append(t)
                    created += 1
                except RuntimeError:
                    failed += 1
            barrier.set()
            for t in threads:
                t.join(timeout=1.0)
            send({
                "type": "complete_turn",
                "protocol_version": 1,
                "turn_id": tid,
                "status": "success",
                "response_text": f"threads created={created} failed={failed}",
            })
        elif prompt == "workload:oom-alloc-bounded:96":
            # Allocate & touch dirty pages up to 96 MiB under a strict 32 MiB cgroup memory.max
            chunks = []
            for _ in range(96):
                buf = bytearray(1024 * 1024)
                for off in range(0, len(buf), 4096):
                    buf[off] = 0x5A
                chunks.append(buf)
            send({
                "type": "complete_turn",
                "protocol_version": 1,
                "turn_id": tid,
                "status": "success",
                "response_text": f"allocated_mb={len(chunks)}",
            })
        else:
            send({
                "type": "complete_turn",
                "protocol_version": 1,
                "turn_id": tid,
                "status": "success",
                "response_text": "idle-ok",
            })
    return 0
"#;

fn run_live_strict_stress_checks(
    sup: &mut WorkerSupervisor,
    caller: &CallerIdentity,
    cg_dir: &Path,
    limits: &CgroupLimits,
) {
    verify_dedicated_non_root_worker_cgroup(cg_dir);
    let pl = sup.worker_pid().expect("launcher pid");
    let pw = sup.confined_worker_pid().expect("worker pid");
    let expected_rel = read_proc_cgroup_v2_rel(pl);
    assert_eq!(
        expected_rel,
        read_proc_cgroup_v2_rel(pw),
        "Launcher and confined worker must share exact same cgroup before stress workload"
    );
    let cg_expected_suffix = cg_dir
        .strip_prefix("/sys/fs/cgroup")
        .expect("cg_dir under /sys/fs/cgroup");
    assert_eq!(
        Path::new(expected_rel.trim_start_matches('/')),
        cg_expected_suffix,
        "Worker cgroup mismatch vs active_cgroup_dir"
    );
    assert_all_five_cgroup_limits(cg_dir, limits);
    assert!(
        sup.last_seccomp_filters().unwrap_or(0) >= 2,
        "Strict live worker must have Stage 2 active"
    );

    // Bounded CPU quota throttling
    let before_throttled = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("cpu.stat")).unwrap(),
        "nr_throttled",
    );
    let cpu_res = sup.execute_turn(caller, "workload:cpu-burn:600").unwrap();
    assert_eq!(cpu_res.status, TurnStatus::Success);
    let after_throttled = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("cpu.stat")).unwrap(),
        "nr_throttled",
    );
    assert!(
        after_throttled > before_throttled,
        "Expected CPU quota throttling (before={before_throttled}, after={after_throttled})"
    );

    // Bounded thread saturation under pids.max (limit = 16 -> burst of 48 threads hits pids.events max)
    let pids_res = sup
        .execute_turn(caller, "workload:pids-saturate:48")
        .unwrap();
    assert_eq!(pids_res.status, TurnStatus::Success);
    let pids_max_hits = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("pids.events")).unwrap(),
        "max",
    );
    assert!(
        pids_max_hits > 0,
        "Expected pids.events max > 0 under pids.max={}; turn={}",
        limits.pids_max,
        pids_res.response_text
    );
    if cg_dir.join("memory.swap.current").exists() {
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.swap.current"))
                .unwrap()
                .trim(),
            "0"
        );
    }
}

#[test]
#[ignore = "Host-dependent (CloudLab VM only): requires systemd --user >= 253 and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn test_gate4c_host_live_systemd_strict_production_containment_and_stress() {
    require_destructive_live_cgroup_opt_in();
    let caller = CallerIdentity::principal("live-systemd-gate4c");

    let bundle = StagedTestBundle::new("live-systemd");
    bundle.override_py("main.py", LIVE_HOST_STRESS_MAIN_PY);

    // Phase 1: CPU throttling + bounded thread/pids saturation + clean shutdown
    {
        let env = TempSandboxDir::new("live-systemd-cpu-pids");
        let limits = CgroupLimits {
            memory_max: 128 * 1024 * 1024,
            memory_swap_max: 0,
            cpu_quota_us: 20_000, // 20% CPU quota to reliably observe throttling
            cpu_period_us: 100_000,
            pids_max: 16,
            tmpfs_scratch_bytes: 32 * 1024 * 1024,
        };
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Strict)
            .with_cgroup_limits(limits.clone());

        let mut watchdog = DetachedExternalWatchdog::spawn(30);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start()
            .expect("Strict systemd production launch failed");
        assert_eq!(sup.poll_status().unwrap(), WorkerStatus::Running);

        let cg_dir = sup.active_cgroup_dir().unwrap().to_path_buf();
        let unit_name = cg_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string());
        watchdog.arm(&cg_dir, unit_name.as_deref());

        run_live_strict_stress_checks(&mut sup, &caller, &cg_dir, &limits);
        sup.shutdown().unwrap();
        assert!(
            !cg_dir.exists(),
            "Systemd leaf cgroup must be removed after shutdown"
        );
        watchdog.disarm();
    }

    // Phase 2: Bounded OOM kill (32 MiB ceiling, 96 MiB dirty allocation) + cleanup
    {
        let env = TempSandboxDir::new("live-systemd-oom");
        let oom_limits = CgroupLimits {
            memory_max: 32 * 1024 * 1024,
            memory_swap_max: 0,
            cpu_quota_us: 100_000,
            cpu_period_us: 100_000,
            pids_max: 32,
            tmpfs_scratch_bytes: 32 * 1024 * 1024,
        };
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Strict)
            .with_cgroup_limits(oom_limits.clone());

        let mut watchdog = DetachedExternalWatchdog::spawn(30);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start().expect("Strict systemd OOM launch failed");
        let oom_cg = sup.active_cgroup_dir().unwrap().to_path_buf();
        let unit_name = oom_cg
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string());
        watchdog.arm(&oom_cg, unit_name.as_deref());
        verify_dedicated_non_root_worker_cgroup(&oom_cg);
        assert_all_five_cgroup_limits(&oom_cg, &oom_limits);

        let oom_err = sup
            .execute_turn(&caller, "workload:oom-alloc-bounded:96")
            .expect_err("Bounded 96 MiB allocation under 32 MiB cgroup limit must OOM");
        assert!(matches!(
            oom_err,
            SupervisorError::WorkerTerminatedDuringTurn { .. }
        ));
        let telem = sup
            .last_cgroup_telemetry()
            .expect("Expected OOM cgroup telemetry after OOM kill");
        assert!(
            telem.oom_kill_count.unwrap_or(0) >= 1,
            "Expected oom_kill >= 1 under OOMPolicy=kill; telemetry={telem:?}"
        );
        sup.shutdown().unwrap();
        assert!(!oom_cg.exists(), "OOM scope must be removed cleanly");

        // Also ensure systemd user manager no longer lists the transient unit.
        if let Some(unit) = unit_name {
            if let Ok(conn) = Connection::session() {
                let res: Result<OwnedObjectPath, _> = conn
                    .call_method(
                        Some("org.freedesktop.systemd1"),
                        "/org/freedesktop/systemd1",
                        Some("org.freedesktop.systemd1.Manager"),
                        "GetUnit",
                        &(unit.as_str(),),
                    )
                    .map(|m| m.body().deserialize().unwrap());
                assert!(res.is_err(), "Stopped unit {unit} should be unloaded");
            }
        }
        watchdog.disarm();
    }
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
    let delegated_root = backend
        .discover_delegated_root(Some(&path))
        .unwrap_or_else(|e| {
            panic!("Explicit AURORA_M10D_DELEGATED_ROOT '{raw}' failed validation: {e}")
        });
    assert_ne!(delegated_root, Path::new("/sys/fs/cgroup"));
    delegated_root
}

#[test]
#[ignore = "Host-dependent (CloudLab VM only): requires AURORA_M10D_DELEGATED_ROOT (writable empty delegated cgroup v2 subtree) and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn test_gate4c_host_live_delegated_strict_production_containment_and_stress() {
    require_destructive_live_cgroup_opt_in();
    let caller = CallerIdentity::principal("live-delegated-gate4c");

    let backend = DelegatedCgroupBackend::new();
    let delegated_root = require_explicit_delegated_root(&backend);

    let existing_sibling_entries: HashSet<String> = fs::read_dir(&delegated_root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();

    let bundle = StagedTestBundle::new("live-delegated");
    bundle.override_py("main.py", LIVE_HOST_STRESS_MAIN_PY);

    // Phase 1: Strict delegated production launch + CPU throttling + bounded thread saturation + cleanup
    {
        let env = TempSandboxDir::new("live-delegated-cpu-pids");
        let limits = CgroupLimits {
            memory_max: 128 * 1024 * 1024,
            memory_swap_max: 0,
            cpu_quota_us: 20_000,
            cpu_period_us: 100_000,
            pids_max: 16,
            tmpfs_scratch_bytes: 32 * 1024 * 1024,
        };
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Strict)
            .with_delegated_cgroup_root(delegated_root.clone())
            .with_cgroup_limits(limits.clone());

        let mut watchdog = DetachedExternalWatchdog::spawn(30);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start()
            .expect("Strict delegated production launch failed");
        assert_eq!(sup.poll_status().unwrap(), WorkerStatus::Running);

        let cg_dir = sup.active_cgroup_dir().unwrap().to_path_buf();
        assert_eq!(cg_dir.parent().unwrap(), delegated_root);
        watchdog.arm(&cg_dir, None);

        let sub_ctrl = fs::read_to_string(delegated_root.join("cgroup.subtree_control")).unwrap();
        for ctrl in ["cpu", "memory", "pids"] {
            assert!(sub_ctrl.contains(ctrl), "subtree_control={sub_ctrl}");
        }
        assert!(
            fs::read_to_string(delegated_root.join("cgroup.procs"))
                .unwrap()
                .trim()
                .is_empty(),
            "Delegated parent must not retain internal processes"
        );

        run_live_strict_stress_checks(&mut sup, &caller, &cg_dir, &limits);
        sup.shutdown().unwrap();
        assert!(
            !cg_dir.exists(),
            "Delegated leaf cgroup must be removed on shutdown"
        );
        assert!(
            delegated_root.exists(),
            "Delegated parent cgroup must remain intact"
        );
        watchdog.disarm();
    }

    // Phase 2: Bounded OOM kill under delegated subtree + leaf cleanup + parent preserved
    {
        let env = TempSandboxDir::new("live-delegated-oom");
        let oom_limits = CgroupLimits {
            memory_max: 32 * 1024 * 1024,
            memory_swap_max: 0,
            cpu_quota_us: 100_000,
            cpu_period_us: 100_000,
            pids_max: 32,
            tmpfs_scratch_bytes: 32 * 1024 * 1024,
        };
        let cfg = build_production_config(bundle.app_dir(), &env, SandboxMode::Strict)
            .with_delegated_cgroup_root(delegated_root.clone())
            .with_cgroup_limits(oom_limits.clone());

        let mut watchdog = DetachedExternalWatchdog::spawn(30);
        let mut sup = WorkerSupervisor::with_dispatcher(
            cfg,
            dispatcher_with_all_grants(&env.sandbox_dir, &caller),
        );
        sup.start().expect("Strict delegated OOM launch failed");
        let oom_cg = sup.active_cgroup_dir().unwrap().to_path_buf();
        watchdog.arm(&oom_cg, None);
        verify_dedicated_non_root_worker_cgroup(&oom_cg);
        assert_all_five_cgroup_limits(&oom_cg, &oom_limits);

        let oom_err = sup
            .execute_turn(&caller, "workload:oom-alloc-bounded:96")
            .expect_err("Bounded 96 MiB allocation under delegated 32 MiB limit must OOM");
        assert!(matches!(
            oom_err,
            SupervisorError::WorkerTerminatedDuringTurn { .. }
        ));
        let telem = sup
            .last_cgroup_telemetry()
            .expect("Expected delegated OOM telemetry");
        assert!(
            telem.oom_kill_count.unwrap_or(0) >= 1,
            "Expected oom_kill >= 1; telemetry={telem:?}"
        );
        sup.shutdown().unwrap();
        assert!(!oom_cg.exists(), "Delegated OOM leaf must be removed");
        assert!(
            delegated_root.exists(),
            "Delegated parent must survive child leaf cleanup"
        );
        watchdog.disarm();
    }

    // Ensure no unrelated pre-existing sibling entries in delegated_root were touched.
    let current_entries: HashSet<String> = fs::read_dir(&delegated_root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    for entry in existing_sibling_entries {
        assert!(
            current_entries.contains(&entry),
            "Unrelated delegated entry '{entry}' was disturbed!"
        );
    }
}
