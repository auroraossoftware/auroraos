//! Worker process lifecycle supervisor, cgroup gate coordinator, and private IPC manager.
//!
//! Integrates M9 socketpair IPC and lifecycle guarantees with M10c Phase 3 native launcher
//! sandboxing (`aurora-worker-launcher`), cgroup v2 resource containment (`CgroupManager`),
//! pidfd/procfs identity anchoring, `/proc/<Pw>/exe` verification, and deterministic FD 2
//! bounded synchronous stderr drainage.

use crate::cgroup::{ActiveBackendKind, CgroupHandle, CgroupManager, CgroupTelemetry};
use crate::config::{SandboxMode, SupervisorConfig, TestSpawnerConfig};
use crate::dispatcher::CapabilityDispatcher;
use crate::identity::CallerIdentity;
use crate::ipc::{
    parse_worker_message_line, read_bounded_line_buffered, IpcError, MAX_IPC_FRAME_SIZE,
};
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::stderr_drain::StderrDrain;
use crate::sync_client::{
    cleanup_host_sandbox_root, create_host_sandbox_root, is_pidfd_alive, pidfd_open,
    run_fd3_sync_protocol_until, run_production_fd5_handshake, wait_for_boot_ack_until,
    ExpectedExecutableIdentity, SyncProtocolError, VerifiedWorkerIdentity,
};
use aurora_protocol::{
    CapabilityResult, DaemonToWorkerMessage, Handshake, HandshakeResponse, HandshakeStatus,
    ProposeCapability, WorkerToDaemonMessage, CURRENT_PROTOCOL_VERSION,
};
use aurora_worker_launcher::rootfs::{
    validate_tmpfs_scratch_bytes, CANONICAL_PRODUCTION_APP_DIR, REQUIRED_WORKER_BUNDLE_FILES,
};
use aurora_worker_launcher::GATE_CONTINUE;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::io::{BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Lifecycle state of the worker supervisor state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerState {
    /// Supervisor is configured, but no worker process is running.
    Uninitialized,
    /// Worker child process is spawned and waiting for sync and handshake completion.
    Starting,
    /// Worker completed handshake, verified protocol version and identity, and is ready for turns.
    Ready,
    /// An active reasoning turn is executing.
    Busy,
    /// Worker crashed or disconnected; supervisor is waiting to attempt lazy recovery.
    Recovering,
    /// Replacement restart budget exhausted (3 consecutive failures), incompatible version,
    /// or deterministic sandbox refusal awaiting operator reset().
    Degraded,
    /// Supervisor has been explicitly shut down.
    Terminated,
}

/// Status of the supervised worker process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerStatus {
    /// Worker process is running with full strict isolation and IPC health.
    Running,
    /// Worker is running in explicit `Permissive` mode with Phase 1/2 kernel confinement active
    /// but without cgroup v2 resource containment.
    RunningDegradedIsolation,
    /// Worker process has exited with the given exit code.
    Terminated(Option<i32>),
    /// Worker is alive as a process but the IPC channel disconnected (EOF).
    Disconnected,
    /// Worker supervisor is in Degraded state due to repeated restart failures or refusal.
    Degraded,
}

/// Errors occurring during supervisor lifecycle operations.
#[derive(Debug)]
pub enum SupervisorError {
    Io(std::io::Error),
    Ipc(IpcError),
    WorkerSpawnFailed(String),
    SandboxUnavailable(String),
    LauncherSyncFailed(String),
    ExecHandoffFailed(String),
    BootstrapSealFailed(String),
    HandshakeTimeout,
    WorkerPrematureExit(Option<i32>),
    IncompatibleProtocolVersion {
        expected: u32,
        received: u32,
    },
    HandshakeRejected(String),
    UnexpectedMessage(String),
    SocketAlreadyExists(PathBuf),
    TurnProposalLimitExceeded {
        count: usize,
        limit: usize,
    },
    WorkerTerminatedDuringTurn {
        turn_id: String,
        completed_proposals: Vec<String>,
        exit_code: Option<i32>,
    },
    CgroupCleanupFailed {
        generation: u64,
        cgroup_path: PathBuf,
        populated: bool,
        detail: String,
    },
    WorkerRestartLimitExceeded,
    DaemonShuttingDown,
    Interrupted,
    ThreadAffinityViolation,
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Ipc(e) => write!(f, "IPC error: {e}"),
            Self::WorkerSpawnFailed(msg) => write!(f, "failed to spawn worker process: {msg}"),
            Self::SandboxUnavailable(msg) => write!(f, "sandbox containment unavailable: {msg}"),
            Self::LauncherSyncFailed(msg) => write!(f, "launcher synchronization failed: {msg}"),
            Self::ExecHandoffFailed(msg) => write!(f, "worker exec handoff failed: {msg}"),
            Self::BootstrapSealFailed(msg) => {
                write!(f, "bootstrap seal or verification failed: {msg}")
            }
            Self::HandshakeTimeout => write!(f, "timed out waiting for worker handshake"),
            Self::WorkerPrematureExit(code) => {
                write!(f, "worker exited prematurely with code: {code:?}")
            }
            Self::IncompatibleProtocolVersion { expected, received } => {
                write!(
                    f,
                    "incompatible protocol version: expected {expected}, received {received}"
                )
            }
            Self::HandshakeRejected(reason) => write!(f, "handshake rejected by worker: {reason}"),
            Self::UnexpectedMessage(msg) => write!(f, "unexpected message received: {msg}"),
            Self::SocketAlreadyExists(p) => {
                write!(f, "socket path already exists: {}", p.display())
            }
            Self::TurnProposalLimitExceeded { count, limit } => {
                write!(
                    f,
                    "turn capability proposal limit exceeded: received {count} proposals, maximum allowed is {limit}"
                )
            }
            Self::WorkerTerminatedDuringTurn {
                turn_id,
                completed_proposals,
                exit_code,
            } => {
                write!(
                    f,
                    "worker terminated during turn '{turn_id}' (exit code: {exit_code:?}, completed proposals: {completed_proposals:?})"
                )
            }
            Self::CgroupCleanupFailed {
                generation,
                cgroup_path,
                populated,
                detail,
            } => {
                write!(
                    f,
                    "cgroup cleanup failed for generation {generation} ({}, populated={populated}): {detail}",
                    cgroup_path.display()
                )
            }
            Self::WorkerRestartLimitExceeded => {
                write!(
                    f,
                    "worker replacement restart limit exceeded (supervisor degraded)"
                )
            }
            Self::DaemonShuttingDown => write!(f, "daemon is shutting down"),
            Self::Interrupted => write!(f, "operation interrupted by signal"),
            Self::ThreadAffinityViolation => {
                write!(f, "supervisor invoked from non-owner thread")
            }
        }
    }
}

impl std::error::Error for SupervisorError {}

impl From<std::io::Error> for SupervisorError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<IpcError> for SupervisorError {
    fn from(e: IpcError) -> Self {
        Self::Ipc(e)
    }
}

/// Ensures a UnixStream descriptor is allocated at FD >= 3 to prevent collisions with stdio handles.
pub fn ensure_fd_above_stdio(stream: UnixStream) -> Result<UnixStream, SupervisorError> {
    let raw = stream.as_raw_fd();
    if raw < 3 {
        let new_raw = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
        if new_raw < 0 {
            return Err(SupervisorError::Io(std::io::Error::last_os_error()));
        }
        drop(stream);
        let new_stream = unsafe { UnixStream::from_raw_fd(new_raw) };
        Ok(new_stream)
    } else {
        Ok(stream)
    }
}

fn stage_owned_fd_above_9(fd: OwnedFd) -> Result<OwnedFd, SupervisorError> {
    let raw = fd.as_raw_fd();
    if raw >= 10 {
        return Ok(fd);
    }
    let staged = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 10) };
    if staged < 0 {
        return Err(SupervisorError::Io(std::io::Error::last_os_error()));
    }
    drop(fd);
    Ok(unsafe { OwnedFd::from_raw_fd(staged) })
}

fn stage_stream_above_9(stream: UnixStream) -> Result<UnixStream, SupervisorError> {
    let owned = OwnedFd::from(stream);
    let staged = stage_owned_fd_above_9(owned)?;
    Ok(UnixStream::from(staged))
}

fn create_cloexec_pipe_staged() -> Result<(OwnedFd, OwnedFd), SupervisorError> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(SupervisorError::Io(std::io::Error::last_os_error()));
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((stage_owned_fd_above_9(r)?, stage_owned_fd_above_9(w)?))
}

/// Helper to configure a Linux signalfd on the designated owner thread for SIGINT and SIGTERM.
fn create_signalfd_for_owner_thread() -> Option<libc::c_int> {
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGINT);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) == 0 {
            let fd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
            if fd >= 0 {
                Some(fd)
            } else {
                None
            }
        } else {
            None
        }
    }
}

/// Preserved cgroup cleanup failure metadata for diagnostics, retry, and Strict spawn gating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedCgroupCleanup {
    pub generation: u64,
    pub backend_kind: ActiveBackendKind,
    pub cgroup_dir: PathBuf,
    pub populated: bool,
    pub last_error: String,
}

#[derive(Debug, Clone)]
struct UnresolvedCgroupEntry {
    handle: CgroupHandle,
    populated: bool,
    last_error: String,
}

/// Provenance of a resolved worker application bundle directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppDirSource {
    /// Explicitly configured by `SupervisorConfig::app_dir` or `--app-dir`.
    Explicit,
    /// Auto-discovered `<exe_dir>/worker-bundle`.
    ExeSibling,
    /// Auto-discovered `<exe_dir parent>/worker-bundle`.
    ExeParent,
    /// Canonical root-owned production bundle `/usr/lib/aurora-ai`.
    CanonicalProduction,
}

fn validate_absolute_normalized_path(path: &Path, label: &str) -> Result<(), SupervisorError> {
    if path.as_os_str().is_empty() {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} path must not be empty"
        )));
    }
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} path contains interior NUL: {}",
            path.display()
        )));
    }
    if !path.is_absolute() {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} path must be absolute: {}",
            path.display()
        )));
    }
    if path
        .as_os_str()
        .as_bytes()
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} path must be normalized without '.' or '..' segments: {}",
            path.display()
        )));
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(SupervisorError::SandboxUnavailable(format!(
                    "{label} path contains disallowed component: {}",
                    path.display()
                )));
            }
        }
    }
    if !has_normal {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} path cannot be '/'"
        )));
    }
    Ok(())
}

fn validate_app_dir_layout(app_dir: &Path, label: &str) -> Result<(), SupervisorError> {
    validate_absolute_normalized_path(app_dir, label)?;

    let app_meta = std::fs::symlink_metadata(app_dir).map_err(|e| {
        SupervisorError::SandboxUnavailable(format!(
            "{label} {} is unavailable: {e}",
            app_dir.display()
        ))
    })?;
    if app_meta.file_type().is_symlink() || !app_meta.is_dir() {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} {} must be a non-symlink directory",
            app_dir.display()
        )));
    }

    let worker_dir = app_dir.join("worker");
    let worker_meta = std::fs::symlink_metadata(&worker_dir).map_err(|e| {
        SupervisorError::SandboxUnavailable(format!(
            "{label} missing worker directory {}: {e}",
            worker_dir.display()
        ))
    })?;
    if worker_meta.file_type().is_symlink() || !worker_meta.is_dir() {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} worker path {} must be a non-symlink directory",
            worker_dir.display()
        )));
    }

    let entries = std::fs::read_dir(&worker_dir).map_err(|e| {
        SupervisorError::SandboxUnavailable(format!(
            "{label} cannot enumerate {}: {e}",
            worker_dir.display()
        ))
    })?;

    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            SupervisorError::SandboxUnavailable(format!(
                "{label} error reading {}: {e}",
                worker_dir.display()
            ))
        })?;
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            return Err(SupervisorError::SandboxUnavailable(format!(
                "{label} contains non-UTF-8 entry in {}",
                worker_dir.display()
            )));
        };
        let Some(&approved) = REQUIRED_WORKER_BUNDLE_FILES
            .iter()
            .find(|&&req| req == name_str)
        else {
            return Err(SupervisorError::SandboxUnavailable(format!(
                "{label} contains unapproved entry '{name_str}' in {}",
                worker_dir.display()
            )));
        };
        let ft = entry.file_type().map_err(|e| {
            SupervisorError::SandboxUnavailable(format!(
                "{label} cannot inspect {}/{name_str}: {e}",
                worker_dir.display()
            ))
        })?;
        if ft.is_symlink() || !ft.is_file() {
            return Err(SupervisorError::SandboxUnavailable(format!(
                "{label} bundle entry {}/{name_str} must be a regular non-symlink file",
                worker_dir.display()
            )));
        }
        seen.insert(approved);
    }

    for required in REQUIRED_WORKER_BUNDLE_FILES {
        if !seen.contains(required) {
            return Err(SupervisorError::SandboxUnavailable(format!(
                "{label} missing required bundle artifact {}/{required}",
                worker_dir.display()
            )));
        }
    }

    Ok(())
}

fn resolve_app_dir_from_bases(
    explicit_app_dir: Option<&Path>,
    current_exe: Option<&Path>,
    canonical_dir: &Path,
) -> Result<(PathBuf, AppDirSource), SupervisorError> {
    if let Some(explicit) = explicit_app_dir {
        validate_app_dir_layout(explicit, "explicit app_dir")?;
        return Ok((explicit.to_path_buf(), AppDirSource::Explicit));
    }

    let mut candidates: Vec<(PathBuf, AppDirSource)> = Vec::new();
    if let Some(exe) = current_exe {
        if let Some(exe_dir) = exe.parent() {
            candidates.push((exe_dir.join("worker-bundle"), AppDirSource::ExeSibling));
            if let Some(exe_parent) = exe_dir.parent() {
                candidates.push((exe_parent.join("worker-bundle"), AppDirSource::ExeParent));
            }
        }
    }
    candidates.push((
        canonical_dir.to_path_buf(),
        AppDirSource::CanonicalProduction,
    ));

    for (candidate, source) in candidates {
        validate_absolute_normalized_path(&candidate, "candidate app_dir")?;
        match std::fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(SupervisorError::SandboxUnavailable(format!(
                    "failed inspecting candidate app_dir {} ({source:?}): {e}",
                    candidate.display()
                )));
            }
            Ok(_) => {
                validate_app_dir_layout(&candidate, "discovered app_dir")?;
                return Ok((candidate, source));
            }
        }
    }

    Err(SupervisorError::SandboxUnavailable(format!(
        "no valid aurora-ai worker bundle found (checked <exe_dir>/worker-bundle, <exe_dir_parent>/worker-bundle, and {})",
        canonical_dir.display()
    )))
}

fn validate_launcher_executable(path: &Path, label: &str) -> Result<(), SupervisorError> {
    validate_absolute_normalized_path(path, label)?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        SupervisorError::SandboxUnavailable(format!(
            "{label} {} is unavailable: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} {} must not be a symlink",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} {} is not a regular file",
            path.display()
        )));
    }
    if (meta.mode() & 0o111) == 0 {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} {} is not executable (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    let path_c = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        SupervisorError::SandboxUnavailable(format!(
            "{label} {} contains interior NUL",
            path.display()
        ))
    })?;
    if unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            path_c.as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{label} {} is not executable by current user: {err}",
            path.display()
        )));
    }
    Ok(())
}

fn resolve_launcher_path_from_bases(
    explicit_launcher_path: Option<&Path>,
    current_exe: Option<&Path>,
    system_path: &Path,
) -> Result<PathBuf, SupervisorError> {
    if let Some(explicit) = explicit_launcher_path {
        validate_launcher_executable(explicit, "configured launcher_path")?;
        return Ok(explicit.to_path_buf());
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(exe) = current_exe {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("aurora-worker-launcher"));
            if let Some(exe_parent) = exe_dir.parent() {
                candidates.push(exe_parent.join("aurora-worker-launcher"));
            }
        }
    }
    candidates.push(system_path.to_path_buf());

    for candidate in candidates {
        validate_absolute_normalized_path(&candidate, "candidate launcher_path")?;
        match std::fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(SupervisorError::SandboxUnavailable(format!(
                    "failed inspecting launcher candidate {}: {e}",
                    candidate.display()
                )));
            }
            Ok(_) => {
                validate_launcher_executable(&candidate, "discovered launcher_path")?;
                return Ok(candidate);
            }
        }
    }

    Err(SupervisorError::SandboxUnavailable(
        "aurora-worker-launcher executable not found".to_string(),
    ))
}

/// Manages the lifecycle of an AI worker child process and its private IPC channel.
///
/// Pinned to a single designated thread (`owner_thread_id`) to guarantee correct Linux
/// `PR_SET_PDEATHSIG` semantics and single-thread `zbus` ownership/spawning invariants.
pub struct WorkerSupervisor {
    config: SupervisorConfig,
    state: WorkerState,
    child: Option<Child>,
    reader: Option<BufReader<UnixStream>>,
    writer: Option<UnixStream>,
    worker_version: Option<String>,
    dispatcher: CapabilityDispatcher,
    turn_counter: u64,
    consecutive_restarts: usize,
    worker_spawn_instant: Option<Instant>,
    owner_thread_id: std::thread::ThreadId,
    is_synthetic_stream: bool,
    signalfd: Option<libc::c_int>,
    generation: u64,
    cgroup_manager: CgroupManager,
    active_cgroup: Option<CgroupHandle>,
    unresolved_cgroup_cleanups: Vec<UnresolvedCgroupEntry>,
    last_cgroup_telemetry: Option<CgroupTelemetry>,
    active_sandbox_root: Option<PathBuf>,
    stderr_drain: Option<StderrDrain>,
    launcher_pidfd: Option<OwnedFd>,
    confined_worker: Option<VerifiedWorkerIdentity>,
    active_running_degraded: bool,
    last_landlock_abi: Option<u32>,
    last_seccomp_filters: Option<u32>,
    _not_send_sync: std::marker::PhantomData<*const ()>,
}

impl WorkerSupervisor {
    fn cgroup_manager_from_config(config: &SupervisorConfig) -> CgroupManager {
        match config.dbus_timeout_override {
            Some(timeout) => {
                CgroupManager::with_timeout(config.dbus_address_override.clone(), timeout)
            }
            None => CgroupManager::new(config.dbus_address_override.clone()),
        }
    }

    /// Creates a new supervisor instance with the specified configuration.
    pub fn new(config: SupervisorConfig) -> Self {
        let dispatcher = CapabilityDispatcher::new_default(config.demo_sandbox_path.clone());
        let signalfd = if config.enable_signal_handling {
            create_signalfd_for_owner_thread()
        } else {
            None
        };
        let cgroup_manager = Self::cgroup_manager_from_config(&config);
        Self {
            config,
            state: WorkerState::Uninitialized,
            child: None,
            reader: None,
            writer: None,
            worker_version: None,
            dispatcher,
            turn_counter: 0,
            consecutive_restarts: 0,
            worker_spawn_instant: None,
            owner_thread_id: std::thread::current().id(),
            is_synthetic_stream: false,
            signalfd,
            generation: 0,
            cgroup_manager,
            active_cgroup: None,
            unresolved_cgroup_cleanups: Vec::new(),
            last_cgroup_telemetry: None,
            active_sandbox_root: None,
            stderr_drain: None,
            launcher_pidfd: None,
            confined_worker: None,
            active_running_degraded: false,
            last_landlock_abi: None,
            last_seccomp_filters: None,
            _not_send_sync: std::marker::PhantomData,
        }
    }

    /// Creates a supervisor with a custom capability dispatcher (useful for testing with mock providers).
    pub fn with_dispatcher(config: SupervisorConfig, dispatcher: CapabilityDispatcher) -> Self {
        let signalfd = if config.enable_signal_handling {
            create_signalfd_for_owner_thread()
        } else {
            None
        };
        let cgroup_manager = Self::cgroup_manager_from_config(&config);
        Self {
            config,
            state: WorkerState::Uninitialized,
            child: None,
            reader: None,
            writer: None,
            worker_version: None,
            dispatcher,
            turn_counter: 0,
            consecutive_restarts: 0,
            worker_spawn_instant: None,
            owner_thread_id: std::thread::current().id(),
            is_synthetic_stream: false,
            signalfd,
            generation: 0,
            cgroup_manager,
            active_cgroup: None,
            unresolved_cgroup_cleanups: Vec::new(),
            last_cgroup_telemetry: None,
            active_sandbox_root: None,
            stderr_drain: None,
            launcher_pidfd: None,
            confined_worker: None,
            active_running_degraded: false,
            last_landlock_abi: None,
            last_seccomp_filters: None,
            _not_send_sync: std::marker::PhantomData,
        }
    }

    /// Creates a supervisor attached to an already-connected UnixStream (useful for synthetic/mock testing).
    pub fn from_stream(
        config: SupervisorConfig,
        dispatcher: CapabilityDispatcher,
        stream: UnixStream,
    ) -> Result<Self, SupervisorError> {
        let writer = stream.try_clone().map_err(SupervisorError::Io)?;
        let reader = BufReader::new(stream);
        let cgroup_manager = Self::cgroup_manager_from_config(&config);
        Ok(Self {
            config,
            state: WorkerState::Ready,
            child: None,
            reader: Some(reader),
            writer: Some(writer),
            worker_version: Some("0.1.0".to_string()),
            dispatcher,
            turn_counter: 0,
            consecutive_restarts: 0,
            worker_spawn_instant: Some(Instant::now()),
            owner_thread_id: std::thread::current().id(),
            is_synthetic_stream: true,
            signalfd: None,
            generation: 0,
            cgroup_manager,
            active_cgroup: None,
            unresolved_cgroup_cleanups: Vec::new(),
            last_cgroup_telemetry: None,
            active_sandbox_root: None,
            stderr_drain: None,
            launcher_pidfd: None,
            confined_worker: None,
            active_running_degraded: false,
            last_landlock_abi: None,
            last_seccomp_filters: None,
            _not_send_sync: std::marker::PhantomData,
        })
    }

    /// Asserts that operations are called from the designated owner thread.
    fn assert_owner_thread(&self) {
        assert_eq!(
            std::thread::current().id(),
            self.owner_thread_id,
            "WorkerSupervisor operations must be invoked from the designated owner thread"
        );
    }

    /// Returns the designated owner thread ID.
    pub fn owner_thread_id(&self) -> std::thread::ThreadId {
        self.owner_thread_id
    }

    /// Returns the current lifecycle state of the supervisor.
    pub fn state(&self) -> WorkerState {
        self.state
    }

    /// Returns the current consecutive failed replacement count.
    pub fn consecutive_restarts(&self) -> usize {
        self.consecutive_restarts
    }

    /// Returns a reference to the supervisor's policy engine.
    pub fn policy_engine(&self) -> &PolicyEngine {
        self.dispatcher.policy_engine()
    }

    /// Returns a mutable reference to the supervisor's policy engine.
    pub fn policy_engine_mut(&mut self) -> &mut PolicyEngine {
        self.dispatcher.policy_engine_mut()
    }

    /// Returns a reference to the capability dispatcher.
    pub fn dispatcher(&self) -> &CapabilityDispatcher {
        &self.dispatcher
    }

    /// Returns a mutable reference to the capability dispatcher.
    pub fn dispatcher_mut(&mut self) -> &mut CapabilityDispatcher {
        &mut self.dispatcher
    }

    /// Evaluates whether an untrusted capability proposal emitted by the worker is authorized for the caller.
    pub fn evaluate_proposal(
        &self,
        caller: &CallerIdentity,
        proposal: &ProposeCapability,
    ) -> PolicyDecision {
        self.dispatcher.evaluate(caller, proposal)
    }

    /// Executes an untrusted capability proposal through the deterministic policy boundary.
    pub fn execute_proposal(
        &self,
        caller: &CallerIdentity,
        proposal: &ProposeCapability,
    ) -> CapabilityResult {
        self.dispatcher.execute_proposal(caller, proposal)
    }

    /// Returns a reference to the supervisor configuration.
    pub fn config(&self) -> &SupervisorConfig {
        &self.config
    }

    /// Returns a mutable reference to the supervisor configuration.
    ///
    /// Changes to `dbus_address_override` and `dbus_timeout_override` are synchronized with
    /// `CgroupManager` before subsequent worker launches once no active or unresolved systemd
    /// scope handles depend on the prior D-Bus connection/configuration.
    pub fn config_mut(&mut self) -> &mut SupervisorConfig {
        &mut self.config
    }

    /// Returns the configured socket path (retained for backward compatibility).
    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    /// Returns whether this supervisor owns a filesystem socket path (false under socketpair).
    pub fn owns_socket(&self) -> bool {
        false
    }

    /// Returns the worker version reported during handshake, if established.
    pub fn worker_version(&self) -> Option<&str> {
        self.worker_version.as_deref()
    }

    /// Returns the process ID of the supervised child process (`Pl` under launcher, or direct test worker), if running.
    pub fn worker_pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    /// Returns the host PID of the confined inner worker child (`Pw`), if established.
    pub fn confined_worker_pid(&self) -> Option<u32> {
        self.confined_worker.as_ref().map(|w| w.worker_pid)
    }

    /// Returns whether the confined worker's `pidfd` still reports alive (`POLLIN == 0`).
    pub fn is_confined_worker_pidfd_alive(&self) -> Option<bool> {
        self.confined_worker
            .as_ref()
            .and_then(|w| is_pidfd_alive(&w.worker_pidfd).ok())
    }

    /// Returns the Landlock ABI reported during the latest launcher sync, if any.
    pub fn landlock_abi(&self) -> Option<u32> {
        self.last_landlock_abi
    }

    /// Returns the post-seal `Seccomp_filters` count observed during the latest production launch.
    pub fn last_seccomp_filters(&self) -> Option<u32> {
        self.last_seccomp_filters
    }

    /// Returns retained bounded stderr lines from the worker stderr reader thread.
    pub fn stderr_snapshot(&self) -> Vec<String> {
        self.stderr_drain
            .as_ref()
            .map(StderrDrain::snapshot)
            .unwrap_or_default()
    }

    /// Returns whether the bounded stderr reader thread is currently active (not yet joined).
    pub fn is_stderr_thread_active(&self) -> bool {
        self.stderr_drain
            .as_ref()
            .is_some_and(StderrDrain::is_active)
    }

    /// Returns whether `SystemdCgroupBackend` holds an active reused `zbus::blocking::Connection`.
    pub fn has_systemd_connection(&self) -> bool {
        self.cgroup_manager.has_systemd_connection()
    }

    /// Test-only: overrides the delegated backend's cgroupfs root so integration tests can
    /// deterministically exercise systemd failure + delegated fallback refusal on any host.
    #[doc(hidden)]
    pub fn set_test_delegated_cgroup_fs_root(&mut self, root: PathBuf) {
        self.cgroup_manager
            .set_delegated_cgroup_fs_root_for_test(root);
    }

    /// Returns the active generation's cgroup directory, if any.
    pub fn active_cgroup_dir(&self) -> Option<&Path> {
        self.active_cgroup.as_ref().map(|h| h.cgroup_dir.as_path())
    }

    /// Returns the active `--sandbox-root` host directory, if any.
    pub fn active_sandbox_root(&self) -> Option<&Path> {
        self.active_sandbox_root.as_deref()
    }

    /// Returns the last captured cgroup OOM/exit telemetry snapshot, if any.
    pub fn last_cgroup_telemetry(&self) -> Option<&CgroupTelemetry> {
        self.last_cgroup_telemetry.as_ref()
    }

    /// Returns preserved unresolved cgroup cleanup failures (generation identity, path, and error).
    pub fn unresolved_cgroup_cleanups(&self) -> Vec<UnresolvedCgroupCleanup> {
        self.unresolved_cgroup_cleanups
            .iter()
            .map(|entry| UnresolvedCgroupCleanup {
                generation: entry.handle.generation,
                backend_kind: entry.handle.kind.clone(),
                cgroup_dir: entry.handle.cgroup_dir.clone(),
                populated: entry.populated,
                last_error: entry.last_error.clone(),
            })
            .collect()
    }

    /// Retries cleanup for any previously failed cgroup generations and returns the first failure if any remain.
    pub fn retry_cgroup_cleanup(&mut self) -> Result<(), SupervisorError> {
        self.assert_owner_thread();
        self.retry_unresolved_cgroup_cleanups()
    }

    /// Resets a healthy window: if the worker has remained healthy for >= healthy_reset_window, reset counter.
    fn check_and_reset_healthy_window(&mut self) {
        if let Some(instant) = self.worker_spawn_instant {
            if instant.elapsed() >= self.config.healthy_reset_window {
                self.consecutive_restarts = 0;
            }
        }
    }

    /// Checks if the worker socket stream has closed non-blockingly.
    fn is_socket_closed(&self) -> bool {
        if let Some(ref writer) = self.writer {
            let fd = writer.as_raw_fd();
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ret > 0 {
                if (pfd.revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                    return true;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    let mut buf = [0u8; 1];
                    let peek_ret = unsafe {
                        libc::recv(
                            fd,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            1,
                            libc::MSG_PEEK | libc::MSG_DONTWAIT,
                        )
                    };
                    if peek_ret == 0 {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Resolves `aurora-worker-launcher` from explicit config, adjacent to `current_exe()`,
    /// its parent directory, or `/usr/libexec/aurora-worker-launcher`.
    ///
    /// Rejects missing paths, symlinks, non-regular files, and non-executable files.
    pub fn resolve_launcher_path(&self) -> Result<PathBuf, SupervisorError> {
        let curr = std::env::current_exe().ok();
        resolve_launcher_path_from_bases(
            self.config.launcher_path.as_deref(),
            curr.as_deref(),
            Path::new("/usr/libexec/aurora-worker-launcher"),
        )
    }

    /// Resolves the worker application bundle root along with its provenance (`Explicit` vs
    /// auto-discovered), enforcing strict non-fallback for invalid explicit or higher-priority
    /// candidates.
    pub fn resolve_app_dir_with_source(&self) -> Result<(PathBuf, AppDirSource), SupervisorError> {
        let curr = std::env::current_exe().ok();
        resolve_app_dir_from_bases(
            self.config.app_dir.as_deref(),
            curr.as_deref(),
            Path::new(CANONICAL_PRODUCTION_APP_DIR),
        )
    }

    /// Resolves the worker application bundle root according to the Gate 4a priority policy.
    pub fn resolve_app_dir(&self) -> Result<PathBuf, SupervisorError> {
        self.resolve_app_dir_with_source().map(|(p, _)| p)
    }

    /// Returns the `--app-dir` argument for `LauncherProbe` invocations only.
    ///
    /// `LauncherProbe` passes only an explicitly configured `SupervisorConfig::app_dir`, never
    /// falling back to `SupervisorConfig::working_dir`. Production launches use `resolve_app_dir()`.
    fn launcher_app_dir_arg(&self) -> Option<&Path> {
        self.config.app_dir.as_deref()
    }

    /// Resolves `(mode, Option<app_dir>)` for confined launcher execution.
    fn launcher_mode_and_app_dir(
        &self,
    ) -> Result<(&'static str, Option<PathBuf>), SupervisorError> {
        match &self.config.test_spawner {
            Some(TestSpawnerConfig::LauncherProbe { .. }) => Ok((
                "launcher-probe",
                self.launcher_app_dir_arg().map(Path::to_path_buf),
            )),
            _ => Ok(("production", Some(self.resolve_app_dir()?))),
        }
    }

    /// Spawns and handshakes according to configured mode and approved boundaries.
    fn spawn_and_handshake(&mut self) -> Result<String, SupervisorError> {
        self.assert_owner_thread();
        match &self.config.test_spawner {
            Some(TestSpawnerConfig::LegacyUnconfinedCommand(cmd)) => {
                if self.config.sandbox_mode == SandboxMode::Strict {
                    return Err(SupervisorError::SandboxUnavailable(
                        "arbitrary legacy worker commands are forbidden in Strict mode".to_string(),
                    ));
                }
                self.spawn_legacy_test_command(cmd.clone())
            }
            _ => self.spawn_confined_launcher_and_handshake(),
        }
    }

    /// Test-only legacy direct command spawner (explicitly permitted only when opted into
    /// `SandboxMode::Permissive` for pre-Phase-3 inline M5–M9 test scenarios).
    fn spawn_legacy_test_command(
        &mut self,
        worker_cmd: Vec<String>,
    ) -> Result<String, SupervisorError> {
        if worker_cmd.is_empty() {
            return Err(SupervisorError::WorkerSpawnFailed(
                "worker_command is empty".to_string(),
            ));
        }

        let (daemon_stream, worker_stream) = UnixStream::pair().map_err(SupervisorError::Io)?;
        let daemon_stream = ensure_fd_above_stdio(daemon_stream)?;
        let worker_stream = ensure_fd_above_stdio(worker_stream)?;

        let daemon_fd = daemon_stream.as_raw_fd();
        let parent_pid = std::process::id() as libc::pid_t;

        let mut cmd = Command::new(&worker_cmd[0]);
        if worker_cmd.len() > 1 {
            cmd.args(&worker_cmd[1..]);
        }
        cmd.arg("--stdio-ipc");
        if let Some(ref cwd) = self.config.working_dir {
            cmd.current_dir(cwd);
        }

        let worker_fd: OwnedFd = worker_stream.into();
        cmd.stdin(Stdio::from(worker_fd));
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::inherit());
        cmd.process_group(0);

        unsafe {
            cmd.pre_exec(move || {
                if libc::close(daemon_fd) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut empty_set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty_set);
                if libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    return Err(std::io::Error::from_raw_os_error(libc::EPIPE));
                }
                Ok(())
            });
        }

        let child = cmd
            .spawn()
            .map_err(|e| SupervisorError::WorkerSpawnFailed(e.to_string()))?;

        let deadline = Instant::now() + self.config.handshake_timeout;
        self.child = Some(child);
        match self.perform_ipc_handshake_until(daemon_stream, deadline, None) {
            Ok(version) => {
                self.active_running_degraded = false;
                Ok(version)
            }
            Err(e) => Err(self.cleanup_and_merge_error(e)),
        }
    }

    /// Builds the command and resolves mode/app-dir for confined launcher launches.
    fn build_launcher_command(
        &self,
        launcher_path: &Path,
        sandbox_root: &Path,
    ) -> Result<(Command, bool), SupervisorError> {
        let probe_opt = match &self.config.test_spawner {
            Some(TestSpawnerConfig::LauncherProbe {
                probe_exe,
                probe_args,
                simulate_exec_failure,
                ..
            }) => Some((
                probe_exe.clone(),
                probe_args.clone(),
                *simulate_exec_failure,
            )),
            _ => None,
        };

        let (mode_arg, resolved_app_dir) = self.launcher_mode_and_app_dir()?;

        let tmpfs_scratch_bytes = validate_tmpfs_scratch_bytes(
            self.config.cgroup_limits.tmpfs_scratch_bytes,
        )
        .map_err(|e| {
            SupervisorError::SandboxUnavailable(format!("invalid tmpfs_scratch_bytes: {e}"))
        })?;
        if tmpfs_scratch_bytes > self.config.cgroup_limits.memory_max {
            return Err(SupervisorError::SandboxUnavailable(format!(
                "tmpfs_scratch_bytes ({tmpfs_scratch_bytes}) exceeds cgroup memory_max ({})",
                self.config.cgroup_limits.memory_max
            )));
        }

        let mut cmd = Command::new(launcher_path);
        cmd.arg("--mode").arg(mode_arg);
        cmd.arg(match self.config.sandbox_mode {
            SandboxMode::Strict => "--strict",
            SandboxMode::Permissive => "--permissive",
        });
        cmd.arg("--sandbox-root").arg(sandbox_root);
        cmd.arg("--sync-fd").arg("3");
        cmd.arg("--cgroup-gate-fd").arg("4");
        cmd.arg("--boot-ack-fd").arg("5");
        cmd.arg("--tmpfs-scratch-bytes")
            .arg(tmpfs_scratch_bytes.to_string());

        if let Some(app_dir) = resolved_app_dir {
            cmd.arg("--app-dir").arg(app_dir);
        }

        if let Some((ref p_exe, ref p_args, simulate_exec_failure)) = probe_opt {
            cmd.arg("--test-probe-exe").arg(p_exe);
            if simulate_exec_failure {
                cmd.arg("--test-simulate-exec-failure");
            }
            if !p_args.is_empty() {
                cmd.arg("--test-probe-args").args(p_args);
            }
        }

        if let Some(ref cwd) = self.config.working_dir {
            cmd.current_dir(cwd);
        }

        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());
        cmd.process_group(0);

        Ok((cmd, probe_opt.is_some()))
    }

    /// Confined Gate 4b production / Phase 3 probe startup sequence:
    /// gate FD 4 -> shared deadline -> FD 3 sync -> pidfd/starttime/PPid ->
    /// FD 5 barrier (two-phase UnixStream in production; 0x02 pipe in LauncherProbe) ->
    /// FD 0 nonblocking IPC handshake.
    fn spawn_confined_launcher_and_handshake(&mut self) -> Result<String, SupervisorError> {
        if self.config.sandbox_mode == SandboxMode::Strict
            && !self.unresolved_cgroup_cleanups.is_empty()
        {
            self.retry_unresolved_cgroup_cleanups()?;
        }

        // Sync D-Bus overrides only after any unresolved Strict-mode cgroups have been cleaned up
        // so cleanup always uses the original connection/configuration.
        self.sync_cgroup_manager_config()?;

        let launcher_path = self.resolve_launcher_path()?;
        let expected_host_exe = match &self.config.test_spawner {
            Some(TestSpawnerConfig::LauncherProbe {
                probe_exe,
                expected_exec_path,
                ..
            }) => expected_exec_path
                .as_deref()
                .unwrap_or(probe_exe.as_path())
                .to_path_buf(),
            _ => PathBuf::from("/usr/bin/python3"),
        };

        let expected_exe =
            ExpectedExecutableIdentity::from_host_path(&expected_host_exe).map_err(|e| {
                SupervisorError::SandboxUnavailable(format!(
                    "expected executable {} metadata unavailable: {e}",
                    expected_host_exe.display()
                ))
            })?;

        // Fail early on missing/invalid bundle before creating sandbox dirs or spawning descriptors.
        let is_probe = matches!(
            &self.config.test_spawner,
            Some(TestSpawnerConfig::LauncherProbe { .. })
        );
        if !is_probe {
            let _ = self.resolve_app_dir()?;
        }

        self.generation += 1;
        let generation = self.generation;

        let sandbox_root = create_host_sandbox_root(generation).map_err(|e| {
            SupervisorError::SandboxUnavailable(format!("failed creating 0700 sandbox root: {e}"))
        })?;
        self.active_sandbox_root = Some(sandbox_root.clone());

        let (mut cmd, is_probe_cmd) = self.build_launcher_command(&launcher_path, &sandbox_root)?;

        let (daemon_stream, worker_stream) = UnixStream::pair().map_err(SupervisorError::Io)?;
        let daemon_stream = stage_stream_above_9(daemon_stream)?;
        let worker_stream = stage_stream_above_9(worker_stream)?;

        let (sync_read, sync_write) = create_cloexec_pipe_staged()?;
        let (gate_read, mut gate_write) = create_cloexec_pipe_staged()?;
        let (stderr_read, stderr_write) = create_cloexec_pipe_staged()?;

        // Production FD 5 uses a bidirectional UnixStream::pair(); LauncherProbe keeps the Phase 3
        // unidirectional pipe contract.
        enum BootAckParentHandle {
            ProductionStream(UnixStream),
            ProbePipe(OwnedFd),
        }

        let (boot_ack_parent, boot_ack_child, boot_ack_daemon_fd_in_child, a_fd) = if is_probe {
            let (r, w) = create_cloexec_pipe_staged()?;
            let a_fd = w.as_raw_fd();
            (BootAckParentHandle::ProbePipe(r), w, -1, a_fd)
        } else {
            let (s_daemon, s_worker) = UnixStream::pair().map_err(SupervisorError::Io)?;
            let s_daemon = stage_stream_above_9(s_daemon)?;
            let s_worker = stage_stream_above_9(s_worker)?;
            let daemon_end_fd = s_daemon.as_raw_fd();
            let worker_child_fd = OwnedFd::from(s_worker);
            let worker_end_fd = worker_child_fd.as_raw_fd();
            (
                BootAckParentHandle::ProductionStream(s_daemon),
                worker_child_fd,
                daemon_end_fd,
                worker_end_fd,
            )
        };

        // Dedicated worker-scoped synchronous stderr drain thread owning `stderr_read`
        let drain = StderrDrain::spawn(stderr_read).map_err(SupervisorError::Io)?;
        self.stderr_drain = Some(drain);

        let daemon_fd = daemon_stream.as_raw_fd();
        let w_fd = worker_stream.as_raw_fd();
        let l_fd = stderr_write.as_raw_fd();
        let s_fd = sync_write.as_raw_fd();
        let g_fd = gate_read.as_raw_fd();
        let parent_pid = std::process::id() as libc::pid_t;

        unsafe {
            cmd.pre_exec(move || {
                if libc::close(daemon_fd) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if boot_ack_daemon_fd_in_child >= 0 && libc::close(boot_ack_daemon_fd_in_child) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                let mut empty_set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty_set);
                if libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    return Err(std::io::Error::from_raw_os_error(libc::EPIPE));
                }

                // All source FDs are staged >= 10 with O_CLOEXEC, so dup2 to 0,2,3,4,5
                // atomically clears FD_CLOEXEC without descriptor collision.
                for (src, dst) in [(w_fd, 0), (l_fd, 2), (s_fd, 3), (g_fd, 4), (a_fd, 5)] {
                    if libc::dup2(src, dst) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                drop(worker_stream);
                drop(stderr_write);
                drop(sync_write);
                drop(gate_read);
                drop(boot_ack_child);
                drop(gate_write);
                drop(sync_read);
                drop(boot_ack_parent);
                let primary = SupervisorError::SandboxUnavailable(format!(
                    "failed to spawn launcher {}: {e}",
                    launcher_path.display()
                ));
                return Err(self.cleanup_and_merge_error(primary));
            }
        };

        // Parent closes all child-side pipe/socket ends immediately after spawn.
        drop(worker_stream);
        drop(stderr_write);
        drop(sync_write);
        drop(gate_read);
        drop(boot_ack_child);

        let pl_pid = child.id();
        self.child = Some(child);
        let pidfd_l = match pidfd_open(pl_pid) {
            Ok(fd) => fd,
            Err(e) => {
                // Launcher is still paused before FD 4 gate release; dropping `gate_write` sends
                // EOF so normal `cleanup_active_worker()` terminates and reaps `self.child` uniformly.
                drop(gate_write);
                drop(sync_read);
                drop(boot_ack_parent);
                let primary = SupervisorError::SandboxUnavailable(format!(
                    "pidfd_open(Pl={pl_pid}) failed: {e}"
                ));
                return Err(self.cleanup_and_merge_error(primary));
            }
        };

        self.launcher_pidfd = Some(pidfd_l);

        // Event 0: Place paused launcher into systemd scope / delegated cgroup & verify BEFORE gate release.
        let cg_res = self.cgroup_manager.attach_paused_launcher(
            self.config.sandbox_mode,
            pl_pid,
            generation,
            &self.config.cgroup_limits,
            self.config.delegated_cgroup_root.as_deref(),
        );
        match cg_res {
            Ok(handle_opt) => {
                self.active_cgroup = handle_opt;
            }
            Err(e) => {
                // Strict refusal or cgroup failure: never release gate!
                drop(gate_write);
                drop(sync_read);
                drop(boot_ack_parent);
                let primary = SupervisorError::SandboxUnavailable(e.to_string());
                return Err(self.cleanup_and_merge_error(primary));
            }
        }

        // Release FD 4 startup gate
        let gate_ok = {
            let mut f = std::fs::File::from(gate_write);
            let res = f.write_all(&[GATE_CONTINUE]);
            gate_write = OwnedFd::from(f);
            res
        };
        drop(gate_write);
        if let Err(e) = gate_ok {
            drop(sync_read);
            drop(boot_ack_parent);
            let primary = SupervisorError::LauncherSyncFailed(format!(
                "failed writing startup gate release: {e}"
            ));
            return Err(self.cleanup_and_merge_error(primary));
        }

        // Single shared deadline across FD 3 sync, Event 2c/FD 5/Event 3c, and FD 0 IPC handshake.
        let deadline = Instant::now() + self.config.handshake_timeout;

        // Events 1 & 2: FD 3 sync state machine and pidfd/starttime/PPid binding.
        // In LauncherProbe, /proc/<Pw>/exe is checked immediately on FD3 EOF (Phase 3);
        // in production, /proc/<Pw>/exe + status baseline are checked at Event 2c (between 0x01 and 0x02).
        let pidfd_l_ref = self.launcher_pidfd.as_ref().expect("pidfd_l set");
        let active_cg_ref = self.active_cgroup.as_ref();
        let cgroup_mgr_ref = &self.cgroup_manager;
        let verify_exec_immediately = is_probe_cmd;
        let sync_res = run_fd3_sync_protocol_until(
            &sync_read,
            pl_pid,
            pidfd_l_ref,
            expected_exe,
            deadline,
            self.signalfd,
            verify_exec_immediately,
            |pw| {
                if let Some(handle) = active_cg_ref {
                    cgroup_mgr_ref
                        .verify_worker_membership(pw, handle)
                        .map_err(|e| {
                            if verify_exec_immediately {
                                SyncProtocolError::ProtocolViolation(e.to_string())
                            } else {
                                SyncProtocolError::BootstrapSealFailed(e.to_string())
                            }
                        })?;
                }
                Ok(())
            },
        );
        drop(sync_read);

        let verified = match sync_res {
            Ok(v) => v,
            Err(e) => {
                drop(boot_ack_parent);
                let primary = self.map_sync_protocol_error(e, is_probe);
                return Err(self.cleanup_and_merge_error(primary));
            }
        };

        if let Some(ref handle) = self.active_cgroup {
            if let Err(e) = self
                .cgroup_manager
                .verify_worker_membership(verified.worker_pid, handle)
            {
                drop(boot_ack_parent);
                let primary = if is_probe {
                    SupervisorError::SandboxUnavailable(e.to_string())
                } else {
                    SupervisorError::BootstrapSealFailed(e.to_string())
                };
                return Err(self.cleanup_and_merge_error(primary));
            }
        }

        self.last_landlock_abi = Some(verified.landlock_abi);
        self.confined_worker = Some(verified);

        // Milestone 3: FD 5 bootstrap handshake
        match boot_ack_parent {
            BootAckParentHandle::ProductionStream(boot_ack_stream) => {
                let pidfd_l_ref = self.launcher_pidfd.as_ref().expect("pidfd_l set");
                let verified_ref = self.confined_worker.as_ref().expect("confined_worker set");
                let active_cg_ref = self.active_cgroup.as_ref();
                let cgroup_mgr_ref = &self.cgroup_manager;
                let fd5_res = run_production_fd5_handshake(
                    &boot_ack_stream,
                    pl_pid,
                    pidfd_l_ref,
                    verified_ref,
                    expected_exe,
                    deadline,
                    self.signalfd,
                    |pw| {
                        if let Some(handle) = active_cg_ref {
                            cgroup_mgr_ref
                                .verify_worker_membership(pw, handle)
                                .map_err(|e| {
                                    SyncProtocolError::BootstrapSealFailed(e.to_string())
                                })?;
                        }
                        Ok(())
                    },
                );
                drop(boot_ack_stream);
                match fd5_res {
                    Ok(seccomp_after) => {
                        self.last_seccomp_filters = Some(seccomp_after);
                    }
                    Err(e) => {
                        let primary = self.map_sync_protocol_error(e, false);
                        return Err(self.cleanup_and_merge_error(primary));
                    }
                }
            }
            BootAckParentHandle::ProbePipe(boot_ack_read) => {
                let ack_res = wait_for_boot_ack_until(&boot_ack_read, deadline, self.signalfd);
                drop(boot_ack_read);
                if let Err(e) = ack_res {
                    let primary = self.map_sync_protocol_error(e, true);
                    return Err(self.cleanup_and_merge_error(primary));
                }
            }
        }

        // Milestone 4: Operational IPC handshake on FD 0 socketpair (shared deadline)
        let pidfd_l_raw = self
            .launcher_pidfd
            .as_ref()
            .expect("launcher_pidfd set")
            .as_raw_fd();
        let pidfd_w_raw = self
            .confined_worker
            .as_ref()
            .expect("confined_worker set")
            .worker_pidfd
            .as_raw_fd();
        let ipc_res = self.perform_ipc_handshake_until(
            daemon_stream,
            deadline,
            Some((pidfd_l_raw, pidfd_w_raw)),
        );

        match ipc_res {
            Ok(version) => {
                self.active_running_degraded = self.config.sandbox_mode == SandboxMode::Permissive;
                Ok(version)
            }
            Err(e) => Err(self.cleanup_and_merge_error(e)),
        }
    }

    fn map_sync_protocol_error(
        &mut self,
        err: SyncProtocolError,
        is_probe: bool,
    ) -> SupervisorError {
        match err {
            SyncProtocolError::SandboxSetupRefused {
                err_code,
                failure_stage,
                os_errno,
                detail,
            } => SupervisorError::SandboxUnavailable(format!(
                "launcher refused startup (code={err_code}, stage=0x{failure_stage:02x}, errno={os_errno}): {detail}"
            )),
            SyncProtocolError::ExecHandoffFailed {
                err_code,
                os_errno,
                detail,
            } => SupervisorError::ExecHandoffFailed(format!(
                "code={err_code:?}, errno={os_errno:?}: {detail}"
            )),
            SyncProtocolError::BootstrapSealFailed(msg) => SupervisorError::BootstrapSealFailed(msg),
            SyncProtocolError::Timeout(_) => SupervisorError::HandshakeTimeout,
            SyncProtocolError::Interrupted => SupervisorError::Interrupted,
            SyncProtocolError::BootTransientFailure(msg)
            | SyncProtocolError::BootAckFailed(msg) => match self.wait_short_exit_code() {
                Some(code) => SupervisorError::WorkerPrematureExit(Some(code)),
                None => SupervisorError::LauncherSyncFailed(msg),
            },
            SyncProtocolError::ProtocolViolation(msg) => {
                let _ = is_probe;
                SupervisorError::LauncherSyncFailed(msg)
            }
        }
    }

    /// Failure-path diagnostic helper bounded to 100ms to harvest a just-exited launcher status
    /// after premature EOF or `pidfd` exit; never called before failure or on happy paths.
    fn wait_short_exit_code(&mut self) -> Option<i32> {
        let child = self.child.as_mut()?;
        let deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }

    fn drain_signalfd_if_pending(sfd: Option<RawFd>) -> bool {
        let Some(fd) = sfd else {
            return false;
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ret > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut siginfo: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            let _ = unsafe {
                libc::read(
                    fd,
                    &mut siginfo as *mut _ as *mut libc::c_void,
                    std::mem::size_of::<libc::signalfd_siginfo>(),
                )
            };
            return true;
        }
        false
    }

    fn current_child_exit_code(&mut self) -> Option<i32> {
        if let Some(ref mut child) = self.child {
            if let Ok(Some(status)) = child.try_wait() {
                return status.code();
            }
        }
        self.wait_short_exit_code()
    }

    /// Polls `fd` for `events` alongside optional `signalfd` and `pidfds` until `deadline`.
    /// Returns `Ok(revents_for_fd)` when `fd` has events (or `POLLHUP`/`POLLERR`), `Err(WorkerPrematureExit)`
    /// when a monitored pidfd dies without `fd` activity, `Err(HandshakeTimeout)` on expiry, or `Err(Interrupted)`.
    fn poll_ipc_fd_until(
        &mut self,
        fd: RawFd,
        events: i16,
        deadline: Instant,
        pidfds: Option<(RawFd, RawFd)>,
    ) -> Result<i16, SupervisorError> {
        loop {
            if Self::drain_signalfd_if_pending(self.signalfd) {
                return Err(SupervisorError::Interrupted);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(SupervisorError::HandshakeTimeout);
            }
            let remaining_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, i32::MAX as u128) as libc::c_int;

            let mut pfds = [libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            }; 4];
            pfds[0] = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            let mut nfds = 1usize;
            let sfd_idx = if let Some(sfd) = self.signalfd {
                let idx = nfds;
                pfds[idx] = libc::pollfd {
                    fd: sfd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                nfds += 1;
                Some(idx)
            } else {
                None
            };
            let pidfd_range = if let Some((pl, pw)) = pidfds {
                let start = nfds;
                pfds[nfds] = libc::pollfd {
                    fd: pl,
                    events: libc::POLLIN,
                    revents: 0,
                };
                nfds += 1;
                if pw != pl {
                    pfds[nfds] = libc::pollfd {
                        fd: pw,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    nfds += 1;
                }
                Some(start..nfds)
            } else {
                None
            };

            let ret = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, remaining_ms) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(SupervisorError::Io(err));
            }
            if ret == 0 {
                return Err(SupervisorError::HandshakeTimeout);
            }
            if let Some(idx) = sfd_idx {
                if (pfds[idx].revents & libc::POLLIN) != 0
                    && Self::drain_signalfd_if_pending(self.signalfd)
                {
                    return Err(SupervisorError::Interrupted);
                }
            }
            if pfds[0].revents != 0 {
                return Ok(pfds[0].revents);
            }
            if let Some(range) = pidfd_range {
                if range
                    .into_iter()
                    .any(|i| (pfds[i].revents & libc::POLLIN) != 0)
                {
                    let code = self.current_child_exit_code();
                    return Err(SupervisorError::WorkerPrematureExit(code));
                }
            }
        }
    }

    fn send_all_ipc_until(
        &mut self,
        fd: RawFd,
        payload: &[u8],
        deadline: Instant,
        pidfds: Option<(RawFd, RawFd)>,
    ) -> Result<(), SupervisorError> {
        let mut offset = 0usize;
        while offset < payload.len() {
            if Self::drain_signalfd_if_pending(self.signalfd) {
                return Err(SupervisorError::Interrupted);
            }
            if Instant::now() >= deadline {
                return Err(SupervisorError::HandshakeTimeout);
            }

            let written = unsafe {
                libc::send(
                    fd,
                    payload[offset..].as_ptr() as *const libc::c_void,
                    payload.len() - offset,
                    libc::MSG_NOSIGNAL,
                )
            };
            if written > 0 {
                offset += written as usize;
                continue;
            }
            if written == 0 {
                return Err(SupervisorError::Ipc(IpcError::ConnectionClosed));
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => {
                    let _ = self.poll_ipc_fd_until(fd, libc::POLLOUT, deadline, pidfds)?;
                }
                Some(e) if e == libc::EPIPE || e == libc::ECONNRESET => {
                    if let Some(ref mut child) = self.child {
                        if let Ok(Some(status)) = child.try_wait() {
                            return Err(SupervisorError::WorkerPrematureExit(status.code()));
                        }
                    }
                    return Err(SupervisorError::Ipc(IpcError::ConnectionClosed));
                }
                _ => return Err(SupervisorError::Io(err)),
            }
        }
        Ok(())
    }

    fn is_raw_pidfd_alive(raw_fd: RawFd) -> Result<bool, std::io::Error> {
        let mut pfd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            pfd.revents = 0;
            let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if (pfd.revents & libc::POLLNVAL) != 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EBADF));
            }
            return Ok(ret == 0);
        }
    }

    fn nonblocking_child_exit_code(&mut self) -> Option<i32> {
        self.child
            .as_mut()
            .and_then(|c| c.try_wait().ok().flatten())
            .and_then(|s| s.code())
    }

    fn check_nonblocking_liveness(
        &mut self,
        pidfds: Option<(RawFd, RawFd)>,
    ) -> Result<(), SupervisorError> {
        if let Some(ref mut child) = self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Err(SupervisorError::WorkerPrematureExit(status.code()));
                }
                Ok(None) => {}
                Err(e) => return Err(SupervisorError::Io(e)),
            }
        }
        if let Some((pl_fd, pw_fd)) = pidfds {
            if !Self::is_raw_pidfd_alive(pl_fd).map_err(SupervisorError::Io)?
                || !Self::is_raw_pidfd_alive(pw_fd).map_err(SupervisorError::Io)?
            {
                return Err(SupervisorError::WorkerPrematureExit(
                    self.nonblocking_child_exit_code(),
                ));
            }
        }
        if let Some(ref pidfd_l) = self.launcher_pidfd {
            if !is_pidfd_alive(pidfd_l).map_err(SupervisorError::Io)? {
                return Err(SupervisorError::WorkerPrematureExit(
                    self.nonblocking_child_exit_code(),
                ));
            }
        }
        if let Some(ref cw) = self.confined_worker {
            if !is_pidfd_alive(&cw.worker_pidfd).map_err(SupervisorError::Io)? {
                return Err(SupervisorError::WorkerPrematureExit(
                    self.nonblocking_child_exit_code(),
                ));
            }
        }
        Ok(())
    }

    /// Executes the ADR-003 protocol handshake (`Handshake` -> `HandshakeResponse`) under a
    /// single shared startup `deadline`, preserving partial frames across `WouldBlock` without sleep polling.
    ///
    /// Never terminates the child inline; callers invoke `cleanup_and_merge_error()` so the full
    /// four-stage shutdown ladder reaps children and cleans up descriptors and cgroups uniformly.
    fn perform_ipc_handshake_until(
        &mut self,
        daemon_stream: UnixStream,
        deadline: Instant,
        pidfds: Option<(RawFd, RawFd)>,
    ) -> Result<String, SupervisorError> {
        daemon_stream
            .set_nonblocking(true)
            .map_err(SupervisorError::Io)?;

        let daemon_raw = daemon_stream.as_raw_fd();
        let handshake_msg = DaemonToWorkerMessage::Handshake(Handshake::new("0.1.0"));
        let mut payload = serde_json::to_vec(&handshake_msg)
            .map_err(|e| SupervisorError::Ipc(IpcError::Serialization(e)))?;
        payload.push(b'\n');

        self.send_all_ipc_until(daemon_raw, &payload, deadline, pidfds)?;

        let writer = daemon_stream.try_clone().map_err(SupervisorError::Io)?;
        let mut reader = BufReader::new(daemon_stream);
        let mut pending = Vec::new();

        let version = loop {
            if Self::drain_signalfd_if_pending(self.signalfd) {
                return Err(SupervisorError::Interrupted);
            }

            let exited_status = if let Some(ref mut child) = self.child {
                match child.try_wait() {
                    Ok(Some(status)) => Some(status.code()),
                    Ok(None) => None,
                    Err(e) => return Err(SupervisorError::Io(e)),
                }
            } else {
                None
            };

            if let Some(code) = exited_status {
                // Child already exited: never return Ok(version); still inspect any complete
                // buffered frame so protocol-error diagnostics (e.g. IncompatibleProtocolVersion,
                // HandshakeRejected) are preserved before failing with WorkerPrematureExit.
                match read_bounded_line_buffered(&mut reader, &mut pending, MAX_IPC_FRAME_SIZE) {
                    Ok(Some(line)) => {
                        return self.finish_ipc_handshake_frame(
                            line,
                            reader,
                            writer,
                            pidfds,
                            Some(code),
                        );
                    }
                    Ok(None) | Err(_) => {
                        return Err(SupervisorError::WorkerPrematureExit(code));
                    }
                }
            }

            match read_bounded_line_buffered(&mut reader, &mut pending, MAX_IPC_FRAME_SIZE) {
                Ok(Some(line)) => {
                    break self.finish_ipc_handshake_frame(line, reader, writer, pidfds, None)?;
                }
                Ok(None) => {
                    let status = self.current_child_exit_code();
                    return Err(SupervisorError::WorkerPrematureExit(status));
                }
                Err(IpcError::Io(ref e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let revents =
                        self.poll_ipc_fd_until(daemon_raw, libc::POLLIN, deadline, pidfds)?;
                    if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) == 0 {
                        continue;
                    }
                }
                Err(IpcError::Io(ref e)) if e.kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(e) => {
                    return Err(SupervisorError::Ipc(e));
                }
            }
        };

        Ok(version)
    }

    fn finish_ipc_handshake_frame(
        &mut self,
        line: Vec<u8>,
        reader: BufReader<UnixStream>,
        writer: UnixStream,
        pidfds: Option<(RawFd, RawFd)>,
        exited_status: Option<Option<i32>>,
    ) -> Result<String, SupervisorError> {
        if !reader.buffer().is_empty() {
            return Err(SupervisorError::UnexpectedMessage(
                "unexpected extra IPC bytes after handshake response".to_string(),
            ));
        }
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(SupervisorError::UnexpectedMessage(
                "empty handshake frame received".to_string(),
            ));
        }

        // Nonblocking 1-byte peek on underlying socket to catch trailing frames queued
        // separately in kernel buffer or immediate peer closure without consuming data.
        let raw_fd = reader.get_ref().as_raw_fd();
        loop {
            let mut peek_byte = [0u8; 1];
            let ret = unsafe {
                libc::recv(
                    raw_fd,
                    peek_byte.as_mut_ptr() as *mut libc::c_void,
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if ret > 0 {
                return Err(SupervisorError::UnexpectedMessage(
                    "unexpected trailing IPC data queued in socket after handshake response"
                        .to_string(),
                ));
            }
            if ret == 0 {
                // Only treat immediate peer EOF as fatal when not masking a protocol diagnostic.
                // Parse the frame first below if we need diagnostics, then enforce peer closure!
                break;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => break,
                _ => break,
            }
        }

        let msg = match parse_worker_message_line(&line).map_err(SupervisorError::Ipc)? {
            Some(m) => m,
            None => {
                return Err(SupervisorError::UnexpectedMessage(
                    "empty handshake frame received".to_string(),
                ));
            }
        };

        match msg {
            WorkerToDaemonMessage::HandshakeResponse(HandshakeResponse {
                protocol_version,
                worker_version,
                status,
            }) => {
                if protocol_version != CURRENT_PROTOCOL_VERSION {
                    return Err(SupervisorError::IncompatibleProtocolVersion {
                        expected: CURRENT_PROTOCOL_VERSION,
                        received: protocol_version,
                    });
                }
                if status != HandshakeStatus::Ready {
                    return Err(SupervisorError::HandshakeRejected(format!("{status:?}")));
                }

                // A valid Ready frame must NEVER promote readiness if the child/pidfd exited
                // or the peer already closed the IPC socket.
                if let Some(code) = exited_status {
                    return Err(SupervisorError::WorkerPrematureExit(code));
                }
                self.check_nonblocking_liveness(pidfds)?;

                // Re-confirm socket did not close or receive unexpected trailing bytes during liveness check.
                loop {
                    let mut peek_byte = [0u8; 1];
                    let ret = unsafe {
                        libc::recv(
                            raw_fd,
                            peek_byte.as_mut_ptr() as *mut libc::c_void,
                            1,
                            libc::MSG_PEEK | libc::MSG_DONTWAIT,
                        )
                    };
                    if ret > 0 {
                        return Err(SupervisorError::UnexpectedMessage(
                            "unexpected trailing IPC data queued in socket after handshake response"
                                .to_string(),
                        ));
                    }
                    if ret == 0 {
                        return Err(SupervisorError::WorkerPrematureExit(
                            self.nonblocking_child_exit_code(),
                        ));
                    }
                    let err = std::io::Error::last_os_error();
                    match err.raw_os_error() {
                        Some(libc::EINTR) => continue,
                        Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => break,
                        Some(e) if e == libc::ECONNRESET || e == libc::EPIPE => {
                            return Err(SupervisorError::WorkerPrematureExit(
                                self.nonblocking_child_exit_code(),
                            ));
                        }
                        _ => return Err(SupervisorError::Io(err)),
                    }
                }

                reader
                    .get_ref()
                    .set_nonblocking(false)
                    .map_err(SupervisorError::Io)?;
                let _ = writer.set_read_timeout(Some(self.config.socket_timeout));
                let _ = writer.set_write_timeout(Some(self.config.socket_timeout));

                self.reader = Some(reader);
                self.writer = Some(writer);
                Ok(worker_version)
            }
            other => Err(SupervisorError::UnexpectedMessage(format!("{other:?}"))),
        }
    }

    fn has_pending_systemd_scopes(&self) -> bool {
        let active_systemd = self
            .active_cgroup
            .as_ref()
            .is_some_and(|h| matches!(h.kind, ActiveBackendKind::SystemdScope { .. }));
        let unresolved_systemd = self
            .unresolved_cgroup_cleanups
            .iter()
            .any(|e| matches!(e.handle.kind, ActiveBackendKind::SystemdScope { .. }));
        active_systemd || unresolved_systemd
    }

    /// Synchronizes `CgroupManager`'s D-Bus configuration from `self.config` when no active or
    /// unresolved `SystemdScope` handle depends on the prior connection/configuration.
    fn sync_cgroup_manager_config(&mut self) -> Result<(), SupervisorError> {
        if !self.cgroup_manager.systemd_config_differs(
            self.config.dbus_address_override.as_deref(),
            self.config.dbus_timeout_override,
        ) {
            return Ok(());
        }
        if self.has_pending_systemd_scopes() {
            if self.config.sandbox_mode == SandboxMode::Strict {
                return Err(SupervisorError::SandboxUnavailable(
                    "cannot reconfigure systemd D-Bus overrides while a systemd scope cleanup is pending"
                        .to_string(),
                ));
            }
            // In Permissive mode, defer reconfiguration so cleanup of any pending Strict-mode
            // systemd scope retains its original D-Bus connection/configuration.
            return Ok(());
        }
        self.cgroup_manager.sync_dbus_config(
            self.config.dbus_address_override.clone(),
            self.config.dbus_timeout_override,
        );
        Ok(())
    }

    fn cleanup_and_merge_error(&mut self, primary: SupervisorError) -> SupervisorError {
        match self.cleanup_active_worker() {
            Ok(()) => primary,
            Err(SupervisorError::CgroupCleanupFailed {
                generation,
                cgroup_path,
                populated,
                detail,
            }) => SupervisorError::CgroupCleanupFailed {
                generation,
                cgroup_path,
                populated,
                detail: format!("{detail}; triggered after failure: {primary}"),
            },
            Err(other) => other,
        }
    }

    fn retry_unresolved_cgroup_cleanups(&mut self) -> Result<(), SupervisorError> {
        let mut pending = std::mem::take(&mut self.unresolved_cgroup_cleanups);
        if let Some(cg) = self.active_cgroup.take() {
            pending.push(UnresolvedCgroupEntry {
                handle: cg,
                populated: false,
                last_error: String::new(),
            });
        }

        let mut remaining = Vec::new();
        let mut first_failure: Option<SupervisorError> = None;

        for mut entry in pending {
            let res = self.cgroup_manager.cleanup_generation(&mut entry.handle);
            self.last_cgroup_telemetry = Some(entry.handle.telemetry.clone());
            match res {
                Ok(()) => {}
                Err(err) => {
                    let msg = err.to_string();
                    let populated = self.cgroup_manager.is_handle_populated(&entry.handle)
                        || msg.contains("populated");
                    if first_failure.is_none() {
                        first_failure = Some(SupervisorError::CgroupCleanupFailed {
                            generation: entry.handle.generation,
                            cgroup_path: entry.handle.cgroup_dir.clone(),
                            populated,
                            detail: msg.clone(),
                        });
                    }
                    remaining.push(UnresolvedCgroupEntry {
                        handle: entry.handle,
                        populated,
                        last_error: msg,
                    });
                }
            }
        }

        self.unresolved_cgroup_cleanups = remaining;
        if let Some(err) = first_failure {
            Err(err)
        } else {
            Ok(())
        }
    }

    /// Terminates and reaps any active worker/launcher generation, joins stderr thread, removes
    /// `--sandbox-root`, and cleans up per-generation cgroup allocation (preserving reused `zbus`
    /// connection across restarts and surfacing any cgroup cleanup failure).
    fn cleanup_active_worker(&mut self) -> Result<(), SupervisorError> {
        self.reader = None;
        self.writer = None;

        if let Some(mut child) = self.child.take() {
            let child_pid = child.id() as libc::pid_t;

            // Stage 1: Graceful EOF wait up to 200ms
            let start = Instant::now();
            let mut exited = false;
            while start.elapsed() < Duration::from_millis(200) {
                if let Ok(Some(_)) = child.try_wait() {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }

            // Stage 2: SIGTERM escalation up to 300ms
            if !exited {
                unsafe {
                    libc::kill(child_pid, libc::SIGTERM);
                }
                let term_start = Instant::now();
                while term_start.elapsed() < Duration::from_millis(300) {
                    if let Ok(Some(_)) = child.try_wait() {
                        exited = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }

            // Stage 3: SIGKILL escalation
            if !exited {
                unsafe {
                    libc::kill(child_pid, libc::SIGKILL);
                }
            }

            // Stage 4: Mandatory reap
            let _ = child.wait();
        }

        // Join bounded stderr reader deterministically now that worker write ends are closed
        if let Some(mut drain) = self.stderr_drain.take() {
            drain.join_deterministic();
        }

        if let Some(sb) = self.active_sandbox_root.take() {
            cleanup_host_sandbox_root(&sb);
        }

        self.launcher_pidfd = None;
        self.confined_worker = None;
        self.active_running_degraded = false;
        self.last_seccomp_filters = None;

        self.retry_unresolved_cgroup_cleanups()
    }

    /// Starts the supervisor: initial worker launch (Attempt 1/1).
    pub fn start(&mut self) -> Result<(), SupervisorError> {
        self.assert_owner_thread();
        if self.state != WorkerState::Uninitialized && self.state != WorkerState::Terminated {
            return Ok(());
        }

        if std::fs::symlink_metadata(&self.config.socket_path).is_ok() {
            return Err(SupervisorError::SocketAlreadyExists(
                self.config.socket_path.clone(),
            ));
        }

        self.state = WorkerState::Starting;
        match self.spawn_and_handshake() {
            Ok(version) => {
                self.worker_version = Some(version);
                self.state = WorkerState::Ready;
                self.consecutive_restarts = 0;
                self.worker_spawn_instant = Some(Instant::now());
                Ok(())
            }
            Err(e) => {
                let shutdown_res = self.shutdown();
                self.state = WorkerState::Terminated;
                match shutdown_res {
                    Ok(()) => Err(e),
                    Err(cleanup_err) => {
                        if matches!(e, SupervisorError::CgroupCleanupFailed { .. }) {
                            Err(e)
                        } else {
                            Err(cleanup_err)
                        }
                    }
                }
            }
        }
    }

    /// Reaps dead worker generation, joins stderr thread, cleans up cgroup & sandbox root,
    /// and updates crash-recovery state, propagating any cgroup cleanup failure.
    fn handle_worker_death(&mut self, _exit_code: Option<i32>) -> Result<(), SupervisorError> {
        let cleanup_res = self.cleanup_active_worker();

        if let Some(spawn_instant) = self.worker_spawn_instant {
            if spawn_instant.elapsed() < self.config.healthy_reset_window {
                self.consecutive_restarts += 1;
                if self.consecutive_restarts >= self.config.max_consecutive_restarts {
                    self.state = WorkerState::Degraded;
                    return cleanup_res;
                }
            } else {
                self.consecutive_restarts = 0;
            }
        }

        self.state = WorkerState::Recovering;
        cleanup_res
    }

    /// Performs lazy replacement worker restart bounded by the replacement limit.
    fn perform_lazy_restart(&mut self) -> Result<(), SupervisorError> {
        self.assert_owner_thread();
        if self.is_synthetic_stream {
            return Err(SupervisorError::Ipc(IpcError::ConnectionClosed));
        }
        if self.config.sandbox_mode == SandboxMode::Strict
            && !self.unresolved_cgroup_cleanups.is_empty()
        {
            if let Err(cleanup_err) = self.retry_unresolved_cgroup_cleanups() {
                // Must NEVER spawn a replacement worker or consume crash-restart budget when an
                // older generation still has unresolved cgroup cleanup in Strict mode.
                self.state = WorkerState::Degraded;
                return Err(cleanup_err);
            }
        }
        if self.consecutive_restarts >= self.config.max_consecutive_restarts {
            self.state = WorkerState::Degraded;
            return Err(SupervisorError::WorkerRestartLimitExceeded);
        }

        let backoff = self.config.restart_backoff_base * (1 << self.consecutive_restarts.min(6));
        std::thread::sleep(backoff);

        self.state = WorkerState::Starting;
        match self.spawn_and_handshake() {
            Ok(version) => {
                self.worker_version = Some(version);
                self.state = WorkerState::Ready;
                self.worker_spawn_instant = Some(Instant::now());
                Ok(())
            }
            Err(SupervisorError::SandboxUnavailable(reason)) => {
                // Deterministic environmental/cgroup refusal must NOT consume crash-restart budget.
                self.state = WorkerState::Degraded;
                Err(self.cleanup_and_merge_error(SupervisorError::SandboxUnavailable(reason)))
            }
            Err(SupervisorError::BootstrapSealFailed(reason)) => {
                // Security/protocol-invariant violation must degrade immediately without
                // consuming ordinary crash-restart attempts or auto-retrying.
                self.state = WorkerState::Degraded;
                Err(self.cleanup_and_merge_error(SupervisorError::BootstrapSealFailed(reason)))
            }
            Err(SupervisorError::Interrupted) => {
                // Signal cancellation must NOT consume crash-restart budget, must clean up partial
                // startup state, and must terminate the supervisor to prevent further auto-restarts.
                match self.shutdown() {
                    Ok(()) => Err(SupervisorError::Interrupted),
                    Err(cleanup_err) => Err(cleanup_err),
                }
            }
            Err(SupervisorError::CgroupCleanupFailed {
                generation,
                cgroup_path,
                populated,
                detail,
            }) => {
                self.state = WorkerState::Degraded;
                Err(SupervisorError::CgroupCleanupFailed {
                    generation,
                    cgroup_path,
                    populated,
                    detail,
                })
            }
            Err(SupervisorError::IncompatibleProtocolVersion { expected, received }) => {
                self.consecutive_restarts = self.config.max_consecutive_restarts;
                self.state = WorkerState::Degraded;
                Err(
                    self.cleanup_and_merge_error(SupervisorError::IncompatibleProtocolVersion {
                        expected,
                        received,
                    }),
                )
            }
            Err(SupervisorError::HandshakeRejected(reason)) => {
                self.consecutive_restarts = self.config.max_consecutive_restarts;
                self.state = WorkerState::Degraded;
                Err(self.cleanup_and_merge_error(SupervisorError::HandshakeRejected(reason)))
            }
            Err(other) => {
                self.consecutive_restarts += 1;
                if self.consecutive_restarts >= self.config.max_consecutive_restarts {
                    self.state = WorkerState::Degraded;
                } else {
                    self.state = WorkerState::Recovering;
                }
                let merged = self.cleanup_and_merge_error(other);
                if matches!(merged, SupervisorError::CgroupCleanupFailed { .. })
                    && self.config.sandbox_mode == SandboxMode::Strict
                {
                    self.state = WorkerState::Degraded;
                }
                Err(merged)
            }
        }
    }

    /// Executes a reasoning turn with automatic turn-id allocation.
    pub fn execute_turn(
        &mut self,
        caller: &CallerIdentity,
        prompt: &str,
    ) -> Result<aurora_protocol::CompleteTurn, SupervisorError> {
        self.turn_counter += 1;
        let turn_id = format!("turn-{}", self.turn_counter);
        self.execute_turn_with_id(caller, &turn_id, prompt)
    }

    /// Executes a reasoning turn end-to-end with deterministic mediation and no-replay semantics.
    pub fn execute_turn_with_id(
        &mut self,
        caller: &CallerIdentity,
        turn_id: &str,
        prompt: &str,
    ) -> Result<aurora_protocol::CompleteTurn, SupervisorError> {
        self.assert_owner_thread();

        if self.is_synthetic_stream
            && (self.state == WorkerState::Terminated || self.writer.is_none())
        {
            return Err(SupervisorError::Ipc(IpcError::ConnectionClosed));
        }
        if self.state == WorkerState::Degraded {
            if self.config.sandbox_mode == SandboxMode::Strict
                && !self.unresolved_cgroup_cleanups.is_empty()
            {
                self.retry_unresolved_cgroup_cleanups()?;
            }
            return Err(SupervisorError::WorkerRestartLimitExceeded);
        }
        if self.state == WorkerState::Terminated {
            return Err(SupervisorError::DaemonShuttingDown);
        }

        if self.state == WorkerState::Ready {
            self.check_and_reset_healthy_window();
            if let Some(ref mut child) = self.child {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        self.handle_worker_death(status.code())?;
                    }
                    Ok(None) => {
                        if self.is_socket_closed() {
                            self.handle_worker_death(None)?;
                        }
                    }
                    Err(e) => {
                        return Err(SupervisorError::Io(e));
                    }
                }
            }
        }

        if self.state == WorkerState::Recovering {
            self.perform_lazy_restart()?;
        }

        if self.state != WorkerState::Ready {
            return Err(SupervisorError::WorkerRestartLimitExceeded);
        }

        self.state = WorkerState::Busy;
        let turn_result = self.run_turn_flow(caller, turn_id, prompt);

        match turn_result {
            Ok(complete_turn) => {
                self.state = WorkerState::Ready;
                self.check_and_reset_healthy_window();
                Ok(complete_turn)
            }
            Err((err, completed_proposals)) => {
                self.handle_active_turn_failure(turn_id, err, completed_proposals)
            }
        }
    }

    fn run_turn_flow(
        &mut self,
        caller: &CallerIdentity,
        turn_id: &str,
        prompt: &str,
    ) -> Result<aurora_protocol::CompleteTurn, (SupervisorError, Vec<String>)> {
        let available_capabilities = vec![
            aurora_protocol::CapabilitySchema {
                name: "sys.cpu.read".to_string(),
                description: "Reads host CPU telemetry metrics".to_string(),
                parameters_schema: serde_json::json!({}),
            },
            aurora_protocol::CapabilitySchema {
                name: "sys.memory.read".to_string(),
                description: "Reads host memory telemetry metrics".to_string(),
                parameters_schema: serde_json::json!({}),
            },
            aurora_protocol::CapabilitySchema {
                name: "proc.list".to_string(),
                description: "Lists active processes with resource usage metrics".to_string(),
                parameters_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 50
                        }
                    }
                }),
            },
            aurora_protocol::CapabilitySchema {
                name: "fs.file.read".to_string(),
                description: "Reads file contents strictly within the demonstration sandbox"
                    .to_string(),
                parameters_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string"
                        }
                    },
                    "required": ["path"]
                }),
            },
        ];

        let request = aurora_protocol::RequestTurn {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            turn_id: turn_id.to_string(),
            prompt: prompt.to_string(),
            available_capabilities,
        };

        let mut completed_proposals: Vec<String> = Vec::new();
        let turn_deadline = Instant::now() + self.config.turn_timeout;
        let ipc_pidfds = match (
            self.launcher_pidfd.as_ref().map(|f| f.as_raw_fd()),
            self.confined_worker
                .as_ref()
                .map(|w| w.worker_pidfd.as_raw_fd()),
        ) {
            (Some(pl), Some(pw)) => Some((pl, pw)),
            (Some(pl), None) => Some((pl, pl)),
            (None, Some(pw)) => Some((pw, pw)),
            (None, None) => None,
        };

        let daemon_raw = match self.writer.as_ref() {
            Some(w) => {
                if let Err(e) = w.set_nonblocking(true) {
                    return Err((SupervisorError::Io(e), completed_proposals));
                }
                w.as_raw_fd()
            }
            None => {
                return Err((
                    SupervisorError::Ipc(IpcError::ConnectionClosed),
                    completed_proposals,
                ))
            }
        };

        let mut req_payload = match serde_json::to_vec(&DaemonToWorkerMessage::RequestTurn(request))
        {
            Ok(b) => b,
            Err(e) => {
                return Err((
                    SupervisorError::Ipc(IpcError::Serialization(e)),
                    completed_proposals,
                ))
            }
        };
        if req_payload.len() + 1 > MAX_IPC_FRAME_SIZE {
            return Err((
                SupervisorError::Ipc(IpcError::FrameTooLarge),
                completed_proposals,
            ));
        }
        req_payload.push(b'\n');

        let send_deadline = turn_deadline.min(Instant::now() + self.config.socket_timeout);
        if let Err(e) = self.send_all_ipc_until(daemon_raw, &req_payload, send_deadline, ipc_pidfds)
        {
            let mapped = match e {
                SupervisorError::HandshakeTimeout => SupervisorError::Ipc(IpcError::Io(
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC turn write timed out"),
                )),
                other => other,
            };
            return Err((mapped, completed_proposals));
        }

        let mut turn_proposals_count: usize = 0;
        let mut seen_call_ids: BTreeSet<String> = BTreeSet::new();
        let mut pending_read: Vec<u8> = Vec::new();

        loop {
            if Self::drain_signalfd_if_pending(self.signalfd) {
                return Err((SupervisorError::Interrupted, completed_proposals));
            }
            if Instant::now() >= turn_deadline {
                return Err((
                    SupervisorError::Ipc(IpcError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "active turn deadline expired",
                    ))),
                    completed_proposals,
                ));
            }

            let read_res = {
                let reader = match self.reader.as_mut() {
                    Some(r) => r,
                    None => {
                        return Err((
                            SupervisorError::Ipc(IpcError::ConnectionClosed),
                            completed_proposals,
                        ))
                    }
                };
                read_bounded_line_buffered(reader, &mut pending_read, MAX_IPC_FRAME_SIZE)
            };

            let line_bytes = match read_res {
                Ok(Some(line)) => line,
                Ok(None) => {
                    return Err((
                        SupervisorError::Ipc(IpcError::ConnectionClosed),
                        completed_proposals,
                    ));
                }
                Err(IpcError::Io(ref e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let io_deadline =
                        turn_deadline.min(Instant::now() + self.config.socket_timeout);
                    match self.poll_ipc_fd_until(
                        daemon_raw,
                        libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                        io_deadline,
                        ipc_pidfds,
                    ) {
                        Ok(_) => continue,
                        Err(SupervisorError::HandshakeTimeout) => {
                            let msg = if Instant::now() >= turn_deadline {
                                "active turn deadline expired"
                            } else {
                                "IPC turn wait timed out"
                            };
                            return Err((
                                SupervisorError::Ipc(IpcError::Io(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    msg,
                                ))),
                                completed_proposals,
                            ));
                        }
                        Err(e) => return Err((e, completed_proposals)),
                    }
                }
                Err(e) => {
                    return Err((SupervisorError::Ipc(e), completed_proposals));
                }
            };

            let msg = match parse_worker_message_line(&line_bytes) {
                Ok(Some(msg)) => msg,
                Ok(None) => continue,
                Err(e) => {
                    return Err((SupervisorError::Ipc(e), completed_proposals));
                }
            };

            match msg {
                WorkerToDaemonMessage::ProposeCapability(proposal) => {
                    turn_proposals_count += 1;
                    if turn_proposals_count > self.config.max_proposals_per_turn {
                        return Err((
                            SupervisorError::TurnProposalLimitExceeded {
                                count: turn_proposals_count,
                                limit: self.config.max_proposals_per_turn,
                            },
                            completed_proposals,
                        ));
                    }

                    if proposal.turn_id != turn_id {
                        return Err((
                            SupervisorError::UnexpectedMessage(format!(
                                "Turn ID mismatch in proposal: expected '{turn_id}', got '{}'",
                                proposal.turn_id
                            )),
                            completed_proposals,
                        ));
                    }

                    if proposal.protocol_version != CURRENT_PROTOCOL_VERSION {
                        return Err((
                            SupervisorError::IncompatibleProtocolVersion {
                                expected: CURRENT_PROTOCOL_VERSION,
                                received: proposal.protocol_version,
                            },
                            completed_proposals,
                        ));
                    }

                    if proposal.call_id.trim().is_empty() {
                        return Err((
                            SupervisorError::UnexpectedMessage(
                                "Proposal call_id must not be empty".to_string(),
                            ),
                            completed_proposals,
                        ));
                    }
                    if !seen_call_ids.insert(proposal.call_id.clone()) {
                        return Err((
                            SupervisorError::UnexpectedMessage(format!(
                                "Duplicate proposal call_id '{}' within turn '{turn_id}'",
                                proposal.call_id
                            )),
                            completed_proposals,
                        ));
                    }

                    let cap_name = proposal.capability_name.clone();
                    let outcome = self.dispatcher.execute_proposal(caller, &proposal);
                    completed_proposals.push(cap_name);

                    let mut res_payload =
                        match serde_json::to_vec(&DaemonToWorkerMessage::CapabilityResult(outcome))
                        {
                            Ok(b) => b,
                            Err(e) => {
                                return Err((
                                    SupervisorError::Ipc(IpcError::Serialization(e)),
                                    completed_proposals,
                                ))
                            }
                        };
                    if res_payload.len() + 1 > MAX_IPC_FRAME_SIZE {
                        return Err((
                            SupervisorError::Ipc(IpcError::FrameTooLarge),
                            completed_proposals,
                        ));
                    }
                    res_payload.push(b'\n');

                    let write_deadline =
                        turn_deadline.min(Instant::now() + self.config.socket_timeout);
                    if let Err(e) = self.send_all_ipc_until(
                        daemon_raw,
                        &res_payload,
                        write_deadline,
                        ipc_pidfds,
                    ) {
                        let mapped = match e {
                            SupervisorError::HandshakeTimeout => {
                                SupervisorError::Ipc(IpcError::Io(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "IPC capability result write timed out",
                                )))
                            }
                            other => other,
                        };
                        return Err((mapped, completed_proposals));
                    }
                }
                WorkerToDaemonMessage::CompleteTurn(complete_turn) => {
                    if complete_turn.turn_id != turn_id {
                        return Err((
                            SupervisorError::UnexpectedMessage(format!(
                                "Turn ID mismatch in complete_turn: expected '{turn_id}', got '{}'",
                                complete_turn.turn_id
                            )),
                            completed_proposals,
                        ));
                    }
                    if let Err(e) = complete_turn.validate() {
                        return Err((
                            SupervisorError::UnexpectedMessage(e.to_string()),
                            completed_proposals,
                        ));
                    }
                    return Ok(complete_turn);
                }
                WorkerToDaemonMessage::HandshakeResponse(_) => {
                    return Err((
                        SupervisorError::UnexpectedMessage(
                            "Unexpected HandshakeResponse during active turn".to_string(),
                        ),
                        completed_proposals,
                    ));
                }
            }
        }
    }

    /// Handles failure during an active turn: tears down active worker generation without replaying.
    fn handle_active_turn_failure(
        &mut self,
        turn_id: &str,
        err: SupervisorError,
        completed_proposals: Vec<String>,
    ) -> Result<aurora_protocol::CompleteTurn, SupervisorError> {
        if self.is_synthetic_stream {
            let shutdown_res = self.shutdown();
            self.state = WorkerState::Terminated;
            shutdown_res?;
            return Err(err);
        }

        let exit_code = if let Some(ref mut child) = self.child {
            match child.try_wait() {
                Ok(Some(s)) => s.code(),
                Ok(None) => {
                    std::thread::sleep(Duration::from_millis(20));
                    child.try_wait().ok().flatten().and_then(|s| s.code())
                }
                Err(_) => None,
            }
        } else {
            None
        };

        let cleanup_res = self.cleanup_active_worker();
        self.state = WorkerState::Recovering;

        if let Some(spawn_instant) = self.worker_spawn_instant {
            if spawn_instant.elapsed() < self.config.healthy_reset_window {
                self.consecutive_restarts += 1;
                if self.consecutive_restarts >= self.config.max_consecutive_restarts {
                    self.state = WorkerState::Degraded;
                }
            } else {
                self.consecutive_restarts = 0;
            }
        }

        if let Err(SupervisorError::CgroupCleanupFailed {
            generation,
            cgroup_path,
            populated,
            detail,
        }) = cleanup_res
        {
            if self.config.sandbox_mode == SandboxMode::Strict {
                self.state = WorkerState::Degraded;
            }
            return Err(SupervisorError::CgroupCleanupFailed {
                generation,
                cgroup_path,
                populated,
                detail: format!("{detail}; turn '{turn_id}' failed: {err}"),
            });
        }

        match err {
            SupervisorError::TurnProposalLimitExceeded { .. } => Err(err),
            SupervisorError::Interrupted => Err(err),
            SupervisorError::Ipc(IpcError::Serialization(_)) => Err(err),
            SupervisorError::Ipc(IpcError::FrameTooLarge) => Err(err),
            SupervisorError::Ipc(IpcError::UnterminatedFrame) => Err(err),
            SupervisorError::Ipc(IpcError::Io(ref e))
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Err(err)
            }
            SupervisorError::UnexpectedMessage(_) => Err(err),
            SupervisorError::IncompatibleProtocolVersion { .. } => Err(err),
            _ => Err(SupervisorError::WorkerTerminatedDuringTurn {
                turn_id: turn_id.to_string(),
                completed_proposals,
                exit_code,
            }),
        }
    }

    /// Polls the health of the worker child process with explicit error propagation.
    pub fn poll_status(&mut self) -> Result<WorkerStatus, SupervisorError> {
        self.assert_owner_thread();
        if self.state == WorkerState::Degraded {
            return Ok(WorkerStatus::Degraded);
        }

        if let Some(sfd) = self.signalfd {
            let mut pfd = libc::pollfd {
                fd: sfd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ret > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut siginfo: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
                let _ = unsafe {
                    libc::read(
                        sfd,
                        &mut siginfo as *mut _ as *mut libc::c_void,
                        std::mem::size_of::<libc::signalfd_siginfo>(),
                    )
                };
                self.shutdown()?;
                return Err(SupervisorError::Interrupted);
            }
        }

        if let Some(ref mut child) = self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.handle_worker_death(status.code())?;
                    Ok(WorkerStatus::Terminated(status.code()))
                }
                Ok(None) => {
                    if self.is_socket_closed() {
                        self.handle_worker_death(None)?;
                        Ok(WorkerStatus::Disconnected)
                    } else {
                        self.check_and_reset_healthy_window();
                        if self.active_running_degraded {
                            Ok(WorkerStatus::RunningDegradedIsolation)
                        } else {
                            Ok(WorkerStatus::Running)
                        }
                    }
                }
                Err(e) => Err(SupervisorError::Io(e)),
            }
        } else if self.state == WorkerState::Degraded {
            Ok(WorkerStatus::Degraded)
        } else {
            Ok(WorkerStatus::Terminated(None))
        }
    }

    /// Programmatic operator reset API to recover a degraded or refused supervisor.
    pub fn reset(&mut self) -> Result<(), SupervisorError> {
        self.assert_owner_thread();
        self.shutdown()?;
        self.consecutive_restarts = 0;
        self.state = WorkerState::Uninitialized;
        if self.config.enable_signal_handling {
            self.signalfd = create_signalfd_for_owner_thread();
        }
        self.start()
    }

    /// Cleanly terminates the worker process, joins stderr thread, cleans up cgroups/sandbox root,
    /// closes any held D-Bus connection, and surfaces any cgroup cleanup failure.
    pub fn shutdown(&mut self) -> Result<(), SupervisorError> {
        self.assert_owner_thread();
        self.state = WorkerState::Terminated;
        if let Some(sfd) = self.signalfd.take() {
            unsafe {
                libc::close(sfd);
            }
        }
        let cleanup_res = self.cleanup_active_worker();
        self.cgroup_manager.shutdown();
        cleanup_res
    }
}

impl Drop for WorkerSupervisor {
    fn drop(&mut self) {
        if let Err(err) = self.shutdown() {
            let summary: Vec<String> = self
                .unresolved_cgroup_cleanups
                .iter()
                .map(|entry| {
                    format!(
                        "gen={} path={} populated={} err={}",
                        entry.handle.generation,
                        entry.handle.cgroup_dir.display(),
                        entry.populated,
                        entry.last_error
                    )
                })
                .collect();
            let diag = format!(
                "WorkerSupervisor::drop bounded cgroup cleanup INCOMPLETE (unresolved=[{}]): {err}",
                summary.join("; ")
            );
            eprintln!("aurora-ai ERROR: {diag}");
            if let Some(ref sink) = self.config.cleanup_diagnostic_sink {
                if let Ok(mut guard) = sink.lock() {
                    guard.push(diag);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup::{CgroupTelemetry, DelegatedCgroupBackend, SystemdCgroupBackend};
    use std::fs;
    use std::sync::{Arc, Mutex};

    fn make_temp_cg_root(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aurora-sup-cg-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn inject_test_delegated_backend(sup: &mut WorkerSupervisor, root: PathBuf) {
        sup.cgroup_manager = CgroupManager::with_backends_for_test(
            SystemdCgroupBackend::with_timeout(None, Duration::from_millis(200)),
            DelegatedCgroupBackend::with_test_root(root, false),
        );
    }

    #[test]
    fn test_cleanup_failure_propagation_preserved_identity_and_retry() {
        let root = make_temp_cg_root("propagate");
        let delegated = root.join("delegated");
        let worker_cg = delegated.join("aurora-worker-1-7-777");
        fs::create_dir_all(&worker_cg).unwrap();
        // Populated with no cgroup.kill -> cleanup fails
        fs::write(worker_cg.join("cgroup.events"), "populated 1\n").unwrap();

        let cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Strict)
            .with_signal_handling(false);
        let mut sup = WorkerSupervisor::new(cfg);
        inject_test_delegated_backend(&mut sup, root.clone());
        sup.generation = 7;
        sup.state = WorkerState::Ready;
        sup.active_cgroup = Some(CgroupHandle {
            generation: 7,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: worker_cg.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: worker_cg.clone(),
            telemetry: CgroupTelemetry::default(),
        });

        let err = sup.shutdown().unwrap_err();
        match err {
            SupervisorError::CgroupCleanupFailed {
                generation,
                cgroup_path,
                populated,
                detail,
            } => {
                assert_eq!(generation, 7);
                assert_eq!(cgroup_path, worker_cg);
                assert!(populated);
                assert!(detail.contains("cgroup.kill"), "detail={detail}");
            }
            other => panic!("Expected CgroupCleanupFailed, got: {other:?}"),
        }

        // Generation remains preserved and NOT marked clean
        let pending = sup.unresolved_cgroup_cleanups();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].generation, 7);
        assert_eq!(pending[0].cgroup_dir, worker_cg);
        assert!(pending[0].populated);
        assert!(delegated.exists());

        // Reset must refuse & propagate while cleanup remains unresolved
        assert!(matches!(
            sup.reset(),
            Err(SupervisorError::CgroupCleanupFailed { generation: 7, .. })
        ));
        assert_eq!(sup.unresolved_cgroup_cleanups().len(), 1);

        // Once underlying cgroup empties cleanly, retry clears preserved entry without touching parent
        fs::remove_file(worker_cg.join("cgroup.events")).unwrap();
        sup.retry_cgroup_cleanup().unwrap();
        assert!(sup.unresolved_cgroup_cleanups().is_empty());
        assert!(!worker_cg.exists());
        assert!(delegated.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_worker_death_propagates_cleanup_failure_and_blocks_strict_replacement_spawn() {
        let root = make_temp_cg_root("strict-block");
        let delegated = root.join("delegated");
        let worker_cg = delegated.join("aurora-worker-1-11-888");
        fs::create_dir_all(&worker_cg).unwrap();
        fs::write(worker_cg.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(worker_cg.join("cgroup.kill"), "").unwrap();

        let cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Strict)
            .with_signal_handling(false)
            .with_restart_backoff_base(Duration::from_millis(1));
        let mut sup = WorkerSupervisor::new(cfg);
        inject_test_delegated_backend(&mut sup, root.clone());
        sup.generation = 11;
        sup.state = WorkerState::Ready;
        sup.worker_spawn_instant = Some(Instant::now());
        sup.child = Some(Command::new("true").spawn().unwrap());
        std::thread::sleep(Duration::from_millis(30));
        sup.active_cgroup = Some(CgroupHandle {
            generation: 11,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: worker_cg.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: worker_cg.clone(),
            telemetry: CgroupTelemetry::default(),
        });

        // Worker death via poll_status surfaces cleanup failure
        let poll_err = sup.poll_status().unwrap_err();
        assert!(
            matches!(
                poll_err,
                SupervisorError::CgroupCleanupFailed {
                    generation: 11,
                    populated: true,
                    ..
                }
            ),
            "poll_err={poll_err:?}"
        );
        let crashes_after_death = sup.consecutive_restarts();

        // Lazy restart / execute_turn in Strict mode MUST NOT spawn a replacement worker
        // and must not increment crash restart budget while unresolved cleanup remains
        let restart_err = sup.perform_lazy_restart().unwrap_err();
        assert!(
            matches!(
                restart_err,
                SupervisorError::CgroupCleanupFailed {
                    generation: 11,
                    populated: true,
                    ..
                }
            ),
            "restart_err={restart_err:?}"
        );
        assert_eq!(sup.generation, 11);
        assert!(sup.worker_pid().is_none());
        assert_eq!(sup.state(), WorkerState::Degraded);
        assert_eq!(sup.consecutive_restarts(), crashes_after_death);

        let caller = CallerIdentity::principal("test-caller");
        let turn_err = sup.execute_turn(&caller, "hello").unwrap_err();
        assert!(
            matches!(
                turn_err,
                SupervisorError::CgroupCleanupFailed { generation: 11, .. }
            ),
            "turn_err={turn_err:?}"
        );
        assert_eq!(sup.generation, 11);
        assert!(sup.worker_pid().is_none());

        // Starting a fresh generation while unresolved cleanup remains is also refused
        sup.state = WorkerState::Terminated;
        let start_err = sup.start().unwrap_err();
        assert!(
            matches!(
                start_err,
                SupervisorError::CgroupCleanupFailed { generation: 11, .. }
            ),
            "start_err={start_err:?}"
        );
        assert_eq!(sup.generation, 11);
        assert!(delegated.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_drop_emits_explicit_diagnostic_on_incomplete_cleanup() {
        let root = make_temp_cg_root("drop-diag");
        let delegated = root.join("delegated");
        let worker_cg = delegated.join("aurora-worker-1-23-999");
        fs::create_dir_all(&worker_cg).unwrap();
        fs::write(worker_cg.join("cgroup.events"), "populated 1\n").unwrap();

        let sink = Arc::new(Mutex::new(Vec::new()));
        let cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Strict)
            .with_signal_handling(false)
            .with_cleanup_diagnostic_sink(Arc::clone(&sink));
        let mut sup = WorkerSupervisor::new(cfg);
        inject_test_delegated_backend(&mut sup, root.clone());
        sup.generation = 23;
        sup.state = WorkerState::Ready;
        sup.active_cgroup = Some(CgroupHandle {
            generation: 23,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: worker_cg.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: worker_cg.clone(),
            telemetry: CgroupTelemetry::default(),
        });

        drop(sup);

        let logs = sink.lock().unwrap();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].contains("INCOMPLETE"), "diag={}", logs[0]);
        assert!(logs[0].contains("gen=23"), "diag={}", logs[0]);
        assert!(
            logs[0].contains(&worker_cg.display().to_string()),
            "diag={}",
            logs[0]
        );
        assert!(logs[0].contains("populated=true"), "diag={}", logs[0]);
        assert!(delegated.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_failed_startup_propagates_cleanup_failure_through_start() {
        let root = make_temp_cg_root("startup-fail-cleanup");
        let delegated = root.join("delegated");
        let worker_cg = delegated.join("aurora-worker-1-2-333");
        fs::create_dir_all(&worker_cg).unwrap();
        fs::write(worker_cg.join("cgroup.events"), "populated 1\n").unwrap();

        let cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Strict)
            .with_signal_handling(false)
            .with_launcher_path(PathBuf::from("/nonexistent-aurora-launcher"));
        let mut sup = WorkerSupervisor::new(cfg);
        inject_test_delegated_backend(&mut sup, root.clone());
        sup.unresolved_cgroup_cleanups.push(UnresolvedCgroupEntry {
            handle: CgroupHandle {
                generation: 2,
                kind: ActiveBackendKind::DelegatedSubtree {
                    worker_cgroup: worker_cg.clone(),
                    delegated_root: delegated.clone(),
                },
                cgroup_dir: worker_cg.clone(),
                telemetry: CgroupTelemetry::default(),
            },
            populated: true,
            last_error: "prior failure".to_string(),
        });

        let err = sup.start().unwrap_err();
        assert!(
            matches!(
                err,
                SupervisorError::CgroupCleanupFailed {
                    generation: 2,
                    populated: true,
                    ..
                }
            ),
            "Failed startup must propagate unresolved cleanup failure, got: {err:?}"
        );
        assert_eq!(sup.state(), WorkerState::Terminated);
        assert_eq!(sup.generation, 0);
        assert!(delegated.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[derive(Default)]
    struct TestSystemdMockState {
        start_senders: Vec<String>,
        stop_calls: usize,
        reset_calls: usize,
        fail_stop: bool,
        units: std::collections::HashSet<String>,
    }

    struct TestSystemdMock {
        state: Arc<Mutex<TestSystemdMockState>>,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl TestSystemdMock {
        #[zbus(property)]
        fn version(&self) -> String {
            "255.4".to_string()
        }

        async fn start_transient_unit(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            #[zbus(signal_emitter)] ctxt: zbus::object_server::SignalEmitter<'_>,
            name: String,
            _mode: String,
            _properties: Vec<(String, zbus::zvariant::OwnedValue)>,
            _aux: Vec<(String, Vec<(String, zbus::zvariant::OwnedValue)>)>,
        ) -> zbus::fdo::Result<zbus::zvariant::OwnedObjectPath> {
            let sender = header.sender().map(|s| s.to_string()).unwrap_or_default();
            {
                let mut st = self.state.lock().unwrap();
                st.start_senders.push(sender);
                st.units.insert(name.clone());
            }
            let job_path =
                zbus::zvariant::OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1")
                    .unwrap();
            Self::job_removed(&ctxt, 1, job_path.clone(), name, "failed".to_string())
                .await
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            Ok(job_path)
        }

        async fn stop_unit(
            &self,
            #[zbus(signal_emitter)] ctxt: zbus::object_server::SignalEmitter<'_>,
            name: String,
            _mode: String,
        ) -> zbus::fdo::Result<zbus::zvariant::OwnedObjectPath> {
            {
                let mut st = self.state.lock().unwrap();
                if st.fail_stop {
                    return Err(zbus::fdo::Error::Failed(format!(
                        "simulated StopUnit failure for {name}"
                    )));
                }
                st.stop_calls += 1;
                st.units.remove(&name);
            }
            let job_path =
                zbus::zvariant::OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/2")
                    .unwrap();
            Self::job_removed(&ctxt, 2, job_path.clone(), name, "done".to_string())
                .await
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            Ok(job_path)
        }

        fn reset_failed_unit(&self, _name: String) -> zbus::fdo::Result<()> {
            self.state.lock().unwrap().reset_calls += 1;
            Ok(())
        }

        #[zbus(signal)]
        async fn job_removed(
            ctxt: &zbus::object_server::SignalEmitter<'_>,
            id: u32,
            job: zbus::zvariant::OwnedObjectPath,
            unit: String,
            result: String,
        ) -> zbus::Result<()>;
    }

    struct LocalDbusBroker {
        child: Child,
        sock_path: PathBuf,
        address: String,
    }

    impl LocalDbusBroker {
        fn start(tag: &str) -> Option<Self> {
            let bin = if Path::new("/opt/conda/bin/dbus-daemon").exists() {
                PathBuf::from("/opt/conda/bin/dbus-daemon")
            } else if Path::new("/usr/bin/dbus-daemon").exists() {
                PathBuf::from("/usr/bin/dbus-daemon")
            } else {
                return None;
            };
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sock_path = std::env::temp_dir().join(format!(
                "aurora-sup-unit-dbus-{tag}-{}-{nanos}.sock",
                std::process::id()
            ));
            let address = format!("unix:path={}", sock_path.display());
            let child = Command::new(bin)
                .arg("--session")
                .arg("--nopidfile")
                .arg("--nofork")
                .arg(format!("--address={address}"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            let deadline = Instant::now() + Duration::from_secs(3);
            while !sock_path.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            Some(Self {
                child,
                sock_path,
                address,
            })
        }
    }

    impl Drop for LocalDbusBroker {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = fs::remove_file(&self.sock_path);
        }
    }

    fn attach_mock_systemd(
        address: &str,
    ) -> (zbus::blocking::Connection, Arc<Mutex<TestSystemdMockState>>) {
        let state = Arc::new(Mutex::new(TestSystemdMockState::default()));
        let conn = zbus::blocking::connection::Builder::address(address)
            .unwrap()
            .name("org.freedesktop.systemd1")
            .unwrap()
            .build()
            .unwrap();
        conn.object_server()
            .at(
                "/org/freedesktop/systemd1",
                TestSystemdMock {
                    state: Arc::clone(&state),
                },
            )
            .unwrap();
        (conn, state)
    }

    #[test]
    fn test_supervisor_dbus_config_sync_reuses_connection_and_preserves_scope_cleanup() {
        let Some(broker1) = LocalDbusBroker::start("b1") else {
            eprintln!("dbus-daemon not installed; skipping supervisor D-Bus sync unit test");
            return;
        };
        let Some(broker2) = LocalDbusBroker::start("b2") else {
            eprintln!("dbus-daemon not installed; skipping supervisor D-Bus sync unit test");
            return;
        };

        let (mock1, st1) = attach_mock_systemd(&broker1.address);
        let (mock2, st2) = attach_mock_systemd(&broker2.address);
        let limits = crate::config::CgroupLimits::default();

        let cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Strict)
            .with_signal_handling(false)
            .with_dbus_address_override(broker1.address.clone())
            .with_dbus_timeout_override(Duration::from_millis(250));
        let mut sup = WorkerSupervisor::new(cfg);

        // 1. Establish cached connection on broker1, then verify unchanged sync preserves reuse.
        if let Ok(Some(mut h)) = sup.cgroup_manager.attach_paused_launcher(
            SandboxMode::Strict,
            std::process::id(),
            1,
            &limits,
            None,
        ) {
            let _ = sup.cgroup_manager.cleanup_generation(&mut h);
        }
        assert!(sup.has_systemd_connection());
        sup.sync_cgroup_manager_config().unwrap();
        assert!(sup.has_systemd_connection());
        if let Ok(Some(mut h)) = sup.cgroup_manager.attach_paused_launcher(
            SandboxMode::Strict,
            std::process::id(),
            2,
            &limits,
            None,
        ) {
            let _ = sup.cgroup_manager.cleanup_generation(&mut h);
        }
        {
            let guard1 = st1.lock().unwrap();
            assert_eq!(guard1.start_senders.len(), 2);
            assert_eq!(
                guard1.start_senders[0], guard1.start_senders[1],
                "Unchanged config must preserve cached D-Bus connection"
            );
        }

        // 2. Active SystemdScope on broker1 must still clean up on broker1 even after config_mut()
        // changes dbus_address_override and dbus_timeout_override to broker2.
        let unit1 = "aurora-worker-test-active-1.scope".to_string();
        st1.lock().unwrap().units.insert(unit1.clone());
        sup.active_cgroup = Some(CgroupHandle {
            generation: 10,
            kind: ActiveBackendKind::SystemdScope {
                unit_name: unit1,
                control_group: "/nonexistent-unit-1".to_string(),
            },
            cgroup_dir: PathBuf::from("/nonexistent-unit-1"),
            telemetry: CgroupTelemetry::default(),
        });
        sup.config_mut().dbus_address_override = Some(broker2.address.clone());
        sup.config_mut().dbus_timeout_override = Some(Duration::from_millis(400));

        // Strict sync must refuse while active scope is pending; cleanup must succeed on broker1.
        assert!(matches!(
            sup.sync_cgroup_manager_config(),
            Err(SupervisorError::SandboxUnavailable(_))
        ));
        let stops_before_active_cleanup = st1.lock().unwrap().stop_calls;
        let resets_before_active_cleanup = st1.lock().unwrap().reset_calls;
        sup.cleanup_active_worker().unwrap();
        assert_eq!(
            st1.lock().unwrap().stop_calls,
            stops_before_active_cleanup + 1
        );
        assert_eq!(
            st1.lock().unwrap().reset_calls,
            resets_before_active_cleanup + 1
        );
        assert!(!st1
            .lock()
            .unwrap()
            .units
            .contains("aurora-worker-test-active-1.scope"));
        assert_eq!(st2.lock().unwrap().stop_calls, 0);

        // 3. Unresolved SystemdScope on broker1: reset config back to broker1, fail cleanup once,
        // then mutate config to broker2 + Permissive and verify cleanup capability is preserved.
        sup.sync_cgroup_manager_config().unwrap();
        // Now active config in cgroup_manager is broker2; switch back to broker1 first.
        sup.config_mut().dbus_address_override = Some(broker1.address.clone());
        sup.sync_cgroup_manager_config().unwrap();

        let unit2 = "aurora-worker-test-unresolved-2.scope".to_string();
        {
            let mut guard1 = st1.lock().unwrap();
            guard1.units.insert(unit2.clone());
            guard1.fail_stop = true;
        }
        sup.unresolved_cgroup_cleanups.push(UnresolvedCgroupEntry {
            handle: CgroupHandle {
                generation: 11,
                kind: ActiveBackendKind::SystemdScope {
                    unit_name: unit2,
                    control_group: "/nonexistent-unit-2".to_string(),
                },
                cgroup_dir: PathBuf::from("/nonexistent-unit-2"),
                telemetry: CgroupTelemetry::default(),
            },
            populated: false,
            last_error: "initial failure".to_string(),
        });

        // Mutate to Permissive + broker2 while unresolved broker1 scope remains.
        sup.config_mut().sandbox_mode = SandboxMode::Permissive;
        sup.config_mut().dbus_address_override = Some(broker2.address.clone());
        // Permissive sync defers reconfiguration so broker1 cleanup capability is preserved.
        sup.sync_cgroup_manager_config().unwrap();

        st1.lock().unwrap().fail_stop = false;
        let stops_before_retry = st1.lock().unwrap().stop_calls;
        sup.retry_cgroup_cleanup().unwrap();
        assert_eq!(st1.lock().unwrap().stop_calls, stops_before_retry + 1);
        assert!(!st1
            .lock()
            .unwrap()
            .units
            .contains("aurora-worker-test-unresolved-2.scope"));
        assert_eq!(st2.lock().unwrap().stop_calls, 0);
        assert!(sup.unresolved_cgroup_cleanups().is_empty());

        // 4. Once no pending SystemdScope remains, sync switches cleanly to broker2.
        sup.config_mut().sandbox_mode = SandboxMode::Strict;
        sup.sync_cgroup_manager_config().unwrap();
        assert!(!sup.has_systemd_connection());
        if let Ok(Some(mut h)) = sup.cgroup_manager.attach_paused_launcher(
            SandboxMode::Strict,
            std::process::id(),
            3,
            &limits,
            None,
        ) {
            let _ = sup.cgroup_manager.cleanup_generation(&mut h);
        }
        assert_eq!(st1.lock().unwrap().start_senders.len(), 2);
        assert_eq!(st2.lock().unwrap().start_senders.len(), 1);

        sup.shutdown().unwrap();
        drop(mock2);
        drop(mock1);
    }

    fn make_gate4a_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aurora-gate4a-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn create_valid_five_file_bundle(app_dir: &Path) {
        let worker_dir = app_dir.join("worker");
        fs::create_dir_all(&worker_dir).unwrap();
        for name in REQUIRED_WORKER_BUNDLE_FILES {
            fs::write(worker_dir.join(name), b"stub").unwrap();
        }
    }

    fn create_executable_file(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn test_resolve_app_dir_explicit_valid_and_invalid_without_fallback() {
        let root = make_gate4a_temp_dir("app-explicit");
        let exe_path = root.join("bin").join("aurora-ai");
        fs::create_dir_all(exe_path.parent().unwrap()).unwrap();
        let fallback_sibling = root.join("bin").join("worker-bundle");
        let fallback_canonical = root.join("canonical");
        create_valid_five_file_bundle(&fallback_sibling);
        create_valid_five_file_bundle(&fallback_canonical);

        // 1. Explicit valid app directory
        let explicit_valid = root.join("explicit-valid");
        create_valid_five_file_bundle(&explicit_valid);
        let (resolved, source) =
            resolve_app_dir_from_bases(Some(&explicit_valid), Some(&exe_path), &fallback_canonical)
                .unwrap();
        assert_eq!(resolved, explicit_valid);
        assert_eq!(source, AppDirSource::Explicit);

        // 2. Explicit missing directory -> must NOT fall back
        let missing = root.join("does-not-exist");
        assert!(matches!(
            resolve_app_dir_from_bases(Some(&missing), Some(&exe_path), &fallback_canonical),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // 3. Explicit relative & unnormalized paths -> must fail without fallback
        for bad_path in [
            Path::new("relative-bundle"),
            Path::new("./relative-bundle"),
            &root.join("explicit-valid/../explicit-valid"),
            &root.join("explicit-valid/./"),
        ] {
            assert!(
                matches!(
                    resolve_app_dir_from_bases(
                        Some(bad_path),
                        Some(&exe_path),
                        &fallback_canonical
                    ),
                    Err(SupervisorError::SandboxUnavailable(_))
                ),
                "Expected rejection for {}",
                bad_path.display()
            );
        }

        // 4. Explicit symlinked app_dir -> must NOT silently canonicalize
        let symlink_app = root.join("symlink-app");
        std::os::unix::fs::symlink(&explicit_valid, &symlink_app).unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(Some(&symlink_app), Some(&exe_path), &fallback_canonical),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // 5. Explicit malformed layouts -> must NOT fall back
        // 5a. Missing worker/
        let no_worker = root.join("no-worker");
        fs::create_dir_all(&no_worker).unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(Some(&no_worker), Some(&exe_path), &fallback_canonical),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // 5b. Missing one of the 5 required files
        let missing_seal = root.join("missing-seal");
        create_valid_five_file_bundle(&missing_seal);
        fs::remove_file(missing_seal.join("worker").join("aurora_seal.so")).unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(Some(&missing_seal), Some(&exe_path), &fallback_canonical),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // 5c. Extra unapproved file (e.g. test_worker.py)
        let extra_file = root.join("extra-file");
        create_valid_five_file_bundle(&extra_file);
        fs::write(extra_file.join("worker").join("test_worker.py"), b"test").unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(Some(&extra_file), Some(&exe_path), &fallback_canonical),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // 5d. Symlinked bundle artifact inside worker/
        let symlink_artifact = root.join("symlink-artifact");
        create_valid_five_file_bundle(&symlink_artifact);
        let seal_path = symlink_artifact.join("worker").join("aurora_seal.so");
        fs::remove_file(&seal_path).unwrap();
        std::os::unix::fs::symlink(
            explicit_valid.join("worker").join("aurora_seal.so"),
            &seal_path,
        )
        .unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(
                Some(&symlink_artifact),
                Some(&exe_path),
                &fallback_canonical
            ),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_resolve_app_dir_candidate_priority_canonical_fallback_and_no_working_dir() {
        assert_eq!(CANONICAL_PRODUCTION_APP_DIR, "/usr/lib/aurora-ai");

        let root = make_gate4a_temp_dir("app-priority");
        let exe_dir = root.join("target").join("debug");
        fs::create_dir_all(&exe_dir).unwrap();
        let exe_path = exe_dir.join("aurora-ai");

        let sibling_bundle = exe_dir.join("worker-bundle");
        let parent_bundle = root.join("target").join("worker-bundle");
        let canonical_bundle = root.join("usr_lib_aurora_ai");

        // All 3 present -> ExeSibling wins
        create_valid_five_file_bundle(&sibling_bundle);
        create_valid_five_file_bundle(&parent_bundle);
        create_valid_five_file_bundle(&canonical_bundle);
        let (p1, s1) =
            resolve_app_dir_from_bases(None, Some(&exe_path), &canonical_bundle).unwrap();
        assert_eq!(p1, sibling_bundle);
        assert_eq!(s1, AppDirSource::ExeSibling);

        // Remove sibling -> ExeParent wins (and uses Path::parent(), no literal '..')
        fs::remove_dir_all(&sibling_bundle).unwrap();
        let (p2, s2) =
            resolve_app_dir_from_bases(None, Some(&exe_path), &canonical_bundle).unwrap();
        assert_eq!(p2, parent_bundle);
        assert_eq!(s2, AppDirSource::ExeParent);
        assert!(!p2.to_string_lossy().contains(".."));

        // Remove parent -> CanonicalProduction wins
        fs::remove_dir_all(&parent_bundle).unwrap();
        let (p3, s3) =
            resolve_app_dir_from_bases(None, Some(&exe_path), &canonical_bundle).unwrap();
        assert_eq!(p3, canonical_bundle);
        assert_eq!(s3, AppDirSource::CanonicalProduction);

        // Remove canonical -> Missing candidates fail with SandboxUnavailable
        fs::remove_dir_all(&canonical_bundle).unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(None, Some(&exe_path), &canonical_bundle),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // Invalid higher-priority candidate must FAIL CLOSED without falling back to parent/canonical
        create_valid_five_file_bundle(&parent_bundle);
        create_valid_five_file_bundle(&canonical_bundle);
        create_valid_five_file_bundle(&sibling_bundle);
        fs::remove_file(sibling_bundle.join("worker").join("protocol.py")).unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(None, Some(&exe_path), &canonical_bundle),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // Broken symlink as higher-priority candidate must also fail closed
        fs::remove_dir_all(&sibling_bundle).unwrap();
        std::os::unix::fs::symlink(root.join("nonexistent-target"), &sibling_bundle).unwrap();
        assert!(matches!(
            resolve_app_dir_from_bases(None, Some(&exe_path), &canonical_bundle),
            Err(SupervisorError::SandboxUnavailable(_))
        ));
        let _ = fs::remove_file(&sibling_bundle);

        // working_dir is NEVER used as --app-dir in production or resolve_app_dir()
        let wd_bundle = root.join("working-dir-bundle");
        create_valid_five_file_bundle(&wd_bundle);
        let cfg = SupervisorConfig::default()
            .with_working_dir(&wd_bundle)
            .with_signal_handling(false);
        let sup = WorkerSupervisor::new(cfg);
        assert!(sup.launcher_app_dir_arg().is_none());
        if let Ok((resolved, source)) = sup.resolve_app_dir_with_source() {
            assert_ne!(resolved, wd_bundle);
            assert_ne!(source, AppDirSource::Explicit);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_launcher_probe_uses_explicit_app_dir_only_and_legacy_stays_separate() {
        let root = make_gate4a_temp_dir("probe-app-dir");
        let wd = root.join("repo-working-dir");
        let explicit_probe_app = root.join("probe-app");
        fs::create_dir_all(&wd).unwrap();
        fs::create_dir_all(&explicit_probe_app).unwrap();

        let probe_without_app = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Permissive)
            .with_working_dir(&wd)
            .with_test_probe_harness(
                PathBuf::from("/tmp/aurora-dummy-probe"),
                vec!["phase3-harness".into(), "ready".into()],
            )
            .with_signal_handling(false);
        let sup_no_app = WorkerSupervisor::new(probe_without_app);
        assert!(
            sup_no_app.launcher_app_dir_arg().is_none(),
            "LauncherProbe must not fall back to working_dir for --app-dir"
        );

        let probe_with_app = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Permissive)
            .with_working_dir(&wd)
            .with_app_dir(&explicit_probe_app)
            .with_test_probe_harness(
                PathBuf::from("/tmp/aurora-dummy-probe"),
                vec!["phase3-harness".into(), "ready".into()],
            )
            .with_signal_handling(false);
        let sup_with_app = WorkerSupervisor::new(probe_with_app);
        assert_eq!(
            sup_with_app.launcher_app_dir_arg(),
            Some(explicit_probe_app.as_path())
        );

        // Legacy unconfined command stays separate and refused in Strict mode
        let legacy_strict = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Strict)
            .with_test_legacy_worker_command(vec!["/bin/true".into()])
            .with_signal_handling(false);
        let mut sup_legacy = WorkerSupervisor::new(legacy_strict);
        assert!(matches!(
            sup_legacy.start(),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_resolve_launcher_path_validation_and_symlink_rejection() {
        let root = make_gate4a_temp_dir("launcher-path");
        let exe_dir = root.join("bin");
        fs::create_dir_all(&exe_dir).unwrap();
        let exe_path = exe_dir.join("aurora-ai");

        let valid_bin = root.join("real-launcher");
        create_executable_file(&valid_bin, 0o755);

        // 1. Explicit valid executable regular file
        assert_eq!(
            resolve_launcher_path_from_bases(
                Some(&valid_bin),
                Some(&exe_path),
                &root.join("sys-launcher")
            )
            .unwrap(),
            valid_bin
        );

        // 2. Explicit missing, relative, non-regular (dir), non-executable, and symlinked
        assert!(matches!(
            resolve_launcher_path_from_bases(
                Some(&root.join("missing-launcher")),
                Some(&exe_path),
                &valid_bin
            ),
            Err(SupervisorError::SandboxUnavailable(_))
        ));
        assert!(matches!(
            resolve_launcher_path_from_bases(
                Some(Path::new("aurora-worker-launcher")),
                Some(&exe_path),
                &valid_bin
            ),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        let dir_as_launcher = root.join("dir-launcher");
        fs::create_dir_all(&dir_as_launcher).unwrap();
        assert!(matches!(
            resolve_launcher_path_from_bases(Some(&dir_as_launcher), Some(&exe_path), &valid_bin),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        let non_exec = root.join("non-exec-launcher");
        create_executable_file(&non_exec, 0o644);
        assert!(matches!(
            resolve_launcher_path_from_bases(Some(&non_exec), Some(&exe_path), &valid_bin),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        let symlink_launcher = root.join("symlink-launcher");
        std::os::unix::fs::symlink(&valid_bin, &symlink_launcher).unwrap();
        assert!(matches!(
            resolve_launcher_path_from_bases(Some(&symlink_launcher), Some(&exe_path), &valid_bin),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        // 3. Discovered priority order & invalid higher-priority rejection without fallback
        let sib_launcher = exe_dir.join("aurora-worker-launcher");
        let parent_launcher = root.join("aurora-worker-launcher");
        let sys_launcher = root.join("usr_libexec_launcher");
        create_executable_file(&sib_launcher, 0o755);
        create_executable_file(&parent_launcher, 0o755);
        create_executable_file(&sys_launcher, 0o755);

        assert_eq!(
            resolve_launcher_path_from_bases(None, Some(&exe_path), &sys_launcher).unwrap(),
            sib_launcher
        );

        fs::remove_file(&sib_launcher).unwrap();
        assert_eq!(
            resolve_launcher_path_from_bases(None, Some(&exe_path), &sys_launcher).unwrap(),
            parent_launcher
        );

        fs::remove_file(&parent_launcher).unwrap();
        assert_eq!(
            resolve_launcher_path_from_bases(None, Some(&exe_path), &sys_launcher).unwrap(),
            sys_launcher
        );

        // Symlinked higher-priority candidate must fail closed without falling back to sys_launcher
        std::os::unix::fs::symlink(&valid_bin, &sib_launcher).unwrap();
        assert!(matches!(
            resolve_launcher_path_from_bases(None, Some(&exe_path), &sys_launcher),
            Err(SupervisorError::SandboxUnavailable(_))
        ));
        fs::remove_file(&sib_launcher).unwrap();

        // Non-executable higher-priority candidate must fail closed without falling back
        create_executable_file(&sib_launcher, 0o644);
        assert!(matches!(
            resolve_launcher_path_from_bases(None, Some(&exe_path), &sys_launcher),
            Err(SupervisorError::SandboxUnavailable(_))
        ));
        fs::remove_file(&sib_launcher).unwrap();

        // Missing all candidates
        fs::remove_file(&sys_launcher).unwrap();
        assert!(matches!(
            resolve_launcher_path_from_bases(None, Some(&exe_path), &sys_launcher),
            Err(SupervisorError::SandboxUnavailable(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_gate4b_build_launcher_command_production_vs_probe() {
        let root = make_gate4a_temp_dir("cmd-builder");
        let launcher = root.join("aurora-worker-launcher");
        create_executable_file(&launcher, 0o755);
        let bundle = root.join("bundle");
        create_valid_five_file_bundle(&bundle);
        let wd = root.join("wd");
        fs::create_dir_all(&wd).unwrap();
        let sb = root.join("sb");
        fs::create_dir_all(&sb).unwrap();

        // 1. Production mode uses `--mode production` + `--app-dir <resolved>`, never `working_dir`
        let prod_cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Strict)
            .with_app_dir(&bundle)
            .with_working_dir(&wd)
            .with_launcher_path(&launcher)
            .with_signal_handling(false);
        let prod_sup = WorkerSupervisor::new(prod_cfg);
        let (prod_cmd, prod_is_probe) = prod_sup.build_launcher_command(&launcher, &sb).unwrap();
        assert!(!prod_is_probe);
        let prod_args: Vec<String> = prod_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(prod_args.windows(2).any(|w| w == ["--mode", "production"]));
        assert!(prod_args
            .windows(2)
            .any(|w| w == ["--app-dir", bundle.to_string_lossy().as_ref()]));
        assert!(prod_args.windows(2).any(|w| w == ["--sync-fd", "3"]));
        assert!(prod_args.windows(2).any(|w| w == ["--cgroup-gate-fd", "4"]));
        assert!(prod_args.windows(2).any(|w| w == ["--boot-ack-fd", "5"]));
        assert!(prod_args.iter().any(|a| a == "--strict"));
        assert!(!prod_args.iter().any(|a| a.contains("--test-probe")));

        // 2. LauncherProbe uses `--mode launcher-probe` and explicit `app_dir` only
        let probe_no_app_cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Permissive)
            .with_working_dir(&wd)
            .with_test_probe_harness(
                PathBuf::from("/bin/true"),
                vec!["phase3-harness".into(), "ready".into()],
            )
            .with_signal_handling(false);
        let probe_sup = WorkerSupervisor::new(probe_no_app_cfg);
        let (probe_cmd, probe_is_probe) = probe_sup.build_launcher_command(&launcher, &sb).unwrap();
        assert!(probe_is_probe);
        let probe_args: Vec<String> = probe_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(probe_args
            .windows(2)
            .any(|w| w == ["--mode", "launcher-probe"]));
        assert!(!probe_args.iter().any(|a| a == "--app-dir"));
        assert!(probe_args
            .windows(2)
            .any(|w| w == ["--test-probe-exe", "/bin/true"]));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_gate4b_ipc_handshake_single_write_fragmented_wouldblock_and_error_cases() {
        use std::io::Read as _;

        // 1. Single-write valid response restores blocking + socket_timeout (worker socket stays open)
        {
            let (daemon_s, mut worker_s) = UnixStream::pair().unwrap();
            let cfg = SupervisorConfig::default()
                .with_socket_timeout(Duration::from_millis(750))
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            let t = std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                let n = worker_s.read(&mut buf).unwrap();
                assert!(n > 0);
                let resp = serde_json::json!({
                    "type": "handshake_response",
                    "protocol_version": CURRENT_PROTOCOL_VERSION,
                    "worker_version": "0.1.0-prod",
                    "status": "ready"
                });
                worker_s.write_all(format!("{resp}\n").as_bytes()).unwrap();
                let _ = worker_s.read(&mut buf);
            });
            let ver = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_secs(2),
                    None,
                )
                .unwrap();
            assert_eq!(ver, "0.1.0-prod");
            assert_eq!(
                sup.writer.as_ref().unwrap().read_timeout().unwrap(),
                Some(Duration::from_millis(750))
            );
            drop(sup);
            t.join().unwrap();
        }

        // 2. Fragmented across writes with WouldBlock between them preserves buffer
        {
            let (daemon_s, mut worker_s) = UnixStream::pair().unwrap();
            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            let t = std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                let _ = worker_s.read(&mut buf).unwrap();
                let resp = serde_json::json!({
                    "type": "handshake_response",
                    "protocol_version": CURRENT_PROTOCOL_VERSION,
                    "worker_version": "0.1.0-frag",
                    "status": "ready"
                })
                .to_string();
                let mid = resp.len() / 2;
                worker_s.write_all(&resp.as_bytes()[..mid]).unwrap();
                std::thread::sleep(Duration::from_millis(25));
                worker_s.write_all(&resp.as_bytes()[mid..]).unwrap();
                std::thread::sleep(Duration::from_millis(25));
                worker_s.write_all(b"\n").unwrap();
                let _ = worker_s.read(&mut buf);
            });
            let ver = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_secs(2),
                    None,
                )
                .unwrap();
            assert_eq!(ver, "0.1.0-frag");
            drop(sup);
            t.join().unwrap();
        }

        // 3. Malformed JSON, oversized frame, EOF mid-frame, extra trailing bytes, incompatible version, rejected status
        for (label, payload, close_after, expected_check) in [
            (
                "malformed_json",
                b"{not-valid-json\n".to_vec(),
                false,
                Box::new(|e: &SupervisorError| matches!(e, SupervisorError::Ipc(IpcError::Serialization(_))))
                    as Box<dyn Fn(&SupervisorError) -> bool>,
            ),
            (
                "oversized",
                vec![b'a'; MAX_IPC_FRAME_SIZE + 8],
                false,
                Box::new(|e: &SupervisorError| matches!(e, SupervisorError::Ipc(IpcError::FrameTooLarge))),
            ),
            (
                "eof_mid_frame",
                b"{\"type\":\"handshake_response\"".to_vec(),
                true,
                Box::new(|e: &SupervisorError| matches!(e, SupervisorError::Ipc(IpcError::UnterminatedFrame))),
            ),
            (
                "trailing_extra_frame",
                format!(
                    "{{\"type\":\"handshake_response\",\"protocol_version\":{},\"worker_version\":\"0.1.0\",\"status\":\"ready\"}}\n{{\"type\":\"extra\"}}\n",
                    CURRENT_PROTOCOL_VERSION
                )
                .into_bytes(),
                false,
                Box::new(|e: &SupervisorError| matches!(e, SupervisorError::UnexpectedMessage(_))),
            ),
            (
                "incompatible_version",
                format!(
                    "{{\"type\":\"handshake_response\",\"protocol_version\":{},\"worker_version\":\"0.1.0\",\"status\":\"ready\"}}\n",
                    CURRENT_PROTOCOL_VERSION + 99
                )
                .into_bytes(),
                false,
                Box::new(|e: &SupervisorError| {
                    matches!(e, SupervisorError::IncompatibleProtocolVersion { .. })
                }),
            ),
            (
                "rejected_status",
                format!(
                    "{{\"type\":\"handshake_response\",\"protocol_version\":{},\"worker_version\":\"0.1.0\",\"status\":\"incompatible_version\"}}\n",
                    CURRENT_PROTOCOL_VERSION
                )
                .into_bytes(),
                false,
                Box::new(|e: &SupervisorError| matches!(e, SupervisorError::HandshakeRejected(_))),
            ),
        ] {
            let (daemon_s, mut worker_s) = UnixStream::pair().unwrap();
            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            let t = std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                let _ = worker_s.read(&mut buf);
                let _ = worker_s.write_all(&payload);
                if !close_after {
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            let err = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_secs(2),
                    None,
                )
                .unwrap_err();
            t.join().unwrap();
            assert!(expected_check(&err), "case {label} got unexpected error: {err:?}");
            assert_ne!(sup.state(), WorkerState::Ready);
        }

        // 4. Handshake timeout
        {
            let (daemon_s, _worker_s) = UnixStream::pair().unwrap();
            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_millis(50))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            let err = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_millis(50),
                    None,
                )
                .unwrap_err();
            assert!(
                matches!(err, SupervisorError::HandshakeTimeout),
                "got {err:?}"
            );
        }

        // 5. Cancellation via signalfd
        {
            let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::sigemptyset(&mut mask);
                libc::sigaddset(&mut mask, libc::SIGUSR2);
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()),
                    0
                );
            }
            let sfd_raw =
                unsafe { libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
            assert!(sfd_raw >= 0);

            let (daemon_s, _worker_s) = UnixStream::pair().unwrap();
            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            sup.signalfd = Some(sfd_raw);
            let _ = unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGUSR2) };

            let err = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_secs(2),
                    None,
                )
                .unwrap_err();
            assert!(matches!(err, SupervisorError::Interrupted), "got {err:?}");
            unsafe {
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut());
            }
        }
    }

    #[test]
    fn test_gate4b_readiness_invariant_and_recovery_budget_classification() {
        let root = make_gate4a_temp_dir("gate4b-recovery");
        let bundle = root.join("bundle");
        create_valid_five_file_bundle(&bundle);
        let launcher_script = root.join("stub-launcher.py");

        // Stub Python launcher executing FD4 gate -> FD3 WORKER_FORKED/SANDBOX_READY -> EOF,
        // while the forked `/usr/bin/python3` worker writes FD5 token according to env var
        // `AURORA_STUB_MODE` (`bad_fd5_token` | `unsealed_pre_check` | `premature_exit` | `hang_ipc`).
        let py_launcher = r#"#!/usr/bin/python3
import os, struct, subprocess, sys, time

os.read(4, 1)
os.close(4)
mode = os.environ.get("AURORA_STUB_MODE", "bad_fd5_token")

worker_code = """
import os, sys, time
mode = sys.argv[1]
if mode == "bad_fd5_token":
    os.write(5, b"\\x03")
    time.sleep(0.2)
elif mode == "unsealed_pre_check":
    # Sends valid 0x01 while dumpable=1, NoNewPrivs=0, Seccomp=0 -> supervisor Event 2c must fail closed with BootstrapSealFailed and NEVER send 0x02
    os.write(5, b"\\x01")
    data = os.read(5, 1)
    if data:
        sys.exit(99)
    sys.exit(0)
elif mode == "premature_exit":
    sys.exit(17)
elif mode == "hang_ipc":
    # Wait after 0x01; only reached if unsealed wasn't caught
    os.write(5, b"\\x01")
    time.sleep(2)
"""

if mode == "unsealed_pre_check":
    # Launches a non-approved binary (/bin/bash) sending 0x01 on FD 5 -> supervisor Event 2c
    # must fail closed with BootstrapSealFailed regardless of outer container Seccomp/NoNewPrivs
    # inheritance and NEVER send 0x02.
    p = subprocess.Popen(
        ["/bin/bash", "-c", r"printf '\x01' >&5; IFS= read -r -n 1 <&5 && exit 99; sleep 0.3"],
        pass_fds=(0, 2, 5),
        close_fds=True,
    )
else:
    p = subprocess.Popen(
        ["/usr/bin/python3", "-c", worker_code, mode],
        pass_fds=(0, 2, 5),
        close_fds=True,
    )
os.close(0)
os.close(5)

def send_frame(t, payload):
    hdr = struct.pack(">2sBBHH", b"AS", 1, t, len(payload), 0)
    os.write(3, hdr + payload)

send_frame(1, struct.pack(">I", p.pid))
send_frame(2, struct.pack(">II", 0, 4))
os.close(3)
rc = p.wait()
sys.exit(rc if rc >= 0 else 1)
"#;
        fs::write(&launcher_script, py_launcher).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&launcher_script, fs::Permissions::from_mode(0o755)).unwrap();

        let make_cfg = |tag: &str| {
            SupervisorConfig::default()
                .with_sandbox_mode(SandboxMode::Permissive)
                .with_launcher_path(&launcher_script)
                .with_app_dir(&bundle)
                .with_socket_path(root.join(format!("{tag}.sock")))
                .with_handshake_timeout(Duration::from_secs(2))
                .with_restart_backoff_base(Duration::from_millis(1))
                .with_signal_handling(false)
        };

        // Hold env var changes under a simple mutex-free serial block in this single test:
        // 1. Wrong FD5 token on start() -> BootstrapSealFailed, never Ready, child reaped
        std::env::set_var("AURORA_STUB_MODE", "bad_fd5_token");
        let mut sup_bad = WorkerSupervisor::new(make_cfg("bad-fd5"));
        let err_bad = sup_bad.start().unwrap_err();
        assert!(
            matches!(err_bad, SupervisorError::BootstrapSealFailed(_)),
            "Expected BootstrapSealFailed, got {err_bad:?}"
        );
        assert_eq!(sup_bad.state(), WorkerState::Terminated);
        assert_ne!(sup_bad.state(), WorkerState::Ready);
        assert!(!sup_bad.is_stderr_thread_active());

        // 2. Live Event 2c verification failure (`NoNewPrivs=0, Seccomp=0` on real /usr/bin/python3 worker)
        //    -> BootstrapSealFailed on start(), and immediate Degraded without burning restart budget during recovery!
        std::env::set_var("AURORA_STUB_MODE", "unsealed_pre_check");
        let mut sup_unsealed = WorkerSupervisor::new(make_cfg("unsealed"));
        let err_unsealed = sup_unsealed.start().unwrap_err();
        assert!(
            matches!(err_unsealed, SupervisorError::BootstrapSealFailed(_)),
            "Expected BootstrapSealFailed from live Event 2c check, got {err_unsealed:?}"
        );
        assert_eq!(sup_unsealed.state(), WorkerState::Terminated);

        // Simulate active turn crash -> Recovering -> lazy restart hits BootstrapSealFailed -> immediate Degraded, consecutive_restarts stays 0!
        let mut sup_rec_seal = WorkerSupervisor::new(make_cfg("rec-seal"));
        sup_rec_seal.state = WorkerState::Recovering;
        sup_rec_seal.consecutive_restarts = 0;
        let caller = CallerIdentity::principal("tester");
        let rec_err = sup_rec_seal
            .execute_turn(&caller, "never-replay")
            .unwrap_err();
        assert!(
            matches!(rec_err, SupervisorError::BootstrapSealFailed(_)),
            "Expected BootstrapSealFailed during recovery, got {rec_err:?}"
        );
        assert_eq!(sup_rec_seal.state(), WorkerState::Degraded);
        assert_eq!(sup_rec_seal.consecutive_restarts(), 0);

        // 3. Transient bootstrap exit consumes 1 attempt and caps at 3 (no auto-replay of interrupted turn)
        std::env::set_var("AURORA_STUB_MODE", "premature_exit");
        let mut sup_transient = WorkerSupervisor::new(make_cfg("transient"));
        sup_transient.state = WorkerState::Recovering;
        for expected_attempt in 1..=3 {
            let err = sup_transient
                .execute_turn(&caller, "no-replay")
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    SupervisorError::WorkerPrematureExit(Some(17))
                        | SupervisorError::LauncherSyncFailed(_)
                ),
                "Attempt {expected_attempt} expected transient failure, got {err:?}"
            );
            assert_eq!(sup_transient.consecutive_restarts(), expected_attempt);
            if expected_attempt < 3 {
                assert_eq!(sup_transient.state(), WorkerState::Recovering);
            } else {
                assert_eq!(sup_transient.state(), WorkerState::Degraded);
            }
        }
        assert!(matches!(
            sup_transient.execute_turn(&caller, "after-degraded"),
            Err(SupervisorError::WorkerRestartLimitExceeded)
        ));

        std::env::remove_var("AURORA_STUB_MODE");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_gate4b_corrective_dead_child_and_pidfd_never_mark_ready() {
        use std::io::Read as _;

        // 1. Valid Ready frame followed by immediate worker socket closure -> WorkerPrematureExit
        {
            let (daemon_s, mut worker_s) = UnixStream::pair().unwrap();
            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            let t = std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                let _ = worker_s.read(&mut buf).unwrap();
                let resp = serde_json::json!({
                    "type": "handshake_response",
                    "protocol_version": CURRENT_PROTOCOL_VERSION,
                    "worker_version": "0.1.0-die",
                    "status": "ready"
                });
                worker_s.write_all(format!("{resp}\n").as_bytes()).unwrap();
                drop(worker_s);
            });
            std::thread::sleep(Duration::from_millis(10));
            let err = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_secs(2),
                    None,
                )
                .unwrap_err();
            t.join().unwrap();
            assert!(
                matches!(err, SupervisorError::WorkerPrematureExit(_)),
                "Expected WorkerPrematureExit after immediate socket close, got {err:?}"
            );
            assert_ne!(sup.state(), WorkerState::Ready);
            assert!(sup.reader.is_none());
        }

        // 2. Real child process sends valid Ready frame and exits BEFORE `perform_ipc_handshake_until`
        //    inspects it (synchronized via `pidfd` so `child` has definitely exited `42` while `Ready`
        //    is sitting in the socket buffer) -> MUST fail `WorkerPrematureExit(Some(42))`, never Ready.
        {
            let (daemon_s, worker_s) = UnixStream::pair().unwrap();
            let child = Command::new("/usr/bin/python3")
                .arg("-c")
                .arg("import json, os, sys; os.write(0, (json.dumps({'type':'handshake_response','protocol_version':1,'worker_version':'0.1.0','status':'ready'}) + '\\n').encode()); sys.exit(42)")
                .stdin(Stdio::from(OwnedFd::from(worker_s)))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let child_pidfd = pidfd_open(child.id()).unwrap();
            let mut pfd = libc::pollfd {
                fd: child_pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let pret = unsafe { libc::poll(&mut pfd, 1, 2000) };
            assert!(pret > 0, "expected real child to exit within 2s");

            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            sup.child = Some(child);
            let err = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_secs(2),
                    None,
                )
                .unwrap_err();
            assert!(
                matches!(err, SupervisorError::WorkerPrematureExit(Some(42))),
                "Exited child with buffered Ready must fail WorkerPrematureExit(Some(42)), got {err:?}"
            );
            assert_ne!(sup.state(), WorkerState::Ready);
            assert!(sup.reader.is_none());
        }

        // 3. Real exited child buffering Ready before `perform_ipc_handshake_until` is called directly:
        //    must NEVER return Ok(version), and a child buffering IncompatibleVersion/HandshakeRejected preserves diagnostics.
        {
            let (daemon_s, worker_s) = UnixStream::pair().unwrap();
            let mut exited_child = Command::new("/usr/bin/python3")
                .arg("-c")
                .arg("import json, os, sys; os.read(0, 4096); os.write(0, (json.dumps({'type':'handshake_response','protocol_version':1,'worker_version':'0.1.0','status':'ready'}) + '\\n').encode()); sys.exit(23)")
                .stdin(Stdio::from(OwnedFd::from(worker_s)))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();

            // Force Ready response to land in socket buffer and child to exit BEFORE handshake check runs
            let mut hs =
                serde_json::to_vec(&DaemonToWorkerMessage::Handshake(Handshake::new("0.1.0")))
                    .unwrap();
            hs.push(b'\n');
            let mut raw_w = daemon_s.try_clone().unwrap();
            raw_w.write_all(&hs).unwrap();
            // Wait up to 1s for child exit so try_wait() is guaranteed Ok(Some(23))
            let start = Instant::now();
            while exited_child.try_wait().unwrap().is_none() {
                assert!(start.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(5));
            }
            // Wait briefly for kernel close/flush then invoke finish_ipc_handshake_frame directly with buffered Ready
            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            sup.child = Some(exited_child);
            let writer = daemon_s.try_clone().unwrap();
            let mut reader = BufReader::new(daemon_s);
            let mut line = Vec::new();
            std::io::BufRead::read_until(&mut reader, b'\n', &mut line).unwrap();
            let err = sup
                .finish_ipc_handshake_frame(line, reader, writer, None, Some(Some(23)))
                .unwrap_err();
            assert!(
                matches!(err, SupervisorError::WorkerPrematureExit(Some(23))),
                "Exited child with buffered Ready must return WorkerPrematureExit(Some(23)), got {err:?}"
            );
            assert!(sup.reader.is_none());

            // Now confirm buffered HandshakeRejected diagnostic IS preserved even when child exited
            let root = make_gate4a_temp_dir("dead-rejected");
            let cfg_rej = SupervisorConfig::default()
                .with_sandbox_mode(SandboxMode::Permissive)
                .with_socket_path(root.join("rej.sock"))
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false)
                .with_test_legacy_worker_command(vec![
                    "/usr/bin/python3".to_string(),
                    "-c".to_string(),
                    "import json, os, sys; os.read(0, 4096); os.write(0, (json.dumps({'type':'handshake_response','protocol_version':1,'worker_version':'0.1.0','status':'incompatible_version'}) + '\\n').encode()); sys.exit(1)".to_string(),
                ]);
            let mut sup_rej = WorkerSupervisor::new(cfg_rej);
            let err_rej = sup_rej.start().unwrap_err();
            assert!(
                matches!(err_rej, SupervisorError::HandshakeRejected(_)),
                "Expected preserved HandshakeRejected diagnostic, got {err_rej:?}"
            );
            let _ = fs::remove_dir_all(&root);
        }

        // 4. Worker pidfd dies while awaiting response OR right before final readiness boundary
        //    even while socket stays open -> WorkerPrematureExit, never Ready.
        {
            let mut dead_worker = Command::new("/bin/true").spawn().unwrap();
            let dead_pidfd = pidfd_open(dead_worker.id()).unwrap();
            let _ = dead_worker.wait();
            let self_pidfd = pidfd_open(std::process::id()).unwrap();

            // 4a: Detected during wait
            let (daemon_s, mut worker_s) = UnixStream::pair().unwrap();
            let cfg = SupervisorConfig::default()
                .with_handshake_timeout(Duration::from_secs(2))
                .with_signal_handling(false);
            let mut sup = WorkerSupervisor::new(cfg);
            let t = std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                let _ = worker_s.read(&mut buf);
                let _ = worker_s.read(&mut buf);
            });
            let err = sup
                .perform_ipc_handshake_until(
                    daemon_s,
                    Instant::now() + Duration::from_secs(2),
                    Some((self_pidfd.as_raw_fd(), dead_pidfd.as_raw_fd())),
                )
                .unwrap_err();
            assert!(
                matches!(err, SupervisorError::WorkerPrematureExit(_)),
                "Dead worker pidfd during wait must fail WorkerPrematureExit, got {err:?}"
            );
            assert!(sup.reader.is_none());
            drop(sup);
            t.join().unwrap();

            // 4b: Valid Ready already queued in socket when check_nonblocking_liveness sees dead pidfd
            let (daemon_s2, mut worker_s2) = UnixStream::pair().unwrap();
            let resp = serde_json::json!({
                "type": "handshake_response",
                "protocol_version": CURRENT_PROTOCOL_VERSION,
                "worker_version": "0.1.0",
                "status": "ready"
            });
            worker_s2.write_all(format!("{resp}\n").as_bytes()).unwrap();
            let mut sup2 = WorkerSupervisor::new(
                SupervisorConfig::default()
                    .with_handshake_timeout(Duration::from_secs(2))
                    .with_signal_handling(false),
            );
            let err2 = sup2
                .perform_ipc_handshake_until(
                    daemon_s2,
                    Instant::now() + Duration::from_secs(2),
                    Some((self_pidfd.as_raw_fd(), dead_pidfd.as_raw_fd())),
                )
                .unwrap_err();
            assert!(
                matches!(err2, SupervisorError::WorkerPrematureExit(_)),
                "Dead worker pidfd with queued Ready must fail WorkerPrematureExit before Ready, got {err2:?}"
            );
            assert!(sup2.reader.is_none());
            drop(worker_s2);
        }
    }

    #[test]
    fn test_gate4b_corrective_separate_kernel_buffered_trailing_ipc_frame() {
        use std::io::Read as _;

        let (daemon_s, mut worker_s) = UnixStream::pair().unwrap();
        let cfg = SupervisorConfig::default()
            .with_handshake_timeout(Duration::from_secs(2))
            .with_signal_handling(false);
        let mut sup = WorkerSupervisor::new(cfg);

        // Send valid Ready frame, then a separate second write queued right behind it.
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            let _ = worker_s.read(&mut buf).unwrap();
            let ready = serde_json::json!({
                "type": "handshake_response",
                "protocol_version": CURRENT_PROTOCOL_VERSION,
                "worker_version": "0.1.0",
                "status": "ready"
            });
            let extra = serde_json::json!({
                "type": "complete_turn",
                "protocol_version": CURRENT_PROTOCOL_VERSION,
                "turn_id": "smuggled",
                "final_response": "smuggled"
            });
            worker_s.write_all(format!("{ready}\n").as_bytes()).unwrap();
            worker_s.write_all(format!("{extra}\n").as_bytes()).unwrap();
            worker_s.flush().unwrap();
            let _ = worker_s.read(&mut buf);
        });

        let err = sup
            .perform_ipc_handshake_until(daemon_s, Instant::now() + Duration::from_secs(2), None)
            .unwrap_err();
        // Either BufReader::buffer() or MSG_PEEK catches it -> both return UnexpectedMessage
        assert!(
            matches!(err, SupervisorError::UnexpectedMessage(_)),
            "Expected UnexpectedMessage on queued trailing frame, got {err:?}"
        );
        assert!(sup.reader.is_none());
        assert_ne!(sup.state(), WorkerState::Ready);
        drop(sup);
        t.join().unwrap();

        // Also test the exact two-separate-recv kernel-buffer boundary deterministically using
        // `finish_ipc_handshake_frame` after reading ONLY frame 1 with an unbuffered read or exact-size line.
        let (daemon2, mut worker2) = UnixStream::pair().unwrap();
        let cfg2 = SupervisorConfig::default().with_signal_handling(false);
        let mut sup2 = WorkerSupervisor::new(cfg2);
        let line1 = format!(
            "{{\"type\":\"handshake_response\",\"protocol_version\":{CURRENT_PROTOCOL_VERSION},\"worker_version\":\"0.1.0\",\"status\":\"ready\"}}\n"
        );
        let line2 = "{\"type\":\"extra\"}\n";
        // Write only line1 first, read it into `reader2` with exact BufReader capacity == line1.len()
        // so BufReader::buffer() is 100% EMPTY; THEN write line2 into kernel socket before calling finish_ipc_handshake_frame!
        worker2.write_all(line1.as_bytes()).unwrap();
        let writer2 = daemon2.try_clone().unwrap();
        let mut reader2 = BufReader::with_capacity(line1.len(), daemon2);
        let mut pending2 = Vec::new();
        let extracted = read_bounded_line_buffered(&mut reader2, &mut pending2, MAX_IPC_FRAME_SIZE)
            .unwrap()
            .unwrap();
        assert!(
            reader2.buffer().is_empty(),
            "BufReader buffer must be empty to specifically exercise MSG_PEEK"
        );
        worker2.write_all(line2.as_bytes()).unwrap();
        let err2 = sup2
            .finish_ipc_handshake_frame(extracted, reader2, writer2, None, None)
            .unwrap_err();
        assert!(
            matches!(err2, SupervisorError::UnexpectedMessage(ref m) if m.contains("queued in socket")),
            "MSG_PEEK must reject separately queued kernel frame, got {err2:?}"
        );
        assert!(sup2.reader.is_none());
        assert_ne!(sup2.state(), WorkerState::Ready);
    }

    #[test]
    fn test_gate4b_corrective_interrupted_lazy_restart_preserves_budget() {
        let root = make_gate4a_temp_dir("interrupted-recovery");
        let bundle = root.join("bundle");
        create_valid_five_file_bundle(&bundle);
        let launcher_script = root.join("sleep-launcher.py");
        fs::write(
            &launcher_script,
            "#!/usr/bin/python3\nimport os, time\nos.read(4, 1)\ntime.sleep(5)\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&launcher_script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGUSR2);
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()),
                0
            );
        }
        let sfd_raw = unsafe { libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) };
        assert!(sfd_raw >= 0);

        let cfg = SupervisorConfig::default()
            .with_sandbox_mode(SandboxMode::Permissive)
            .with_launcher_path(&launcher_script)
            .with_app_dir(&bundle)
            .with_socket_path(root.join("int.sock"))
            .with_handshake_timeout(Duration::from_secs(2))
            .with_restart_backoff_base(Duration::from_millis(1))
            .with_signal_handling(false);
        let mut sup = WorkerSupervisor::new(cfg);
        sup.signalfd = Some(sfd_raw);
        sup.state = WorkerState::Recovering;
        sup.consecutive_restarts = 1;

        // Arm pending SIGUSR2 so startup in perform_lazy_restart() observes Interrupted on FD 3 wait
        let _ = unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGUSR2) };

        let caller = CallerIdentity::principal("tester");
        let err = sup.execute_turn(&caller, "cancel-recovery").unwrap_err();
        assert!(
            matches!(err, SupervisorError::Interrupted),
            "Expected Interrupted, got {err:?}"
        );
        // Must NOT increment consecutive_restarts, must NOT mark Ready, must clean up & terminate
        assert_eq!(sup.consecutive_restarts(), 1);
        assert_eq!(sup.state(), WorkerState::Terminated);
        assert_ne!(sup.state(), WorkerState::Ready);
        assert!(!sup.is_stderr_thread_active());
        assert!(sup.signalfd.is_none());

        // Subsequent call must fail cleanly with DaemonShuttingDown without spawning another replacement
        assert!(matches!(
            sup.execute_turn(&caller, "no-further-restart"),
            Err(SupervisorError::DaemonShuttingDown)
        ));

        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut());
        }
        let _ = fs::remove_dir_all(&root);
    }
}
