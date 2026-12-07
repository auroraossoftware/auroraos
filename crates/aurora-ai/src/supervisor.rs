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
use crate::ipc::{read_worker_message, send_daemon_message, IpcError};
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::stderr_drain::StderrDrain;
use crate::sync_client::{
    cleanup_host_sandbox_root, create_host_sandbox_root, is_pidfd_alive, pidfd_open,
    run_fd3_sync_protocol, wait_for_boot_ack, ExpectedExecutableIdentity, SyncProtocolError,
    VerifiedWorkerIdentity,
};
use aurora_protocol::{
    CapabilityResult, DaemonToWorkerMessage, Handshake, HandshakeResponse, HandshakeStatus,
    ProposeCapability, WorkerToDaemonMessage, CURRENT_PROTOCOL_VERSION,
};
use aurora_worker_launcher::GATE_CONTINUE;
use std::io::{BufReader, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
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
    /// or `/usr/libexec/aurora-worker-launcher`.
    fn resolve_launcher_path(&self) -> Result<PathBuf, SupervisorError> {
        if let Some(ref p) = self.config.launcher_path {
            if p.exists() {
                return Ok(p.clone());
            }
            return Err(SupervisorError::SandboxUnavailable(format!(
                "configured launcher_path does not exist: {}",
                p.display()
            )));
        }

        if let Ok(curr) = std::env::current_exe() {
            if let Some(dir) = curr.parent() {
                let candidate = dir.join("aurora-worker-launcher");
                if candidate.exists() {
                    return Ok(candidate);
                }
                if let Some(parent) = dir.parent() {
                    let up_candidate = parent.join("aurora-worker-launcher");
                    if up_candidate.exists() {
                        return Ok(up_candidate);
                    }
                }
            }
        }

        let system_path = Path::new("/usr/libexec/aurora-worker-launcher");
        if system_path.exists() {
            return Ok(system_path.to_path_buf());
        }

        Err(SupervisorError::SandboxUnavailable(
            "aurora-worker-launcher executable not found".to_string(),
        ))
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

        let mut child = cmd
            .spawn()
            .map_err(|e| SupervisorError::WorkerSpawnFailed(e.to_string()))?;

        let version = self.perform_ipc_handshake(daemon_stream, &mut child)?;
        self.child = Some(child);
        self.active_running_degraded = false;
        Ok(version)
    }

    /// Confined Phase 3 production/probe startup sequence:
    /// gate FD 4 -> cgroup setup & verify -> FD 3 WORKER_FORKED -> pidfd/starttime/PPid ->
    /// SANDBOX_READY -> EOF + /proc/<Pw>/exe verification -> FD 5 boot ack -> FD 0 IPC handshake.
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
        let (probe_opt, expected_host_exe) = match &self.config.test_spawner {
            Some(TestSpawnerConfig::LauncherProbe {
                probe_exe,
                probe_args,
                expected_exec_path,
                simulate_exec_failure,
            }) => {
                let target_for_id = expected_exec_path
                    .as_deref()
                    .unwrap_or(probe_exe.as_path())
                    .to_path_buf();
                (
                    Some((
                        probe_exe.clone(),
                        probe_args.clone(),
                        *simulate_exec_failure,
                    )),
                    target_for_id,
                )
            }
            _ => (None, PathBuf::from("/usr/bin/python3")),
        };

        let expected_exe =
            ExpectedExecutableIdentity::from_host_path(&expected_host_exe).map_err(|e| {
                SupervisorError::SandboxUnavailable(format!(
                    "expected executable {} metadata unavailable: {e}",
                    expected_host_exe.display()
                ))
            })?;

        self.generation += 1;
        let generation = self.generation;

        let sandbox_root = create_host_sandbox_root(generation).map_err(|e| {
            SupervisorError::SandboxUnavailable(format!("failed creating 0700 sandbox root: {e}"))
        })?;
        self.active_sandbox_root = Some(sandbox_root.clone());

        let (daemon_stream, worker_stream) = UnixStream::pair().map_err(SupervisorError::Io)?;
        let daemon_stream = stage_stream_above_9(daemon_stream)?;
        let worker_stream = stage_stream_above_9(worker_stream)?;

        let (sync_read, sync_write) = create_cloexec_pipe_staged()?;
        let (gate_read, mut gate_write) = create_cloexec_pipe_staged()?;
        let (boot_ack_read, boot_ack_write) = create_cloexec_pipe_staged()?;
        let (stderr_read, stderr_write) = create_cloexec_pipe_staged()?;

        // Dedicated worker-scoped synchronous stderr drain thread owning `stderr_read`
        let drain = StderrDrain::spawn(stderr_read).map_err(SupervisorError::Io)?;
        self.stderr_drain = Some(drain);

        let daemon_fd = daemon_stream.as_raw_fd();
        let w_fd = worker_stream.as_raw_fd();
        let l_fd = stderr_write.as_raw_fd();
        let s_fd = sync_write.as_raw_fd();
        let g_fd = gate_read.as_raw_fd();
        let a_fd = boot_ack_write.as_raw_fd();
        let parent_pid = std::process::id() as libc::pid_t;

        let mut cmd = Command::new(&launcher_path);
        cmd.arg(match self.config.sandbox_mode {
            SandboxMode::Strict => "--strict",
            SandboxMode::Permissive => "--permissive",
        });
        cmd.arg("--sandbox-root").arg(&sandbox_root);
        cmd.arg("--sync-fd").arg("3");
        cmd.arg("--cgroup-gate-fd").arg("4");
        cmd.arg("--boot-ack-fd").arg("5");

        let resolved_app_dir = self
            .config
            .app_dir
            .clone()
            .or_else(|| self.config.working_dir.clone());
        if let Some(ref app_dir) = resolved_app_dir {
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

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                drop(worker_stream);
                drop(stderr_write);
                drop(sync_write);
                drop(gate_read);
                drop(boot_ack_write);
                drop(gate_write);
                drop(sync_read);
                drop(boot_ack_read);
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
        drop(boot_ack_write);

        let pl_pid = child.id();
        let pidfd_l = match pidfd_open(pl_pid) {
            Ok(fd) => fd,
            Err(e) => {
                drop(gate_write);
                drop(sync_read);
                drop(boot_ack_read);
                let _ = child.kill();
                let _ = child.wait();
                let primary = SupervisorError::SandboxUnavailable(format!(
                    "pidfd_open(Pl={pl_pid}) failed: {e}"
                ));
                return Err(self.cleanup_and_merge_error(primary));
            }
        };

        self.child = Some(child);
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
                drop(boot_ack_read);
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
            drop(boot_ack_read);
            let primary = SupervisorError::LauncherSyncFailed(format!(
                "failed writing startup gate release: {e}"
            ));
            return Err(self.cleanup_and_merge_error(primary));
        }

        // Events 1 & 2: FD 3 sync state machine, pidfd/starttime/PPid binding, and /proc/<Pw>/exe verification.
        let pidfd_l_ref = self.launcher_pidfd.as_ref().expect("pidfd_l set");
        let active_cg_ref = self.active_cgroup.as_ref();
        let cgroup_mgr_ref = &self.cgroup_manager;
        let sync_res = run_fd3_sync_protocol(
            &sync_read,
            pl_pid,
            pidfd_l_ref,
            expected_exe,
            self.config.handshake_timeout,
            |pw| {
                if let Some(handle) = active_cg_ref {
                    cgroup_mgr_ref
                        .verify_worker_membership(pw, handle)
                        .map_err(|e| SyncProtocolError::ProtocolViolation(e.to_string()))?;
                }
                Ok(())
            },
        );
        drop(sync_read);

        let verified = match sync_res {
            Ok(v) => v,
            Err(SyncProtocolError::SandboxSetupRefused {
                err_code,
                failure_stage,
                os_errno,
                detail,
            }) => {
                drop(boot_ack_read);
                let primary = SupervisorError::SandboxUnavailable(format!(
                    "launcher refused startup (code={err_code}, stage=0x{failure_stage:02x}, errno={os_errno}): {detail}"
                ));
                return Err(self.cleanup_and_merge_error(primary));
            }
            Err(SyncProtocolError::ExecHandoffFailed {
                err_code,
                os_errno,
                detail,
            }) => {
                drop(boot_ack_read);
                let primary = SupervisorError::ExecHandoffFailed(format!(
                    "code={err_code:?}, errno={os_errno:?}: {detail}"
                ));
                return Err(self.cleanup_and_merge_error(primary));
            }
            Err(other) => {
                drop(boot_ack_read);
                let primary = SupervisorError::LauncherSyncFailed(other.to_string());
                return Err(self.cleanup_and_merge_error(primary));
            }
        };

        if let Some(ref handle) = self.active_cgroup {
            if let Err(e) = self
                .cgroup_manager
                .verify_worker_membership(verified.worker_pid, handle)
            {
                drop(boot_ack_read);
                let primary = SupervisorError::SandboxUnavailable(e.to_string());
                return Err(self.cleanup_and_merge_error(primary));
            }
        }

        self.last_landlock_abi = Some(verified.landlock_abi);
        self.confined_worker = Some(verified);

        // Milestone 3: Positive 0x02 acknowledgement on FD 5 (`boot_ack_read`)
        if let Err(e) = wait_for_boot_ack(&boot_ack_read, self.config.handshake_timeout) {
            drop(boot_ack_read);
            let exit_code = self.wait_short_exit_code();
            let primary = match exit_code {
                Some(code) => SupervisorError::WorkerPrematureExit(Some(code)),
                None => SupervisorError::LauncherSyncFailed(e.to_string()),
            };
            return Err(self.cleanup_and_merge_error(primary));
        }
        drop(boot_ack_read);

        // Milestone 4: Operational IPC handshake on FD 0 socketpair
        let mut child_taken = self.child.take().expect("child present");
        let ipc_res = self.perform_ipc_handshake(daemon_stream, &mut child_taken);
        self.child = Some(child_taken);

        match ipc_res {
            Ok(version) => {
                self.active_running_degraded = self.config.sandbox_mode == SandboxMode::Permissive;
                Ok(version)
            }
            Err(e) => Err(self.cleanup_and_merge_error(e)),
        }
    }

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

    /// Executes the ADR-003 protocol handshake (`Handshake` -> `HandshakeResponse`) and wires `reader`/`writer`.
    fn perform_ipc_handshake(
        &mut self,
        daemon_stream: UnixStream,
        child: &mut Child,
    ) -> Result<String, SupervisorError> {
        daemon_stream
            .set_read_timeout(Some(self.config.handshake_timeout))
            .map_err(SupervisorError::Io)?;
        daemon_stream
            .set_write_timeout(Some(self.config.handshake_timeout))
            .map_err(SupervisorError::Io)?;

        let mut writer = daemon_stream.try_clone().map_err(SupervisorError::Io)?;
        let mut reader = BufReader::new(daemon_stream);

        let start = Instant::now();
        let timeout = self.config.handshake_timeout;

        let handshake_msg = DaemonToWorkerMessage::Handshake(Handshake::new("0.1.0"));
        if let Err(e) = send_daemon_message(&mut writer, &handshake_msg) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SupervisorError::Ipc(e));
        }

        let version = loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Err(SupervisorError::WorkerPrematureExit(status.code()));
                }
                Ok(None) => {}
                Err(e) => return Err(SupervisorError::Io(e)),
            }

            match read_worker_message(&mut reader) {
                Ok(Some(WorkerToDaemonMessage::HandshakeResponse(HandshakeResponse {
                    protocol_version,
                    worker_version,
                    status,
                }))) => {
                    if protocol_version != CURRENT_PROTOCOL_VERSION {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(SupervisorError::IncompatibleProtocolVersion {
                            expected: CURRENT_PROTOCOL_VERSION,
                            received: protocol_version,
                        });
                    }
                    if status != HandshakeStatus::Ready {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(SupervisorError::HandshakeRejected(format!("{status:?}")));
                    }
                    break worker_version;
                }
                Ok(Some(other)) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SupervisorError::UnexpectedMessage(format!("{other:?}")));
                }
                Ok(None) => {
                    let status = child.try_wait().ok().flatten().and_then(|s| s.code());
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SupervisorError::WorkerPrematureExit(status));
                }
                Err(IpcError::Io(ref e))
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if start.elapsed() > timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(SupervisorError::HandshakeTimeout);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SupervisorError::Ipc(e));
                }
            }
        };

        let _ = writer.set_read_timeout(Some(self.config.socket_timeout));
        let _ = writer.set_write_timeout(Some(self.config.socket_timeout));

        self.reader = Some(reader);
        self.writer = Some(writer);
        Ok(version)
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

        let writer = match self.writer.as_mut() {
            Some(w) => w,
            None => {
                return Err((
                    SupervisorError::Ipc(IpcError::ConnectionClosed),
                    completed_proposals,
                ))
            }
        };

        if let Err(e) = send_daemon_message(writer, &DaemonToWorkerMessage::RequestTurn(request)) {
            return Err((SupervisorError::Ipc(e), completed_proposals));
        }

        let mut turn_proposals_count: usize = 0;

        loop {
            if let Some(ref writer) = self.writer {
                let mut pfds = [
                    libc::pollfd {
                        fd: writer.as_raw_fd(),
                        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: self.signalfd.unwrap_or(-1),
                        events: if self.signalfd.is_some() {
                            libc::POLLIN
                        } else {
                            0
                        },
                        revents: 0,
                    },
                ];
                let nfds = if self.signalfd.is_some() { 2 } else { 1 };
                let timeout_ms =
                    self.config.socket_timeout.as_millis().min(i32::MAX as u128) as libc::c_int;

                let ret = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
                if ret < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        return Err((SupervisorError::Interrupted, completed_proposals));
                    }
                } else if ret == 0 {
                    return Err((
                        SupervisorError::Ipc(IpcError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "IPC turn wait timed out",
                        ))),
                        completed_proposals,
                    ));
                } else if self.signalfd.is_some() && (pfds[1].revents & libc::POLLIN) != 0 {
                    let sfd = pfds[1].fd;
                    let mut siginfo: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
                    let _ = unsafe {
                        libc::read(
                            sfd,
                            &mut siginfo as *mut _ as *mut libc::c_void,
                            std::mem::size_of::<libc::signalfd_siginfo>(),
                        )
                    };
                    return Err((SupervisorError::Interrupted, completed_proposals));
                }
            }

            let res = {
                let reader = match self.reader.as_mut() {
                    Some(r) => r,
                    None => {
                        return Err((
                            SupervisorError::Ipc(IpcError::ConnectionClosed),
                            completed_proposals,
                        ))
                    }
                };
                read_worker_message(reader)
            };

            let msg = match res {
                Ok(Some(msg)) => msg,
                Ok(None) => {
                    return Err((
                        SupervisorError::Ipc(IpcError::ConnectionClosed),
                        completed_proposals,
                    ));
                }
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

                    let cap_name = proposal.capability_name.clone();
                    let outcome = self.dispatcher.execute_proposal(caller, &proposal);
                    completed_proposals.push(cap_name);

                    let writer = match self.writer.as_mut() {
                        Some(w) => w,
                        None => {
                            return Err((
                                SupervisorError::Ipc(IpcError::ConnectionClosed),
                                completed_proposals,
                            ))
                        }
                    };
                    if let Err(e) = send_daemon_message(
                        writer,
                        &DaemonToWorkerMessage::CapabilityResult(outcome),
                    ) {
                        return Err((SupervisorError::Ipc(e), completed_proposals));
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
}
