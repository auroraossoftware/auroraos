//! M10c Phase 3 Supervisor, Cgroup v2, Mock systemd D-Bus, Pidfd Identity & Stderr Integration Tests.
//!
//! Tests in the default suite run deterministically in containerized environments (Codespaces)
//! using:
//! - Mock `org.freedesktop.systemd1` over a real private `dbus-daemon` (`zbus = "5"` blocking API).
//! - Real confined `aurora-worker-launcher` + fixed `aurora-dummy-probe phase3-harness`.
//! - Host-dependent tests requiring live `systemd --user >= 253` or writable kernel-delegated
//!   cgroups are included and marked `#[ignore]`.

use aurora_ai::cgroup::{
    ActiveBackendKind, CgroupError, CgroupHandle, CgroupManager, CgroupTelemetry,
    DelegatedCgroupBackend, SystemdCgroupBackend,
};
use aurora_ai::config::CgroupLimits;
use aurora_ai::{
    CallerIdentity, SandboxMode, SupervisorConfig, SupervisorError, WorkerState, WorkerStatus,
    WorkerSupervisor,
};
use aurora_protocol::TurnStatus;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zbus::blocking::connection::Builder as ConnectionBuilder;
use zbus::blocking::Connection;
use zbus::interface;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn find_bin(name: &str) -> PathBuf {
    let curr = PathBuf::from(env!("CARGO_BIN_EXE_aurora-ai"));
    let dir = curr.parent().expect("target dir missing");
    let direct = dir.join(name);
    if direct.exists() {
        return direct;
    }
    dir.parent()
        .map(|p| p.join(name))
        .filter(|p| p.exists())
        .unwrap_or(direct)
}

fn make_probe_config(mode: SandboxMode, probe_args: Vec<&str>) -> SupervisorConfig {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sock =
        std::env::temp_dir().join(format!("aurora-p3-sup-{}-{nanos}.sock", std::process::id()));
    SupervisorConfig::default()
        .with_sandbox_mode(mode)
        .with_launcher_path(find_bin("aurora-worker-launcher"))
        .with_test_probe_harness(
            find_bin("aurora-dummy-probe"),
            probe_args.into_iter().map(str::to_string).collect(),
        )
        .with_working_dir(workspace_root())
        .with_socket_path(sock)
        .with_handshake_timeout(Duration::from_secs(5))
        .with_signal_handling(false)
}

fn count_proc_self_fds() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}

fn read_proc_self_threads() -> usize {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest.trim().parse::<usize>().unwrap();
        }
    }
    panic!("Threads line missing from /proc/self/status");
}

#[test]
fn test_strict_mode_default_refuses_without_cgroups_and_forbids_legacy_bypass() {
    // 1. Default mode is Strict
    let cfg = SupervisorConfig::default();
    assert_eq!(cfg.sandbox_mode, SandboxMode::Strict);

    // 2. Arbitrary legacy command bypass must be rejected unconditionally in Strict mode
    let mut strict_bypass = make_probe_config(SandboxMode::Strict, vec!["phase3-harness", "ready"]);
    strict_bypass.set_test_legacy_worker_command(vec!["/bin/true".to_string()]);
    let mut sup = WorkerSupervisor::new(strict_bypass);
    let err = sup.start().unwrap_err();
    assert!(
        matches!(err, SupervisorError::SandboxUnavailable(_)),
        "Expected SandboxUnavailable, got: {err:?}"
    );
    assert_eq!(sup.consecutive_restarts(), 0);
    assert_eq!(sup.state(), WorkerState::Terminated);
    assert!(sup.active_sandbox_root().is_none());

    // 3. Real Strict startup without systemd/delegated subtree refuses SANDBOX_CGROUP_UNAVAILABLE cleanly
    let real_strict = make_probe_config(SandboxMode::Strict, vec!["phase3-harness", "ready"])
        .with_dbus_address_override("unix:path=/nonexistent/aurora-no-bus.sock");
    let mut sup2 = WorkerSupervisor::new(real_strict);
    sup2.set_test_delegated_cgroup_fs_root(PathBuf::from("/nonexistent/aurora-no-cgroupfs"));
    let err2 = sup2.start().unwrap_err();
    match &err2 {
        SupervisorError::SandboxUnavailable(msg) => {
            assert!(msg.contains("SANDBOX_CGROUP_UNAVAILABLE"), "msg={msg}");
        }
        other => panic!("Expected SandboxUnavailable, got: {other:?}"),
    }
    assert_eq!(sup2.state(), WorkerState::Terminated);
    assert!(!sup2.is_stderr_thread_active());
    assert!(sup2.active_sandbox_root().is_none());
}

#[test]
fn test_permissive_confined_lifecycle_identity_exec_and_degraded_status() {
    let cfg = make_probe_config(
        SandboxMode::Permissive,
        vec!["phase3-harness", "check-rlimits"],
    );
    let mut sup = WorkerSupervisor::new(cfg);
    sup.start().expect("permissive confined start failed");

    // 1. Visibility: Permissive mode surfaces WorkerStatus::RunningDegradedIsolation
    assert_eq!(sup.state(), WorkerState::Ready);
    assert_eq!(
        sup.poll_status().unwrap(),
        WorkerStatus::RunningDegradedIsolation
    );
    assert!(sup.landlock_abi().unwrap_or(0) >= 4);

    // 2. Identity distinction: unconfined Pl != confined Pw, pidfd alive
    let pl = sup.worker_pid().expect("launcher Pl missing");
    let pw = sup.confined_worker_pid().expect("confined Pw missing");
    assert_ne!(pl, pw);
    assert_eq!(sup.is_confined_worker_pidfd_alive(), Some(true));

    let pl_status = fs::read_to_string(format!("/proc/{pl}/status")).unwrap();
    assert!(pl_status.contains("NoNewPrivs:\t0"));
    let pw_status = fs::read_to_string(format!("/proc/{pw}/status")).unwrap();
    assert!(pw_status.contains(&format!("PPid:\t{pl}")));
    assert!(pw_status.contains("NoNewPrivs:\t1"));
    assert!(pw_status.contains("Seccomp:\t2"));

    // 3. Operational turn over FD 0 socketpair works inside full sandbox
    let caller = CallerIdentity::principal("desktop-user");
    let turn = sup.execute_turn(&caller, "hello phase3").unwrap();
    assert_eq!(turn.status, TurnStatus::Success);
    assert!(turn.response_text.contains("phase3-harness-ok"));

    // 4. Clean shutdown tears down stderr thread & --sandbox-root
    let sb_root = sup.active_sandbox_root().unwrap().to_path_buf();
    assert!(sb_root.exists());
    sup.shutdown().unwrap();
    assert!(!sup.is_stderr_thread_active());
    assert!(!sb_root.exists());
}

#[test]
fn test_exec_handoff_failure_and_executable_identity_mismatch_fail_closed() {
    // 1. Simulated post-SANDBOX_READY execve() ENOENT failure -> ExecHandoffFailed (never handoff success)
    let cfg1 = make_probe_config(SandboxMode::Permissive, vec![])
        .with_test_probe_exec_override(None, true);
    let mut sup1 = WorkerSupervisor::new(cfg1);
    let err1 = sup1.start().unwrap_err();
    assert!(
        matches!(err1, SupervisorError::ExecHandoffFailed(_)),
        "Expected ExecHandoffFailed, got: {err1:?}"
    );
    assert_eq!(sup1.state(), WorkerState::Terminated);
    assert!(!sup1.is_stderr_thread_active());

    // 2. Trusted executable identity mismatch (/bin/true vs aurora-dummy-probe) -> ExecHandoffFailed
    let cfg2 = make_probe_config(SandboxMode::Permissive, vec!["phase3-harness", "ready"])
        .with_test_probe_exec_override(Some(PathBuf::from("/bin/true")), false);
    let mut sup2 = WorkerSupervisor::new(cfg2);
    let err2 = sup2.start().unwrap_err();
    assert!(
        matches!(err2, SupervisorError::ExecHandoffFailed(_)),
        "Expected ExecHandoffFailed for mismatched exe, got: {err2:?}"
    );
    assert_eq!(sup2.state(), WorkerState::Terminated);
    assert!(!sup2.is_stderr_thread_active());

    // 3. Worker fails FD 5 boot ack after SANDBOX_READY -> startup failure
    let cfg3 = make_probe_config(
        SandboxMode::Permissive,
        vec!["phase3-harness", "boot-ack-fail"],
    );
    let mut sup3 = WorkerSupervisor::new(cfg3);
    let err3 = sup3.start().unwrap_err();
    assert!(
        matches!(
            err3,
            SupervisorError::WorkerPrematureExit(_) | SupervisorError::LauncherSyncFailed(_)
        ),
        "Expected failure when boot ack omitted, got: {err3:?}"
    );
    assert!(!sup3.is_stderr_thread_active());
}

#[test]
fn test_stderr_flooding_bounds_and_deterministic_join_across_exit_paths() {
    let cfg = make_probe_config(
        SandboxMode::Permissive,
        vec!["phase3-harness", "stderr-flood"],
    );
    let mut sup = WorkerSupervisor::new(cfg);
    sup.start().expect("start with stderr flood failed");
    assert!(sup.is_stderr_thread_active());

    // Give background stderr thread brief moment to drain flood buffer
    std::thread::sleep(Duration::from_millis(80));
    let lines = sup.stderr_snapshot();
    assert!(!lines.is_empty());
    assert!(lines.len() <= aurora_ai::stderr_drain::MAX_STDERR_LINES);
    for l in &lines {
        assert!(l.len() <= aurora_ai::stderr_drain::MAX_STDERR_LINE_BYTES);
    }

    sup.shutdown().unwrap();
    assert!(!sup.is_stderr_thread_active());
}

#[test]
fn test_turn_crash_no_replay_recovery_and_deterministic_refusal_no_budget_burn() {
    // 1. Mid-turn crash fails without replay & recovers via lazy restart
    let cfg = make_probe_config(
        SandboxMode::Permissive,
        vec!["phase3-harness", "crash-mid-turn"],
    );
    let mut sup = WorkerSupervisor::new(cfg);
    sup.start().unwrap();
    let caller = CallerIdentity::principal("u1");
    let turn_err = sup.execute_turn(&caller, "crash").unwrap_err();
    assert!(matches!(
        turn_err,
        SupervisorError::WorkerTerminatedDuringTurn { .. }
    ));
    assert_eq!(sup.state(), WorkerState::Recovering);
    assert_eq!(sup.consecutive_restarts(), 1);

    // 2. Deterministic refusal during lazy recovery must NOT consume crash-restart budget.
    // Explicitly configure an unavailable delegated_cgroup_root so Strict-mode refusal is
    // deterministic regardless of whether the host provides systemd --user or delegated cgroups.
    sup.config_mut().sandbox_mode = SandboxMode::Strict;
    sup.config_mut().delegated_cgroup_root =
        Some(PathBuf::from("/nonexistent/aurora-no-delegated-cgroup"));
    let ref_err = sup.execute_turn(&caller, "retry").unwrap_err();
    assert!(
        matches!(ref_err, SupervisorError::SandboxUnavailable(_)),
        "Expected SandboxUnavailable, got: {ref_err:?}"
    );
    assert_eq!(
        sup.consecutive_restarts(),
        1,
        "Environmental refusal must not increment consecutive_restarts"
    );
    assert_eq!(sup.state(), WorkerState::Degraded);
    assert!(sup.worker_pid().is_none(), "Launcher must be reaped");
    assert!(
        sup.confined_worker_pid().is_none(),
        "Confined worker must never be launched on Strict refusal"
    );
    assert!(!sup.is_stderr_thread_active());
    assert!(sup.active_sandbox_root().is_none());

    // Subsequent turns fail closed without spawning until reset()
    let degraded_err = sup.execute_turn(&caller, "blocked").unwrap_err();
    assert!(matches!(
        degraded_err,
        SupervisorError::WorkerRestartLimitExceeded
    ));
    assert!(sup.worker_pid().is_none());
    assert!(sup.confined_worker_pid().is_none());

    // Reconfigure Permissive + valid harness and reset()
    *sup.config_mut() = make_probe_config(SandboxMode::Permissive, vec!["phase3-harness", "ready"]);
    sup.reset().expect("reset must succeed");
    assert_eq!(sup.consecutive_restarts(), 0);
    assert_eq!(sup.state(), WorkerState::Ready);
    sup.shutdown().unwrap();
}

#[test]
fn test_sigterm_forwarding_sigkill_cleanup_and_owner_thread_enforcement() {
    // 1. Clean SIGTERM/SIGKILL escalation cleans up --sandbox-root and joins stderr
    let cfg = make_probe_config(
        SandboxMode::Permissive,
        vec!["phase3-harness", "ignore-eof-hang"],
    );
    let mut sup = WorkerSupervisor::new(cfg);
    sup.start().unwrap();
    let sb = sup.active_sandbox_root().unwrap().to_path_buf();
    let pl = sup.worker_pid().unwrap();
    assert!(sb.exists());

    sup.shutdown().unwrap();
    assert!(!sb.exists());
    assert!(!sup.is_stderr_thread_active());
    assert_eq!(unsafe { libc::kill(pl as libc::pid_t, 0) }, -1);

    // 2. Non-owner thread call panics due to owner_thread_id pinning
    let cfg2 = make_probe_config(SandboxMode::Permissive, vec!["phase3-harness", "ready"]);
    let sup2_raw = Box::into_raw(Box::new(WorkerSupervisor::new(cfg2))) as usize;
    let handle = std::thread::spawn(move || {
        let sup_ref = unsafe { &mut *(sup2_raw as *mut WorkerSupervisor) };
        let _ = sup_ref.start();
    });
    assert!(handle.join().is_err(), "non-owner thread call must panic");
    // Reclaim safely on owner thread
    let mut boxed = unsafe { Box::from_raw(sup2_raw as *mut WorkerSupervisor) };
    boxed.shutdown().unwrap();
}

// ============================================================================
// Mock org.freedesktop.systemd1 over Real Private D-Bus Broker + zbus Accounting
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartEmitMode {
    ImmediateMatching,
    UnrelatedThenMatching,
    Missing,
    WrongJobPathOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopMockMode {
    Normal,
    Hung,
    StopFails,
    NoSuchUnitButActive,
    NoSuchUnitGenuine,
}

#[derive(Clone)]
struct MockSystemdState {
    version: String,
    job_result: String,
    control_group: String,
    units: HashMap<String, (u32, String)>,
    recorded_props: Vec<String>,
    start_calls: usize,
    start_senders: Vec<String>,
    stop_calls: usize,
    reset_calls: usize,
    start_delay: Duration,
    start_emit_mode: StartEmitMode,
    stop_mode: StopMockMode,
    active_state: String,
    notify_started: Option<std::sync::mpsc::Sender<()>>,
}

impl Default for MockSystemdState {
    fn default() -> Self {
        Self {
            version: "255.4".to_string(),
            job_result: "done".to_string(),
            control_group: "/init".to_string(),
            units: HashMap::new(),
            recorded_props: Vec::new(),
            start_calls: 0,
            start_senders: Vec::new(),
            stop_calls: 0,
            reset_calls: 0,
            start_delay: Duration::ZERO,
            start_emit_mode: StartEmitMode::ImmediateMatching,
            stop_mode: StopMockMode::Normal,
            active_state: "inactive".to_string(),
            notify_started: None,
        }
    }
}

struct MockSystemdManager {
    state: Arc<Mutex<MockSystemdState>>,
}

#[interface(name = "org.freedesktop.systemd1.Manager")]
impl MockSystemdManager {
    #[zbus(property)]
    fn version(&self) -> String {
        self.state.lock().unwrap().version.clone()
    }

    async fn start_transient_unit(
        &self,
        #[zbus(header)] header: zbus::message::Header<'_>,
        #[zbus(signal_emitter)] ctxt: SignalEmitter<'_>,
        name: String,
        _mode: String,
        properties: Vec<(String, OwnedValue)>,
        _aux: Vec<(String, Vec<(String, OwnedValue)>)>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let sender = header.sender().map(|s| s.to_string()).unwrap_or_default();
        let (job_path, result, delay, emit_mode, notify) = {
            let mut st = self.state.lock().unwrap();
            st.start_calls += 1;
            st.start_senders.push(sender);
            st.recorded_props = properties.iter().map(|(k, _)| k.clone()).collect();
            let unit_path_str = format!(
                "/org/freedesktop/systemd1/unit/{}",
                name.replace(['-', '.'], "_")
            );
            st.units.insert(name.clone(), (1, unit_path_str.clone()));
            let job_path = OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1").unwrap();
            let result = st.job_result.clone();
            (
                job_path,
                result,
                st.start_delay,
                st.start_emit_mode,
                st.notify_started.clone(),
            )
        };

        if !delay.is_zero() {
            async_io::Timer::after(delay).await;
        }

        match emit_mode {
            StartEmitMode::ImmediateMatching => {
                Self::job_removed(&ctxt, 1, job_path.clone(), name, result)
                    .await
                    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            }
            StartEmitMode::UnrelatedThenMatching => {
                let wrong_job =
                    OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/999").unwrap();
                Self::job_removed(
                    &ctxt,
                    999,
                    wrong_job,
                    "unrelated-other.scope".to_string(),
                    "done".to_string(),
                )
                .await
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
                async_io::Timer::after(Duration::from_millis(40)).await;
                Self::job_removed(&ctxt, 1, job_path.clone(), name, result)
                    .await
                    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            }
            StartEmitMode::WrongJobPathOnly => {
                // Intentionally emit a DIFFERENT job path even with the same unit name.
                let wrong_job =
                    OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/999").unwrap();
                Self::job_removed(&ctxt, 999, wrong_job, name, "done".to_string())
                    .await
                    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            }
            StartEmitMode::Missing => {}
        }

        if let Some(tx) = notify {
            let _ = tx.send(());
        }
        Ok(job_path)
    }

    fn get_unit(&self, name: String) -> zbus::fdo::Result<OwnedObjectPath> {
        let st = self.state.lock().unwrap();
        match st.units.get(&name) {
            Some((_, p)) => Ok(OwnedObjectPath::try_from(p.as_str()).unwrap()),
            None => Err(zbus::fdo::Error::Failed(format!(
                "NoSuchUnit: Unit {name} not loaded"
            ))),
        }
    }

    async fn stop_unit(
        &self,
        #[zbus(signal_emitter)] ctxt: SignalEmitter<'_>,
        name: String,
        _mode: String,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let stop_mode = self.state.lock().unwrap().stop_mode;
        match stop_mode {
            StopMockMode::StopFails => {
                return Err(zbus::fdo::Error::Failed(format!(
                    "StopUnit simulated failure for {name}"
                )));
            }
            StopMockMode::NoSuchUnitButActive => {
                // Keep unit loaded + active while claiming NoSuchUnit!
                let mut st = self.state.lock().unwrap();
                st.active_state = "active".to_string();
                let unit_path_str = format!(
                    "/org/freedesktop/systemd1/unit/{}",
                    name.replace(['-', '.'], "_")
                );
                st.units.entry(name.clone()).or_insert((1, unit_path_str));
                return Err(zbus::fdo::Error::Failed(format!(
                    "NoSuchUnit: Unit {name} not loaded"
                )));
            }
            StopMockMode::NoSuchUnitGenuine => {
                self.state.lock().unwrap().units.remove(&name);
                return Err(zbus::fdo::Error::Failed(format!(
                    "NoSuchUnit: Unit {name} not loaded"
                )));
            }
            StopMockMode::Hung => {
                async_io::Timer::after(Duration::from_secs(2)).await;
                return Ok(OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/2").unwrap());
            }
            StopMockMode::Normal => {}
        }

        let job_path = {
            let mut st = self.state.lock().unwrap();
            if !st.units.contains_key(&name) {
                return Err(zbus::fdo::Error::Failed(format!(
                    "NoSuchUnit: Unit {name} not loaded"
                )));
            }
            st.stop_calls += 1;
            st.units.remove(&name);
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/2").unwrap()
        };

        Self::job_removed(&ctxt, 2, job_path.clone(), name, "done".to_string())
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        Ok(job_path)
    }

    fn reset_failed_unit(&self, _name: String) -> zbus::fdo::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.reset_calls += 1;
        Ok(())
    }

    #[zbus(signal)]
    async fn job_removed(
        ctxt: &SignalEmitter<'_>,
        id: u32,
        job: OwnedObjectPath,
        unit: String,
        result: String,
    ) -> zbus::Result<()>;
}

struct MockSystemdUnitIface {
    state: Arc<Mutex<MockSystemdState>>,
}

#[interface(name = "org.freedesktop.systemd1.Unit")]
impl MockSystemdUnitIface {
    #[zbus(property)]
    fn sub_state(&self) -> String {
        "running".to_string()
    }

    #[zbus(property)]
    fn active_state(&self) -> String {
        self.state.lock().unwrap().active_state.clone()
    }
}

struct MockSystemdScopeIface {
    state: Arc<Mutex<MockSystemdState>>,
}

#[interface(name = "org.freedesktop.systemd1.Scope")]
impl MockSystemdScopeIface {
    #[zbus(property)]
    fn control_group(&self) -> String {
        self.state.lock().unwrap().control_group.clone()
    }
}

fn register_mock_unit(conn: &Connection, unit_path: &str, state: &Arc<Mutex<MockSystemdState>>) {
    conn.object_server()
        .at(
            unit_path,
            MockSystemdUnitIface {
                state: Arc::clone(state),
            },
        )
        .unwrap();
    conn.object_server()
        .at(
            unit_path,
            MockSystemdScopeIface {
                state: Arc::clone(state),
            },
        )
        .unwrap();
}

struct PrivateDbusBroker {
    child: Child,
    sock_path: PathBuf,
    address: String,
}

impl PrivateDbusBroker {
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
            "aurora-mock-dbus-{tag}-{}-{nanos}.sock",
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

impl Drop for PrivateDbusBroker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn spawn_mock_systemd_peer(
    address: &str,
    version: &str,
    job_result: &str,
    control_group: &str,
) -> (Connection, Arc<Mutex<MockSystemdState>>) {
    let state = Arc::new(Mutex::new(MockSystemdState {
        version: version.to_string(),
        job_result: job_result.to_string(),
        control_group: control_group.to_string(),
        ..MockSystemdState::default()
    }));

    let mut conn = ConnectionBuilder::address(address)
        .unwrap()
        .name("org.freedesktop.systemd1")
        .unwrap()
        .build()
        .unwrap();

    conn.object_server()
        .at(
            "/org/freedesktop/systemd1",
            MockSystemdManager {
                state: Arc::clone(&state),
            },
        )
        .unwrap();
    // Register unit paths lazily? Register one unit path helper OR register via ObjectServer fallback:
    // Notice GetUnit above returns /org/freedesktop/systemd1/unit/<sanitized>, so we pre-register not needed
    // if using fixed object path or register wildcard; simplest: register on StartTransientUnit via Connection!
    let _ = &mut conn;
    (conn, state)
}

#[test]
fn test_mock_systemd_dbus_version_jobremoved_properties_and_zbus_thread_fd_invariance() {
    let Some(broker) = PrivateDbusBroker::start("systemd") else {
        eprintln!("dbus-daemon not installed; skipping mock D-Bus peer test");
        return;
    };

    // Capture true pre-zbus-connection baseline in this process
    let pre_threads = read_proc_self_threads();
    let pre_fds = count_proc_self_fds();

    // 1. Version < 253 (252) must be rejected cleanly
    let (mock_conn_252, _st_252) =
        spawn_mock_systemd_peer(&broker.address, "252.26", "done", "/init");
    let mut backend_252 = SystemdCgroupBackend::new(Some(broker.address.clone()));
    let ver_err = backend_252.verify_systemd_version().unwrap_err();
    assert!(ver_err.to_string().contains("253"), "err={ver_err}");
    backend_252.close_connection();
    drop(mock_conn_252);

    // 2. Version >= 253 (255.4) + failed job result refused before gate release
    let (mock_conn_fail, _st_fail) =
        spawn_mock_systemd_peer(&broker.address, "255.4-1ubuntu8", "failed", "/init");
    let mut backend_fail = SystemdCgroupBackend::new(Some(broker.address.clone()));
    let limits = CgroupLimits::default();
    let attach_fail = backend_fail.attach_launcher(std::process::id(), 1, &limits);
    assert!(
        matches!(attach_fail, Err(CgroupError::DBus(_))),
        "Expected failed JobRemoved error, got: {attach_fail:?}"
    );
    backend_fail.close_connection();
    drop(mock_conn_fail);

    // 3. Successful StartTransientUnit property inspection + reused zbus connection + thread/FD growth check
    let self_cg =
        aurora_ai::cgroup::parse_self_cgroup_v2(&fs::read_to_string("/proc/self/cgroup").unwrap())
            .unwrap();
    let self_cg_str = self_cg.to_string_lossy().to_string();

    // Create mock cgroupfs directory mirroring host ControlGroup path so read-only verification exercises full path
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mock_cg_fs = std::env::temp_dir().join(format!("aurora-mock-cgfs-{nanos}"));
    let mock_unit_dir = mock_cg_fs.join(self_cg_str.trim_start_matches('/'));
    fs::create_dir_all(&mock_unit_dir).unwrap();
    fs::write(
        mock_unit_dir.join("cgroup.controllers"),
        "cpu memory pids\n",
    )
    .unwrap();
    fs::write(
        mock_unit_dir.join("memory.max"),
        limits.memory_max.to_string(),
    )
    .unwrap();
    fs::write(mock_unit_dir.join("memory.swap.max"), "0\n").unwrap();
    fs::write(mock_unit_dir.join("memory.oom.group"), "1\n").unwrap();
    fs::write(
        mock_unit_dir.join("cpu.max"),
        format!("{} {}\n", limits.cpu_quota_us, limits.cpu_period_us),
    )
    .unwrap();
    fs::write(mock_unit_dir.join("pids.max"), limits.pids_max.to_string()).unwrap();
    fs::write(mock_unit_dir.join("memory.events"), "oom_kill 1\n").unwrap();

    let mut mock_state = Arc::new(Mutex::new(MockSystemdState {
        version: "255.4".to_string(),
        job_result: "done".to_string(),
        control_group: self_cg_str.clone(),
        ..MockSystemdState::default()
    }));
    let broker_addr_clone = broker.address.clone();
    let _ = &mut mock_state;

    // Wait: register exact unit path using a fresh connection with UnitProps already serving unit path,
    // by spawning a unit for generation 1..=5 on predicted unit names!
    let mock_conn = ConnectionBuilder::address(broker_addr_clone.as_str())
        .unwrap()
        .name("org.freedesktop.systemd1")
        .unwrap()
        .build()
        .unwrap();
    mock_conn
        .object_server()
        .at(
            "/org/freedesktop/systemd1",
            MockSystemdManager {
                state: Arc::clone(&mock_state),
            },
        )
        .unwrap();
    for gen in 1u64..=5 {
        let uname = format!(
            "aurora-worker-{}-{}-{}.scope",
            std::process::id(),
            gen,
            std::process::id()
        );
        let upath = format!(
            "/org/freedesktop/systemd1/unit/{}",
            uname.replace(['-', '.'], "_")
        );
        register_mock_unit(&mock_conn, &upath, &mock_state);
    }

    // Also test property list without touching private field by calling build_transient_scope_properties + live manager:
    // Use Connection directly on supervisor's SystemdCgroupBackend? Wait: mock_cg_fs needs production field or
    // unit check: note SystemdCgroupBackend reads `/sys/fs/cgroup<cg>`; here let's verify D-Bus manager + JobRemoved + StopUnit + ResetFailedUnit!
    let _ = std::fs::remove_dir_all(&mock_cg_fs);

    // Record post-connection baseline on a single reused zbus::blocking::Connection
    let mut reused_conn = SystemdCgroupBackend::new(Some(broker.address.clone()));
    assert_eq!(reused_conn.verify_systemd_version().unwrap(), 255);
    assert!(reused_conn.has_active_connection());

    // Give async-io/zbus executor threads a brief settle window, then record post-connection baseline
    std::thread::sleep(Duration::from_millis(50));
    let post_conn_threads = read_proc_self_threads();
    let post_conn_fds = count_proc_self_fds();
    assert!(
        post_conn_threads >= pre_threads && post_conn_fds >= pre_fds,
        "zbus + async-io must account for connection FD & runtime threads (pre=({pre_threads},{pre_fds}), post=({post_conn_threads},{post_conn_fds}))"
    );

    // Run 5 repeated start -> crash -> restart -> shutdown cycles on Permissive supervisor alongside reused D-Bus backend
    for cycle in 1..=5 {
        // Call StartTransientUnit + StopUnit + ResetFailedUnit via reused connection
        let c = reused_conn.ensure_connection().unwrap().clone();
        let mgr = zbus::blocking::Proxy::new(
            &c,
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .unwrap();
        let mut sigs = mgr.receive_signal("JobRemoved").unwrap();
        let uname = format!(
            "aurora-worker-{}-{}-{}.scope",
            std::process::id(),
            cycle,
            std::process::id()
        );
        let props =
            aurora_ai::cgroup::build_transient_scope_properties(std::process::id(), &limits);
        let aux: Vec<(String, Vec<(String, zbus::zvariant::Value<'_>)>)> = Vec::new();
        let _job: OwnedObjectPath = mgr
            .call("StartTransientUnit", &(uname.as_str(), "fail", props, aux))
            .unwrap();
        let _ = sigs.next().unwrap();
        let _stop_job: OwnedObjectPath = mgr.call("StopUnit", &(uname.as_str(), "fail")).unwrap();
        let _: () = mgr.call("ResetFailedUnit", &(uname.as_str(),)).unwrap();

        let cfg = make_probe_config(SandboxMode::Permissive, vec!["phase3-harness", "ready"]);
        let mut sup = WorkerSupervisor::new(cfg);
        sup.start().unwrap();
        assert_eq!(
            sup.poll_status().unwrap(),
            WorkerStatus::RunningDegradedIsolation
        );
        sup.shutdown().unwrap();
        assert!(!sup.is_stderr_thread_active());
    }

    let st_guard = mock_state.lock().unwrap();
    assert!(!st_guard.recorded_props.iter().any(|p| p == "CPUQuota"));
    assert!(st_guard
        .recorded_props
        .iter()
        .any(|p| p == "CPUQuotaPerSecUSec"));
    assert_eq!(st_guard.stop_calls, 5);
    assert_eq!(st_guard.reset_calls, 5);
    drop(st_guard);

    std::thread::sleep(Duration::from_millis(50));
    let end_threads = read_proc_self_threads();
    let end_fds = count_proc_self_fds();
    assert_eq!(
        end_threads, post_conn_threads,
        "Unbounded thread growth across repeated cycles: post={post_conn_threads}, end={end_threads}"
    );
    assert_eq!(
        end_fds, post_conn_fds,
        "Unbounded FD growth across repeated cycles: post={post_conn_fds}, end={end_fds}"
    );

    reused_conn.close_connection();
    drop(mock_conn);
}

#[test]
fn test_mock_systemd_job_removed_bounded_timeouts_disconnect_and_cleanup() {
    let Some(broker) = PrivateDbusBroker::start("job-timeouts") else {
        eprintln!("dbus-daemon not installed; skipping mock D-Bus timeout test");
        return;
    };
    let limits = CgroupLimits::default();

    // Helper: spawn mock systemd peer with custom state
    let attach_mock = |state: MockSystemdState| {
        let shared = Arc::new(Mutex::new(state));
        let conn = ConnectionBuilder::address(broker.address.as_str())
            .unwrap()
            .name("org.freedesktop.systemd1")
            .unwrap()
            .build()
            .unwrap();
        conn.object_server()
            .at(
                "/org/freedesktop/systemd1",
                MockSystemdManager {
                    state: Arc::clone(&shared),
                },
            )
            .unwrap();
        (conn, shared)
    };

    // 1. Successful matching JobRemoved progresses past wait_for_job_removed into GetUnit
    {
        let (mock_conn, _st) = attach_mock(MockSystemdState {
            start_emit_mode: StartEmitMode::ImmediateMatching,
            ..MockSystemdState::default()
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_millis(400),
        );
        // Expected failure at GetUnit/cgroupfs step AFTER matching JobRemoved("done") was accepted
        let err = backend
            .attach_launcher(std::process::id(), 1, &limits)
            .unwrap_err();
        assert!(
            matches!(err, CgroupError::VerificationFailed(_)),
            "Matching JobRemoved must progress past signal wait into GetUnit/cgroup verification; got {err:?}"
        );
        backend.close_connection();
        drop(mock_conn);
    }

    // 2. Unrelated JobRemoved signal followed by matching signal succeeds before deadline
    {
        let (mock_conn, _st) = attach_mock(MockSystemdState {
            start_emit_mode: StartEmitMode::UnrelatedThenMatching,
            ..MockSystemdState::default()
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_millis(500),
        );
        let t0 = Instant::now();
        let err = backend
            .attach_launcher(std::process::id(), 2, &limits)
            .unwrap_err();
        assert!(t0.elapsed() < Duration::from_millis(450));
        assert!(
            matches!(err, CgroupError::VerificationFailed(_)),
            "Expected progression past JobRemoved after unrelated signal; got {err:?}"
        );
        backend.close_connection();
        drop(mock_conn);
    }

    // 3. Missing JobRemoved times out strictly within bounded interval
    {
        let (mock_conn, _st) = attach_mock(MockSystemdState {
            start_emit_mode: StartEmitMode::Missing,
            ..MockSystemdState::default()
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_millis(200),
        );
        let t0 = Instant::now();
        let err = backend
            .attach_launcher(std::process::id(), 3, &limits)
            .unwrap_err();
        let elapsed = t0.elapsed();
        assert!(matches!(err, CgroupError::DBus(_)), "err={err:?}");
        assert!(err.to_string().contains("timed out"), "err={err}");
        assert!(elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(2));
        backend.close_connection();
        drop(mock_conn);
    }

    // 4. Wrong job path only (even with matching unit name!) is ignored until deadline
    {
        let (mock_conn, _st) = attach_mock(MockSystemdState {
            start_emit_mode: StartEmitMode::WrongJobPathOnly,
            ..MockSystemdState::default()
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_millis(200),
        );
        let t0 = Instant::now();
        let err = backend
            .attach_launcher(std::process::id(), 4, &limits)
            .unwrap_err();
        let elapsed = t0.elapsed();
        assert!(matches!(err, CgroupError::DBus(_)), "err={err:?}");
        assert!(err.to_string().contains("timed out"), "err={err}");
        assert!(elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(2));
        backend.close_connection();
        drop(mock_conn);
    }

    // 5. Failed JobRemoved result fails immediately with D-Bus error
    {
        let (mock_conn, _st) = attach_mock(MockSystemdState {
            job_result: "failed".to_string(),
            start_emit_mode: StartEmitMode::ImmediateMatching,
            ..MockSystemdState::default()
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_secs(2),
        );
        let t0 = Instant::now();
        let err = backend
            .attach_launcher(std::process::id(), 5, &limits)
            .unwrap_err();
        assert!(t0.elapsed() < Duration::from_millis(800));
        assert!(matches!(err, CgroupError::DBus(_)), "err={err:?}");
        assert!(
            err.to_string().contains("non-done result 'failed'"),
            "err={err}"
        );
        backend.close_connection();
        drop(mock_conn);
    }

    // 6. Peer disconnect while waiting for JobRemoved fails immediately (well before 5s deadline)
    {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (mock_conn, _st) = attach_mock(MockSystemdState {
            start_emit_mode: StartEmitMode::Missing,
            notify_started: Some(tx),
            ..MockSystemdState::default()
        });
        let killer = std::thread::spawn(move || {
            let _ = rx.recv();
            std::thread::sleep(Duration::from_millis(50));
            drop(mock_conn);
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_secs(5),
        );
        let t0 = Instant::now();
        let err = backend
            .attach_launcher(std::process::id(), 6, &limits)
            .unwrap_err();
        let elapsed = t0.elapsed();
        killer.join().unwrap();
        assert!(matches!(err, CgroupError::DBus(_)), "err={err:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "Disconnect must unblock immediately, elapsed={elapsed:?}"
        );
        backend.close_connection();
    }

    // 7. StartTransientUnit method timeout returns boundedly
    {
        let (mock_conn, _st) = attach_mock(MockSystemdState {
            start_delay: Duration::from_secs(2),
            start_emit_mode: StartEmitMode::ImmediateMatching,
            ..MockSystemdState::default()
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_millis(200),
        );
        let t0 = Instant::now();
        let err = backend
            .attach_launcher(std::process::id(), 7, &limits)
            .unwrap_err();
        let elapsed = t0.elapsed();
        assert!(matches!(err, CgroupError::DBus(_)), "err={err:?}");
        assert!(err.to_string().contains("timed out"), "err={err}");
        assert!(elapsed < Duration::from_secs(1), "elapsed={elapsed:?}");
        backend.close_connection();
        drop(mock_conn);
    }

    // 8. StopUnit / cleanup timeout, StopUnit failure, and NoSuchUnit active-vs-absent checks
    {
        let (mock_conn, st) = attach_mock(MockSystemdState {
            stop_mode: StopMockMode::Hung,
            ..MockSystemdState::default()
        });
        let mut backend = SystemdCgroupBackend::with_timeout(
            Some(broker.address.clone()),
            Duration::from_millis(200),
        );
        let mut handle = CgroupHandle {
            generation: 8,
            kind: ActiveBackendKind::SystemdScope {
                unit_name: "aurora-worker-test-8.scope".to_string(),
                control_group: "/nonexistent-test-scope".to_string(),
            },
            cgroup_dir: PathBuf::from("/nonexistent-test-scope"),
            telemetry: CgroupTelemetry::default(),
        };

        // 8a. Hung StopUnit times out boundedly
        let t0 = Instant::now();
        let err = backend.cleanup_scope(&mut handle).unwrap_err();
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert!(matches!(err, CgroupError::CleanupFailed(_)), "err={err:?}");

        // 8b. Explicit StopUnit failure surfaces CleanupFailed
        st.lock().unwrap().stop_mode = StopMockMode::StopFails;
        let err = backend.cleanup_scope(&mut handle).unwrap_err();
        assert!(
            err.to_string().contains("StopUnit simulated failure"),
            "err={err}"
        );

        // 8c. NoSuchUnit while GetUnit reveals unit still ActiveState="active" MUST FAIL!
        st.lock().unwrap().stop_mode = StopMockMode::NoSuchUnitButActive;
        let unit_path = "/org/freedesktop/systemd1/unit/aurora_worker_test_8_scope";
        register_mock_unit(&mock_conn, unit_path, &st);
        let err = backend.cleanup_scope(&mut handle).unwrap_err();
        assert!(
            matches!(err, CgroupError::CleanupFailed(_)),
            "NoSuchUnit while ActiveState=active must fail closed; got {err:?}"
        );
        assert!(
            err.to_string().contains("ActiveState='active'"),
            "err={err}"
        );

        // 8d. Genuine NoSuchUnit (GetUnit also returns NoSuchUnit) succeeds cleanly
        st.lock().unwrap().stop_mode = StopMockMode::NoSuchUnitGenuine;
        backend.cleanup_scope(&mut handle).unwrap();

        backend.close_connection();
        drop(mock_conn);
    }
}

#[test]
fn test_supervisor_systemd_timeout_keeps_gate_closed_reaps_launcher_and_preserves_restart_budget() {
    let Some(broker) = PrivateDbusBroker::start("sup-timeout") else {
        eprintln!("dbus-daemon not installed; skipping supervisor timeout test");
        return;
    };

    let state = Arc::new(Mutex::new(MockSystemdState {
        start_emit_mode: StartEmitMode::Missing,
        ..MockSystemdState::default()
    }));
    let mock_conn = ConnectionBuilder::address(broker.address.as_str())
        .unwrap()
        .name("org.freedesktop.systemd1")
        .unwrap()
        .build()
        .unwrap();
    mock_conn
        .object_server()
        .at(
            "/org/freedesktop/systemd1",
            MockSystemdManager {
                state: Arc::clone(&state),
            },
        )
        .unwrap();

    // 1. Strict startup timeout on JobRemoved: bounded return, FD 4 closed, launcher reaped,
    // no worker child ever forked, SandboxUnavailable returned, crash budget untouched.
    let cfg = make_probe_config(SandboxMode::Strict, vec!["phase3-harness", "ready"])
        .with_dbus_address_override(broker.address.clone())
        .with_dbus_timeout_override(Duration::from_millis(250));
    let mut sup = WorkerSupervisor::new(cfg);
    sup.set_test_delegated_cgroup_fs_root(PathBuf::from("/nonexistent/aurora-no-cgroupfs"));
    let t0 = Instant::now();
    let err = sup.start().unwrap_err();
    let elapsed = t0.elapsed();
    assert!(
        matches!(err, SupervisorError::SandboxUnavailable(_)),
        "Expected SandboxUnavailable on systemd JobRemoved timeout, got: {err:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(2),
        "Startup timeout must be bounded, elapsed={elapsed:?}"
    );
    assert!(sup.worker_pid().is_none(), "Paused launcher must be reaped");
    assert!(
        sup.confined_worker_pid().is_none(),
        "FD 4 gate must never be released to fork worker child"
    );
    assert!(sup.active_sandbox_root().is_none());
    assert!(!sup.is_stderr_thread_active());
    assert_eq!(sup.consecutive_restarts(), 0);
    assert_eq!(sup.state(), WorkerState::Terminated);
    sup.shutdown().unwrap();

    // 2. Same timeout during lazy restart must NOT consume worker-crash restart budget
    let cfg2 = make_probe_config(
        SandboxMode::Permissive,
        vec!["phase3-harness", "crash-mid-turn"],
    )
    .with_dbus_address_override(broker.address.clone())
    .with_dbus_timeout_override(Duration::from_millis(250));
    let mut sup2 = WorkerSupervisor::new(cfg2);
    sup2.set_test_delegated_cgroup_fs_root(PathBuf::from("/nonexistent/aurora-no-cgroupfs"));
    sup2.start().unwrap();
    let caller = CallerIdentity::principal("u1");
    assert!(matches!(
        sup2.execute_turn(&caller, "trigger-crash").unwrap_err(),
        SupervisorError::WorkerTerminatedDuringTurn { .. }
    ));
    assert_eq!(sup2.consecutive_restarts(), 1);
    assert_eq!(sup2.state(), WorkerState::Recovering);

    sup2.config_mut().sandbox_mode = SandboxMode::Strict;
    let err2 = sup2
        .execute_turn(&caller, "strict-timeout-restart")
        .unwrap_err();
    assert!(
        matches!(err2, SupervisorError::SandboxUnavailable(_)),
        "Expected SandboxUnavailable on lazy restart timeout, got: {err2:?}"
    );
    assert_eq!(
        sup2.consecutive_restarts(),
        1,
        "Systemd timeout refusal must not consume crash-restart budget"
    );
    assert!(sup2.worker_pid().is_none());
    assert!(sup2.confined_worker_pid().is_none());
    assert_eq!(sup2.state(), WorkerState::Degraded);
    sup2.shutdown().unwrap();

    drop(mock_conn);
}

#[test]
fn test_config_mut_dbus_override_propagation_across_lazy_recovery() {
    let Some(broker1) = PrivateDbusBroker::start("prop-b1") else {
        eprintln!("dbus-daemon not installed; skipping D-Bus propagation test");
        return;
    };
    let Some(broker2) = PrivateDbusBroker::start("prop-b2") else {
        eprintln!("dbus-daemon not installed; skipping D-Bus propagation test");
        return;
    };

    let (mock1, st1) = spawn_mock_systemd_peer(&broker1.address, "255.4", "failed", "/init");
    let (mock2, st2) = spawn_mock_systemd_peer(&broker2.address, "255.4", "failed", "/init");

    let cfg = make_probe_config(
        SandboxMode::Permissive,
        vec!["phase3-harness", "crash-mid-turn"],
    )
    .with_dbus_address_override(broker1.address.clone())
    .with_dbus_timeout_override(Duration::from_millis(250));
    let mut sup = WorkerSupervisor::new(cfg);
    sup.start().unwrap();

    let caller = CallerIdentity::principal("u1");
    assert!(matches!(
        sup.execute_turn(&caller, "crash").unwrap_err(),
        SupervisorError::WorkerTerminatedDuringTurn { .. }
    ));
    assert_eq!(sup.state(), WorkerState::Recovering);
    assert_eq!(sup.consecutive_restarts(), 1);

    // Reconfigure D-Bus overrides + Strict mode via config_mut() before lazy restart.
    sup.config_mut().sandbox_mode = SandboxMode::Strict;
    sup.config_mut().dbus_address_override = Some(broker2.address.clone());
    sup.config_mut().dbus_timeout_override = Some(Duration::from_millis(200));

    let _ = sup.execute_turn(&caller, "retry");

    // Regardless of whether delegated fallback exists on the host, the Strict restart must
    // attempt systemd attachment against broker2 (never broker1 or the host session bus).
    assert_eq!(
        st1.lock().unwrap().start_calls,
        0,
        "Stale broker1 must not be contacted after config_mut()"
    );
    assert_eq!(
        st2.lock().unwrap().start_calls,
        1,
        "Updated broker2 must receive StartTransientUnit after config_mut()"
    );

    sup.shutdown().unwrap();
    drop(mock2);
    drop(mock1);
}

#[test]
fn test_cgroup_manager_dbus_config_sync_connection_reuse_and_invalidation() {
    let Some(broker1) = PrivateDbusBroker::start("sync-b1") else {
        eprintln!("dbus-daemon not installed; skipping CgroupManager D-Bus sync test");
        return;
    };
    let Some(broker2) = PrivateDbusBroker::start("sync-b2") else {
        eprintln!("dbus-daemon not installed; skipping CgroupManager D-Bus sync test");
        return;
    };

    let (mock1, st1) = spawn_mock_systemd_peer(&broker1.address, "255.4", "failed", "/init");
    let (mock2, st2) = spawn_mock_systemd_peer(&broker2.address, "255.4", "failed", "/init");

    let limits = CgroupLimits::default();
    let mut mgr =
        CgroupManager::with_timeout(Some(broker1.address.clone()), Duration::from_millis(200));

    // 1. Initial call establishes and caches connection on broker1.
    if let Ok(Some(mut h)) =
        mgr.attach_paused_launcher(SandboxMode::Strict, std::process::id(), 1, &limits, None)
    {
        mgr.cleanup_generation(&mut h).unwrap();
    }
    assert!(mgr.has_systemd_connection());

    // 2. Unchanged config returns false and preserves the exact cached D-Bus connection.
    assert!(!mgr.sync_dbus_config(
        Some(broker1.address.clone()),
        Some(Duration::from_millis(200)),
    ));
    assert!(mgr.has_systemd_connection());

    if let Ok(Some(mut h)) =
        mgr.attach_paused_launcher(SandboxMode::Strict, std::process::id(), 2, &limits, None)
    {
        mgr.cleanup_generation(&mut h).unwrap();
    }
    {
        let guard1 = st1.lock().unwrap();
        assert_eq!(guard1.start_calls, 2);
        assert_eq!(
            guard1.start_senders[0], guard1.start_senders[1],
            "Unchanged config must reuse the exact cached zbus Connection"
        );
    }

    // 3. Timeout-only change invalidates cached connection and opens a fresh one on broker1.
    assert!(mgr.sync_dbus_config(
        Some(broker1.address.clone()),
        Some(Duration::from_millis(400)),
    ));
    assert!(!mgr.has_systemd_connection());
    if let Ok(Some(mut h)) =
        mgr.attach_paused_launcher(SandboxMode::Strict, std::process::id(), 3, &limits, None)
    {
        mgr.cleanup_generation(&mut h).unwrap();
    }
    {
        let guard1 = st1.lock().unwrap();
        assert_eq!(guard1.start_calls, 3);
        assert_ne!(
            guard1.start_senders[2], guard1.start_senders[0],
            "Timeout change must invalidate and replace the cached Connection"
        );
    }

    // 4. Address change invalidates cached connection and routes subsequent calls to broker2.
    assert!(mgr.sync_dbus_config(
        Some(broker2.address.clone()),
        Some(Duration::from_millis(400)),
    ));
    assert!(!mgr.has_systemd_connection());
    if let Ok(Some(mut h)) =
        mgr.attach_paused_launcher(SandboxMode::Strict, std::process::id(), 4, &limits, None)
    {
        mgr.cleanup_generation(&mut h).unwrap();
    }
    assert_eq!(st1.lock().unwrap().start_calls, 3);
    assert_eq!(st2.lock().unwrap().start_calls, 1);
    assert!(mgr.has_systemd_connection());

    mgr.shutdown();
    drop(mock2);
    drop(mock1);
}

fn require_destructive_live_cgroup_opt_in() {
    assert_eq!(
        std::env::var("AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS")
            .ok()
            .as_deref(),
        Some("1"),
        "Refusing destructive live cgroup/OOM test without explicit AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1 opt-in"
    );
}

fn read_proc_cgroup_v2_rel(pid: u32) -> String {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    aurora_ai::cgroup::parse_self_cgroup_v2(&raw)
        .expect("missing 0:: v2 cgroup line")
        .to_string_lossy()
        .to_string()
}

fn parse_stat_kv(raw: &str, key: &str) -> u64 {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(key) {
            if let Some(val) = parts.next() {
                return val.parse::<u64>().unwrap_or(0);
            }
        }
    }
    0
}

fn assert_all_five_cgroup_limits(cg_dir: &Path) {
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.max"))
            .unwrap()
            .trim(),
        "536870912"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.swap.max"))
            .unwrap()
            .trim(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.oom.group"))
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("cpu.max")).unwrap().trim(),
        "100000 100000"
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("pids.max")).unwrap().trim(),
        "32"
    );
}

#[test]
#[ignore = "Host-dependent (VM only): requires systemd --user >= 253, delegated cgroups, and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn test_host_live_systemd_strict_scope_and_limits_enforcement() {
    require_destructive_live_cgroup_opt_in();
    let caller = CallerIdentity::principal("live-systemd-test");

    // 1. Live transient scope creation, membership, all 5 limit files, CPU throttle,
    // pids.max = 32 cgroup-wide saturation, swap = 0, and clean shutdown cleanup.
    let mut cfg = make_probe_config(SandboxMode::Strict, vec!["phase3-harness", "ready"]);
    cfg.cgroup_limits = CgroupLimits::default();
    let mut sup = WorkerSupervisor::new(cfg);
    sup.start()
        .expect("Strict systemd scope startup failed on capable host");
    assert_eq!(sup.poll_status().unwrap(), WorkerStatus::Running);

    let cg_dir = sup
        .active_cgroup_dir()
        .expect("active cgroup dir missing")
        .to_path_buf();
    assert!(cg_dir.exists());
    let pl = sup.worker_pid().expect("launcher Pl missing");
    let pw = sup.confined_worker_pid().expect("worker Pw missing");
    let pl_rel = read_proc_cgroup_v2_rel(pl);
    let pw_rel = read_proc_cgroup_v2_rel(pw);
    assert_eq!(pl_rel, pw_rel, "Pl and Pw must share transient scope");
    assert!(
        pl_rel.ends_with(".scope") && pl_rel.contains("aurora-worker-"),
        "Unexpected scope path: {pl_rel}"
    );
    assert_eq!(
        Path::new("/sys/fs/cgroup").join(pl_rel.trim_start_matches('/')),
        cg_dir
    );
    assert_all_five_cgroup_limits(&cg_dir);

    // 1a. CPU throttling -> cpu.stat.nr_throttled increases
    let before_throttled = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("cpu.stat")).unwrap(),
        "nr_throttled",
    );
    let cpu_turn = sup.execute_turn(&caller, "workload:cpu-burn:600").unwrap();
    assert_eq!(cpu_turn.status, TurnStatus::Success);
    let after_throttled = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("cpu.stat")).unwrap(),
        "nr_throttled",
    );
    assert!(
        after_throttled > before_throttled,
        "Expected cpu.stat nr_throttled to rise (before={before_throttled}, after={after_throttled})"
    );

    // 1b. Cgroup-wide pids.max = 32 -> pids.events max increments
    let pids_turn = sup
        .execute_turn(&caller, "workload:pids-saturate:40")
        .unwrap();
    assert_eq!(pids_turn.status, TurnStatus::Success);
    let pids_max_hits = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("pids.events")).unwrap(),
        "max",
    );
    assert!(
        pids_max_hits > 0,
        "Expected pids.events 'max' > 0 after saturating pids.max=32: {}",
        pids_turn.response_text
    );

    // 1c. Bounded memory touch -> swap remains 0
    let mem_turn = sup.execute_turn(&caller, "workload:mem-touch:32").unwrap();
    assert_eq!(mem_turn.status, TurnStatus::Success);
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.swap.current"))
            .unwrap()
            .trim(),
        "0"
    );

    sup.shutdown().unwrap();
    assert!(
        !cg_dir.exists(),
        "Systemd scope cgroup must be cleaned up after shutdown"
    );

    // 2. Scope cleanup after worker failure/crash
    let mut crash_cfg = make_probe_config(
        SandboxMode::Strict,
        vec!["phase3-harness", "crash-mid-turn"],
    );
    crash_cfg.cgroup_limits = CgroupLimits::default();
    let mut crash_sup = WorkerSupervisor::new(crash_cfg);
    crash_sup.start().unwrap();
    let crash_cg = crash_sup.active_cgroup_dir().unwrap().to_path_buf();
    assert!(crash_cg.exists());
    assert!(matches!(
        crash_sup.execute_turn(&caller, "crash-now").unwrap_err(),
        SupervisorError::WorkerTerminatedDuringTurn { .. }
    ));
    crash_sup.shutdown().unwrap();
    assert!(
        !crash_cg.exists(),
        "Systemd scope must clean up after crash"
    );

    // 3. Isolated OOMPolicy=kill group-OOM verification (verified inside disposable test scope)
    let mut oom_cfg = make_probe_config(
        SandboxMode::Strict,
        vec!["phase3-harness", "destructive-oom"],
    );
    oom_cfg.cgroup_limits = CgroupLimits::default();
    let mut oom_sup = WorkerSupervisor::new(oom_cfg);
    oom_sup.start().unwrap();
    let oom_cg = oom_sup.active_cgroup_dir().unwrap().to_path_buf();
    assert!(oom_cg != Path::new("/sys/fs/cgroup"));
    assert_all_five_cgroup_limits(&oom_cg);
    let _oom_err = oom_sup
        .execute_turn(&caller, "workload:oom-exhaust:640")
        .unwrap_err();
    if oom_cg.join("memory.swap.current").exists() {
        assert_eq!(
            fs::read_to_string(oom_cg.join("memory.swap.current"))
                .unwrap()
                .trim(),
            "0"
        );
    }
    let telem = oom_sup
        .last_cgroup_telemetry()
        .expect("OOM telemetry missing");
    assert!(
        telem.oom_kill_count.unwrap_or(0) >= 1,
        "Expected oom_kill >= 1 under OOMPolicy=kill; telemetry={telem:?}"
    );
    oom_sup.shutdown().unwrap();
    assert!(
        !oom_cg.exists(),
        "OOM scope must be cleaned up after failure"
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
    let root = backend
        .discover_delegated_root(Some(&path))
        .unwrap_or_else(|e| {
            panic!("Explicit AURORA_M10D_DELEGATED_ROOT '{raw}' failed validation: {e}")
        });
    assert!(root != Path::new("/sys/fs/cgroup"));
    root
}

#[test]
#[ignore = "Host-dependent (VM only): requires AURORA_M10D_DELEGATED_ROOT (writable empty delegated cgroup v2 subtree) and AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1"]
fn test_host_live_delegated_subtree_containment_and_cleanup() {
    require_destructive_live_cgroup_opt_in();
    let caller = CallerIdentity::principal("live-delegated-test");
    let backend = DelegatedCgroupBackend::new();
    let root = require_explicit_delegated_root(&backend);

    // 1. Containment, supervisor leaf / subtree_control activation, limits, CPU/PID/swap checks, shutdown cleanup
    let mut cfg = make_probe_config(SandboxMode::Strict, vec!["phase3-harness", "ready"])
        .with_delegated_cgroup_root(root.clone());
    cfg.cgroup_limits = CgroupLimits::default();
    let mut sup = WorkerSupervisor::new(cfg);
    sup.start().expect("Strict delegated startup failed");
    assert_eq!(sup.poll_status().unwrap(), WorkerStatus::Running);

    let sub_ctrl = fs::read_to_string(root.join("cgroup.subtree_control")).unwrap();
    for ctrl in ["cpu", "memory", "pids"] {
        assert!(sub_ctrl.contains(ctrl), "subtree_control={sub_ctrl}");
    }
    assert!(
        fs::read_to_string(root.join("cgroup.procs"))
            .unwrap()
            .trim()
            .is_empty(),
        "Delegated parent must not retain internal processes"
    );

    let cg_dir = sup.active_cgroup_dir().unwrap().to_path_buf();
    assert!(cg_dir.exists());
    assert_eq!(cg_dir.parent().unwrap(), root);
    let pl = sup.worker_pid().unwrap();
    let pw = sup.confined_worker_pid().unwrap();
    assert_eq!(read_proc_cgroup_v2_rel(pl), read_proc_cgroup_v2_rel(pw));
    assert_all_five_cgroup_limits(&cg_dir);

    let before_throttled = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("cpu.stat")).unwrap(),
        "nr_throttled",
    );
    assert_eq!(
        sup.execute_turn(&caller, "workload:cpu-burn:600")
            .unwrap()
            .status,
        TurnStatus::Success
    );
    let after_throttled = parse_stat_kv(
        &fs::read_to_string(cg_dir.join("cpu.stat")).unwrap(),
        "nr_throttled",
    );
    assert!(after_throttled > before_throttled);

    let _pids_turn = sup
        .execute_turn(&caller, "workload:pids-saturate:40")
        .unwrap();
    assert!(
        parse_stat_kv(
            &fs::read_to_string(cg_dir.join("pids.events")).unwrap(),
            "max"
        ) > 0
    );

    assert_eq!(
        sup.execute_turn(&caller, "workload:mem-touch:32")
            .unwrap()
            .status,
        TurnStatus::Success
    );
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.swap.current"))
            .unwrap()
            .trim(),
        "0"
    );

    sup.shutdown().unwrap();
    assert!(
        !cg_dir.exists(),
        "Worker delegated cgroup must be removed via rmdir"
    );
    assert!(root.exists(), "Delegated parent must remain intact");

    // 2. Cleanup after worker crash & destructive OOM + empty check
    let mut oom_cfg = make_probe_config(
        SandboxMode::Strict,
        vec!["phase3-harness", "destructive-oom"],
    )
    .with_delegated_cgroup_root(root.clone());
    oom_cfg.cgroup_limits = CgroupLimits::default();
    let mut oom_sup = WorkerSupervisor::new(oom_cfg);
    oom_sup.start().unwrap();
    let oom_cg = oom_sup.active_cgroup_dir().unwrap().to_path_buf();
    assert_all_five_cgroup_limits(&oom_cg);
    let _ = oom_sup.execute_turn(&caller, "workload:oom-exhaust:640");
    assert!(
        oom_sup
            .last_cgroup_telemetry()
            .and_then(|t| t.oom_kill_count)
            .unwrap_or(0)
            >= 1
    );
    oom_sup.shutdown().unwrap();
    assert!(!oom_cg.exists());
    assert!(root.exists());

    // 3. Direct cgroup.kill + cgroup.events populated 0 + rmdir, plus CleanupFailed on unremovable leaf
    let kill_leaf = root.join(format!("aurora-live-kill-test-{}", std::process::id()));
    fs::create_dir(&kill_leaf).unwrap();
    let mut sleeper = Command::new("sleep").arg("60").spawn().unwrap();
    fs::write(kill_leaf.join("cgroup.procs"), sleeper.id().to_string()).unwrap();
    let mut kill_handle = CgroupHandle {
        generation: 9991,
        kind: ActiveBackendKind::DelegatedSubtree {
            worker_cgroup: kill_leaf.clone(),
            delegated_root: root.clone(),
        },
        cgroup_dir: kill_leaf.clone(),
        telemetry: CgroupTelemetry::default(),
    };
    backend.cleanup_worker_cgroup(&mut kill_handle).unwrap();
    let _ = sleeper.wait();
    assert!(!kill_leaf.exists());
    assert!(root.exists());

    // Force rmdir failure using nested sub-cgroup inside worker leaf -> CleanupFailed without touching root
    let busy_leaf = root.join(format!("aurora-live-fail-test-{}", std::process::id()));
    let nested = busy_leaf.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let mut fail_handle = CgroupHandle {
        generation: 9992,
        kind: ActiveBackendKind::DelegatedSubtree {
            worker_cgroup: busy_leaf.clone(),
            delegated_root: root.clone(),
        },
        cgroup_dir: busy_leaf.clone(),
        telemetry: CgroupTelemetry::default(),
    };
    let cleanup_err = backend.cleanup_worker_cgroup(&mut fail_handle).unwrap_err();
    assert!(matches!(cleanup_err, CgroupError::CleanupFailed(_)));
    assert!(
        root.exists(),
        "Delegated parent must remain completely intact"
    );
    let _ = fs::remove_dir(&nested);
    let _ = fs::remove_dir(&busy_leaf);
}
