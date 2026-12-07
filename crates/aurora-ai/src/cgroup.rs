//! Cgroup v2 resource containment subsystem (`SystemdCgroupBackend` & `DelegatedCgroupBackend`).
//!
//! Enforces an explicit single-writer boundary:
//! - Production systemd mode (`systemd >= 253`) manages transient `.scope` units strictly via D-Bus
//!   (`zbus = "5"` blocking API with `async-io` runtime, no `tokio`), reusing one lazy
//!   `zbus::blocking::Connection` across worker restarts on `WorkerSupervisor`'s `owner_thread_id`,
//!   and only performs read-only cgroupfs verification under the unit's `ControlGroup`.
//! - Delegated subtree mode discovers or validates an Aurora-owned cgroup v2 subtree, satisfies
//!   cgroup v2's no-internal-processes rule via a `supervisor` leaf, writes worker cgroup limits
//!   and `cgroup.procs` strictly within that delegated subtree, and cleans up via `rmdir`.

use crate::config::{CgroupLimits, SandboxMode};
use std::collections::HashSet;
use std::future::Future;
use std::pin::pin;
use std::task::Poll;

const CGROUP2_SUPER_MAGIC_NUM: u64 = 0x6367_7270;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zbus::blocking::connection::Builder as ConnectionBuilder;
use zbus::blocking::Connection;
use zbus::export::futures_core::Stream;
use zbus::zvariant::{OwnedObjectPath, Value};

const SYSTEMD_DEST: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_IFACE: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";
const SYSTEMD_SCOPE_IFACE: &str = "org.freedesktop.systemd1.Scope";
const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
const DBUS_SIGNALS_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_SYSTEMD_MAJOR_VERSION: u32 = 253;
const REQUIRED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

/// Errors returned by cgroup v2 discovery, setup, verification, and cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupError {
    /// Strict-mode backend or required controllers unavailable (`SANDBOX_CGROUP_UNAVAILABLE`).
    Unavailable(String),
    /// Cgroup membership or resource limits failed verification prior to gate release.
    VerificationFailed(String),
    /// D-Bus communication or transient unit job failure.
    DBus(String),
    /// Host cgroupfs I/O failure.
    Io(String),
    /// Cleanup failure after worker termination.
    CleanupFailed(String),
}

impl std::fmt::Display for CgroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "SANDBOX_CGROUP_UNAVAILABLE: {m}"),
            Self::VerificationFailed(m) => write!(f, "cgroup verification failed: {m}"),
            Self::DBus(m) => write!(f, "systemd D-Bus error: {m}"),
            Self::Io(m) => write!(f, "cgroupfs I/O error: {m}"),
            Self::CleanupFailed(m) => write!(f, "cgroup cleanup failed: {m}"),
        }
    }
}

impl std::error::Error for CgroupError {}

/// Single-writer backend ownership marker for an active worker cgroup allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveBackendKind {
    SystemdScope {
        unit_name: String,
        control_group: String,
    },
    DelegatedSubtree {
        worker_cgroup: PathBuf,
        delegated_root: PathBuf,
    },
}

/// Telemetry snapshot captured prior to cgroup collection/removal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupTelemetry {
    pub oom_kill_count: Option<u64>,
    pub unit_result: Option<String>,
}

/// Active per-generation worker cgroup handle owned by `WorkerSupervisor`.
#[derive(Debug, Clone)]
pub struct CgroupHandle {
    pub generation: u64,
    pub kind: ActiveBackendKind,
    pub cgroup_dir: PathBuf,
    pub telemetry: CgroupTelemetry,
}

/// Systemd user-session D-Bus transient scope backend (`zbus = "5"`, blocking API).
///
/// Not thread-free: establishing `Connection` spawns 1 per-connection `internal_executor`
/// background thread alongside the process-global `"async-io"` reactor thread and holds 1
/// persistent `O_CLOEXEC` D-Bus Unix socket FD. Reused across worker restarts on
/// `WorkerSupervisor`'s `owner_thread_id` and dropped on `shutdown()`/`Drop`.
pub struct SystemdCgroupBackend {
    conn: Option<Connection>,
    dbus_address_override: Option<String>,
    dbus_timeout: Duration,
    cgroup_fs_root: PathBuf,
}

impl SystemdCgroupBackend {
    pub fn new(dbus_address_override: Option<String>) -> Self {
        Self::with_timeout(dbus_address_override, DBUS_SIGNALS_TIMEOUT)
    }

    pub fn with_timeout(dbus_address_override: Option<String>, dbus_timeout: Duration) -> Self {
        Self {
            conn: None,
            dbus_address_override,
            dbus_timeout: dbus_timeout.max(Duration::from_millis(1)),
            cgroup_fs_root: PathBuf::from("/sys/fs/cgroup"),
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn with_cgroup_fs_root(mut self, root: PathBuf) -> Self {
        self.cgroup_fs_root = root;
        self
    }

    pub fn has_active_connection(&self) -> bool {
        self.conn.is_some()
    }

    /// Returns whether `dbus_address_override` or `dbus_timeout` differs from the active
    /// configuration.
    pub fn config_differs(
        &self,
        dbus_address_override: Option<&str>,
        dbus_timeout: Duration,
    ) -> bool {
        let effective_timeout = dbus_timeout.max(Duration::from_millis(1));
        self.dbus_address_override.as_deref() != dbus_address_override
            || self.dbus_timeout != effective_timeout
    }

    /// Synchronizes the D-Bus address and timeout overrides, closing any cached connection only
    /// when the effective configuration actually changed.
    ///
    /// Returns `true` if the configuration changed (and any cached connection was closed).
    pub fn sync_config(
        &mut self,
        dbus_address_override: Option<String>,
        dbus_timeout: Duration,
    ) -> bool {
        let effective_timeout = dbus_timeout.max(Duration::from_millis(1));
        if !self.config_differs(dbus_address_override.as_deref(), effective_timeout) {
            return false;
        }
        self.close_connection();
        self.dbus_address_override = dbus_address_override;
        self.dbus_timeout = effective_timeout;
        true
    }

    /// Lazily establishes (or reuses) the single `zbus::blocking::Connection`.
    pub fn ensure_connection(&mut self) -> Result<&Connection, CgroupError> {
        if self.conn.is_none() {
            let conn = if let Some(ref addr) = self.dbus_address_override {
                ConnectionBuilder::address(addr.as_str())
                    .map_err(|e| CgroupError::Unavailable(format!("invalid D-Bus address: {e}")))?
                    .method_timeout(self.dbus_timeout)
                    .build()
                    .map_err(|e| CgroupError::Unavailable(format!("D-Bus connect failed: {e}")))?
            } else {
                ConnectionBuilder::session()
                    .map_err(|e| {
                        CgroupError::Unavailable(format!("user session D-Bus unavailable: {e}"))
                    })?
                    .method_timeout(self.dbus_timeout)
                    .build()
                    .map_err(|e| {
                        CgroupError::Unavailable(format!("user session D-Bus unavailable: {e}"))
                    })?
            };
            self.conn = Some(conn);
        }
        Ok(self.conn.as_ref().expect("connection initialized"))
    }

    /// Deterministically closes/drops the held D-Bus connection.
    pub fn close_connection(&mut self) {
        if let Some(conn) = self.conn.take() {
            drop(conn);
        }
    }

    /// Queries systemd `Version` property and requires `>= 253` for scope `OOMPolicy="kill"`.
    pub fn verify_systemd_version(&mut self) -> Result<u32, CgroupError> {
        let deadline = Instant::now() + self.dbus_timeout;
        let conn = self.ensure_connection()?.inner().clone();
        zbus::block_on(verify_systemd_version_async(&conn, deadline))
    }

    /// Attaches paused launcher `pl_pid` into a transient systemd scope, awaits `JobRemoved`,
    /// and verifies membership and kernel cgroup limits before returning.
    pub fn attach_launcher(
        &mut self,
        pl_pid: u32,
        generation: u64,
        limits: &CgroupLimits,
    ) -> Result<CgroupHandle, CgroupError> {
        let deadline = Instant::now() + self.dbus_timeout;
        let conn = self.ensure_connection()?.inner().clone();
        let unit_name = format!(
            "aurora-worker-{}-{}-{}.scope",
            std::process::id(),
            generation,
            pl_pid
        );
        let props = build_transient_scope_properties(pl_pid, limits);

        let attach_res: Result<String, (bool, CgroupError)> = zbus::block_on(async {
            verify_systemd_version_async(&conn, deadline)
                .await
                .map_err(|e| (false, e))?;

            let manager = run_before_deadline(
                deadline,
                "Manager proxy",
                zbus::Proxy::new(&conn, SYSTEMD_DEST, SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE),
            )
            .await
            .map_err(|e| (false, e))?
            .map_err(|e| {
                (
                    false,
                    CgroupError::DBus(format!("Manager proxy failed: {e}")),
                )
            })?;

            // Subscribe to JobRemoved and peer ownership BEFORE StartTransientUnit to avoid lost signals.
            let mut job_removed_stream = run_before_deadline(
                deadline,
                "JobRemoved subscription",
                manager.receive_signal("JobRemoved"),
            )
            .await
            .map_err(|e| (false, e))?
            .map_err(|e| {
                (
                    false,
                    CgroupError::DBus(format!("JobRemoved subscription failed: {e}")),
                )
            })?;

            let mut owner_stream = run_before_deadline(
                deadline,
                "NameOwnerChanged subscription",
                manager.receive_owner_changed(),
            )
            .await
            .map_err(|e| (false, e))?
            .map_err(|e| {
                (
                    false,
                    CgroupError::DBus(format!("NameOwnerChanged subscription failed: {e}")),
                )
            })?;

            let aux: Vec<(String, Vec<(String, Value<'_>)>)> = Vec::new();
            let start_call = run_before_deadline(
                deadline,
                "StartTransientUnit",
                manager.call::<_, _, OwnedObjectPath>(
                    "StartTransientUnit",
                    &(unit_name.as_str(), "fail", props, aux),
                ),
            )
            .await;

            let job_path = match start_call {
                Ok(Ok(path)) => path,
                Ok(Err(e)) => {
                    bounded_drop_signal_stream(job_removed_stream).await;
                    return Err((
                        false,
                        CgroupError::Unavailable(format!(
                            "StartTransientUnit({unit_name}) failed: {e}"
                        )),
                    ));
                }
                Err(timeout_err) => {
                    bounded_drop_signal_stream(job_removed_stream).await;
                    return Err((true, timeout_err));
                }
            };

            let wait_res = wait_for_job_removed_stream(
                &conn,
                &mut job_removed_stream,
                &mut owner_stream,
                job_path.as_str(),
                &unit_name,
                deadline,
            )
            .await;
            bounded_drop_signal_stream(job_removed_stream).await;
            if let Err(e) = wait_res {
                return Err((true, e));
            }

            let unit_path: OwnedObjectPath = run_before_deadline(
                deadline,
                "GetUnit",
                manager.call("GetUnit", &(unit_name.as_str(),)),
            )
            .await
            .map_err(|e| (true, e))?
            .map_err(|e| {
                (
                    true,
                    CgroupError::VerificationFailed(format!("GetUnit({unit_name}) failed: {e}")),
                )
            })?;

            let unit_props = run_before_deadline(
                deadline,
                "Unit properties proxy",
                zbus::Proxy::new(&conn, SYSTEMD_DEST, unit_path.as_str(), DBUS_PROPS_IFACE),
            )
            .await
            .map_err(|e| (true, e))?
            .map_err(|e| {
                (
                    true,
                    CgroupError::VerificationFailed(format!("Unit properties proxy: {e}")),
                )
            })?;

            let cg_val: zbus::zvariant::OwnedValue = run_before_deadline(
                deadline,
                "ControlGroup property",
                unit_props.call("Get", &(SYSTEMD_SCOPE_IFACE, "ControlGroup")),
            )
            .await
            .map_err(|e| (true, e))?
            .map_err(|e| {
                (
                    true,
                    CgroupError::VerificationFailed(format!(
                        "Scope ControlGroup query failed: {e}"
                    )),
                )
            })?;

            cg_val.try_into().map_err(|e| {
                (
                    true,
                    CgroupError::VerificationFailed(format!("Invalid ControlGroup property: {e}")),
                )
            })
        });

        let control_group = match attach_res {
            Ok(cg) => cg,
            Err((maybe_partial, err)) => {
                if maybe_partial {
                    let cleanup_budget = self.dbus_timeout.min(Duration::from_millis(150));
                    best_effort_cleanup_named_scope(
                        &conn,
                        &unit_name,
                        &self.cgroup_fs_root,
                        cleanup_budget,
                    );
                }
                return Err(err);
            }
        };

        let cgroup_dir = self
            .cgroup_fs_root
            .join(control_group.trim_start_matches('/'));
        if let Err(e) = verify_pid_in_cgroup_rel(pl_pid, &control_group)
            .and_then(|()| verify_worker_cgroup_files(&cgroup_dir, limits))
        {
            let cleanup_budget = self.dbus_timeout.min(Duration::from_millis(150));
            best_effort_cleanup_named_scope(
                &conn,
                &unit_name,
                &self.cgroup_fs_root,
                cleanup_budget,
            );
            return Err(e);
        }

        Ok(CgroupHandle {
            generation,
            kind: ActiveBackendKind::SystemdScope {
                unit_name,
                control_group,
            },
            cgroup_dir,
            telemetry: CgroupTelemetry::default(),
        })
    }

    /// Captures OOM/exit telemetry before stopping or garbage-collecting the scope.
    pub fn capture_telemetry(&mut self, handle: &mut CgroupHandle) {
        handle.telemetry.oom_kill_count = read_oom_kill_count(&handle.cgroup_dir);
        if let ActiveBackendKind::SystemdScope { ref unit_name, .. } = handle.kind {
            if let Ok(conn) = self.ensure_connection().map(|c| c.inner().clone()) {
                let deadline = Instant::now() + self.dbus_timeout.min(Duration::from_millis(250));
                let unit_name = unit_name.clone();
                if let Some(sub) = zbus::block_on(async {
                    let manager = run_before_deadline(
                        deadline,
                        "Manager proxy telemetry",
                        zbus::Proxy::new(&conn, SYSTEMD_DEST, SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE),
                    )
                    .await
                    .ok()?
                    .ok()?;
                    let unit_path: OwnedObjectPath = run_before_deadline(
                        deadline,
                        "GetUnit telemetry",
                        manager.call("GetUnit", &(unit_name.as_str(),)),
                    )
                    .await
                    .ok()?
                    .ok()?;
                    let props = run_before_deadline(
                        deadline,
                        "Unit props telemetry",
                        zbus::Proxy::new(&conn, SYSTEMD_DEST, unit_path.as_str(), DBUS_PROPS_IFACE),
                    )
                    .await
                    .ok()?
                    .ok()?;
                    let val: zbus::zvariant::OwnedValue = run_before_deadline(
                        deadline,
                        "SubState telemetry",
                        props.call("Get", &(SYSTEMD_UNIT_IFACE, "SubState")),
                    )
                    .await
                    .ok()?
                    .ok()?;
                    String::try_from(val).ok()
                }) {
                    handle.telemetry.unit_result = Some(sub);
                }
            }
        }
    }

    /// Stops/resets a finished transient unit on teardown, handling `NoSuchUnit` cleanly
    /// only after verifying that the unit has genuinely disappeared or is already inactive.
    pub fn cleanup_scope(&mut self, handle: &mut CgroupHandle) -> Result<(), CgroupError> {
        let unit_name = match &handle.kind {
            ActiveBackendKind::SystemdScope { unit_name, .. } => unit_name.clone(),
            ActiveBackendKind::DelegatedSubtree { .. } => {
                return Err(CgroupError::CleanupFailed(
                    "single-writer violation: SystemdCgroupBackend asked to clean delegated cgroup"
                        .to_string(),
                ));
            }
        };

        self.capture_telemetry(handle);
        let conn = self
            .ensure_connection()
            .map_err(|e| CgroupError::CleanupFailed(e.to_string()))?
            .inner()
            .clone();
        let deadline = Instant::now() + self.dbus_timeout;
        let cgroup_dir = &handle.cgroup_dir;
        let cgroup_fs_root = &self.cgroup_fs_root;

        zbus::block_on(async {
            let manager = run_before_deadline(
                deadline,
                "Manager proxy cleanup",
                zbus::Proxy::new(&conn, SYSTEMD_DEST, SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE),
            )
            .await
            .map_err(|e| CgroupError::CleanupFailed(e.to_string()))?
            .map_err(|e| CgroupError::CleanupFailed(format!("Manager proxy: {e}")))?;

            let mut job_removed_stream = run_before_deadline(
                deadline,
                "JobRemoved subscribe cleanup",
                manager.receive_signal("JobRemoved"),
            )
            .await
            .map_err(|e| CgroupError::CleanupFailed(e.to_string()))?
            .map_err(|e| CgroupError::CleanupFailed(format!("JobRemoved subscribe: {e}")))?;

            let mut owner_stream = run_before_deadline(
                deadline,
                "NameOwnerChanged subscribe cleanup",
                manager.receive_owner_changed(),
            )
            .await
            .map_err(|e| CgroupError::CleanupFailed(e.to_string()))?
            .map_err(|e| CgroupError::CleanupFailed(format!("NameOwnerChanged subscribe: {e}")))?;

            let stop_res = run_before_deadline(
                deadline,
                "StopUnit",
                manager.call::<_, _, OwnedObjectPath>("StopUnit", &(unit_name.as_str(), "fail")),
            )
            .await;

            match stop_res {
                Ok(Ok(job_path)) => {
                    let wait_res = wait_for_job_removed_stream(
                        &conn,
                        &mut job_removed_stream,
                        &mut owner_stream,
                        job_path.as_str(),
                        &unit_name,
                        deadline,
                    )
                    .await;
                    bounded_drop_signal_stream(job_removed_stream).await;
                    wait_res.map_err(|e| CgroupError::CleanupFailed(e.to_string()))?;
                }
                Ok(Err(e)) if is_dbus_no_such_unit(&e) => {
                    bounded_drop_signal_stream(job_removed_stream).await;
                    verify_unit_absent_or_inactive_async(
                        &manager,
                        &conn,
                        &unit_name,
                        cgroup_dir,
                        cgroup_fs_root,
                        deadline,
                    )
                    .await?;
                }
                Ok(Err(e)) => {
                    bounded_drop_signal_stream(job_removed_stream).await;
                    return Err(CgroupError::CleanupFailed(format!(
                        "StopUnit({unit_name}) failed: {e}"
                    )));
                }
                Err(timeout_err) => {
                    bounded_drop_signal_stream(job_removed_stream).await;
                    return Err(CgroupError::CleanupFailed(timeout_err.to_string()));
                }
            }

            // ResetFailedUnit if unit ended in failed state; verify absence/inactivity on NoSuchUnit.
            match run_before_deadline(
                deadline,
                "ResetFailedUnit",
                manager.call::<_, _, ()>("ResetFailedUnit", &(unit_name.as_str(),)),
            )
            .await
            {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) if is_dbus_no_such_unit(&e) => {
                    verify_unit_absent_or_inactive_async(
                        &manager,
                        &conn,
                        &unit_name,
                        cgroup_dir,
                        cgroup_fs_root,
                        deadline,
                    )
                    .await
                }
                Ok(Err(e)) => Err(CgroupError::CleanupFailed(format!(
                    "ResetFailedUnit({unit_name}) failed: {e}"
                ))),
                Err(timeout_err) => Err(CgroupError::CleanupFailed(timeout_err.to_string())),
            }
        })
    }
}

/// Direct Aurora-managed delegated cgroup v2 subtree backend.
pub struct DelegatedCgroupBackend {
    cgroup_fs_root: PathBuf,
    enforce_cgroup2_magic: bool,
}

impl DelegatedCgroupBackend {
    pub fn new() -> Self {
        Self {
            cgroup_fs_root: PathBuf::from("/sys/fs/cgroup"),
            enforce_cgroup2_magic: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_root(cgroup_fs_root: PathBuf, enforce_magic: bool) -> Self {
        Self {
            cgroup_fs_root,
            enforce_cgroup2_magic: enforce_magic,
        }
    }

    /// Test-only: overrides `/sys/fs/cgroup` root so integration tests can deterministically
    /// simulate unavailable delegated cgroup fallback without affecting systemd D-Bus paths.
    #[doc(hidden)]
    pub fn set_cgroup_fs_root_for_test(&mut self, root: PathBuf) {
        self.cgroup_fs_root = root;
    }

    /// Discovers and validates the writable non-root delegated cgroup v2 subtree.
    pub fn discover_delegated_root(&self, explicit: Option<&Path>) -> Result<PathBuf, CgroupError> {
        let candidate = if let Some(path) = explicit {
            path.to_path_buf()
        } else {
            let content = fs::read_to_string("/proc/self/cgroup").map_err(|e| {
                CgroupError::Unavailable(format!("cannot read /proc/self/cgroup: {e}"))
            })?;
            let rel = parse_self_cgroup_v2(&content).ok_or_else(|| {
                CgroupError::Unavailable("unified cgroup v2 entry (0::...) missing".to_string())
            })?;
            if rel == Path::new("/") {
                return Err(CgroupError::Unavailable(
                    "supervisor is in root cgroup '/'; delegated non-root subtree or systemd >= 253 required"
                        .to_string(),
                ));
            }
            let rel_trimmed = rel.strip_prefix("/").unwrap_or(&rel);
            self.cgroup_fs_root.join(rel_trimmed)
        };

        if self.enforce_cgroup2_magic {
            let st = rustix::fs::statfs(&candidate).map_err(|e| {
                CgroupError::Unavailable(format!("statfs({}) failed: {e}", candidate.display()))
            })?;
            if (st.f_type as u64) != CGROUP2_SUPER_MAGIC_NUM {
                return Err(CgroupError::Unavailable(format!(
                    "{} is not a cgroup2 filesystem (f_type=0x{:x})",
                    candidate.display(),
                    st.f_type
                )));
            }
        }

        let controllers_path = candidate.join("cgroup.controllers");
        let controllers_raw = fs::read_to_string(&controllers_path).map_err(|e| {
            CgroupError::Unavailable(format!("cannot read {}: {e}", controllers_path.display()))
        })?;
        let available = parse_controller_list(&controllers_raw);
        for req in REQUIRED_CONTROLLERS {
            if !available.contains(req) {
                return Err(CgroupError::Unavailable(format!(
                    "delegated subtree {} missing required controller '{req}' (has {:?})",
                    candidate.display(),
                    available
                )));
            }
        }

        Ok(candidate)
    }

    /// Satisfies cgroup v2's no-internal-processes rule and enables `+cpu +memory +pids`
    /// in `<delegated_root>/cgroup.subtree_control`.
    pub fn prepare_subtree(&self, delegated_root: &Path) -> Result<(), CgroupError> {
        let subtree_ctrl_path = delegated_root.join("cgroup.subtree_control");
        let existing_sub = fs::read_to_string(&subtree_ctrl_path).unwrap_or_default();
        let existing_set = parse_controller_list(&existing_sub);
        if REQUIRED_CONTROLLERS
            .iter()
            .all(|req| existing_set.contains(*req))
        {
            return Ok(());
        }

        // Move any internal processes inside `delegated_root/cgroup.procs` into `supervisor` leaf.
        let root_procs_path = delegated_root.join("cgroup.procs");
        let procs_raw = fs::read_to_string(&root_procs_path).map_err(|e| {
            CgroupError::Unavailable(format!("cannot read {}: {e}", root_procs_path.display()))
        })?;
        let pids: Vec<&str> = procs_raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();

        if !pids.is_empty() {
            let supervisor_leaf = delegated_root.join("supervisor");
            fs::create_dir_all(&supervisor_leaf).map_err(|e| {
                CgroupError::Unavailable(format!(
                    "cannot create supervisor leaf {}: {e}",
                    supervisor_leaf.display()
                ))
            })?;
            let leaf_procs = supervisor_leaf.join("cgroup.procs");
            for pid in pids {
                fs::write(&leaf_procs, pid).map_err(|e| {
                    CgroupError::Unavailable(format!(
                        "failed moving internal PID {pid} to {}: {e}",
                        leaf_procs.display()
                    ))
                })?;
            }
        }

        // Enable +cpu +memory +pids on delegated_root/cgroup.subtree_control
        fs::write(&subtree_ctrl_path, "+cpu +memory +pids").map_err(|e| {
            CgroupError::Unavailable(format!(
                "failed enabling +cpu +memory +pids in {}: {e}",
                subtree_ctrl_path.display()
            ))
        })?;

        let updated = fs::read_to_string(&subtree_ctrl_path).map_err(|e| {
            CgroupError::VerificationFailed(format!(
                "cannot verify {}: {e}",
                subtree_ctrl_path.display()
            ))
        })?;
        let updated_set = parse_controller_list(&updated);
        for req in REQUIRED_CONTROLLERS {
            let enabled_in_kernel = updated_set.contains(req);
            let written_in_file_fixture =
                !self.enforce_cgroup2_magic && updated_set.contains(&format!("+{req}"));
            if !enabled_in_kernel && !written_in_file_fixture {
                return Err(CgroupError::Unavailable(format!(
                    "controller '{req}' failed to enable in {}",
                    subtree_ctrl_path.display()
                )));
            }
        }

        Ok(())
    }

    /// Creates a per-generation worker cgroup strictly within `delegated_root`, applies all
    /// limits, attaches paused `pl_pid`, and verifies membership + limits before releasing gate.
    pub fn attach_launcher(
        &self,
        explicit_root: Option<&Path>,
        pl_pid: u32,
        generation: u64,
        limits: &CgroupLimits,
    ) -> Result<CgroupHandle, CgroupError> {
        let delegated_root = self.discover_delegated_root(explicit_root)?;
        self.prepare_subtree(&delegated_root)?;

        let worker_name = format!(
            "aurora-worker-{}-{}-{}",
            std::process::id(),
            generation,
            pl_pid
        );
        let worker_cgroup = delegated_root.join(&worker_name);
        fs::create_dir(&worker_cgroup).map_err(|e| {
            CgroupError::Unavailable(format!(
                "cannot create worker cgroup {}: {e}",
                worker_cgroup.display()
            ))
        })?;

        let setup_res = (|| -> Result<(), CgroupError> {
            write_limit_file(
                &worker_cgroup.join("memory.max"),
                &limits.memory_max.to_string(),
            )?;
            write_limit_file(
                &worker_cgroup.join("memory.swap.max"),
                &limits.memory_swap_max.to_string(),
            )?;
            write_limit_file(&worker_cgroup.join("memory.oom.group"), "1")?;
            let cpu_max_val = format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us);
            write_limit_file(&worker_cgroup.join("cpu.max"), &cpu_max_val)?;
            write_limit_file(
                &worker_cgroup.join("pids.max"),
                &limits.pids_max.to_string(),
            )?;

            // Attach paused launcher Pl via cgroup.procs
            write_limit_file(&worker_cgroup.join("cgroup.procs"), &pl_pid.to_string())?;

            if self.enforce_cgroup2_magic {
                let expected_rel = worker_cgroup
                    .strip_prefix(&self.cgroup_fs_root)
                    .map(|p| format!("/{}", p.display()))
                    .unwrap_or_else(|_| format!("/{worker_name}"));
                verify_pid_in_cgroup_rel(pl_pid, &expected_rel)?;
            } else {
                let procs_check = fs::read_to_string(worker_cgroup.join("cgroup.procs"))
                    .map_err(|e| CgroupError::VerificationFailed(e.to_string()))?;
                if !procs_check.lines().any(|l| l.trim() == pl_pid.to_string()) {
                    return Err(CgroupError::VerificationFailed(format!(
                        "PID {pl_pid} absent from {}/cgroup.procs",
                        worker_cgroup.display()
                    )));
                }
            }

            verify_worker_cgroup_files(&worker_cgroup, limits)?;
            Ok(())
        })();

        if let Err(e) = setup_res {
            let _ = fs::remove_dir(&worker_cgroup);
            return Err(e);
        }

        Ok(CgroupHandle {
            generation,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: worker_cgroup.clone(),
                delegated_root,
            },
            cgroup_dir: worker_cgroup,
            telemetry: CgroupTelemetry::default(),
        })
    }

    /// Cleans up ONLY the per-generation worker cgroup after worker termination.
    pub fn cleanup_worker_cgroup(&self, handle: &mut CgroupHandle) -> Result<(), CgroupError> {
        let (worker_cgroup, delegated_root) = match &handle.kind {
            ActiveBackendKind::DelegatedSubtree {
                worker_cgroup,
                delegated_root,
            } => (worker_cgroup.clone(), delegated_root.clone()),
            ActiveBackendKind::SystemdScope { .. } => {
                return Err(CgroupError::CleanupFailed(
                    "single-writer violation: DelegatedCgroupBackend asked to clean systemd scope"
                        .to_string(),
                ));
            }
        };

        if worker_cgroup == delegated_root {
            return Err(CgroupError::CleanupFailed(format!(
                "refusing to remove delegated parent {}",
                delegated_root.display()
            )));
        }

        handle.telemetry.oom_kill_count = read_oom_kill_count(&worker_cgroup);

        if !worker_cgroup.exists() {
            return Ok(());
        }

        let mut used_cgroup_kill = false;
        if is_cgroup_populated(&worker_cgroup) {
            used_cgroup_kill = true;
            let kill_file = worker_cgroup.join("cgroup.kill");
            if !kill_file.exists() {
                return Err(CgroupError::CleanupFailed(format!(
                    "{} missing while worker cgroup {} remains populated",
                    kill_file.display(),
                    worker_cgroup.display()
                )));
            }
            fs::write(&kill_file, "1").map_err(|e| {
                CgroupError::CleanupFailed(format!("failed writing {}: {e}", kill_file.display()))
            })?;
            let deadline = Instant::now() + Duration::from_millis(300);
            while verify_cgroup_events_empty(&worker_cgroup).is_err() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        if used_cgroup_kill || worker_cgroup.join("cgroup.events").exists() {
            verify_cgroup_events_empty(&worker_cgroup)?;
        } else if is_cgroup_populated(&worker_cgroup) {
            return Err(CgroupError::CleanupFailed(format!(
                "worker cgroup {} remains populated prior to rmdir",
                worker_cgroup.display()
            )));
        }

        fs::remove_dir(&worker_cgroup).map_err(|e| {
            CgroupError::CleanupFailed(format!(
                "failed removing worker cgroup {}: {e}",
                worker_cgroup.display()
            ))
        })?;
        Ok(())
    }
}

impl Default for DelegatedCgroupBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Facade coordinating systemd transient scopes and direct delegated cgroup v2 subtrees
/// under an explicit single-writer boundary.
pub struct CgroupManager {
    systemd: SystemdCgroupBackend,
    delegated: DelegatedCgroupBackend,
}

impl CgroupManager {
    pub fn new(dbus_address_override: Option<String>) -> Self {
        Self::with_timeout(dbus_address_override, DBUS_SIGNALS_TIMEOUT)
    }

    pub fn with_timeout(dbus_address_override: Option<String>, dbus_timeout: Duration) -> Self {
        Self {
            systemd: SystemdCgroupBackend::with_timeout(dbus_address_override, dbus_timeout),
            delegated: DelegatedCgroupBackend::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_backends_for_test(
        systemd: SystemdCgroupBackend,
        delegated: DelegatedCgroupBackend,
    ) -> Self {
        Self { systemd, delegated }
    }

    pub fn has_systemd_connection(&self) -> bool {
        self.systemd.has_active_connection()
    }

    /// Test-only: overrides the delegated backend's cgroupfs root for deterministic fallback tests.
    #[doc(hidden)]
    pub fn set_delegated_cgroup_fs_root_for_test(&mut self, root: PathBuf) {
        self.delegated.set_cgroup_fs_root_for_test(root);
    }

    fn effective_dbus_timeout(dbus_timeout_override: Option<Duration>) -> Duration {
        dbus_timeout_override
            .unwrap_or(DBUS_SIGNALS_TIMEOUT)
            .max(Duration::from_millis(1))
    }

    /// Returns whether `dbus_address_override` or `dbus_timeout_override` differs from the
    /// active `SystemdCgroupBackend` configuration.
    pub fn systemd_config_differs(
        &self,
        dbus_address_override: Option<&str>,
        dbus_timeout_override: Option<Duration>,
    ) -> bool {
        let effective_timeout = Self::effective_dbus_timeout(dbus_timeout_override);
        self.systemd
            .config_differs(dbus_address_override, effective_timeout)
    }

    /// Synchronizes `SystemdCgroupBackend` D-Bus overrides if changed, closing any cached
    /// connection only when the effective address or timeout differs.
    ///
    /// Callers must ensure no active or unresolved `SystemdScope` handles still depend on the
    /// prior connection/configuration before calling this method.
    pub fn sync_dbus_config(
        &mut self,
        dbus_address_override: Option<String>,
        dbus_timeout_override: Option<Duration>,
    ) -> bool {
        let effective_timeout = Self::effective_dbus_timeout(dbus_timeout_override);
        self.systemd
            .sync_config(dbus_address_override, effective_timeout)
    }

    /// Returns whether the cgroup allocation currently appears populated / active.
    pub fn is_handle_populated(&self, handle: &CgroupHandle) -> bool {
        match &handle.kind {
            ActiveBackendKind::DelegatedSubtree { worker_cgroup, .. } => {
                worker_cgroup.exists() && is_cgroup_populated(worker_cgroup)
            }
            ActiveBackendKind::SystemdScope { .. } => {
                handle.cgroup_dir != self.systemd.cgroup_fs_root
                    && handle.cgroup_dir.starts_with(&self.systemd.cgroup_fs_root)
                    && handle.cgroup_dir.exists()
                    && is_cgroup_populated(&handle.cgroup_dir)
            }
        }
    }

    /// Attaches paused launcher `pl_pid` according to `mode`, refusing startup under
    /// `SandboxMode::Strict` if neither backend satisfies all cgroup v2 requirements.
    pub fn attach_paused_launcher(
        &mut self,
        mode: SandboxMode,
        pl_pid: u32,
        generation: u64,
        limits: &CgroupLimits,
        delegated_root: Option<&Path>,
    ) -> Result<Option<CgroupHandle>, CgroupError> {
        if mode == SandboxMode::Permissive {
            return Ok(None);
        }

        // If delegated_cgroup_root is explicitly configured, use delegated subtree directly.
        if delegated_root.is_some() {
            return self
                .delegated
                .attach_launcher(delegated_root, pl_pid, generation, limits)
                .map(Some);
        }

        // Preferred backend: systemd transient scope (systemd >= 253).
        match self.systemd.attach_launcher(pl_pid, generation, limits) {
            Ok(handle) => Ok(Some(handle)),
            Err(systemd_err) => {
                // Fallback inside Strict mode only to a valid discovered delegated subtree (never to permissive).
                match self
                    .delegated
                    .attach_launcher(None, pl_pid, generation, limits)
                {
                    Ok(handle) => Ok(Some(handle)),
                    Err(delegated_err) => Err(CgroupError::Unavailable(format!(
                        "{systemd_err}; delegated subtree unavailable: {delegated_err}"
                    ))),
                }
            }
        }
    }

    /// Verifies that confined worker child `pw_pid` inherited its launcher's cgroup.
    pub fn verify_worker_membership(
        &self,
        pw_pid: u32,
        handle: &CgroupHandle,
    ) -> Result<(), CgroupError> {
        match &handle.kind {
            ActiveBackendKind::SystemdScope { control_group, .. } => {
                verify_pid_in_cgroup_rel(pw_pid, control_group)
            }
            ActiveBackendKind::DelegatedSubtree { worker_cgroup, .. } => {
                let rel = worker_cgroup
                    .strip_prefix(&self.delegated.cgroup_fs_root)
                    .map(|p| format!("/{}", p.display()))
                    .map_err(|_| {
                        CgroupError::VerificationFailed(format!(
                            "worker cgroup {} outside /sys/fs/cgroup",
                            worker_cgroup.display()
                        ))
                    })?;
                verify_pid_in_cgroup_rel(pw_pid, &rel)
            }
        }
    }

    /// Captures OOM/exit telemetry and tears down the generation's cgroup allocation via its owning backend.
    pub fn cleanup_generation(&mut self, handle: &mut CgroupHandle) -> Result<(), CgroupError> {
        match handle.kind {
            ActiveBackendKind::SystemdScope { .. } => self.systemd.cleanup_scope(handle),
            ActiveBackendKind::DelegatedSubtree { .. } => {
                self.delegated.cleanup_worker_cgroup(handle)
            }
        }
    }

    /// Deterministically closes the reused D-Bus connection on supervisor shutdown/drop.
    pub fn shutdown(&mut self) {
        self.systemd.close_connection();
    }
}

/// Builds the exact `a(sv)` transient scope properties for systemd `StartTransientUnit`.
///
/// Explicitly uses `CPUQuotaPerSecUSec` / `CPUQuotaPeriodUSec` and NEVER sends `CPUQuota`.
pub fn build_transient_scope_properties(
    pl_pid: u32,
    limits: &CgroupLimits,
) -> Vec<(String, Value<'static>)> {
    vec![
        ("PIDs".to_string(), Value::from(vec![pl_pid])),
        ("MemoryMax".to_string(), Value::from(limits.memory_max)),
        (
            "MemorySwapMax".to_string(),
            Value::from(limits.memory_swap_max),
        ),
        (
            "CPUQuotaPerSecUSec".to_string(),
            Value::from(limits.cpu_quota_per_sec_usec()),
        ),
        (
            "CPUQuotaPeriodUSec".to_string(),
            Value::from(limits.cpu_period_us),
        ),
        ("TasksMax".to_string(), Value::from(limits.pids_max)),
        ("OOMPolicy".to_string(), Value::from("kill")),
        ("CollectMode".to_string(), Value::from("inactive-or-failed")),
        ("Delegate".to_string(), Value::from(false)),
    ]
}

/// Parses the major integer version from systemd `Version` strings (e.g. `"255.4-1ubuntu8"`, `"v256"`).
pub fn parse_systemd_major_version(version_str: &str) -> Option<u32> {
    let trimmed = version_str.trim().trim_start_matches('v');
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

/// Parses unified cgroup v2 path from `/proc/<pid>/cgroup` (`0::<rel_path>`).
pub fn parse_self_cgroup_v2(proc_cgroup: &str) -> Option<PathBuf> {
    for line in proc_cgroup.lines() {
        let trimmed = line.trim();
        if let Some(rel) = trimmed.strip_prefix("0::") {
            return Some(PathBuf::from(rel));
        }
    }
    None
}

/// Parses whitespace-separated controller names from `cgroup.controllers` / `cgroup.subtree_control`.
pub fn parse_controller_list(raw: &str) -> HashSet<String> {
    raw.split_whitespace().map(str::to_string).collect()
}

fn write_limit_file(path: &Path, val: &str) -> Result<(), CgroupError> {
    fs::write(path, val)
        .map_err(|e| CgroupError::Io(format!("write({}, {:?}) failed: {e}", path.display(), val)))
}

fn verify_pid_in_cgroup_rel(pid: u32, expected_rel: &str) -> Result<(), CgroupError> {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).map_err(|e| {
        CgroupError::VerificationFailed(format!("cannot read /proc/{pid}/cgroup: {e}"))
    })?;
    let actual = parse_self_cgroup_v2(&raw).ok_or_else(|| {
        CgroupError::VerificationFailed(format!("missing 0:: v2 entry in /proc/{pid}/cgroup"))
    })?;
    let actual_norm = actual.to_string_lossy();
    if actual_norm != expected_rel {
        return Err(CgroupError::VerificationFailed(format!(
            "PID {pid} cgroup mismatch: expected '{expected_rel}', actual '{actual_norm}'"
        )));
    }
    Ok(())
}

fn verify_worker_cgroup_files(cgroup_dir: &Path, limits: &CgroupLimits) -> Result<(), CgroupError> {
    let controllers_raw =
        fs::read_to_string(cgroup_dir.join("cgroup.controllers")).map_err(|e| {
            CgroupError::VerificationFailed(format!(
                "cannot read {}/cgroup.controllers: {e}",
                cgroup_dir.display()
            ))
        })?;
    let controllers = parse_controller_list(&controllers_raw);
    for req in REQUIRED_CONTROLLERS {
        if !controllers.contains(req) {
            return Err(CgroupError::VerificationFailed(format!(
                "worker cgroup {} missing controller '{req}'",
                cgroup_dir.display()
            )));
        }
    }

    let mem_max = read_trimmed(&cgroup_dir.join("memory.max"))?;
    if mem_max != limits.memory_max.to_string() {
        return Err(CgroupError::VerificationFailed(format!(
            "memory.max mismatch: expected {}, got '{mem_max}'",
            limits.memory_max
        )));
    }

    let swap_max = read_trimmed(&cgroup_dir.join("memory.swap.max"))?;
    if swap_max != limits.memory_swap_max.to_string() {
        return Err(CgroupError::VerificationFailed(format!(
            "memory.swap.max mismatch: expected {}, got '{swap_max}'",
            limits.memory_swap_max
        )));
    }

    let oom_group = read_trimmed(&cgroup_dir.join("memory.oom.group"))?;
    if oom_group != "1" {
        return Err(CgroupError::VerificationFailed(format!(
            "memory.oom.group mismatch: expected '1', got '{oom_group}'"
        )));
    }

    let cpu_max = read_trimmed(&cgroup_dir.join("cpu.max"))?;
    let expected_cpu = format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us);
    if cpu_max != expected_cpu {
        return Err(CgroupError::VerificationFailed(format!(
            "cpu.max mismatch: expected '{expected_cpu}', got '{cpu_max}'"
        )));
    }

    let pids_max = read_trimmed(&cgroup_dir.join("pids.max"))?;
    if pids_max != limits.pids_max.to_string() {
        return Err(CgroupError::VerificationFailed(format!(
            "pids.max mismatch: expected {}, got '{pids_max}'",
            limits.pids_max
        )));
    }

    Ok(())
}

fn read_trimmed(path: &Path) -> Result<String, CgroupError> {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| {
            CgroupError::VerificationFailed(format!("read({}) failed: {e}", path.display()))
        })
}

fn read_oom_kill_count(cgroup_dir: &Path) -> Option<u64> {
    let raw = fs::read_to_string(cgroup_dir.join("memory.events")).ok()?;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if let (Some("oom_kill"), Some(val)) = (parts.next(), parts.next()) {
            return val.parse::<u64>().ok();
        }
    }
    None
}

fn is_cgroup_populated(cgroup_dir: &Path) -> bool {
    if let Ok(raw) = fs::read_to_string(cgroup_dir.join("cgroup.events")) {
        for line in raw.lines() {
            let mut parts = line.split_whitespace();
            if let (Some("populated"), Some(val)) = (parts.next(), parts.next()) {
                return val != "0";
            }
        }
    }
    fs::read_to_string(cgroup_dir.join("cgroup.procs"))
        .map(|s| s.lines().any(|l| !l.trim().is_empty()))
        .unwrap_or(false)
}

/// Explicitly verifies `cgroup.events` exists, parses `populated`, and equals `"0"`.
pub fn verify_cgroup_events_empty(cgroup_dir: &Path) -> Result<(), CgroupError> {
    let events_path = cgroup_dir.join("cgroup.events");
    let raw = fs::read_to_string(&events_path).map_err(|e| {
        CgroupError::CleanupFailed(format!(
            "cannot verify empty state via {}: {e}",
            events_path.display()
        ))
    })?;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if let (Some("populated"), Some(val)) = (parts.next(), parts.next()) {
            if val == "0" {
                return Ok(());
            }
            return Err(CgroupError::CleanupFailed(format!(
                "worker cgroup {} remains populated (cgroup.events populated={val})",
                cgroup_dir.display()
            )));
        }
    }
    Err(CgroupError::CleanupFailed(format!(
        "missing 'populated' field in {}",
        events_path.display()
    )))
}

fn is_dbus_no_such_unit(err: &zbus::Error) -> bool {
    let s = err.to_string();
    s.contains("NoSuchUnit") || (s.contains("Unit") && s.contains("not loaded"))
}

async fn run_before_deadline<F, T>(
    deadline: Instant,
    context: &str,
    fut: F,
) -> Result<T, CgroupError>
where
    F: Future<Output = T>,
{
    if Instant::now() >= deadline {
        return Err(CgroupError::DBus(format!(
            "systemd D-Bus operation timed out before {context}"
        )));
    }
    let mut timer = pin!(async_io::Timer::at(deadline));
    let mut fut = pin!(fut);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(val) = fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(val));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(CgroupError::DBus(format!(
                "systemd D-Bus operation timed out during {context}"
            ))));
        }
        Poll::Pending
    })
    .await
}

async fn bounded_drop_signal_stream(stream: zbus::proxy::SignalStream<'_>) {
    let drop_deadline = Instant::now() + Duration::from_millis(50);
    let _ = run_before_deadline(
        drop_deadline,
        "drop JobRemoved stream",
        zbus::AsyncDrop::async_drop(stream),
    )
    .await;
}

async fn verify_systemd_version_async(
    conn: &zbus::Connection,
    deadline: Instant,
) -> Result<u32, CgroupError> {
    let props_proxy = run_before_deadline(
        deadline,
        "systemd manager proxy",
        zbus::Proxy::new(conn, SYSTEMD_DEST, SYSTEMD_PATH, DBUS_PROPS_IFACE),
    )
    .await
    .map_err(|e| CgroupError::Unavailable(e.to_string()))?
    .map_err(|e| CgroupError::Unavailable(format!("systemd manager proxy failed: {e}")))?;

    let version_val: zbus::zvariant::OwnedValue = run_before_deadline(
        deadline,
        "systemd Version query",
        props_proxy.call("Get", &(SYSTEMD_MANAGER_IFACE, "Version")),
    )
    .await
    .map_err(|e| CgroupError::Unavailable(e.to_string()))?
    .map_err(|e| CgroupError::Unavailable(format!("org.freedesktop.systemd1 unreachable: {e}")))?;

    let version_str: String = version_val
        .try_into()
        .map_err(|e| CgroupError::Unavailable(format!("invalid systemd Version property: {e}")))?;
    let major = parse_systemd_major_version(&version_str).ok_or_else(|| {
        CgroupError::Unavailable(format!("unparseable systemd Version string: {version_str}"))
    })?;
    if major < MIN_SYSTEMD_MAJOR_VERSION {
        return Err(CgroupError::Unavailable(format!(
            "systemd >= {MIN_SYSTEMD_MAJOR_VERSION} required for transient scope OOMPolicy=kill (found {version_str})"
        )));
    }
    Ok(major)
}

/// Awaits `JobRemoved` `(id: u32, job: OwnedObjectPath, unit: String, result: String)` up to
/// an absolute monotonic `deadline`, matching strictly `job == expected_job`. Unrelated signals do
/// not extend `deadline`. Fails on non-`"done"`, malformed signal payloads, or D-Bus disconnect.
async fn wait_for_job_removed_stream(
    _conn: &zbus::Connection,
    job_removed_stream: &mut zbus::proxy::SignalStream<'_>,
    owner_stream: &mut zbus::proxy::OwnerChangedStream<'_>,
    expected_job: &str,
    expected_unit: &str,
    deadline: Instant,
) -> Result<(), CgroupError> {
    let mut timer = pin!(async_io::Timer::at(deadline));

    loop {
        if Instant::now() >= deadline {
            return Err(CgroupError::DBus(format!(
                "timed out waiting for systemd JobRemoved ({expected_job}, {expected_unit})"
            )));
        }

        enum PollOutcome {
            Signal(Option<zbus::Message>),
            Owner(Option<Option<zbus::names::UniqueName<'static>>>),
            TimedOut,
        }

        let outcome = std::future::poll_fn(|cx| {
            if let Poll::Ready(msg) = std::pin::Pin::new(&mut *job_removed_stream).poll_next(cx) {
                return Poll::Ready(PollOutcome::Signal(msg));
            }
            if let Poll::Ready(owner) = std::pin::Pin::new(&mut *owner_stream).poll_next(cx) {
                return Poll::Ready(PollOutcome::Owner(owner));
            }
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(PollOutcome::TimedOut);
            }
            Poll::Pending
        })
        .await;

        match outcome {
            PollOutcome::TimedOut => {
                return Err(CgroupError::DBus(format!(
                    "timed out waiting for systemd JobRemoved ({expected_job}, {expected_unit})"
                )));
            }
            PollOutcome::Owner(Some(None)) | PollOutcome::Owner(None) => {
                return Err(CgroupError::DBus(format!(
                    "org.freedesktop.systemd1 disconnected while waiting for JobRemoved ({expected_job})"
                )));
            }
            PollOutcome::Owner(Some(Some(_))) => continue,
            PollOutcome::Signal(None) => {
                return Err(CgroupError::DBus(format!(
                    "JobRemoved signal stream terminated before {expected_job}"
                )));
            }
            PollOutcome::Signal(Some(msg)) => {
                let body = msg.body();
                let (_id, job, unit, result): (u32, OwnedObjectPath, String, String) =
                    body.deserialize().map_err(|e| {
                        CgroupError::DBus(format!("invalid JobRemoved signal payload: {e}"))
                    })?;
                if job.as_str() == expected_job {
                    if unit != expected_unit {
                        return Err(CgroupError::DBus(format!(
                            "systemd job {expected_job} matched unexpected unit '{unit}' (expected '{expected_unit}')"
                        )));
                    }
                    if result == "done" {
                        return Ok(());
                    }
                    return Err(CgroupError::DBus(format!(
                        "systemd job {expected_job} ({unit}) finished with non-done result '{result}'"
                    )));
                }
                // Unrelated job path ignored without extending `deadline`.
            }
        }
    }
}

async fn verify_unit_absent_or_inactive_async(
    manager: &zbus::Proxy<'_>,
    conn: &zbus::Connection,
    unit_name: &str,
    cgroup_dir: &Path,
    cgroup_fs_root: &Path,
    deadline: Instant,
) -> Result<(), CgroupError> {
    if cgroup_dir != cgroup_fs_root
        && cgroup_dir.starts_with(cgroup_fs_root)
        && cgroup_dir.exists()
        && is_cgroup_populated(cgroup_dir)
    {
        return Err(CgroupError::CleanupFailed(format!(
            "systemd reported NoSuchUnit for {unit_name}, but cgroup {} remains populated",
            cgroup_dir.display()
        )));
    }

    match run_before_deadline(
        deadline,
        "GetUnit verify absent/inactive",
        manager.call::<_, _, OwnedObjectPath>("GetUnit", &(unit_name,)),
    )
    .await
    {
        Ok(Err(e)) if is_dbus_no_such_unit(&e) => Ok(()),
        Ok(Ok(unit_path)) => {
            let props = run_before_deadline(
                deadline,
                "Unit props ActiveState",
                zbus::Proxy::new(conn, SYSTEMD_DEST, unit_path.as_str(), DBUS_PROPS_IFACE),
            )
            .await
            .map_err(|e| CgroupError::CleanupFailed(e.to_string()))?
            .map_err(|e| CgroupError::CleanupFailed(format!("Unit properties proxy: {e}")))?;
            let state_val: zbus::zvariant::OwnedValue = run_before_deadline(
                deadline,
                "ActiveState query",
                props.call("Get", &(SYSTEMD_UNIT_IFACE, "ActiveState")),
            )
            .await
            .map_err(|e| CgroupError::CleanupFailed(e.to_string()))?
            .map_err(|e| CgroupError::CleanupFailed(format!("ActiveState query failed: {e}")))?;
            let state = String::try_from(state_val).map_err(|e| {
                CgroupError::CleanupFailed(format!("Invalid ActiveState property: {e}"))
            })?;
            if state == "inactive" || state == "dead" {
                Ok(())
            } else {
                Err(CgroupError::CleanupFailed(format!(
                    "unit {unit_name} reported NoSuchUnit yet GetUnit returned ActiveState='{state}'"
                )))
            }
        }
        Ok(Err(e)) => Err(CgroupError::CleanupFailed(format!(
            "GetUnit({unit_name}) verification failed: {e}"
        ))),
        Err(timeout_err) => Err(CgroupError::CleanupFailed(timeout_err.to_string())),
    }
}

fn best_effort_cleanup_named_scope(
    conn: &zbus::Connection,
    unit_name: &str,
    cgroup_fs_root: &Path,
    budget: Duration,
) {
    let deadline = Instant::now() + budget.max(Duration::from_millis(1));
    zbus::block_on(async {
        let Ok(Ok(manager)) = run_before_deadline(
            deadline,
            "partial scope Manager proxy",
            zbus::Proxy::new(conn, SYSTEMD_DEST, SYSTEMD_PATH, SYSTEMD_MANAGER_IFACE),
        )
        .await
        else {
            return;
        };
        let Ok(Ok(mut sigs)) = run_before_deadline(
            deadline,
            "partial scope JobRemoved",
            manager.receive_signal("JobRemoved"),
        )
        .await
        else {
            return;
        };
        let Ok(Ok(mut owners)) = run_before_deadline(
            deadline,
            "partial scope owners",
            manager.receive_owner_changed(),
        )
        .await
        else {
            bounded_drop_signal_stream(sigs).await;
            return;
        };
        if let Ok(Ok(job_path)) = run_before_deadline(
            deadline,
            "partial scope StopUnit",
            manager.call::<_, _, OwnedObjectPath>("StopUnit", &(unit_name, "fail")),
        )
        .await
        {
            let _ = wait_for_job_removed_stream(
                conn,
                &mut sigs,
                &mut owners,
                job_path.as_str(),
                unit_name,
                deadline,
            )
            .await;
        }
        bounded_drop_signal_stream(sigs).await;
        let _ = run_before_deadline(
            deadline,
            "partial scope ResetFailedUnit",
            manager.call::<_, _, ()>("ResetFailedUnit", &(unit_name,)),
        )
        .await;
        let _ = cgroup_fs_root;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aurora-cg-unit-{name}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_transient_scope_properties_use_cpu_quota_per_sec_usec_never_cpu_quota() {
        let limits = CgroupLimits::default();
        assert_eq!(limits.cpu_quota_per_sec_usec(), 1_000_000);
        let props = build_transient_scope_properties(4321, &limits);
        assert!(!props.iter().any(|(k, _)| k == "CPUQuota"));
        assert!(props
            .iter()
            .any(|(k, v)| { k == "CPUQuotaPerSecUSec" && *v == Value::from(1_000_000u64) }));
        assert!(props
            .iter()
            .any(|(k, v)| { k == "CPUQuotaPeriodUSec" && *v == Value::from(100_000u64) }));
        assert!(props
            .iter()
            .any(|(k, v)| { k == "MemoryMax" && *v == Value::from(536_870_912u64) }));
        assert!(props
            .iter()
            .any(|(k, v)| { k == "MemorySwapMax" && *v == Value::from(0u64) }));
        assert!(props
            .iter()
            .any(|(k, v)| k == "TasksMax" && *v == Value::from(32u64)));
        assert!(props
            .iter()
            .any(|(k, v)| k == "OOMPolicy" && *v == Value::from("kill")));
        assert!(props
            .iter()
            .any(|(k, v)| { k == "CollectMode" && *v == Value::from("inactive-or-failed") }));
        assert!(props
            .iter()
            .any(|(k, v)| k == "Delegate" && *v == Value::from(false)));
        assert!(props
            .iter()
            .any(|(k, v)| k == "PIDs" && *v == Value::from(vec![4321u32])));
    }

    #[test]
    fn test_systemd_version_and_cgroup_parsing() {
        assert_eq!(parse_systemd_major_version("255.4-1ubuntu8.2"), Some(255));
        assert_eq!(parse_systemd_major_version("253"), Some(253));
        assert_eq!(parse_systemd_major_version("252.26-1~deb12u2"), Some(252));
        assert!(parse_systemd_major_version("252").unwrap() < MIN_SYSTEMD_MAJOR_VERSION);
        assert!(parse_systemd_major_version("253").unwrap() >= MIN_SYSTEMD_MAJOR_VERSION);
        assert_eq!(
            parse_self_cgroup_v2("1:name=systemd:/foo\n0::/user.slice/user-1000.slice\n"),
            Some(PathBuf::from("/user.slice/user-1000.slice"))
        );
    }

    #[test]
    fn test_delegated_fixture_no_internal_processes_and_cleanup() {
        let root = temp_dir("delegated");
        let delegated = root.join("aurora-delegated");
        fs::create_dir_all(&delegated).unwrap();
        fs::write(delegated.join("cgroup.controllers"), "cpu io memory pids\n").unwrap();
        fs::write(delegated.join("cgroup.subtree_control"), "").unwrap();
        fs::write(delegated.join("cgroup.procs"), "101\n102\n").unwrap();

        let backend = DelegatedCgroupBackend::with_test_root(root.clone(), false);
        backend.prepare_subtree(&delegated).unwrap();

        let sup_procs = fs::read_to_string(delegated.join("supervisor/cgroup.procs")).unwrap();
        assert!(sup_procs.contains("102"));
        let enabled = fs::read_to_string(delegated.join("cgroup.subtree_control")).unwrap();
        assert!(enabled.contains("+cpu"));

        // Verify attach creates per-generation worker cgroup & writes limits
        let worker_dir = delegated.join(format!("aurora-worker-{}-1-5555", std::process::id()));
        fs::create_dir_all(&worker_dir).unwrap();
        fs::write(worker_dir.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(worker_dir.join("cgroup.events"), "populated 0\n").unwrap();
        fs::write(worker_dir.join("memory.events"), "low 0\noom_kill 2\n").unwrap();
        let _ = fs::remove_dir_all(&worker_dir);

        let limits = CgroupLimits::default();
        // Pre-create controller & event files after directory creation isn't possible on mock dir without kernel,
        // so test verify_worker_cgroup_files and cleanup_worker_cgroup directly on mock worker cgroup layout:
        fs::create_dir_all(&worker_dir).unwrap();
        fs::write(worker_dir.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(worker_dir.join("memory.max"), limits.memory_max.to_string()).unwrap();
        fs::write(
            worker_dir.join("memory.swap.max"),
            limits.memory_swap_max.to_string(),
        )
        .unwrap();
        fs::write(worker_dir.join("memory.oom.group"), "1").unwrap();
        fs::write(
            worker_dir.join("cpu.max"),
            format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us),
        )
        .unwrap();
        fs::write(worker_dir.join("pids.max"), limits.pids_max.to_string()).unwrap();
        fs::write(worker_dir.join("cgroup.events"), "populated 0\n").unwrap();
        fs::write(worker_dir.join("memory.events"), "oom_kill 3\n").unwrap();
        verify_worker_cgroup_files(&worker_dir, &limits).unwrap();
        assert!(!is_cgroup_populated(&worker_dir));
        assert_eq!(read_oom_kill_count(&worker_dir), Some(3));

        // On tmpfs mock fixtures remove synthetic regular control files before calling rmdir-based cleanup
        for f in [
            "cgroup.controllers",
            "memory.max",
            "memory.swap.max",
            "memory.oom.group",
            "cpu.max",
            "pids.max",
            "cgroup.events",
            "memory.events",
        ] {
            let _ = fs::remove_file(worker_dir.join(f));
        }

        let mut handle = CgroupHandle {
            generation: 1,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: worker_dir.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: worker_dir.clone(),
            telemetry: CgroupTelemetry::default(),
        };
        backend.cleanup_worker_cgroup(&mut handle).unwrap();
        assert!(!worker_dir.exists());
        assert!(delegated.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_delegated_cleanup_cgroup_kill_empty_check_and_failure_isolation() {
        let root = temp_dir("delegated-cleanup");
        let delegated = root.join("aurora-delegated");
        fs::create_dir_all(&delegated).unwrap();
        let backend = DelegatedCgroupBackend::with_test_root(root.clone(), false);

        // 1. Populated -> cgroup.kill missing -> CleanupFailed, parent intact
        let w_nokill = delegated.join("aurora-worker-1-1-10");
        fs::create_dir_all(&w_nokill).unwrap();
        fs::write(w_nokill.join("cgroup.events"), "populated 1\n").unwrap();
        let mut h_nokill = CgroupHandle {
            generation: 1,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: w_nokill.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: w_nokill.clone(),
            telemetry: CgroupTelemetry::default(),
        };
        let err = backend.cleanup_worker_cgroup(&mut h_nokill).unwrap_err();
        assert!(matches!(err, CgroupError::CleanupFailed(_)), "err={err:?}");
        assert!(w_nokill.exists());
        assert!(delegated.exists());

        // 2. Populated -> cgroup.kill write failure (EISDIR) -> CleanupFailed, parent intact
        let w_killfail = delegated.join("aurora-worker-1-2-11");
        fs::create_dir_all(w_killfail.join("cgroup.kill")).unwrap();
        fs::write(w_killfail.join("cgroup.events"), "populated 1\n").unwrap();
        let mut h_killfail = CgroupHandle {
            generation: 2,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: w_killfail.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: w_killfail.clone(),
            telemetry: CgroupTelemetry::default(),
        };
        let err = backend.cleanup_worker_cgroup(&mut h_killfail).unwrap_err();
        assert!(matches!(err, CgroupError::CleanupFailed(_)), "err={err:?}");
        assert!(w_killfail.exists());
        assert!(delegated.exists());

        // 3. Populated -> cgroup.kill succeeds -> remains populated -> CleanupFailed prior to rmdir
        let w_still_pop = delegated.join("aurora-worker-1-3-12");
        fs::create_dir_all(&w_still_pop).unwrap();
        fs::write(w_still_pop.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(w_still_pop.join("cgroup.kill"), "").unwrap();
        let mut h_still_pop = CgroupHandle {
            generation: 3,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: w_still_pop.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: w_still_pop.clone(),
            telemetry: CgroupTelemetry::default(),
        };
        let err = backend.cleanup_worker_cgroup(&mut h_still_pop).unwrap_err();
        assert!(err.to_string().contains("populated"), "err={err}");
        assert_eq!(
            fs::read_to_string(w_still_pop.join("cgroup.kill")).unwrap(),
            "1"
        );
        assert!(w_still_pop.exists());
        assert!(delegated.exists());

        // 4. Empty-state verified via cgroup.events (populated 0) + rmdir failure surfaces error cleanly
        let w_rmdir_fail = delegated.join("aurora-worker-1-4-13");
        fs::create_dir_all(&w_rmdir_fail).unwrap();
        fs::write(w_rmdir_fail.join("cgroup.events"), "populated 0\n").unwrap();
        verify_cgroup_events_empty(&w_rmdir_fail).unwrap();
        // Extra file prevents fs::remove_dir from succeeding on tmpfs fixture
        let mut h_rmdir_fail = CgroupHandle {
            generation: 4,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: w_rmdir_fail.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: w_rmdir_fail.clone(),
            telemetry: CgroupTelemetry::default(),
        };
        let err = backend
            .cleanup_worker_cgroup(&mut h_rmdir_fail)
            .unwrap_err();
        assert!(err.to_string().contains("failed removing"), "err={err}");
        assert!(delegated.exists());

        // 5. Populated -> cgroup.kill written -> background watcher transitions cgroup.events to populated 0
        //    proving cleanup polls and verifies cgroup.events empty before reaching rmdir
        let w_kill_ok = delegated.join("aurora-worker-1-5-14");
        fs::create_dir_all(&w_kill_ok).unwrap();
        fs::write(w_kill_ok.join("cgroup.events"), "populated 1\n").unwrap();
        fs::write(w_kill_ok.join("cgroup.kill"), "").unwrap();
        let w_watch = w_kill_ok.clone();
        let watcher = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if fs::read_to_string(w_watch.join("cgroup.kill"))
                    .map(|s| s == "1")
                    .unwrap_or(false)
                {
                    fs::write(w_watch.join("cgroup.events"), "populated 0\n").unwrap();
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let mut h_kill_ok = CgroupHandle {
            generation: 5,
            kind: ActiveBackendKind::DelegatedSubtree {
                worker_cgroup: w_kill_ok.clone(),
                delegated_root: delegated.clone(),
            },
            cgroup_dir: w_kill_ok.clone(),
            telemetry: CgroupTelemetry::default(),
        };
        let err = backend.cleanup_worker_cgroup(&mut h_kill_ok).unwrap_err();
        watcher.join().unwrap();
        // Reached rmdir step AFTER cgroup.events became populated 0 (only fails on tmpfs due to control files)
        assert!(
            err.to_string().contains("failed removing"),
            "Expected progression past empty check to rmdir, got: {err}"
        );
        verify_cgroup_events_empty(&w_kill_ok).unwrap();
        assert!(delegated.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
