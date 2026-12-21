//! Configuration for aurora-ai daemon runtime, sandbox isolation modes, cgroup limits, and worker supervisor.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Operational security mode governing cgroup v2 and launcher sandbox enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    /// Production default: mandates cgroup v2 containment (`systemd >= 253` or valid delegated
    /// subtree) plus Phase 1/2 kernel confinement. Never auto-degrades to permissive.
    #[default]
    Strict,
    /// Explicit opt-in when cgroup v2 containment is unavailable or disabled. Retains all
    /// Phase 1/2 kernel confinement and surfaces `WorkerStatus::RunningDegradedIsolation`.
    Permissive,
}

/// Resource containment parameters applied to each per-worker cgroup v2 unit/subtree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupLimits {
    /// Hard physical/kernel memory ceiling (`memory.max` / `MemoryMax`, default `512 MiB`).
    pub memory_max: u64,
    /// Swap ceiling (`memory.swap.max` / `MemorySwapMax`, default `0`).
    pub memory_swap_max: u64,
    /// CPU bandwidth quota per period in microseconds (`cpu.max` quota, default `100_000` us).
    pub cpu_quota_us: u64,
    /// CPU bandwidth period in microseconds (`cpu.max` period / `CPUQuotaPeriodUSec`, default `100_000` us).
    pub cpu_period_us: u64,
    /// Maximum kernel tasks/threads (`pids.max` / `TasksMax`, default `32`).
    pub pids_max: u64,
    /// Scratch `/tmp` tmpfs ceiling inside the sandbox in bytes (default `128 MiB`).
    pub tmpfs_scratch_bytes: u64,
}

impl Default for CgroupLimits {
    fn default() -> Self {
        Self {
            memory_max: 512 * 1024 * 1024,          // 512 MiB
            memory_swap_max: 0,                     // Swap disabled
            cpu_quota_us: 100_000,                  // 100 ms per 100 ms = 100% of 1 CPU
            cpu_period_us: 100_000,                 // 100 ms period
            pids_max: 32,                           // 32 tasks/threads
            tmpfs_scratch_bytes: 128 * 1024 * 1024, // 128 MiB
        }
    }
}

impl CgroupLimits {
    /// Converts `(cpu_quota_us, cpu_period_us)` into systemd `CPUQuotaPerSecUSec` (`uint64`).
    pub fn cpu_quota_per_sec_usec(&self) -> u64 {
        let period = self.cpu_period_us.max(1) as u128;
        let scaled = (self.cpu_quota_us as u128).saturating_mul(1_000_000) / period;
        scaled.min(u64::MAX as u128) as u64
    }
}

/// Explicitly test-only spawner modes for controlled Phase 3 probes and legacy M9 test scripts.
///
/// Production `Strict` mode forbids arbitrary worker commands and always launches the confined
/// native launcher.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub enum TestSpawnerConfig {
    /// Controlled in-tree probe executable invoked strictly through `aurora-worker-launcher`.
    LauncherProbe {
        probe_exe: PathBuf,
        probe_args: Vec<String>,
        expected_exec_path: Option<PathBuf>,
        simulate_exec_failure: bool,
    },
    /// Legacy M5–M9 direct command spawner (explicitly test-only; refused in `SandboxMode::Strict`).
    LegacyUnconfinedCommand(Vec<String>),
}

/// Configuration options for the worker supervisor.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Filesystem path to the private Unix domain socket (retained for backward compatibility).
    pub socket_path: PathBuf,
    /// Working directory for worker spawn (defaults to current dir).
    pub working_dir: Option<PathBuf>,
    /// Sandbox directory used for demo filesystem capability scope checks.
    pub demo_sandbox_path: PathBuf,
    /// Maximum duration to wait for worker startup sync and IPC handshake completion.
    pub handshake_timeout: Duration,
    /// Per-I/O inactivity timeout on the established IPC socket.
    pub socket_timeout: Duration,
    /// Absolute monotonic deadline governing an entire active reasoning turn (distinct from
    /// per-I/O `socket_timeout`). Incoming bytes NEVER extend `turn_timeout`.
    ///
    /// Default rationale: M8 baselines measured stub turn latencies of 0.061 ms–1.19 ms (median)
    /// with up to `max_proposals_per_turn = 20` proposals and `socket_timeout = 5s` per I/O.
    /// `15s` (`3 × socket_timeout`) accommodates multi-proposal turns under CPU contention while
    /// bounding slowloris stalls deterministically.
    pub turn_timeout: Duration,
    /// Maximum number of capability proposals permitted in a single turn (defaults to 20).
    pub max_proposals_per_turn: usize,
    /// Maximum number of consecutive failed replacement attempts before transitioning to Degraded (defaults to 3).
    pub max_consecutive_restarts: usize,
    /// Base duration for exponential backoff between replacement restart attempts (defaults to 50ms).
    pub restart_backoff_base: Duration,
    /// Minimum continuous healthy duration (in Ready or Busy) required to reset the restart counter (defaults to 10s).
    pub healthy_reset_window: Duration,
    /// Whether to enable Linux signalfd-based signal handling for SIGINT and SIGTERM (defaults to true).
    pub enable_signal_handling: bool,
    /// Operational sandbox enforcement mode (defaults to `SandboxMode::Strict`).
    pub sandbox_mode: SandboxMode,
    /// Host application bundle parent directory containing `worker/` (`<app_dir>/worker` is
    /// mounted read-only at `/app/worker` in production mode). When `None`, production mode
    /// discovers candidates via `WorkerSupervisor::resolve_app_dir()`; when `Some`, the path
    /// is authoritative and never falls back. Never falls back to `working_dir`.
    pub app_dir: Option<PathBuf>,
    /// Explicit override path for the `aurora-worker-launcher` binary.
    pub launcher_path: Option<PathBuf>,
    /// Cgroup v2 resource containment limits.
    pub cgroup_limits: CgroupLimits,
    /// Explicit delegated cgroup v2 subtree path when managing direct cgroups without systemd.
    pub delegated_cgroup_root: Option<PathBuf>,
    /// Optional explicit D-Bus address override (used by mock D-Bus peer tests).
    #[doc(hidden)]
    pub dbus_address_override: Option<String>,
    /// Optional explicit systemd D-Bus timeout override (defaults to `DBUS_SIGNALS_TIMEOUT`).
    #[doc(hidden)]
    pub dbus_timeout_override: Option<Duration>,
    /// Optional diagnostic recorder for best-effort cleanup warnings during `Drop`.
    #[doc(hidden)]
    pub cleanup_diagnostic_sink: Option<Arc<Mutex<Vec<String>>>>,
    /// Optional test-only spawner configuration (`None` in all production paths).
    #[doc(hidden)]
    pub test_spawner: Option<TestSpawnerConfig>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        let unique_id = std::process::id();
        let socket_path = std::env::temp_dir().join(format!("aurora-ai-{unique_id}.sock"));
        let demo_sandbox_path = std::env::temp_dir().join("aurora-demo");
        Self {
            socket_path,
            working_dir: None,
            demo_sandbox_path,
            handshake_timeout: Duration::from_secs(5),
            socket_timeout: Duration::from_secs(5),
            turn_timeout: Duration::from_secs(15),
            max_proposals_per_turn: 20,
            max_consecutive_restarts: 3,
            restart_backoff_base: Duration::from_millis(50),
            healthy_reset_window: Duration::from_secs(10),
            enable_signal_handling: true,
            sandbox_mode: SandboxMode::Strict,
            app_dir: None,
            launcher_path: None,
            cgroup_limits: CgroupLimits::default(),
            delegated_cgroup_root: None,
            dbus_address_override: None,
            dbus_timeout_override: None,
            cleanup_diagnostic_sink: None,
            test_spawner: None,
        }
    }
}

impl SupervisorConfig {
    /// Creates a configuration with a custom socket path.
    pub fn with_socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.socket_path = path.into();
        self
    }

    /// Sets custom working directory for worker spawn.
    pub fn with_working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    /// Sets custom sandbox directory path.
    pub fn with_demo_sandbox_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.demo_sandbox_path = path.into();
        self
    }

    /// Sets custom handshake timeout.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Sets read/write per-I/O inactivity timeout on the established IPC socket.
    pub fn with_socket_timeout(mut self, timeout: Duration) -> Self {
        self.socket_timeout = timeout;
        self
    }

    /// Sets the absolute monotonic active-turn deadline (distinct from `socket_timeout`).
    pub fn with_turn_timeout(mut self, timeout: Duration) -> Self {
        self.turn_timeout = timeout;
        self
    }

    /// Sets maximum number of capability proposals permitted in a single turn.
    pub fn with_max_proposals_per_turn(mut self, max: usize) -> Self {
        self.max_proposals_per_turn = max;
        self
    }

    /// Sets maximum number of consecutive replacement restart attempts.
    pub fn with_max_consecutive_restarts(mut self, max: usize) -> Self {
        self.max_consecutive_restarts = max;
        self
    }

    /// Sets base backoff duration between restart attempts.
    pub fn with_restart_backoff_base(mut self, duration: Duration) -> Self {
        self.restart_backoff_base = duration;
        self
    }

    /// Sets continuous healthy duration required to reset the restart counter.
    pub fn with_healthy_reset_window(mut self, duration: Duration) -> Self {
        self.healthy_reset_window = duration;
        self
    }

    /// Sets whether signalfd-based signal handling is enabled.
    pub fn with_signal_handling(mut self, enabled: bool) -> Self {
        self.enable_signal_handling = enabled;
        self
    }

    /// Sets the sandbox isolation enforcement mode.
    pub fn with_sandbox_mode(mut self, mode: SandboxMode) -> Self {
        self.sandbox_mode = mode;
        self
    }

    /// Sets an authoritative host application bundle directory containing `worker/`.
    pub fn with_app_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.app_dir = Some(dir.into());
        self
    }

    /// Returns `true` if an explicit application bundle directory was configured.
    pub fn has_explicit_app_dir(&self) -> bool {
        self.app_dir.is_some()
    }

    /// Sets an explicit path to the `aurora-worker-launcher` binary.
    pub fn with_launcher_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.launcher_path = Some(path.into());
        self
    }

    /// Sets cgroup v2 resource containment limits.
    pub fn with_cgroup_limits(mut self, limits: CgroupLimits) -> Self {
        self.cgroup_limits = limits;
        self
    }

    /// Sets an explicit delegated cgroup v2 subtree path.
    pub fn with_delegated_cgroup_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.delegated_cgroup_root = Some(path.into());
        self
    }

    /// Test-only: overrides the systemd D-Bus address (e.g., mock D-Bus peer socket).
    #[doc(hidden)]
    pub fn with_dbus_address_override(mut self, addr: impl Into<String>) -> Self {
        self.dbus_address_override = Some(addr.into());
        self
    }

    /// Test-only: overrides the systemd D-Bus timeout for bounded JobRemoved / method tests.
    #[doc(hidden)]
    pub fn with_dbus_timeout_override(mut self, timeout: Duration) -> Self {
        self.dbus_timeout_override = Some(timeout);
        self
    }

    /// Test-only: records Drop-path cleanup diagnostics for assertion in tests.
    #[doc(hidden)]
    pub fn with_cleanup_diagnostic_sink(mut self, sink: Arc<Mutex<Vec<String>>>) -> Self {
        self.cleanup_diagnostic_sink = Some(sink);
        self
    }

    /// Test-only: runs the controlled in-tree `aurora-dummy-probe` harness through `aurora-worker-launcher`.
    #[doc(hidden)]
    pub fn with_test_probe_harness(
        mut self,
        probe_exe: impl Into<PathBuf>,
        probe_args: Vec<String>,
    ) -> Self {
        self.test_spawner = Some(TestSpawnerConfig::LauncherProbe {
            probe_exe: probe_exe.into(),
            probe_args,
            expected_exec_path: None,
            simulate_exec_failure: false,
        });
        self
    }

    /// Test-only: overrides the expected executable path or simulates post-readiness `execve()` failure.
    #[doc(hidden)]
    pub fn with_test_probe_exec_override(
        mut self,
        expected_exec_path: Option<PathBuf>,
        simulate_exec_failure: bool,
    ) -> Self {
        if let Some(TestSpawnerConfig::LauncherProbe {
            expected_exec_path: ref mut exp,
            simulate_exec_failure: ref mut sim,
            ..
        }) = self.test_spawner
        {
            *exp = expected_exec_path;
            *sim = simulate_exec_failure;
        }
        self
    }

    /// Test-only: configures a legacy direct command for M5–M9 integration tests.
    /// Rejected unconditionally under `SandboxMode::Strict`.
    #[doc(hidden)]
    pub fn with_test_legacy_worker_command(mut self, cmd: Vec<String>) -> Self {
        self.test_spawner = Some(TestSpawnerConfig::LegacyUnconfinedCommand(cmd));
        self
    }

    /// Test-only: updates the legacy direct command during M9 test runs.
    #[doc(hidden)]
    pub fn set_test_legacy_worker_command(&mut self, cmd: Vec<String>) {
        self.test_spawner = Some(TestSpawnerConfig::LegacyUnconfinedCommand(cmd));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_app_dir_config_distinguishes_explicit_from_auto_discovery() {
        let default_cfg = SupervisorConfig::default();
        assert!(default_cfg.app_dir.is_none());
        assert!(!default_cfg.has_explicit_app_dir());

        let explicit_cfg = SupervisorConfig::default().with_app_dir("/opt/aurora/bundle");
        assert_eq!(
            explicit_cfg.app_dir.as_deref(),
            Some(Path::new("/opt/aurora/bundle"))
        );
        assert!(explicit_cfg.has_explicit_app_dir());
    }
}
