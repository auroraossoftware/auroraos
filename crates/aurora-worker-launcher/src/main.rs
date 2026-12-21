//! Standalone trusted launcher binary entry point.
//!
//! Sequential execution flow:
//! 1. CLI parsing (strict mode default, startup gate FD, controlled test-probe mode).
//! 2. Capture supervisor PPID, install `PR_SET_PDEATHSIG(SIGKILL)`, verify PPID unchanged.
//! 3. Initialize signal context via signalfd (relocated to FD >= 10).
//! 4. Pause at Cgroup startup gate (mandatory in strict mode).
//! 5. Redirect FD 1 to `/dev/null` in normal mode (stdout preserved only in controlled Phase 1 test mode).
//! 6. Capture host UID/GID, unshare user namespace, and configure UID/GID mapping with setgroups denial.
//! 7. Unshare network namespace (loopback remains DOWN).
//! 8. Unshare PID namespace (prepares worker child to become PID 1).
//! 9. Establish two-way parent-death pipes (staged >= 10, relocated to FDs 6..=9).
//! 10. fork() worker child:
//!    - Launcher: closes FD 0, executes Stage 1 early handshake & Stage 2 final handshake
//!      (polling signalfd alongside c2l_r and reaping via blocking waitpid on pipe EOF),
//!      then enters proxy reaping loop.
//!    - Child (PID 1): installs PR_SET_PDEATHSIG(SIGKILL) immediately post-fork, restores signal mask,
//!      completes Stage 1 early handshake before potentially blocking setup, unshares mount ns,
//!      verifies setup caps, captures cap_last_cap, builds rootfs (with full subtree ro/nosuid/nodev
//!      verification), purges caps, locks security posture + verifies PR_GET_DUMPABLE == 0,
//!      re-arms PDEATHSIG and completes Stage 2 handshake, purges FDs >= 3, restores SIGPIPE, and execs.

use aurora_worker_launcher::caps::{
    apply_security_locks, apply_worker_rlimits, get_cap_last_cap, purge_all_capabilities,
    verify_setup_capabilities_effective,
};
use aurora_worker_launcher::idmap::configure_default_idmap;
use aurora_worker_launcher::landlock::apply_landlock;
use aurora_worker_launcher::ns::{
    unshare_mount_ns, unshare_net_ns, unshare_pid_ns, unshare_user_ns,
};
use aurora_worker_launcher::pdeath::{
    create_pdeath_pipes, ensure_sigpipe_ignored, install_pdeathsig_sigkill, HandshakeOutcome,
    PdeathChild, PdeathLauncher, PdeathPausePoint, PdeathTestHook,
};
use aurora_worker_launcher::reaper::SignalContext;
use aurora_worker_launcher::rootfs::{
    construct_and_pivot_rootfs_for_mode_with_tmpfs, create_unique_sandbox_root, purge_fds_except,
    purge_setup_fds, validate_and_pin_worker_bundle, validate_sandbox_root,
    validate_tmpfs_scratch_bytes, RootfsTarget, DEFAULT_TMPFS_SCRATCH_BYTES,
};
use aurora_worker_launcher::seccomp::{assert_single_threaded, install_stage1_filter};
use aurora_worker_launcher::sync::{
    write_sync_frame_atomic, SyncMessage, FAILURE_STAGE_EXEC_HANDOFF, FAILURE_STAGE_PRE_READINESS,
};
use aurora_worker_launcher::{LauncherError, ERR_EXEC_FAILED, ERR_PDEATH_FAILED};
use std::env;
use std::ffi::{CString, OsStr};
use std::fs;
use std::os::unix::io::RawFd;
use std::path::PathBuf;
use std::process;

const FD_WORKER_IPC: RawFd = 0;
const FD_WORKER_STDERR: RawFd = 2;
const FD_PRODUCTION_SYNC: RawFd = 3;
const FD_PRODUCTION_CGROUP_GATE: RawFd = 4;
const FD_PRODUCTION_BOOT_ACK: RawFd = 5;
const RESERVED_PDEATH_FDS: std::ops::RangeInclusive<RawFd> = 6..=9;
const RESERVED_ARCHITECTURAL_FDS: std::ops::RangeInclusive<RawFd> = 0..=9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestedMode {
    Production,
    LauncherProbe,
}

enum LaunchMode {
    Production {
        app_dir: PathBuf,
    },
    LauncherProbe {
        probe_exe: PathBuf,
        probe_args: Vec<String>,
        app_dir: Option<PathBuf>,
        force_mount_fallback: bool,
        simulate_exec_failure: bool,
        pdeath_hook: Option<PdeathTestHook>,
    },
}

struct LauncherConfig {
    strict_mode: bool,
    cgroup_gate_fd: Option<RawFd>,
    gate_ready_fd: Option<RawFd>,
    sync_fd: Option<RawFd>,
    boot_ack_fd: Option<RawFd>,
    sandbox_root: Option<PathBuf>,
    tmpfs_scratch_bytes: u64,
    mode: LaunchMode,
}

fn max_usable_fd_limit() -> u64 {
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 && rlim.rlim_cur > 0 {
        if rlim.rlim_cur == libc::RLIM_INFINITY {
            return RawFd::MAX as u64;
        }
        return (rlim.rlim_cur as u64).min(RawFd::MAX as u64);
    }
    let open_max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    if open_max > 0 {
        (open_max as u64).min(RawFd::MAX as u64)
    } else {
        1024
    }
}

fn set_unique_arg<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), LauncherError> {
    if slot.is_some() {
        return Err(LauncherError::InvalidArgs(format!(
            "Duplicate singleton argument '{flag}' specified"
        )));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_fd_arg(flag: &str, val: Option<String>) -> Result<RawFd, LauncherError> {
    let s = val.ok_or_else(|| LauncherError::InvalidArgs(format!("Missing value for {flag}")))?;
    let fd = s.parse::<RawFd>().map_err(|_| {
        LauncherError::InvalidArgs(format!("Invalid file descriptor '{s}' for {flag}"))
    })?;
    if fd < 0 {
        return Err(LauncherError::InvalidArgs(format!(
            "Negative file descriptor {fd} for {flag}"
        )));
    }
    let limit = max_usable_fd_limit();
    if (fd as u64) >= limit {
        return Err(LauncherError::InvalidArgs(format!(
            "File descriptor {fd} for {flag} is outside usable descriptor range 0..{limit}"
        )));
    }
    Ok(fd)
}

fn parse_cli_args() -> Result<LauncherConfig, LauncherError> {
    parse_cli_args_from(env::args().skip(1))
}

fn require_non_flag_value(flag: &str, val: Option<String>) -> Result<String, LauncherError> {
    let s = val.ok_or_else(|| LauncherError::InvalidArgs(format!("Missing value for {flag}")))?;
    if s.is_empty() || s.starts_with('-') {
        return Err(LauncherError::InvalidArgs(format!(
            "Invalid value '{s}' for {flag}"
        )));
    }
    Ok(s)
}

fn parse_cli_args_from<I>(iter: I) -> Result<LauncherConfig, LauncherError>
where
    I: IntoIterator<Item = String>,
{
    let mut args = iter.into_iter();
    let mut strict_flag: Option<bool> = None;
    let mut requested_mode: Option<RequestedMode> = None;
    let mut cgroup_gate_fd = None;
    let mut gate_ready_fd = None;
    let mut sync_fd = None;
    let mut boot_ack_fd = None;
    let mut sandbox_root = None;
    let mut tmpfs_scratch_bytes_arg: Option<u64> = None;
    let mut app_dir = None;
    let mut probe_exe = None;
    let mut probe_args = Vec::new();
    let mut force_mount_fallback = false;
    let mut simulate_exec_failure = false;
    let mut pdeath_pause: Option<PdeathPausePoint> = None;
    let mut pdeath_ack_fd: Option<RawFd> = None;
    let mut pdeath_go_fd: Option<RawFd> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--permissive" => {
                if strict_flag.is_some() {
                    return Err(LauncherError::InvalidArgs(
                        "Conflicting or duplicate --strict/--permissive flag specified".to_string(),
                    ));
                }
                strict_flag = Some(false);
            }
            "--strict" => {
                if strict_flag.is_some() {
                    return Err(LauncherError::InvalidArgs(
                        "Conflicting or duplicate --strict/--permissive flag specified".to_string(),
                    ));
                }
                strict_flag = Some(true);
            }
            "--mode" => {
                let val = require_non_flag_value("--mode", args.next())?;
                let parsed_mode = match val.as_str() {
                    "production" => RequestedMode::Production,
                    "launcher-probe" => RequestedMode::LauncherProbe,
                    other => {
                        return Err(LauncherError::InvalidArgs(format!(
                            "Unsupported --mode '{other}' (expected 'production' or 'launcher-probe')"
                        )));
                    }
                };
                set_unique_arg(&mut requested_mode, parsed_mode, "--mode")?;
            }
            "--cgroup-gate-fd" => {
                let fd = parse_fd_arg("--cgroup-gate-fd", args.next())?;
                set_unique_arg(&mut cgroup_gate_fd, fd, "--cgroup-gate-fd")?;
            }
            "--gate-ready-fd" => {
                let fd = parse_fd_arg("--gate-ready-fd", args.next())?;
                set_unique_arg(&mut gate_ready_fd, fd, "--gate-ready-fd")?;
            }
            "--sync-fd" => {
                let fd = parse_fd_arg("--sync-fd", args.next())?;
                set_unique_arg(&mut sync_fd, fd, "--sync-fd")?;
            }
            "--boot-ack-fd" => {
                let fd = parse_fd_arg("--boot-ack-fd", args.next())?;
                set_unique_arg(&mut boot_ack_fd, fd, "--boot-ack-fd")?;
            }
            "--sandbox-root" => {
                let p = require_non_flag_value("--sandbox-root", args.next())?;
                set_unique_arg(&mut sandbox_root, PathBuf::from(p), "--sandbox-root")?;
            }
            "--tmpfs-scratch-bytes" => {
                let raw = require_non_flag_value("--tmpfs-scratch-bytes", args.next())?;
                let parsed = raw.parse::<u64>().map_err(|_| {
                    LauncherError::InvalidArgs(format!(
                        "Invalid byte count '{raw}' for --tmpfs-scratch-bytes"
                    ))
                })?;
                let validated = validate_tmpfs_scratch_bytes(parsed)?;
                set_unique_arg(
                    &mut tmpfs_scratch_bytes_arg,
                    validated,
                    "--tmpfs-scratch-bytes",
                )?;
            }
            "--app-dir" => {
                let p = require_non_flag_value("--app-dir", args.next())?;
                set_unique_arg(&mut app_dir, PathBuf::from(p), "--app-dir")?;
            }
            "--test-probe-exe" => {
                let p = args.next().ok_or_else(|| {
                    LauncherError::InvalidArgs("Missing path for --test-probe-exe".to_string())
                })?;
                let pb = PathBuf::from(p);
                // Strictly restrict test-probe mode to the controlled aurora-dummy-probe binary
                if pb.file_name() != Some(OsStr::new("aurora-dummy-probe")) {
                    return Err(LauncherError::InvalidArgs(format!(
                        "--test-probe-exe is restricted strictly to 'aurora-dummy-probe', got: {}",
                        pb.display()
                    )));
                }
                set_unique_arg(&mut probe_exe, pb, "--test-probe-exe")?;
            }
            "--test-force-mount-fallback" => {
                force_mount_fallback = true;
            }
            "--test-simulate-exec-failure" => {
                simulate_exec_failure = true;
            }
            "--test-pdeath-pause" => {
                let s = args.next().ok_or_else(|| {
                    LauncherError::InvalidArgs("Missing stage for --test-pdeath-pause".to_string())
                })?;
                let parsed = PdeathPausePoint::parse(&s)?;
                set_unique_arg(&mut pdeath_pause, parsed, "--test-pdeath-pause")?;
            }
            "--test-pdeath-ack-fd" => {
                let fd = parse_fd_arg("--test-pdeath-ack-fd", args.next())?;
                set_unique_arg(&mut pdeath_ack_fd, fd, "--test-pdeath-ack-fd")?;
            }
            "--test-pdeath-go-fd" => {
                let fd = parse_fd_arg("--test-pdeath-go-fd", args.next())?;
                set_unique_arg(&mut pdeath_go_fd, fd, "--test-pdeath-go-fd")?;
            }
            "--test-probe-args" => {
                if probe_exe.is_none() {
                    return Err(LauncherError::InvalidArgs(
                        "--test-probe-args requires --test-probe-exe".to_string(),
                    ));
                }
                for remaining in args.by_ref() {
                    probe_args.push(remaining);
                }
                break;
            }
            other => {
                return Err(LauncherError::InvalidArgs(format!(
                    "Unrecognized or unsupported argument: '{other}'"
                )));
            }
        }
    }

    let has_test_only_flags = force_mount_fallback
        || simulate_exec_failure
        || pdeath_pause.is_some()
        || pdeath_ack_fd.is_some()
        || pdeath_go_fd.is_some();

    if has_test_only_flags && probe_exe.is_none() {
        return Err(LauncherError::InvalidArgs(
            "Test-only flags require --test-probe-exe".to_string(),
        ));
    }

    if (pdeath_ack_fd.is_some() || pdeath_go_fd.is_some()) && pdeath_pause.is_none() {
        return Err(LauncherError::InvalidArgs(
            "--test-pdeath-ack-fd / --test-pdeath-go-fd require --test-pdeath-pause".to_string(),
        ));
    }

    let pdeath_hook = pdeath_pause.map(|pause_point| PdeathTestHook {
        pause_point,
        ack_fd: pdeath_ack_fd,
        go_fd: pdeath_go_fd,
    });

    let strict_mode = strict_flag.unwrap_or(true);
    let tmpfs_scratch_bytes = tmpfs_scratch_bytes_arg.unwrap_or(DEFAULT_TMPFS_SCRATCH_BYTES);

    // In strict mode, if no gate FD was explicitly passed, default to FD 4 (supervisor convention)
    if strict_mode && cgroup_gate_fd.is_none() {
        cgroup_gate_fd = Some(FD_PRODUCTION_CGROUP_GATE);
    }

    let resolved_req_mode = match requested_mode {
        Some(m) => m,
        None => {
            if probe_exe.is_some() {
                RequestedMode::LauncherProbe
            } else {
                return Err(LauncherError::InvalidArgs(
                    "Missing explicit --mode ('production' with --app-dir, or 'launcher-probe' with --test-probe-exe)"
                        .to_string(),
                ));
            }
        }
    };

    let effective_mode = match resolved_req_mode {
        RequestedMode::Production => {
            if probe_exe.is_some() || !probe_args.is_empty() || has_test_only_flags {
                return Err(LauncherError::InvalidArgs(
                    "Production mode forbids --test-probe-* and test-only flags".to_string(),
                ));
            }
            match sync_fd {
                Some(FD_PRODUCTION_SYNC) => {}
                Some(other) => {
                    return Err(LauncherError::InvalidArgs(format!(
                        "--mode production requires fixed --sync-fd {FD_PRODUCTION_SYNC}, got {other}"
                    )));
                }
                None => {
                    return Err(LauncherError::InvalidArgs(format!(
                        "--mode production requires --sync-fd {FD_PRODUCTION_SYNC}"
                    )));
                }
            }
            match boot_ack_fd {
                Some(FD_PRODUCTION_BOOT_ACK) => {}
                Some(other) => {
                    return Err(LauncherError::InvalidArgs(format!(
                        "--mode production requires fixed --boot-ack-fd {FD_PRODUCTION_BOOT_ACK}, got {other}"
                    )));
                }
                None => {
                    return Err(LauncherError::InvalidArgs(format!(
                        "--mode production requires --boot-ack-fd {FD_PRODUCTION_BOOT_ACK}"
                    )));
                }
            }
            if let Some(fd) = cgroup_gate_fd {
                if fd != FD_PRODUCTION_CGROUP_GATE {
                    return Err(LauncherError::InvalidArgs(format!(
                        "--mode production requires fixed --cgroup-gate-fd {FD_PRODUCTION_CGROUP_GATE} (reserved even in --permissive), got {fd}"
                    )));
                }
            }
            if let Some(fd) = gate_ready_fd {
                if RESERVED_ARCHITECTURAL_FDS.contains(&fd) {
                    return Err(LauncherError::InvalidArgs(format!(
                        "--mode production --gate-ready-fd ({fd}) must not occupy reserved descriptors 0..=9"
                    )));
                }
            }
            let Some(dir) = app_dir else {
                return Err(LauncherError::InvalidArgs(
                    "--mode production requires --app-dir".to_string(),
                ));
            };
            LaunchMode::Production { app_dir: dir }
        }
        RequestedMode::LauncherProbe => {
            let Some(p_exe) = probe_exe else {
                return Err(LauncherError::InvalidArgs(
                    "--mode launcher-probe requires --test-probe-exe".to_string(),
                ));
            };
            for (name, opt_fd) in [
                ("--sync-fd", sync_fd),
                ("--boot-ack-fd", boot_ack_fd),
                ("--test-pdeath-ack-fd", pdeath_ack_fd),
                ("--test-pdeath-go-fd", pdeath_go_fd),
            ] {
                if let Some(fd) = opt_fd {
                    if fd < 3 || RESERVED_PDEATH_FDS.contains(&fd) {
                        return Err(LauncherError::InvalidArgs(format!(
                            "{name} ({fd}) must be >= 3 and must not overlap reserved pdeath FDs 6..=9"
                        )));
                    }
                }
            }
            for (name, opt_fd) in [
                ("--gate-ready-fd", gate_ready_fd),
                ("--cgroup-gate-fd", cgroup_gate_fd),
            ] {
                if let Some(fd) = opt_fd {
                    if fd < 3 {
                        return Err(LauncherError::InvalidArgs(format!(
                            "{name} ({fd}) must be >= 3"
                        )));
                    }
                }
            }
            let live_fds = [
                ("--sync-fd", sync_fd),
                ("--boot-ack-fd", boot_ack_fd),
                ("--cgroup-gate-fd", cgroup_gate_fd),
                ("--gate-ready-fd", gate_ready_fd),
                ("--test-pdeath-ack-fd", pdeath_ack_fd),
                ("--test-pdeath-go-fd", pdeath_go_fd),
            ];
            for (i, (name_a, opt_a)) in live_fds.iter().enumerate() {
                if let Some(fd_a) = opt_a {
                    for (name_b, opt_b) in &live_fds[i + 1..] {
                        if let Some(fd_b) = opt_b {
                            if fd_a == fd_b {
                                return Err(LauncherError::InvalidArgs(format!(
                                    "{name_a} ({fd_a}) must not overlap {name_b}"
                                )));
                            }
                        }
                    }
                }
            }
            LaunchMode::LauncherProbe {
                probe_exe: p_exe,
                probe_args,
                app_dir,
                force_mount_fallback,
                simulate_exec_failure,
                pdeath_hook,
            }
        }
    };

    Ok(LauncherConfig {
        strict_mode,
        cgroup_gate_fd,
        gate_ready_fd,
        sync_fd,
        boot_ack_fd,
        sandbox_root,
        tmpfs_scratch_bytes,
        mode: effective_mode,
    })
}

fn build_exec_spec(mode: &LaunchMode) -> (&'static str, Vec<&str>) {
    match mode {
        LaunchMode::Production { .. } => (
            "/usr/bin/python3",
            vec![
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "/app/worker/bootstrap.py",
            ],
        ),
        LaunchMode::LauncherProbe {
            probe_args,
            simulate_exec_failure,
            ..
        } => {
            let exec_path = if *simulate_exec_failure {
                "/probe_bin/nonexistent_probe_target"
            } else {
                "/probe_bin/probe_target"
            };
            let mut argv = Vec::with_capacity(1 + probe_args.len());
            argv.push(exec_path);
            for arg in probe_args {
                argv.push(arg.as_str());
            }
            (exec_path, argv)
        }
    }
}

/// Redirects an explicit target FD (`1` for stdout or `2` for parent stderr close) to `/dev/null`.
fn redirect_fd_to_dev_null(target_fd: RawFd) -> Result<(), LauncherError> {
    let dev_null = CString::new("/dev/null").map_err(|e| LauncherError::Io(e.into()))?;
    let fd = unsafe { libc::open(dev_null.as_ptr(), libc::O_WRONLY) };
    if fd < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::Os("open(/dev/null, O_WRONLY)", errno));
    }
    if fd != target_fd {
        let ret = unsafe { libc::dup2(fd, target_fd) };
        unsafe { libc::close(fd) };
        if ret < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return Err(LauncherError::Os("dup2(/dev/null)", errno));
        }
    }
    Ok(())
}

/// Closes an optional file descriptor if present.
fn close_fd_opt(opt_fd: Option<RawFd>) {
    if let Some(fd) = opt_fd {
        unsafe { libc::close(fd) };
    }
}

/// Emits a terminal `SANDBOX_FAILED` frame (if `sync_fd` is set) and exits the worker child immediately.
fn fail_child_sync(
    sync_fd: Option<RawFd>,
    err_code: i32,
    failure_stage: u8,
    os_errno: i32,
    msg: &str,
) -> ! {
    if let Some(fd) = sync_fd {
        let _ = write_sync_frame_atomic(
            fd,
            &SyncMessage::SandboxFailed {
                err_code: err_code as u32,
                failure_stage,
                os_errno,
                diagnostic: msg.to_string(),
            },
        );
        unsafe { libc::close(fd) };
    }
    eprintln!("aurora-worker-child: {msg}");
    unsafe { libc::_exit(err_code) };
}

fn error_os_errno(err: &LauncherError) -> i32 {
    match err {
        LauncherError::Os(_, errno) => *errno,
        LauncherError::Io(e) => e.raw_os_error().unwrap_or(0),
        _ => 0,
    }
}

fn handle_launcher_handshake_result(
    res: Result<HandshakeOutcome, LauncherError>,
    signal_ctx: SignalContext,
    child_pid: libc::pid_t,
    sandbox_host_dir: &PathBuf,
) -> ! {
    match res {
        Ok(HandshakeOutcome::ChildTerminated(Some(status))) => {
            let _ = fs::remove_dir(sandbox_host_dir);
            signal_ctx.mirror_exit_status(status);
        }
        Ok(HandshakeOutcome::ChildTerminated(None)) => {
            signal_ctx.reap_blocking_and_mirror(child_pid, sandbox_host_dir);
        }
        Ok(HandshakeOutcome::Completed) => unreachable!(),
        Err(e) => {
            eprintln!("aurora-worker-launcher: parent-death handshake failed: {e}");
            unsafe { libc::kill(child_pid, libc::SIGKILL) };
            let mut status: libc::c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(child_pid, &mut status, 0) };
                if r == child_pid {
                    break;
                }
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno != libc::EINTR {
                    break;
                }
            }
            let _ = fs::remove_dir(sandbox_host_dir);
            process::exit(ERR_PDEATH_FAILED);
        }
    }
}

fn require_open_fd(fd: RawFd, label: &str) -> Result<(), LauncherError> {
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::InvalidArgs(format!(
            "Required production descriptor {label} (FD {fd}) is not valid/open (errno {errno})"
        )));
    }
    Ok(())
}

/// Validates before any namespace, gate, or fork work that all externally supplied
/// production descriptors (`0`, `2`, `3`, active `4`, `5`, and optional `>= 10` gate-ready FD)
/// are valid open file descriptors in the launcher process.
fn validate_production_descriptors_open(config: &LauncherConfig) -> Result<(), LauncherError> {
    if !matches!(config.mode, LaunchMode::Production { .. }) {
        return Ok(());
    }
    require_open_fd(FD_WORKER_IPC, "worker IPC")?;
    require_open_fd(FD_WORKER_STDERR, "worker stderr")?;
    if let Some(fd) = config.sync_fd {
        require_open_fd(fd, "--sync-fd")?;
    }
    if let Some(fd) = config.cgroup_gate_fd {
        require_open_fd(fd, "--cgroup-gate-fd")?;
    }
    if let Some(fd) = config.boot_ack_fd {
        require_open_fd(fd, "--boot-ack-fd")?;
    }
    if let Some(fd) = config.gate_ready_fd {
        require_open_fd(fd, "--gate-ready-fd")?;
    }
    Ok(())
}

fn main() {
    let config = match parse_cli_args() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("aurora-worker-launcher: {e}");
            process::exit(e.exit_code());
        }
    };

    if let Err(e) = validate_production_descriptors_open(&config) {
        eprintln!("aurora-worker-launcher: {e}");
        process::exit(e.exit_code());
    }

    // 1. Launcher-to-supervisor PDEATHSIG with PPID capture before & after to close the install race
    let expected_supervisor_ppid = unsafe { libc::getppid() };
    if let Err(e) = install_pdeathsig_sigkill() {
        eprintln!("aurora-worker-launcher: {e}");
        process::exit(ERR_PDEATH_FAILED);
    }
    let verified_supervisor_ppid = unsafe { libc::getppid() };
    if verified_supervisor_ppid != expected_supervisor_ppid {
        eprintln!(
            "aurora-worker-launcher: parent changed during PDEATHSIG setup ({expected_supervisor_ppid} -> {verified_supervisor_ppid})"
        );
        process::exit(ERR_PDEATH_FAILED);
    }

    // Explicitly set SIGPIPE=SIG_IGN rather than relying on Rust runtime behavior
    if let Err(e) = ensure_sigpipe_ignored() {
        eprintln!("aurora-worker-launcher: {e}");
        process::exit(ERR_PDEATH_FAILED);
    }

    // 2. Initialize signalfd context at FD >= 10 (blocking SIGTERM, SIGINT, SIGCHLD)
    let signal_ctx = match SignalContext::new() {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("aurora-worker-launcher: signal setup failed: {e}");
            process::exit(e.exit_code());
        }
    };

    // 3. Pause at Cgroup startup gate (mandatory in strict mode)
    if let Err(e) = signal_ctx.wait_at_startup_gate(
        config.cgroup_gate_fd,
        config.gate_ready_fd,
        config.strict_mode,
    ) {
        eprintln!("aurora-worker-launcher: startup gate error: {e}");
        match e {
            LauncherError::SignalTerminated(sig) => signal_ctx.raise_and_exit_signal(sig),
            other => process::exit(other.exit_code()),
        }
    }

    // 4. Redirect stdout (FD 1) to /dev/null in production mode (preserved only in LauncherProbe mode)
    if matches!(config.mode, LaunchMode::Production { .. }) {
        if let Err(e) = redirect_fd_to_dev_null(1) {
            eprintln!("aurora-worker-launcher: stdout redirect failed: {e}");
            process::exit(e.exit_code());
        }
    }

    // 5. Capture host UID/GID and validate/pin production worker bundle prior to unshare_user_ns()
    //    so true host UIDs (0 and host_uid) are visible and directory/file descriptors are pinned.
    let host_uid = unsafe { libc::getuid() };
    let host_gid = unsafe { libc::getgid() };
    let mut pre_validated_bundle = match &config.mode {
        LaunchMode::Production { app_dir } => {
            Some(validate_and_pin_worker_bundle(app_dir, host_uid))
        }
        LaunchMode::LauncherProbe { .. } => None,
    };

    if let Err(e) = unshare_user_ns() {
        eprintln!("aurora-worker-launcher: userns unshare failed: {e}");
        process::exit(e.exit_code());
    }
    if let Err(e) = configure_default_idmap(host_uid, host_gid) {
        eprintln!("aurora-worker-launcher: idmap configuration failed: {e}");
        process::exit(e.exit_code());
    }

    // 6. Unshare network namespace
    if let Err(e) = unshare_net_ns() {
        eprintln!("aurora-worker-launcher: netns unshare failed: {e}");
        process::exit(e.exit_code());
    }

    // 7. Unshare PID namespace
    if let Err(e) = unshare_pid_ns() {
        eprintln!("aurora-worker-launcher: pidns unshare failed: {e}");
        process::exit(e.exit_code());
    }

    // 8. Validate supervisor-supplied --sandbox-root or fall back to mkdtemp in standalone Phase 1/2 tests
    let sandbox_host_dir = match config.sandbox_root.as_deref() {
        Some(dir) => match validate_sandbox_root(dir) {
            Ok(valid) => valid,
            Err(e) => {
                eprintln!("aurora-worker-launcher: invalid --sandbox-root: {e}");
                process::exit(e.exit_code());
            }
        },
        None => match create_unique_sandbox_root() {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("aurora-worker-launcher: sandbox root creation failed: {e}");
                process::exit(e.exit_code());
            }
        },
    };

    // 9. Establish parent-death synchronization pipes (staged >= 10, relocated to 6..=9)
    let (pdeath_launcher, pdeath_child) = match create_pdeath_pipes() {
        Ok(pipes) => pipes,
        Err(e) => {
            let _ = fs::remove_dir(&sandbox_host_dir);
            eprintln!("aurora-worker-launcher: pdeath pipe creation failed: {e}");
            process::exit(e.exit_code());
        }
    };

    // 10. Fork worker child (becomes PID 1 in new PID namespace)
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let _ = fs::remove_dir(&sandbox_host_dir);
        eprintln!("aurora-worker-launcher: fork failed: errno {errno}");
        process::exit(1);
    }

    if child_pid > 0 {
        // --- LAUNCHER PARENT PROCESS ---
        drop(pre_validated_bundle.take());
        PdeathLauncher::close_child_ends();

        // Close worker-side IPC stream (FD 0), inherited stderr write-end (FD 2 -> /dev/null),
        // and boot-ack pipe write end immediately post-fork so only the worker holds them.
        unsafe {
            libc::close(0);
        }
        if redirect_fd_to_dev_null(2).is_err() {
            unsafe {
                libc::close(2);
            }
        }
        close_fd_opt(config.boot_ack_fd);

        let pdeath_hook_ref = match &config.mode {
            LaunchMode::LauncherProbe { pdeath_hook, .. } => pdeath_hook.as_ref(),
            LaunchMode::Production { .. } => None,
        };

        // Release child-only hook descriptors in launcher if hook belongs to child
        let launcher_hook = pdeath_hook_ref.and_then(|h| match h.pause_point {
            PdeathPausePoint::LauncherBeforeEarlyContinue
            | PdeathPausePoint::LauncherBeforeFinalContinue => Some(h),
            _ => {
                h.close_fds();
                None
            }
        });

        let sfd = signal_ctx.raw_fd();
        let mut sync_fd_closed = false;

        // Stage 1: Await TOKEN_EARLY_ARMED from blocked child, then emit WORKER_FORKED(Pw) and
        // close parent FD 3 strictly BEFORE releasing child via TOKEN_EARLY_CONTINUE.
        let early_res =
            pdeath_launcher.handshake_early_with_on_armed(sfd, child_pid, launcher_hook, || {
                if let Some(fd) = config.sync_fd {
                    let msg = SyncMessage::WorkerForked {
                        worker_pid: child_pid as u32,
                    };
                    let res = write_sync_frame_atomic(fd, &msg);
                    unsafe { libc::close(fd) };
                    sync_fd_closed = true;
                    if let Err(e) = res {
                        return Err(LauncherError::PdeathSync(format!(
                            "Failed writing WORKER_FORKED on sync_fd: {e}"
                        )));
                    }
                }
                Ok(())
            });

        match early_res {
            Ok(HandshakeOutcome::Completed) => {}
            other => {
                // Pre-barrier failure before TOKEN_EARLY_ARMED (or WORKER_FORKED write failure):
                // ensure parent FD 3 is closed without releasing child, then terminate/reap child.
                if !sync_fd_closed {
                    close_fd_opt(config.sync_fd);
                }
                if let Some(h) = launcher_hook {
                    h.close_fds();
                }
                handle_launcher_handshake_result(other, signal_ctx, child_pid, &sandbox_host_dir);
            }
        }

        // Stage 2: Authoritative post-credential/capability handshake
        match pdeath_launcher.handshake(sfd, child_pid, launcher_hook) {
            Ok(HandshakeOutcome::Completed) => {}
            other => {
                if let Some(h) = launcher_hook {
                    h.close_fds();
                }
                handle_launcher_handshake_result(other, signal_ctx, child_pid, &sandbox_host_dir);
            }
        }

        if let Some(h) = launcher_hook {
            h.close_fds();
        }

        // Enter proxy reaping and signal mirroring loop
        signal_ctx.proxy_reap_and_mirror(child_pid, &sandbox_host_dir);
    } else {
        // --- WORKER CHILD PROCESS (PID 1 in ns) ---
        // Pre-barrier phase: NEVER write to FD 3 before TOKEN_EARLY_CONTINUE releases us.
        PdeathChild::close_launcher_ends();

        let pdeath_hook_ref = match &config.mode {
            LaunchMode::LauncherProbe { pdeath_hook, .. } => pdeath_hook.as_ref(),
            LaunchMode::Production { .. } => None,
        };

        let child_hook = pdeath_hook_ref.and_then(|h| match h.pause_point {
            PdeathPausePoint::BeforeFirstPdeathsig
            | PdeathPausePoint::AfterFirstPdeathsig
            | PdeathPausePoint::BeforeEarlyContinue => Some(h),
            _ => {
                h.close_fds();
                None
            }
        });

        if let Some(h) = child_hook {
            if let Err(e) = h.trigger(PdeathPausePoint::BeforeFirstPdeathsig) {
                eprintln!("aurora-worker-child: pre-pdeathsig test hook failed: {e}");
                unsafe { libc::_exit(e.exit_code()) };
            }
        }

        // 1. Install PR_SET_PDEATHSIG(SIGKILL) immediately after fork, before mountns or rootfs
        if let Err(e) = install_pdeathsig_sigkill() {
            eprintln!("aurora-worker-child: initial PR_SET_PDEATHSIG failed: {e}");
            unsafe { libc::_exit(ERR_PDEATH_FAILED) };
        }

        // Restore default signal handling and unblock all signals (closes signalfd >= 10)
        // so launcher-forwarded SIGTERM kills child promptly during early setup/handshake.
        if let Err(e) = signal_ctx.restore_for_child() {
            eprintln!("aurora-worker-child: signal restore failed: {e}");
            unsafe { libc::_exit(e.exit_code()) };
        }

        if let Some(h) = child_hook {
            if let Err(e) = h.trigger(PdeathPausePoint::AfterFirstPdeathsig) {
                eprintln!("aurora-worker-child: post-pdeathsig test hook failed: {e}");
                unsafe { libc::_exit(e.exit_code()) };
            }
        }

        // 2. Stage 1 internal post-fork barrier: emit TOKEN_EARLY_ARMED and block on TOKEN_EARLY_CONTINUE
        if let Err(e) = pdeath_child.early_arm_and_handshake(child_hook) {
            eprintln!("aurora-worker-child: early pdeath handshake failed: {e}");
            unsafe { libc::_exit(e.exit_code()) };
        }

        if let Some(h) = child_hook {
            h.close_fds();
        }

        // --- POST-BARRIER PHASE (Parent has emitted WORKER_FORKED and closed parent FD 3) ---
        let cap_last_cap = get_cap_last_cap();

        if let Err(e) = unshare_mount_ns() {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("mountns unshare failed: {e}"),
            );
        }

        if let Err(e) = verify_setup_capabilities_effective() {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("setup caps missing: {e}"),
            );
        }

        let rootfs_target = match &config.mode {
            LaunchMode::Production { app_dir } => {
                let pinned_res = pre_validated_bundle.take().ok_or_else(|| {
                    LauncherError::RootfsAssembly(
                        "Missing pre-validated bundle state in production mode".to_string(),
                    )
                });
                let pinned_bundle = match pinned_res {
                    Ok(Ok(bundle)) => bundle,
                    Ok(Err(e)) | Err(e) => {
                        fail_child_sync(
                            config.sync_fd,
                            e.exit_code(),
                            FAILURE_STAGE_PRE_READINESS,
                            error_os_errno(&e),
                            &format!("application bundle validation failed: {e}"),
                        );
                    }
                };
                RootfsTarget::Production {
                    app_dir,
                    pinned_bundle: Box::new(pinned_bundle),
                }
            }
            LaunchMode::LauncherProbe {
                app_dir,
                probe_exe,
                force_mount_fallback,
                ..
            } => RootfsTarget::LauncherProbe {
                app_dir: app_dir.as_deref(),
                probe_exe,
                force_mount_fallback: *force_mount_fallback,
            },
        };

        let mut preserve_fds = Vec::with_capacity(2);
        if let Some(fd) = config.sync_fd {
            preserve_fds.push(fd);
        }
        if let Some(fd) = config.boot_ack_fd {
            preserve_fds.push(fd);
        }

        if let Err(e) = construct_and_pivot_rootfs_for_mode_with_tmpfs(
            config.strict_mode,
            &sandbox_host_dir,
            rootfs_target,
            &preserve_fds,
            config.tmpfs_scratch_bytes,
        ) {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("rootfs construction failed: {e}"),
            );
        }

        if let Err(e) = purge_all_capabilities(cap_last_cap) {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("capability purge failed: {e}"),
            );
        }

        if let Err(e) = apply_security_locks() {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("security locks failed: {e}"),
            );
        }

        if let Err(e) = pdeath_child.arm_and_handshake() {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("pdeath handshake failed: {e}"),
            );
        }

        // Selectively prune FDs >= 3, preserving only explicit --sync-fd and --boot-ack-fd
        if !preserve_fds.is_empty() {
            if let Some(fd) = config.boot_ack_fd {
                // Ensure boot_ack_fd remains open across execve (clear FD_CLOEXEC)
                if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
                    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    fail_child_sync(
                        config.sync_fd,
                        ERR_EXEC_FAILED,
                        FAILURE_STAGE_PRE_READINESS,
                        errno,
                        &format!("fcntl(boot_ack_fd, F_SETFD, 0) failed: errno {errno}"),
                    );
                }
            }
            purge_fds_except(3, &preserve_fds);
        } else {
            purge_setup_fds(3);
        }

        // Apply supplementary worker-child POSIX resource limits strictly after FD pruning
        if let Err(e) = apply_worker_rlimits() {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("worker rlimit failed: {e}"),
            );
        }

        if let Err(e) = SignalContext::restore_sigpipe_default() {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("{e}"),
            );
        }

        if let Err(e) = assert_single_threaded("pre-landlock confinement") {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("{e}"),
            );
        }

        let allow_probe_target = matches!(config.mode, LaunchMode::LauncherProbe { .. });
        let landlock_spec = match apply_landlock(allow_probe_target) {
            Ok(spec) => spec,
            Err(e) => {
                fail_child_sync(
                    config.sync_fd,
                    e.exit_code(),
                    FAILURE_STAGE_PRE_READINESS,
                    error_os_errno(&e),
                    &format!("landlock enforcement failed: {e}"),
                );
            }
        };

        if let Err(e) = install_stage1_filter() {
            fail_child_sync(
                config.sync_fd,
                e.exit_code(),
                FAILURE_STAGE_PRE_READINESS,
                error_os_errno(&e),
                &format!("seccomp stage 1 failed: {e}"),
            );
        }

        // Set FD_CLOEXEC on sync_fd strictly before SANDBOX_READY and execve()
        if let Some(fd) = config.sync_fd {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                fail_child_sync(
                    config.sync_fd,
                    ERR_EXEC_FAILED,
                    FAILURE_STAGE_PRE_READINESS,
                    errno,
                    &format!("fcntl(sync_fd, F_SETFD, FD_CLOEXEC) failed: errno {errno}"),
                );
            }
            if let Err(e) = write_sync_frame_atomic(
                fd,
                &SyncMessage::SandboxReady {
                    status_code: 0,
                    landlock_abi: landlock_spec.abi,
                },
            ) {
                unsafe { libc::close(fd) };
                eprintln!("aurora-worker-child: failed writing SANDBOX_READY: {e}");
                unsafe { libc::_exit(ERR_EXEC_FAILED) };
            }
        }

        let (exec_path, exec_arg_strs) = build_exec_spec(&config.mode);

        let mut exec_args = Vec::with_capacity(exec_arg_strs.len());
        for arg in exec_arg_strs {
            match CString::new(arg) {
                Ok(c) => exec_args.push(c),
                Err(_) => {
                    fail_child_sync(
                        config.sync_fd,
                        ERR_EXEC_FAILED,
                        FAILURE_STAGE_EXEC_HANDOFF,
                        libc::EINVAL,
                        "exec argument contains interior NUL",
                    );
                }
            }
        }
        let exec_c = exec_args[0].clone();

        let mut exec_argv: Vec<*const libc::c_char> =
            exec_args.iter().map(|s| s.as_ptr()).collect();
        exec_argv.push(std::ptr::null());

        let env_clean = [
            CString::new("PYTHONUNBUFFERED=1").unwrap(),
            CString::new("LC_ALL=C.UTF-8").unwrap(),
            CString::new("LANG=C.UTF-8").unwrap(),
        ];
        let mut envp: Vec<*const libc::c_char> = env_clean.iter().map(|s| s.as_ptr()).collect();
        envp.push(std::ptr::null());

        unsafe {
            libc::execve(exec_c.as_ptr(), exec_argv.as_ptr(), envp.as_ptr());
        }

        // execve failed: FD_CLOEXEC did not run, so FD 3 remains open for terminal SANDBOX_FAILED
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        fail_child_sync(
            config.sync_fd,
            ERR_EXEC_FAILED,
            FAILURE_STAGE_EXEC_HANDOFF,
            errno,
            &format!("execve failed for {exec_path}: errno {errno}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn test_production_mode_requires_explicit_mode_and_app_dir_and_exact_python_argv() {
        // Missing --mode and --test-probe-exe must fail closed (no silent fallback)
        assert!(parse_cli_args_from(s(&[
            "--permissive",
            "--app-dir",
            "/tmp/app",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ]))
        .is_err());

        // --mode production without --app-dir must fail closed
        assert!(parse_cli_args_from(s(&[
            "--mode",
            "production",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ]))
        .is_err());

        // --mode production with --test-probe-exe must fail closed
        assert!(parse_cli_args_from(s(&[
            "--mode",
            "production",
            "--app-dir",
            "/tmp/app",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
            "--test-probe-exe",
            "/tmp/aurora-dummy-probe",
        ]))
        .is_err());

        // Valid --mode production supplying mandatory descriptors produces exact isolated python3 argv
        let cfg = parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ]))
        .unwrap();
        assert!(matches!(cfg.mode, LaunchMode::Production { .. }));
        assert_eq!(cfg.sync_fd, Some(3));
        assert_eq!(cfg.boot_ack_fd, Some(5));
        let (exec_path, argv) = build_exec_spec(&cfg.mode);
        assert_eq!(exec_path, "/usr/bin/python3");
        assert_eq!(
            argv,
            vec![
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "/app/worker/bootstrap.py"
            ]
        );
    }

    #[test]
    fn test_production_mode_rejects_missing_or_conflicting_descriptors() {
        // 1. Missing FD 3 (--sync-fd)
        let err_no_sync = parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--boot-ack-fd",
            "5",
        ]))
        .err()
        .expect("missing --sync-fd must fail");
        assert!(err_no_sync.to_string().contains("--sync-fd"));

        // 2. Missing FD 5 (--boot-ack-fd)
        let err_no_ack = parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--sync-fd",
            "3",
        ]))
        .err()
        .expect("missing --boot-ack-fd must fail");
        assert!(err_no_ack.to_string().contains("--boot-ack-fd"));

        // 3. Missing both --sync-fd and --boot-ack-fd
        assert!(parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
        ]))
        .is_err());

        // 4. Reject non-3 --sync-fd and non-5 --boot-ack-fd (including 10, 11, 4 in permissive, 6..=9, swapped)
        for bad_sync in ["0", "1", "2", "4", "5", "6", "7", "8", "9", "10", "11"] {
            assert!(
                parse_cli_args_from(s(&[
                    "--permissive",
                    "--mode",
                    "production",
                    "--app-dir",
                    "/usr/lib/aurora-ai",
                    "--sync-fd",
                    bad_sync,
                    "--boot-ack-fd",
                    "5",
                ]))
                .is_err(),
                "--sync-fd {bad_sync} must be rejected in production"
            );
        }
        for bad_ack in ["0", "1", "2", "3", "4", "6", "7", "8", "9", "10", "11"] {
            assert!(
                parse_cli_args_from(s(&[
                    "--permissive",
                    "--mode",
                    "production",
                    "--app-dir",
                    "/usr/lib/aurora-ai",
                    "--sync-fd",
                    "3",
                    "--boot-ack-fd",
                    bad_ack,
                ]))
                .is_err(),
                "--boot-ack-fd {bad_ack} must be rejected in production"
            );
        }
        // Swapped 5 / 3 must fail
        assert!(parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--sync-fd",
            "5",
            "--boot-ack-fd",
            "3",
        ]))
        .is_err());

        // 5. FD 4 reserved for cgroup gate even in permissive; non-4 --cgroup-gate-fd rejected;
        //    --gate-ready-fd rejected across entire 0..=9 reserved range
        let cfg_strict = parse_cli_args_from(s(&[
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ]))
        .unwrap();
        assert_eq!(cfg_strict.cgroup_gate_fd, Some(4));

        for bad_gate in ["0", "1", "2", "3", "5", "6", "9", "10"] {
            assert!(parse_cli_args_from(s(&[
                "--mode",
                "production",
                "--app-dir",
                "/usr/lib/aurora-ai",
                "--sync-fd",
                "3",
                "--cgroup-gate-fd",
                bad_gate,
                "--boot-ack-fd",
                "5",
            ]))
            .is_err());
            assert!(parse_cli_args_from(s(&[
                "--permissive",
                "--mode",
                "production",
                "--app-dir",
                "/usr/lib/aurora-ai",
                "--sync-fd",
                "3",
                "--cgroup-gate-fd",
                bad_gate,
                "--boot-ack-fd",
                "5",
            ]))
            .is_err());
        }
        for bad_ready in ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"] {
            assert!(
                parse_cli_args_from(s(&[
                    "--permissive",
                    "--mode",
                    "production",
                    "--app-dir",
                    "/usr/lib/aurora-ai",
                    "--sync-fd",
                    "3",
                    "--boot-ack-fd",
                    "5",
                    "--gate-ready-fd",
                    bad_ready,
                ]))
                .is_err(),
                "--gate-ready-fd {bad_ready} must be rejected in production"
            );
        }
        let cfg_ready_ok = parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
            "--gate-ready-fd",
            "10",
        ]))
        .unwrap();
        assert_eq!(cfg_ready_ok.gate_ready_fd, Some(10));
        assert_eq!(cfg_ready_ok.cgroup_gate_fd, None);

        // 6. Negative & out-of-range FDs rejected
        let too_high = max_usable_fd_limit().to_string();
        for out_of_range in ["-1", &too_high] {
            assert!(parse_cli_args_from(s(&[
                "--permissive",
                "--mode",
                "production",
                "--app-dir",
                "/usr/lib/aurora-ai",
                "--sync-fd",
                "3",
                "--boot-ack-fd",
                "5",
                "--gate-ready-fd",
                out_of_range,
            ]))
            .is_err());
        }
    }

    #[test]
    fn test_duplicate_singleton_arguments_rejected_identical_and_conflicting() {
        let base_prod = [
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ];

        let dup_prod_cases: [(&str, &[&str]); 12] = [
            ("--sync-fd", &["--sync-fd", "3"]),
            ("--sync-fd", &["--sync-fd", "10"]),
            ("--boot-ack-fd", &["--boot-ack-fd", "5"]),
            ("--boot-ack-fd", &["--boot-ack-fd", "11"]),
            (
                "--cgroup-gate-fd",
                &["--cgroup-gate-fd", "4", "--cgroup-gate-fd", "4"],
            ),
            (
                "--cgroup-gate-fd",
                &["--cgroup-gate-fd", "4", "--cgroup-gate-fd", "10"],
            ),
            (
                "--gate-ready-fd",
                &["--gate-ready-fd", "10", "--gate-ready-fd", "10"],
            ),
            (
                "--gate-ready-fd",
                &["--gate-ready-fd", "10", "--gate-ready-fd", "11"],
            ),
            ("--app-dir", &["--app-dir", "/usr/lib/aurora-ai"]),
            ("--app-dir", &["--app-dir", "/tmp/other"]),
            (
                "--sandbox-root",
                &["--sandbox-root", "/tmp/sb1", "--sandbox-root", "/tmp/sb1"],
            ),
            (
                "--sandbox-root",
                &["--sandbox-root", "/tmp/sb1", "--sandbox-root", "/tmp/sb2"],
            ),
        ];
        for (expected_flag, extra) in dup_prod_cases {
            let mut argv: Vec<&str> = base_prod.to_vec();
            argv.extend_from_slice(extra);
            let err = parse_cli_args_from(s(&argv))
                .err()
                .unwrap_or_else(|| panic!("duplicate {expected_flag} must fail"));
            assert!(
                err.to_string().contains(expected_flag),
                "expected '{expected_flag}' in error '{err}'"
            );
        }

        // Duplicate --mode (identical and conflicting)
        for mode2 in ["production", "launcher-probe"] {
            let mut argv = base_prod.to_vec();
            argv.extend_from_slice(&["--mode", mode2]);
            let err = parse_cli_args_from(s(&argv))
                .err()
                .expect("duplicate --mode must fail");
            assert!(err.to_string().contains("--mode"), "got: {err}");
        }

        // Duplicate test-only pdeath & probe flags in LauncherProbe mode
        let base_probe = [
            "--permissive",
            "--mode",
            "launcher-probe",
            "--test-probe-exe",
            "/tmp/aurora-dummy-probe",
            "--test-pdeath-pause",
            "before-first-pdeathsig",
            "--test-pdeath-ack-fd",
            "12",
            "--test-pdeath-go-fd",
            "13",
        ];
        for (expected_flag, extra) in [
            (
                "--test-probe-exe",
                &["--test-probe-exe", "/tmp/aurora-dummy-probe"][..],
            ),
            (
                "--test-pdeath-pause",
                &["--test-pdeath-pause", "before-first-pdeathsig"][..],
            ),
            (
                "--test-pdeath-pause",
                &["--test-pdeath-pause", "after-first-pdeathsig"][..],
            ),
            ("--test-pdeath-ack-fd", &["--test-pdeath-ack-fd", "12"][..]),
            ("--test-pdeath-ack-fd", &["--test-pdeath-ack-fd", "14"][..]),
            ("--test-pdeath-go-fd", &["--test-pdeath-go-fd", "13"][..]),
            ("--test-pdeath-go-fd", &["--test-pdeath-go-fd", "15"][..]),
        ] {
            let mut argv = base_probe.to_vec();
            argv.extend_from_slice(extra);
            let err = parse_cli_args_from(s(&argv))
                .err()
                .unwrap_or_else(|| panic!("duplicate {expected_flag} must fail"));
            assert!(err.to_string().contains(expected_flag), "got: {err}");
        }
    }

    #[test]
    fn test_pdeath_and_probe_descriptor_range_and_collision_validation() {
        // Test-only pdeath descriptors reject < 3, 6..=9, and collisions with live descriptors
        for bad_fd in ["0", "1", "2", "6", "9", "3", "4", "5", "10", "13"] {
            assert!(
                parse_cli_args_from(s(&[
                    "--strict",
                    "--mode",
                    "launcher-probe",
                    "--test-probe-exe",
                    "/tmp/aurora-dummy-probe",
                    "--sync-fd",
                    "3",
                    "--boot-ack-fd",
                    "5",
                    "--gate-ready-fd",
                    "10",
                    "--test-pdeath-pause",
                    "before-first-pdeathsig",
                    "--test-pdeath-ack-fd",
                    bad_fd,
                    "--test-pdeath-go-fd",
                    "13",
                ]))
                .is_err(),
                "--test-pdeath-ack-fd {bad_fd} must fail"
            );
            assert!(
                parse_cli_args_from(s(&[
                    "--strict",
                    "--mode",
                    "launcher-probe",
                    "--test-probe-exe",
                    "/tmp/aurora-dummy-probe",
                    "--sync-fd",
                    "3",
                    "--boot-ack-fd",
                    "5",
                    "--gate-ready-fd",
                    "10",
                    "--test-pdeath-pause",
                    "before-first-pdeathsig",
                    "--test-pdeath-ack-fd",
                    "13",
                    "--test-pdeath-go-fd",
                    bad_fd,
                ]))
                .is_err(),
                "--test-pdeath-go-fd {bad_fd} must fail"
            );
        }

        // Valid LauncherProbe alternate descriptors (>= 10) pass validation
        let cfg_alt = parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "launcher-probe",
            "--test-probe-exe",
            "/tmp/aurora-dummy-probe",
            "--sync-fd",
            "10",
            "--boot-ack-fd",
            "11",
            "--test-pdeath-pause",
            "before-first-pdeathsig",
            "--test-pdeath-ack-fd",
            "12",
            "--test-pdeath-go-fd",
            "13",
        ]))
        .unwrap();
        assert_eq!(cfg_alt.sync_fd, Some(10));
        assert_eq!(cfg_alt.boot_ack_fd, Some(11));

        // validate_production_descriptors_open rejects closed FDs cleanly before launch
        let mut pipe_fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let closed_fd = pipe_fds[0];
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        let cfg_closed_gate = LauncherConfig {
            strict_mode: false,
            cgroup_gate_fd: None,
            gate_ready_fd: Some(closed_fd),
            sync_fd: Some(3),
            boot_ack_fd: Some(5),
            sandbox_root: None,
            tmpfs_scratch_bytes: DEFAULT_TMPFS_SCRATCH_BYTES,
            mode: LaunchMode::Production {
                app_dir: PathBuf::from("/usr/lib/aurora-ai"),
            },
        };
        assert!(validate_production_descriptors_open(&cfg_closed_gate).is_err());

        // Conflicting / duplicate --strict and --permissive rejected (F-07)
        for pair in [
            ["--strict", "--permissive"],
            ["--permissive", "--strict"],
            ["--strict", "--strict"],
            ["--permissive", "--permissive"],
        ] {
            assert!(parse_cli_args_from(s(&[
                pair[0],
                pair[1],
                "--mode",
                "production",
                "--app-dir",
                "/usr/lib/aurora-ai",
                "--sync-fd",
                "3",
                "--boot-ack-fd",
                "5",
            ]))
            .is_err());
        }

        // Flag-like value for --app-dir rejected (F-07)
        assert!(parse_cli_args_from(s(&[
            "--mode",
            "production",
            "--app-dir",
            "--permissive",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ]))
        .is_err());

        // --tmpfs-scratch-bytes valid, duplicate, and invalid bounds/alignment (F-05)
        let cfg_tmpfs = parse_cli_args_from(s(&[
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            "/usr/lib/aurora-ai",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
            "--tmpfs-scratch-bytes",
            "33554432",
        ]))
        .unwrap();
        assert_eq!(cfg_tmpfs.tmpfs_scratch_bytes, 32 * 1024 * 1024);

        for bad_bytes in ["0", "4096", "1048577", "268435456", "not-a-num"] {
            assert!(
                parse_cli_args_from(s(&[
                    "--permissive",
                    "--mode",
                    "production",
                    "--app-dir",
                    "/usr/lib/aurora-ai",
                    "--sync-fd",
                    "3",
                    "--boot-ack-fd",
                    "5",
                    "--tmpfs-scratch-bytes",
                    bad_bytes,
                ]))
                .is_err(),
                "expected invalid --tmpfs-scratch-bytes '{bad_bytes}' to fail"
            );
        }
    }

    #[test]
    fn test_launcher_probe_mode_explicit_and_backward_compatible() {
        let cfg_legacy = parse_cli_args_from(s(&[
            "--test-probe-exe",
            "/tmp/aurora-dummy-probe",
            "--test-probe-args",
            "phase3-harness",
            "ready",
        ]))
        .unwrap();
        assert!(matches!(cfg_legacy.mode, LaunchMode::LauncherProbe { .. }));
        let (exec_path, argv) = build_exec_spec(&cfg_legacy.mode);
        assert_eq!(exec_path, "/probe_bin/probe_target");
        assert_eq!(
            argv,
            vec!["/probe_bin/probe_target", "phase3-harness", "ready"]
        );

        let cfg_explicit = parse_cli_args_from(s(&[
            "--mode",
            "launcher-probe",
            "--test-probe-exe",
            "/tmp/aurora-dummy-probe",
        ]))
        .unwrap();
        assert!(matches!(
            cfg_explicit.mode,
            LaunchMode::LauncherProbe { .. }
        ));

        // --mode launcher-probe without --test-probe-exe must fail closed
        assert!(parse_cli_args_from(s(&["--mode", "launcher-probe"])).is_err());
        // Unknown --mode must fail closed
        assert!(parse_cli_args_from(s(&["--mode", "legacy"])).is_err());
    }
}
