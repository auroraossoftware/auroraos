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
    construct_and_pivot_rootfs_with_options, create_unique_sandbox_root, purge_fds_except,
    purge_setup_fds, validate_sandbox_root,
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

struct LauncherConfig {
    strict_mode: bool,
    cgroup_gate_fd: Option<RawFd>,
    gate_ready_fd: Option<RawFd>,
    sync_fd: Option<RawFd>,
    boot_ack_fd: Option<RawFd>,
    sandbox_root: Option<PathBuf>,
    app_dir: Option<PathBuf>,
    probe_exe: Option<PathBuf>,
    probe_args: Vec<String>,
    force_mount_fallback: bool,
    simulate_exec_failure: bool,
    pdeath_hook: Option<PdeathTestHook>,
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
    Ok(fd)
}

fn parse_cli_args() -> Result<LauncherConfig, LauncherError> {
    let mut args = env::args().skip(1);
    let mut strict_mode = true;
    let mut cgroup_gate_fd = None;
    let mut gate_ready_fd = None;
    let mut sync_fd = None;
    let mut boot_ack_fd = None;
    let mut sandbox_root = None;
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
            "--permissive" => strict_mode = false,
            "--strict" => strict_mode = true,
            "--cgroup-gate-fd" => {
                cgroup_gate_fd = Some(parse_fd_arg("--cgroup-gate-fd", args.next())?);
            }
            "--gate-ready-fd" => {
                gate_ready_fd = Some(parse_fd_arg("--gate-ready-fd", args.next())?);
            }
            "--sync-fd" => {
                sync_fd = Some(parse_fd_arg("--sync-fd", args.next())?);
            }
            "--boot-ack-fd" => {
                boot_ack_fd = Some(parse_fd_arg("--boot-ack-fd", args.next())?);
            }
            "--sandbox-root" => {
                let p = args.next().ok_or_else(|| {
                    LauncherError::InvalidArgs("Missing path for --sandbox-root".to_string())
                })?;
                sandbox_root = Some(PathBuf::from(p));
            }
            "--app-dir" => {
                let p = args.next().ok_or_else(|| {
                    LauncherError::InvalidArgs("Missing path for --app-dir".to_string())
                })?;
                app_dir = Some(PathBuf::from(p));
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
                probe_exe = Some(pb);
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
                pdeath_pause = Some(PdeathPausePoint::parse(&s)?);
            }
            "--test-pdeath-ack-fd" => {
                pdeath_ack_fd = Some(parse_fd_arg("--test-pdeath-ack-fd", args.next())?);
            }
            "--test-pdeath-go-fd" => {
                pdeath_go_fd = Some(parse_fd_arg("--test-pdeath-go-fd", args.next())?);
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

    if (force_mount_fallback
        || simulate_exec_failure
        || pdeath_pause.is_some()
        || pdeath_ack_fd.is_some()
        || pdeath_go_fd.is_some())
        && probe_exe.is_none()
    {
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

    // In strict mode, if no gate FD was explicitly passed, default to FD 4 (supervisor convention)
    if strict_mode && cgroup_gate_fd.is_none() {
        cgroup_gate_fd = Some(4);
    }

    for (name, opt_fd) in [("--sync-fd", sync_fd), ("--boot-ack-fd", boot_ack_fd)] {
        if let Some(fd) = opt_fd {
            if fd < 3 || (6..=9).contains(&fd) {
                return Err(LauncherError::InvalidArgs(format!(
                    "{name} ({fd}) must be >= 3 and must not overlap reserved pdeath FDs 6..=9"
                )));
            }
            if Some(fd) == cgroup_gate_fd {
                return Err(LauncherError::InvalidArgs(format!(
                    "{name} ({fd}) must not overlap --cgroup-gate-fd"
                )));
            }
        }
    }
    if sync_fd.is_some() && sync_fd == boot_ack_fd {
        return Err(LauncherError::InvalidArgs(
            "--sync-fd and --boot-ack-fd must be distinct descriptors".to_string(),
        ));
    }

    Ok(LauncherConfig {
        strict_mode,
        cgroup_gate_fd,
        gate_ready_fd,
        sync_fd,
        boot_ack_fd,
        sandbox_root,
        app_dir,
        probe_exe,
        probe_args,
        force_mount_fallback,
        simulate_exec_failure,
        pdeath_hook,
    })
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

fn main() {
    let config = match parse_cli_args() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("aurora-worker-launcher: {e}");
            process::exit(e.exit_code());
        }
    };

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

    // 4. Redirect stdout (FD 1) to /dev/null unless running in controlled Phase 1 test-probe mode
    if config.probe_exe.is_none() {
        if let Err(e) = redirect_fd_to_dev_null(1) {
            eprintln!("aurora-worker-launcher: stdout redirect failed: {e}");
            process::exit(e.exit_code());
        }
    }

    // 5. Capture host UID/GID prior to unsharing user namespace
    let host_uid = unsafe { libc::getuid() };
    let host_gid = unsafe { libc::getgid() };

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

        // Release child-only hook descriptors in launcher if hook belongs to child
        let launcher_hook = config
            .pdeath_hook
            .as_ref()
            .and_then(|h| match h.pause_point {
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

        let child_hook = config
            .pdeath_hook
            .as_ref()
            .and_then(|h| match h.pause_point {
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

        if let Err(e) = construct_and_pivot_rootfs_with_options(
            config.strict_mode,
            &sandbox_host_dir,
            config.app_dir.as_deref(),
            config.probe_exe.as_deref(),
            config.force_mount_fallback,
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
        if config.sync_fd.is_some() || config.boot_ack_fd.is_some() {
            let mut preserve = [0 as RawFd; 2];
            let mut count = 0;
            if let Some(fd) = config.sync_fd {
                preserve[count] = fd;
                count += 1;
            }
            if let Some(fd) = config.boot_ack_fd {
                // Ensure boot_ack_fd remains open across execve (clear FD_CLOEXEC)
                let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
                preserve[count] = fd;
                count += 1;
            }
            purge_fds_except(3, &preserve[..count]);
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

        let landlock_spec = match apply_landlock(config.probe_exe.is_some()) {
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

        let exec_path = if config.simulate_exec_failure {
            "/probe_bin/nonexistent_probe_target"
        } else if config.probe_exe.is_some() {
            "/probe_bin/probe_target"
        } else {
            "/usr/bin/python3"
        };

        let mut exec_args = Vec::new();
        let Ok(exec_c) = CString::new(exec_path) else {
            fail_child_sync(
                config.sync_fd,
                ERR_EXEC_FAILED,
                FAILURE_STAGE_EXEC_HANDOFF,
                libc::EINVAL,
                "invalid exec path",
            );
        };
        exec_args.push(exec_c.clone());
        for arg in &config.probe_args {
            match CString::new(arg.as_str()) {
                Ok(c) => exec_args.push(c),
                Err(_) => {
                    fail_child_sync(
                        config.sync_fd,
                        ERR_EXEC_FAILED,
                        FAILURE_STAGE_EXEC_HANDOFF,
                        libc::EINVAL,
                        "arg contains interior NUL",
                    );
                }
            }
        }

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
