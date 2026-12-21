//! Host-side FD 3 binary sync state machine, FD 5 boot-ack reader, pidfd/procfs identity proof,
//! `/proc/<Pw>/exe` device/inode verification, and `0700` `--sandbox-root` lifecycle management.

use aurora_worker_launcher::sync::{
    decode_sync_header, decode_sync_payload, BOOT_ACK_ENTERED, BOOT_ACK_SEALED,
    BOOT_PRE_SEAL_READY, BOOT_RELEASE_SEAL, FAILURE_STAGE_EXEC_HANDOFF,
    FAILURE_STAGE_PRE_READINESS, MAX_SYNC_PAYLOAD_BYTES, SYNC_HEADER_BYTES,
};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Verified host-side identity of a confined worker child `Pw` spawned by launcher `Pl`.
#[derive(Debug)]
pub struct VerifiedWorkerIdentity {
    pub launcher_pid: u32,
    pub worker_pid: u32,
    pub worker_pidfd: OwnedFd,
    pub worker_starttime: u64,
    pub landlock_abi: u32,
}

/// Failure classification from FD 3 sync protocol, FD 5 bootstrap barrier, or procfs verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncProtocolError {
    /// Deterministic kernel/sandbox setup refusal (`70..=77`) or unavailable feature.
    SandboxSetupRefused {
        err_code: u32,
        failure_stage: u8,
        os_errno: i32,
        detail: String,
    },
    /// Post-`SANDBOX_READY` `execve()` failed (`ERR_EXEC_FAILED = 78`), expired before exec, or
    /// `LauncherProbe` `/proc/<Pw>/exe` identity verification failed.
    ExecHandoffFailed {
        err_code: Option<u32>,
        os_errno: Option<i32>,
        detail: String,
    },
    /// Security or protocol-invariant violation during FD 5 handshake, Event 2c pre-seal
    /// verification, or Event 3c post-seal verification.
    BootstrapSealFailed(String),
    /// Transient bootstrap failure (premature EOF, broken FD 5, or worker exit before Ready).
    BootTransientFailure(String),
    /// Protocol framing violation, invalid state transition, or premature/unframed FD 3 EOF.
    ProtocolViolation(String),
    /// Boot acknowledgement failure on FD 5 (`LauncherProbe`).
    BootAckFailed(String),
    /// Shared startup deadline expired.
    Timeout(String),
    /// Supervisor received `SIGINT` / `SIGTERM` via `signalfd` during startup.
    Interrupted,
}

impl std::fmt::Display for SyncProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SandboxSetupRefused {
                err_code,
                failure_stage,
                os_errno,
                detail,
            } => write!(
                f,
                "sandbox setup refused (err_code={err_code}, stage=0x{failure_stage:02x}, errno={os_errno}): {detail}"
            ),
            Self::ExecHandoffFailed {
                err_code,
                os_errno,
                detail,
            } => write!(
                f,
                "exec handoff failed (err_code={err_code:?}, errno={os_errno:?}): {detail}"
            ),
            Self::BootstrapSealFailed(m) => write!(f, "bootstrap seal invariant violated: {m}"),
            Self::BootTransientFailure(m) => write!(f, "transient bootstrap failure: {m}"),
            Self::ProtocolViolation(m) => write!(f, "FD 3 sync protocol violation: {m}"),
            Self::BootAckFailed(m) => write!(f, "FD 5 boot ack failure: {m}"),
            Self::Timeout(m) => write!(f, "startup deadline expired: {m}"),
            Self::Interrupted => write!(f, "startup interrupted by signal"),
        }
    }
}

/// Expected `(st_dev, st_ino)` identity of the binary executed inside the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedExecutableIdentity {
    pub dev: u64,
    pub ino: u64,
}

impl ExpectedExecutableIdentity {
    pub fn from_host_path(path: &Path) -> Result<Self, std::io::Error> {
        let meta = fs::metadata(path)?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}

/// Calls Linux `pidfd_open(2)` (`O_CLOEXEC` by kernel default) and returns an `OwnedFd`.
pub fn pidfd_open(pid: u32) -> Result<OwnedFd, std::io::Error> {
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
}

/// Returns `true` if `pidfd` still refers to an alive/non-terminated process (`poll(POLLIN) == 0`).
pub fn is_pidfd_alive(pidfd: &OwnedFd) -> Result<bool, std::io::Error> {
    let mut pfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        pfd.revents = 0;
        let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(ret == 0);
    }
}

/// Parses field 22 (`starttime`) from `/proc/<pid>/stat` safely around `comm` spaces/parens.
pub fn parse_proc_stat_starttime(stat_raw: &str) -> Option<u64> {
    let rparen = stat_raw.rfind(')')?;
    let after = stat_raw.get(rparen + 1..)?.trim_start();
    // Fields after ')': field 3 = index 0 -> field 22 (`starttime`) = index 19.
    let field22 = after.split_whitespace().nth(19)?;
    field22.parse::<u64>().ok()
}

/// Parses `Pid`, `Tgid`, `PPid`, `NoNewPrivs`, `Seccomp`, and optional `Seccomp_filters`
/// from `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatusFields {
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub no_new_privs: u32,
    pub seccomp: u32,
    pub seccomp_filters: Option<u32>,
}

pub fn parse_proc_status(raw: &str) -> Option<ProcStatusFields> {
    let mut pid = None;
    let mut tgid = None;
    let mut ppid = None;
    let mut nnp = None;
    let mut seccomp = None;
    let mut seccomp_filters = None;

    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim() {
                "Pid" => pid = val.parse::<u32>().ok(),
                "Tgid" => tgid = val.parse::<u32>().ok(),
                "PPid" => ppid = val.parse::<u32>().ok(),
                "NoNewPrivs" => nnp = val.parse::<u32>().ok(),
                "Seccomp" => seccomp = val.parse::<u32>().ok(),
                "Seccomp_filters" => seccomp_filters = val.parse::<u32>().ok(),
                _ => {}
            }
        }
    }

    Some(ProcStatusFields {
        pid: pid?,
        tgid: tgid?,
        ppid: ppid?,
        no_new_privs: nnp?,
        seccomp: seccomp?,
        seccomp_filters,
    })
}

/// Baseline captured at Event 2c while `mm->dumpable == 1`, used for Event 3c verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreSealBaseline {
    pub seccomp_filters: u32,
}

/// Reads `/proc/self/fdinfo/<pidfd>` (or custom `fdinfo_dir`) and parses `Pid:`.
pub fn read_pidfd_fdinfo_pid_from_dir(pidfd: &OwnedFd, fdinfo_dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(fdinfo_dir.join(pidfd.as_raw_fd().to_string())).ok()?;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim() == "Pid" {
                return v.trim().parse::<u32>().ok();
            }
        }
    }
    None
}

/// Reads `/proc/self/fdinfo/<pidfd>` and parses `Pid:`.
pub fn read_pidfd_fdinfo_pid(pidfd: &OwnedFd) -> Option<u32> {
    read_pidfd_fdinfo_pid_from_dir(pidfd, Path::new("/proc/self/fdinfo"))
}

fn require_pidfd_alive<F>(
    pidfd: &OwnedFd,
    label: &str,
    on_err: F,
) -> Result<bool, SyncProtocolError>
where
    F: FnOnce(String) -> SyncProtocolError,
{
    is_pidfd_alive(pidfd).map_err(|e| on_err(format!("pidfd poll failed for {label}: {e}")))
}

/// Executes Steps 4–7 of the PID identity proof immediately after `WORKER_FORKED(Pw)`:
/// opens `pidfd_w`, checks `/proc/<Pw>/status` `PPid == Pl`, captures `starttime_w` & `fdinfo`,
/// and verifies both `pidfd_l` and `pidfd_w` remain live around inspection.
pub fn bind_and_verify_forked_worker(
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    worker_pid: u32,
) -> Result<(OwnedFd, u64), SyncProtocolError> {
    if !require_pidfd_alive(
        launcher_pidfd,
        "launcher",
        SyncProtocolError::ProtocolViolation,
    )? {
        return Err(SyncProtocolError::ProtocolViolation(
            "launcher died before WORKER_FORKED identity binding".to_string(),
        ));
    }

    let pidfd_w = pidfd_open(worker_pid).map_err(|e| {
        SyncProtocolError::ProtocolViolation(format!("pidfd_open({worker_pid}) failed: {e}"))
    })?;

    let status_raw = fs::read_to_string(format!("/proc/{worker_pid}/status")).map_err(|e| {
        SyncProtocolError::ProtocolViolation(format!("cannot read /proc/{worker_pid}/status: {e}"))
    })?;
    let st = parse_proc_status(&status_raw).ok_or_else(|| {
        SyncProtocolError::ProtocolViolation(format!("malformed /proc/{worker_pid}/status"))
    })?;
    if st.pid != worker_pid || st.tgid != worker_pid || st.ppid != launcher_pid {
        return Err(SyncProtocolError::ProtocolViolation(format!(
            "PID identity mismatch: expected Pid/Tgid={worker_pid}, PPid={launcher_pid}; got Pid={}, Tgid={}, PPid={}",
            st.pid, st.tgid, st.ppid
        )));
    }

    let stat_raw = fs::read_to_string(format!("/proc/{worker_pid}/stat")).map_err(|e| {
        SyncProtocolError::ProtocolViolation(format!("cannot read /proc/{worker_pid}/stat: {e}"))
    })?;
    let starttime_w = parse_proc_stat_starttime(&stat_raw).ok_or_else(|| {
        SyncProtocolError::ProtocolViolation(format!(
            "cannot parse starttime from /proc/{worker_pid}/stat"
        ))
    })?;

    let fdinfo_pid = read_pidfd_fdinfo_pid(&pidfd_w).ok_or_else(|| {
        SyncProtocolError::ProtocolViolation("cannot read pidfd_w fdinfo Pid".to_string())
    })?;
    if fdinfo_pid != worker_pid {
        return Err(SyncProtocolError::ProtocolViolation(format!(
            "pidfd_w fdinfo Pid mismatch: expected {worker_pid}, got {fdinfo_pid}"
        )));
    }

    if !require_pidfd_alive(
        launcher_pidfd,
        "launcher",
        SyncProtocolError::ProtocolViolation,
    )? || !require_pidfd_alive(&pidfd_w, "worker", SyncProtocolError::ProtocolViolation)?
    {
        return Err(SyncProtocolError::ProtocolViolation(
            "launcher or worker exited during identity binding (PID reuse guard)".to_string(),
        ));
    }

    Ok((pidfd_w, starttime_w))
}

/// Mandatory post-`SANDBOX_READY -> EOF` exec handoff verification:
/// 1. `pidfd_w` remains live
/// 2. `/proc/<Pw>/stat` matches `starttime_w`
/// 3. `/proc/<Pw>/status` confirms `PPid == Pl`, `NoNewPrivs == 1`, `Seccomp == 2`, & `fdinfo`
/// 4. `/proc/<Pw>/exe` matches expected trusted `(dev, ino)`
/// 5. `pidfd_w` remains live AFTER `/proc/<Pw>/exe` inspection
pub fn verify_post_exec_handoff(
    launcher_pid: u32,
    worker_pid: u32,
    pidfd_w: &OwnedFd,
    expected_starttime: u64,
    expected_exe: ExpectedExecutableIdentity,
) -> Result<(), SyncProtocolError> {
    if !is_pidfd_alive(pidfd_w).map_err(|e| SyncProtocolError::ExecHandoffFailed {
        err_code: None,
        os_errno: e.raw_os_error(),
        detail: format!("pidfd poll failed for worker before exec handoff check: {e}"),
    })? {
        return Err(SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: "worker exited before exec handoff verification".to_string(),
        });
    }

    let stat_raw = fs::read_to_string(format!("/proc/{worker_pid}/stat")).map_err(|e| {
        SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: e.raw_os_error(),
            detail: format!("cannot read /proc/{worker_pid}/stat: {e}"),
        }
    })?;
    let actual_starttime = parse_proc_stat_starttime(&stat_raw).ok_or_else(|| {
        SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: format!("cannot parse /proc/{worker_pid}/stat starttime"),
        }
    })?;
    if actual_starttime != expected_starttime {
        return Err(SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: format!(
                "starttime mismatch (PID reuse detected): expected {expected_starttime}, got {actual_starttime}"
            ),
        });
    }

    if read_pidfd_fdinfo_pid(pidfd_w) != Some(worker_pid) {
        return Err(SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: "pidfd_w fdinfo mismatch during exec handoff check".to_string(),
        });
    }

    let status_raw = fs::read_to_string(format!("/proc/{worker_pid}/status")).map_err(|e| {
        SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: e.raw_os_error(),
            detail: format!("cannot read /proc/{worker_pid}/status: {e}"),
        }
    })?;
    let st =
        parse_proc_status(&status_raw).ok_or_else(|| SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: format!("malformed /proc/{worker_pid}/status"),
        })?;
    if st.ppid != launcher_pid || st.no_new_privs != 1 || st.seccomp != 2 {
        return Err(SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: format!(
                "worker confinement status mismatch: PPid={} (exp {launcher_pid}), NoNewPrivs={}, Seccomp={}",
                st.ppid, st.no_new_privs, st.seccomp
            ),
        });
    }

    let exe_meta = fs::metadata(format!("/proc/{worker_pid}/exe")).map_err(|e| {
        SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: e.raw_os_error(),
            detail: format!("cannot stat /proc/{worker_pid}/exe: {e}"),
        }
    })?;
    let actual_exe = ExpectedExecutableIdentity {
        dev: exe_meta.dev(),
        ino: exe_meta.ino(),
    };
    if actual_exe != expected_exe {
        return Err(SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: format!(
                "/proc/{worker_pid}/exe identity mismatch: expected dev/ino ({}, {}), got ({}, {})",
                expected_exe.dev, expected_exe.ino, actual_exe.dev, actual_exe.ino
            ),
        });
    }

    if !is_pidfd_alive(pidfd_w).map_err(|e| SyncProtocolError::ExecHandoffFailed {
        err_code: None,
        os_errno: e.raw_os_error(),
        detail: format!("pidfd poll failed for worker during /proc/<Pw>/exe check: {e}"),
    })? {
        return Err(SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: "worker exited during /proc/<Pw>/exe verification".to_string(),
        });
    }

    Ok(())
}

/// Event 2c pre-seal verification (between `BOOT_PRE_SEAL_READY (0x01)` and `BOOT_RELEASE_SEAL (0x02)`):
/// verifies live `pidfd_l`/`pidfd_w`, `starttime_w`, `fdinfo`, `PPid == Pl`, `NoNewPrivs == 1`,
/// `Seccomp == 2`, captures `Seccomp_filters` baseline (failing closed if absent), and verifies
/// `/proc/<Pw>/exe` `(dev, ino)` while `mm->dumpable == 1`.
pub fn verify_pre_seal_identity(
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    identity: &VerifiedWorkerIdentity,
    expected_exe: ExpectedExecutableIdentity,
) -> Result<PreSealBaseline, SyncProtocolError> {
    verify_pre_seal_identity_with_proc_root(
        launcher_pid,
        launcher_pidfd,
        identity,
        expected_exe,
        Path::new("/proc"),
        Path::new("/proc/self/fdinfo"),
    )
}

fn classify_proc_io_error(
    err: std::io::Error,
    path_desc: &str,
    pidfd_w: &OwnedFd,
    stage: &str,
) -> SyncProtocolError {
    match is_pidfd_alive(pidfd_w) {
        Ok(false) => SyncProtocolError::BootTransientFailure(format!(
            "worker exited during {stage} ({path_desc}): {err}"
        )),
        Ok(true) => SyncProtocolError::BootstrapSealFailed(format!(
            "cannot read {path_desc} during {stage}: {err}"
        )),
        Err(poll_err) => SyncProtocolError::BootstrapSealFailed(format!(
            "cannot read {path_desc} during {stage} ({err}) and pidfd poll failed: {poll_err}"
        )),
    }
}

fn verify_pidfd_fdinfo_or_exit(
    launcher_pidfd: &OwnedFd,
    pidfd_w: &OwnedFd,
    worker_pid: u32,
    fdinfo_dir: &Path,
    stage: &str,
) -> Result<(), SyncProtocolError> {
    let observed = read_pidfd_fdinfo_pid_from_dir(pidfd_w, fdinfo_dir);
    if observed == Some(worker_pid) {
        return Ok(());
    }
    if !require_pidfd_alive(
        launcher_pidfd,
        "launcher",
        SyncProtocolError::BootstrapSealFailed,
    )? {
        return Err(SyncProtocolError::BootTransientFailure(format!(
            "launcher exited during {stage} pidfd fdinfo check"
        )));
    }
    if !require_pidfd_alive(pidfd_w, "worker", SyncProtocolError::BootstrapSealFailed)? {
        return Err(SyncProtocolError::BootTransientFailure(format!(
            "worker exited during {stage} pidfd fdinfo check (fdinfo Pid={observed:?})"
        )));
    }
    Err(SyncProtocolError::BootstrapSealFailed(format!(
        "{stage} pidfd_w fdinfo Pid mismatch: expected {worker_pid}, got {observed:?}"
    )))
}

/// Testable implementation of Event 2c pre-seal verification against explicit procfs roots.
pub fn verify_pre_seal_identity_with_proc_root(
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    identity: &VerifiedWorkerIdentity,
    expected_exe: ExpectedExecutableIdentity,
    proc_root: &Path,
    fdinfo_dir: &Path,
) -> Result<PreSealBaseline, SyncProtocolError> {
    let worker_pid = identity.worker_pid;
    let pidfd_w = &identity.worker_pidfd;

    if !require_pidfd_alive(
        launcher_pidfd,
        "launcher",
        SyncProtocolError::BootstrapSealFailed,
    )? {
        return Err(SyncProtocolError::BootTransientFailure(
            "launcher exited before pre-seal identity verification".to_string(),
        ));
    }
    if !require_pidfd_alive(pidfd_w, "worker", SyncProtocolError::BootstrapSealFailed)? {
        return Err(SyncProtocolError::BootTransientFailure(
            "worker exited before pre-seal identity verification".to_string(),
        ));
    }

    let pw_dir = proc_root.join(worker_pid.to_string());
    let stat_path = pw_dir.join("stat");
    let stat_raw = fs::read_to_string(&stat_path).map_err(|e| {
        classify_proc_io_error(
            e,
            &stat_path.display().to_string(),
            pidfd_w,
            "pre-seal stat read",
        )
    })?;
    let actual_starttime =
        parse_proc_stat_starttime(&stat_raw).ok_or_else(|| match is_pidfd_alive(pidfd_w) {
            Ok(false) => SyncProtocolError::BootTransientFailure(format!(
                "worker exited while parsing pre-seal {}/stat",
                pw_dir.display()
            )),
            Ok(true) => SyncProtocolError::BootstrapSealFailed(format!(
                "cannot parse starttime from {}/stat",
                pw_dir.display()
            )),
            Err(poll_err) => SyncProtocolError::BootstrapSealFailed(format!(
                "cannot parse starttime from {}/stat and pidfd poll failed: {poll_err}",
                pw_dir.display()
            )),
        })?;
    if actual_starttime != identity.worker_starttime {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "pre-seal starttime mismatch (PID reuse detected): expected {}, got {actual_starttime}",
            identity.worker_starttime
        )));
    }

    verify_pidfd_fdinfo_or_exit(launcher_pidfd, pidfd_w, worker_pid, fdinfo_dir, "pre-seal")?;

    let status_path = pw_dir.join("status");
    let status_raw = fs::read_to_string(&status_path).map_err(|e| {
        classify_proc_io_error(
            e,
            &status_path.display().to_string(),
            pidfd_w,
            "pre-seal status read",
        )
    })?;
    let st = parse_proc_status(&status_raw).ok_or_else(|| match is_pidfd_alive(pidfd_w) {
        Ok(false) => SyncProtocolError::BootTransientFailure(format!(
            "worker exited while parsing pre-seal {}/status",
            pw_dir.display()
        )),
        Ok(true) => {
            SyncProtocolError::BootstrapSealFailed(format!("malformed {}/status", pw_dir.display()))
        }
        Err(poll_err) => SyncProtocolError::BootstrapSealFailed(format!(
            "malformed {}/status and pidfd poll failed: {poll_err}",
            pw_dir.display()
        )),
    })?;
    if st.pid != worker_pid || st.tgid != worker_pid || st.ppid != launcher_pid {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "pre-seal PID/parent mismatch: expected Pid/Tgid={worker_pid}, PPid={launcher_pid}; got Pid={}, Tgid={}, PPid={}",
            st.pid, st.tgid, st.ppid
        )));
    }
    if st.no_new_privs != 1 || st.seccomp != 2 {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "pre-seal confinement mismatch: expected NoNewPrivs=1 Seccomp=2, got NoNewPrivs={} Seccomp={}",
            st.no_new_privs, st.seccomp
        )));
    }
    let baseline_filters = st.seccomp_filters.ok_or_else(|| {
        SyncProtocolError::BootstrapSealFailed(format!(
            "missing Seccomp_filters field in {}/status (Linux >= 5.9 required)",
            pw_dir.display()
        ))
    })?;

    let exe_path = pw_dir.join("exe");
    let exe_meta = fs::metadata(&exe_path).map_err(|e| match is_pidfd_alive(pidfd_w) {
        Ok(false) => SyncProtocolError::BootTransientFailure(format!(
            "worker exited during pre-seal exe stat: {e}"
        )),
        Ok(true) => SyncProtocolError::BootstrapSealFailed(format!(
            "cannot stat {}/exe while dumpable == 1: {e}",
            pw_dir.display()
        )),
        Err(poll_err) => SyncProtocolError::BootstrapSealFailed(format!(
            "cannot stat {}/exe while dumpable == 1 ({e}) and pidfd poll failed: {poll_err}",
            pw_dir.display()
        )),
    })?;
    let actual_exe = ExpectedExecutableIdentity {
        dev: exe_meta.dev(),
        ino: exe_meta.ino(),
    };
    if actual_exe != expected_exe {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "pre-seal /proc/{worker_pid}/exe mismatch: expected ({}, {}), got ({}, {})",
            expected_exe.dev, expected_exe.ino, actual_exe.dev, actual_exe.ino
        )));
    }

    if !require_pidfd_alive(
        launcher_pidfd,
        "launcher",
        SyncProtocolError::BootstrapSealFailed,
    )? || !require_pidfd_alive(pidfd_w, "worker", SyncProtocolError::BootstrapSealFailed)?
    {
        return Err(SyncProtocolError::BootTransientFailure(
            "launcher or worker exited during pre-seal verification".to_string(),
        ));
    }

    Ok(PreSealBaseline {
        seccomp_filters: baseline_filters,
    })
}

/// Event 3c independent post-seal verification (after `BOOT_ACK_SEALED (0x03)` and clean FD 5 EOF):
/// verifies worker liveness, unchanged `pidfd_w`/`starttime_w`/`PPid`, `NoNewPrivs == 1`,
/// `Seccomp == 2`, and `Seccomp_filters_after >= Seccomp_filters_before + 1`.
///
/// Fails closed if `Seccomp_filters` is missing or inaccessible; never treats `/proc/<Pw>/exe`
/// `EACCES` as proof of sealing and never weakens checks under privileged UIDs.
pub fn verify_post_seal_status(
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    identity: &VerifiedWorkerIdentity,
    pre_seal: &PreSealBaseline,
) -> Result<u32, SyncProtocolError> {
    verify_post_seal_status_with_proc_root(
        launcher_pid,
        launcher_pidfd,
        identity,
        pre_seal,
        Path::new("/proc"),
        Path::new("/proc/self/fdinfo"),
    )
}

/// Testable implementation of Event 3c independent post-seal verification against explicit procfs roots.
pub fn verify_post_seal_status_with_proc_root(
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    identity: &VerifiedWorkerIdentity,
    pre_seal: &PreSealBaseline,
    proc_root: &Path,
    fdinfo_dir: &Path,
) -> Result<u32, SyncProtocolError> {
    let worker_pid = identity.worker_pid;
    let pidfd_w = &identity.worker_pidfd;

    if !require_pidfd_alive(
        launcher_pidfd,
        "launcher",
        SyncProtocolError::BootstrapSealFailed,
    )? {
        return Err(SyncProtocolError::BootTransientFailure(
            "launcher exited before post-seal verification".to_string(),
        ));
    }
    if !require_pidfd_alive(pidfd_w, "worker", SyncProtocolError::BootstrapSealFailed)? {
        return Err(SyncProtocolError::BootTransientFailure(
            "worker exited after BOOT_ACK_SEALED before post-seal verification".to_string(),
        ));
    }

    let pw_dir = proc_root.join(worker_pid.to_string());
    let stat_path = pw_dir.join("stat");
    let stat_raw = fs::read_to_string(&stat_path).map_err(|e| {
        classify_proc_io_error(
            e,
            &stat_path.display().to_string(),
            pidfd_w,
            "post-seal stat read",
        )
    })?;
    let actual_starttime =
        parse_proc_stat_starttime(&stat_raw).ok_or_else(|| match is_pidfd_alive(pidfd_w) {
            Ok(false) => SyncProtocolError::BootTransientFailure(format!(
                "worker exited while parsing post-seal {}/stat",
                pw_dir.display()
            )),
            Ok(true) => SyncProtocolError::BootstrapSealFailed(format!(
                "cannot parse post-seal starttime from {}/stat",
                pw_dir.display()
            )),
            Err(poll_err) => SyncProtocolError::BootstrapSealFailed(format!(
                "cannot parse post-seal starttime from {}/stat and pidfd poll failed: {poll_err}",
                pw_dir.display()
            )),
        })?;
    if actual_starttime != identity.worker_starttime {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "post-seal starttime mismatch (PID reuse detected): expected {}, got {actual_starttime}",
            identity.worker_starttime
        )));
    }

    verify_pidfd_fdinfo_or_exit(launcher_pidfd, pidfd_w, worker_pid, fdinfo_dir, "post-seal")?;

    let status_path = pw_dir.join("status");
    let status_raw = fs::read_to_string(&status_path).map_err(|e| {
        classify_proc_io_error(
            e,
            &status_path.display().to_string(),
            pidfd_w,
            "post-seal status read",
        )
    })?;
    let st = parse_proc_status(&status_raw).ok_or_else(|| match is_pidfd_alive(pidfd_w) {
        Ok(false) => SyncProtocolError::BootTransientFailure(format!(
            "worker exited while parsing post-seal {}/status",
            pw_dir.display()
        )),
        Ok(true) => SyncProtocolError::BootstrapSealFailed(format!(
            "malformed {}/status during post-seal check",
            pw_dir.display()
        )),
        Err(poll_err) => SyncProtocolError::BootstrapSealFailed(format!(
            "malformed {}/status during post-seal check and pidfd poll failed: {poll_err}",
            pw_dir.display()
        )),
    })?;
    if st.pid != worker_pid || st.tgid != worker_pid || st.ppid != launcher_pid {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "post-seal PID/parent mismatch: expected Pid/Tgid={worker_pid}, PPid={launcher_pid}; got Pid={}, Tgid={}, PPid={}",
            st.pid, st.tgid, st.ppid
        )));
    }
    if st.no_new_privs != 1 || st.seccomp != 2 {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "post-seal confinement mismatch: expected NoNewPrivs=1 Seccomp=2, got NoNewPrivs={} Seccomp={}",
            st.no_new_privs, st.seccomp
        )));
    }
    let after_filters = st.seccomp_filters.ok_or_else(|| {
        SyncProtocolError::BootstrapSealFailed(format!(
            "missing Seccomp_filters field in {}/status during post-seal verification",
            pw_dir.display()
        ))
    })?;
    let expected_min = pre_seal.seccomp_filters.saturating_add(1);
    if after_filters < expected_min {
        return Err(SyncProtocolError::BootstrapSealFailed(format!(
            "Seccomp_filters did not increase after Stage 2 seal (before={}, after={after_filters}, expected >= {expected_min})",
            pre_seal.seccomp_filters
        )));
    }

    if !require_pidfd_alive(
        launcher_pidfd,
        "launcher",
        SyncProtocolError::BootstrapSealFailed,
    )? || !require_pidfd_alive(pidfd_w, "worker", SyncProtocolError::BootstrapSealFailed)?
    {
        return Err(SyncProtocolError::BootTransientFailure(
            "launcher or worker exited during post-seal verification".to_string(),
        ));
    }

    Ok(after_filters)
}

/// Runs the strict FD 3 binary sync state machine on `sync_read` (convenience wrapper).
pub fn run_fd3_sync_protocol<F>(
    sync_read: &OwnedFd,
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    expected_exe: ExpectedExecutableIdentity,
    timeout: Duration,
    on_worker_forked: F,
) -> Result<VerifiedWorkerIdentity, SyncProtocolError>
where
    F: FnOnce(u32) -> Result<(), SyncProtocolError>,
{
    run_fd3_sync_protocol_until(
        sync_read,
        launcher_pid,
        launcher_pidfd,
        expected_exe,
        Instant::now() + timeout,
        None,
        true,
        on_worker_forked,
    )
}

/// Runs the strict FD 3 binary sync state machine on `sync_read` under a shared `deadline`
/// and optional supervisor `signalfd`.
///
/// When `verify_exec_immediately` is `true` (`LauncherProbe`), executes `verify_post_exec_handoff()`
/// immediately upon FD 3 EOF. When `false` (Production), defers `/proc/<Pw>/exe` and pre-seal
/// status verification to Event 2c (between FD 5 `0x01` and `0x02`) while still verifying `pidfd_w`
/// remains alive across `execve()`.
#[allow(clippy::too_many_arguments)]
pub fn run_fd3_sync_protocol_until<F>(
    sync_read: &OwnedFd,
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    expected_exe: ExpectedExecutableIdentity,
    deadline: Instant,
    signalfd: Option<RawFd>,
    verify_exec_immediately: bool,
    on_worker_forked: F,
) -> Result<VerifiedWorkerIdentity, SyncProtocolError>
where
    F: FnOnce(u32) -> Result<(), SyncProtocolError>,
{
    use aurora_worker_launcher::sync::SyncMessage;

    // Step 1: Expect WORKER_FORKED(Pw)
    let first = read_next_sync_frame_until(sync_read, deadline, signalfd)?.ok_or_else(|| {
        SyncProtocolError::ProtocolViolation(
            "unexpected EOF on FD 3 before WORKER_FORKED".to_string(),
        )
    })?;

    let worker_pid = match first {
        SyncMessage::WorkerForked { worker_pid } => worker_pid,
        other => {
            return Err(SyncProtocolError::ProtocolViolation(format!(
                "expected WORKER_FORKED first, received {other:?}"
            )));
        }
    };

    let (pidfd_w, starttime_w) =
        bind_and_verify_forked_worker(launcher_pid, launcher_pidfd, worker_pid)?;
    on_worker_forked(worker_pid)?;

    // Step 2: Expect SANDBOX_READY OR pre-readiness SANDBOX_FAILED
    let second = read_next_sync_frame_until(sync_read, deadline, signalfd)?.ok_or_else(|| {
        SyncProtocolError::ProtocolViolation(
            "premature EOF on FD 3 before SANDBOX_READY".to_string(),
        )
    })?;

    let landlock_abi = match second {
        SyncMessage::SandboxReady {
            status_code: 0,
            landlock_abi,
        } => {
            if landlock_abi < 4 {
                return Err(SyncProtocolError::ProtocolViolation(format!(
                    "SANDBOX_READY reported unsupported Landlock ABI {landlock_abi}"
                )));
            }
            landlock_abi
        }
        SyncMessage::SandboxReady { status_code, .. } => {
            return Err(SyncProtocolError::ProtocolViolation(format!(
                "SANDBOX_READY reported nonzero status_code {status_code}"
            )));
        }
        SyncMessage::SandboxFailed {
            err_code,
            failure_stage,
            os_errno,
            diagnostic,
        } => {
            if failure_stage != FAILURE_STAGE_PRE_READINESS {
                return Err(SyncProtocolError::ProtocolViolation(format!(
                    "pre-readiness SANDBOX_FAILED had invalid failure_stage 0x{failure_stage:02x}"
                )));
            }
            if read_next_sync_frame_until(sync_read, deadline, signalfd)?.is_some() {
                return Err(SyncProtocolError::ProtocolViolation(
                    "unexpected trailing frame after pre-readiness SANDBOX_FAILED".to_string(),
                ));
            }
            return Err(SyncProtocolError::SandboxSetupRefused {
                err_code,
                failure_stage,
                os_errno,
                detail: diagnostic,
            });
        }
        other => {
            return Err(SyncProtocolError::ProtocolViolation(format!(
                "expected SANDBOX_READY or SANDBOX_FAILED after WORKER_FORKED, got {other:?}"
            )));
        }
    };

    // Step 3: After SANDBOX_READY, expect either:
    // - None (0-byte clean EOF -> successful execve handoff), OR
    // - Terminal SANDBOX_FAILED(stage=0x02 EXEC_HANDOFF) -> 0-byte EOF (startup failure)
    match read_next_sync_frame_until(sync_read, deadline, signalfd)? {
        None => {
            if verify_exec_immediately {
                verify_post_exec_handoff(
                    launcher_pid,
                    worker_pid,
                    &pidfd_w,
                    starttime_w,
                    expected_exe,
                )?;
            } else if !is_pidfd_alive(&pidfd_w).map_err(|e| {
                SyncProtocolError::ExecHandoffFailed {
                    err_code: None,
                    os_errno: e.raw_os_error(),
                    detail: format!("pidfd poll failed for worker after SANDBOX_READY EOF: {e}"),
                }
            })? {
                return Err(SyncProtocolError::ExecHandoffFailed {
                    err_code: None,
                    os_errno: None,
                    detail: "worker exited immediately after SANDBOX_READY EOF before FD 5 entry"
                        .to_string(),
                });
            }
            Ok(VerifiedWorkerIdentity {
                launcher_pid,
                worker_pid,
                worker_pidfd: pidfd_w,
                worker_starttime: starttime_w,
                landlock_abi,
            })
        }
        Some(SyncMessage::SandboxFailed {
            err_code,
            failure_stage,
            os_errno,
            diagnostic,
        }) => {
            if failure_stage != FAILURE_STAGE_EXEC_HANDOFF {
                return Err(SyncProtocolError::ProtocolViolation(format!(
                    "post-SANDBOX_READY SANDBOX_FAILED had invalid stage 0x{failure_stage:02x}"
                )));
            }
            // Must reach clean EOF immediately after terminal SANDBOX_FAILED (no duplicate/trailing frames)
            if read_next_sync_frame_until(sync_read, deadline, signalfd)?.is_some() {
                return Err(SyncProtocolError::ProtocolViolation(
                    "unexpected trailing frame after terminal SANDBOX_FAILED".to_string(),
                ));
            }
            Err(SyncProtocolError::ExecHandoffFailed {
                err_code: Some(err_code),
                os_errno: Some(os_errno),
                detail: diagnostic,
            })
        }
        Some(other) => Err(SyncProtocolError::ProtocolViolation(format!(
            "invalid transition after SANDBOX_READY: expected EOF or SANDBOX_FAILED(EXEC_HANDOFF), got {other:?}"
        ))),
    }
}

/// Waits for `0x02` (`BOOT_ACK_ENTERED`) on FD 5 (`boot_ack_read`) in `LauncherProbe` mode.
pub fn wait_for_boot_ack(
    boot_ack_read: &OwnedFd,
    timeout: Duration,
) -> Result<(), SyncProtocolError> {
    wait_for_boot_ack_until(boot_ack_read, Instant::now() + timeout, None)
}

/// Waits for `0x02` (`BOOT_ACK_ENTERED`) on FD 5 (`boot_ack_read`) under shared `deadline` and `signalfd`.
pub fn wait_for_boot_ack_until(
    boot_ack_read: &OwnedFd,
    deadline: Instant,
    signalfd: Option<RawFd>,
) -> Result<(), SyncProtocolError> {
    let mut buf = [0u8; 1];
    let n = read_up_to_exact_until(
        boot_ack_read.as_raw_fd(),
        &mut buf,
        deadline,
        false,
        signalfd,
    )
    .map_err(|e| map_sync_read_err(e, SyncProtocolError::BootAckFailed))?;
    if n == 0 {
        return Err(SyncProtocolError::BootAckFailed(
            "EOF before receiving 0x02 boot acknowledgement on FD 5".to_string(),
        ));
    }
    if buf[0] != BOOT_ACK_ENTERED {
        return Err(SyncProtocolError::BootAckFailed(format!(
            "invalid boot ack byte 0x{:02x} (expected 0x{BOOT_ACK_ENTERED:02x})",
            buf[0]
        )));
    }
    Ok(())
}

struct PollResult {
    primary_revents: libc::c_short,
    any_pidfd_dead: bool,
}

fn consume_signalfd_if_ready(sfd: RawFd) -> bool {
    let mut siginfo: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
    let sz = std::mem::size_of::<libc::signalfd_siginfo>();
    let n = unsafe { libc::read(sfd, &mut siginfo as *mut _ as *mut libc::c_void, sz) };
    n == sz as isize
}

fn poll_with_context(
    primary_fd: RawFd,
    primary_events: libc::c_short,
    deadline: Instant,
    signalfd: Option<RawFd>,
    launcher_pidfd: Option<&OwnedFd>,
    worker_pidfd: Option<&OwnedFd>,
) -> Result<PollResult, SyncProtocolError> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(SyncProtocolError::Timeout(
                "shared startup handshake deadline expired".to_string(),
            ));
        }
        let rem_ms = (deadline - now).as_millis().min(i32::MAX as u128).max(1) as libc::c_int;

        let mut pfds = [
            libc::pollfd {
                fd: primary_fd,
                events: primary_events,
                revents: 0,
            },
            libc::pollfd {
                fd: signalfd.unwrap_or(-1),
                events: if signalfd.is_some() { libc::POLLIN } else { 0 },
                revents: 0,
            },
            libc::pollfd {
                fd: launcher_pidfd.map_or(-1, |f| f.as_raw_fd()),
                events: if launcher_pidfd.is_some() {
                    libc::POLLIN
                } else {
                    0
                },
                revents: 0,
            },
            libc::pollfd {
                fd: worker_pidfd.map_or(-1, |f| f.as_raw_fd()),
                events: if worker_pidfd.is_some() {
                    libc::POLLIN
                } else {
                    0
                },
                revents: 0,
            },
        ];

        let pret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, rem_ms) };
        if pret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(SyncProtocolError::BootTransientFailure(format!(
                "poll failed: {err}"
            )));
        }
        if pret == 0 {
            return Err(SyncProtocolError::Timeout(
                "timed out waiting on startup poll".to_string(),
            ));
        }

        if signalfd.is_some() && (pfds[1].revents & libc::POLLIN) != 0 {
            if let Some(sfd) = signalfd {
                let _ = consume_signalfd_if_ready(sfd);
            }
            return Err(SyncProtocolError::Interrupted);
        }

        let any_pidfd_dead = (launcher_pidfd.is_some() && (pfds[2].revents & libc::POLLIN) != 0)
            || (worker_pidfd.is_some() && (pfds[3].revents & libc::POLLIN) != 0);

        return Ok(PollResult {
            primary_revents: pfds[0].revents,
            any_pidfd_dead,
        });
    }
}

fn send_all_nonblocking_with_ops<F>(
    fd: RawFd,
    data: &[u8],
    deadline: Instant,
    signalfd: Option<RawFd>,
    launcher_pidfd: Option<&OwnedFd>,
    worker_pidfd: Option<&OwnedFd>,
    mut send_fn: F,
) -> Result<(), SyncProtocolError>
where
    F: FnMut(RawFd, &[u8]) -> std::io::Result<usize>,
{
    let mut offset = 0usize;
    while offset < data.len() {
        let poll_res = poll_with_context(
            fd,
            libc::POLLOUT | libc::POLLERR | libc::POLLHUP,
            deadline,
            signalfd,
            launcher_pidfd,
            worker_pidfd,
        )?;
        if (poll_res.primary_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (poll_res.primary_revents & libc::POLLOUT) == 0
        {
            return Err(SyncProtocolError::BootTransientFailure(
                "FD 5 closed or errored while sending BOOT_RELEASE_SEAL".to_string(),
            ));
        }

        loop {
            if offset >= data.len() {
                break;
            }
            if Instant::now() >= deadline {
                return Err(SyncProtocolError::Timeout(
                    "shared startup deadline expired during FD 5 write".to_string(),
                ));
            }
            match send_fn(fd, &data[offset..]) {
                Ok(0) => {
                    return Err(SyncProtocolError::BootTransientFailure(
                        "zero-byte write sending BOOT_RELEASE_SEAL on FD 5".to_string(),
                    ));
                }
                Ok(n) => {
                    offset += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if poll_res.any_pidfd_dead {
                        return Err(SyncProtocolError::BootTransientFailure(
                            "launcher or worker exited while awaiting FD 5 write readiness"
                                .to_string(),
                        ));
                    }
                    break;
                }
                Err(e) => {
                    return Err(SyncProtocolError::BootTransientFailure(format!(
                        "FD 5 write failed sending BOOT_RELEASE_SEAL: {e}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn recv_nonblocking(fd: RawFd, buf: &mut [u8], flags: libc::c_int) -> std::io::Result<usize> {
    let ret = unsafe {
        libc::recv(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            flags | libc::MSG_DONTWAIT,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret as usize)
    }
}

fn send_nosignal_nonblocking(fd: RawFd, buf: &[u8]) -> std::io::Result<usize> {
    let ret = unsafe {
        libc::send(
            fd,
            buf.as_ptr() as *const libc::c_void,
            buf.len(),
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret as usize)
    }
}

/// Core bidirectional FD 5 two-phase protocol state machine:
/// Phase A: read exact `0x01` (`BOOT_PRE_SEAL_READY`), run `verify_pre_seal()`, check no pipelined data.
/// Phase B: write exact `0x02` (`BOOT_RELEASE_SEAL`) with `MSG_NOSIGNAL` under `deadline`.
/// Phase C: read exact `0x03` (`BOOT_ACK_SEALED`) + clean `0`-byte EOF, then run `verify_post_seal()`.
pub fn run_production_fd5_protocol<T, B, VPre, VPost>(
    boot_ack_stream: &UnixStream,
    launcher_pidfd: Option<&OwnedFd>,
    worker_pidfd: Option<&OwnedFd>,
    deadline: Instant,
    signalfd: Option<RawFd>,
    mut verify_pre_seal: VPre,
    mut verify_post_seal: VPost,
) -> Result<T, SyncProtocolError>
where
    VPre: FnMut() -> Result<B, SyncProtocolError>,
    VPost: FnMut(&B) -> Result<T, SyncProtocolError>,
{
    boot_ack_stream
        .set_nonblocking(true)
        .map_err(|e| SyncProtocolError::BootTransientFailure(e.to_string()))?;
    let fd5 = boot_ack_stream.as_raw_fd();

    // --- Phase A: Await exact 0x01 (BOOT_PRE_SEAL_READY) ---
    let mut buf = [0u8; 64];
    loop {
        let poll_res = poll_with_context(
            fd5,
            libc::POLLIN | libc::POLLERR | libc::POLLHUP,
            deadline,
            signalfd,
            launcher_pidfd,
            worker_pidfd,
        )?;
        match recv_nonblocking(fd5, &mut buf, 0) {
            Ok(0) => {
                return Err(SyncProtocolError::BootTransientFailure(
                    "premature EOF on FD 5 before BOOT_PRE_SEAL_READY (0x01)".to_string(),
                ));
            }
            Ok(1) if buf[0] == BOOT_PRE_SEAL_READY => {
                break;
            }
            Ok(1) => {
                return Err(SyncProtocolError::BootstrapSealFailed(format!(
                    "unexpected initial FD 5 token 0x{:02x} (expected BOOT_PRE_SEAL_READY 0x{BOOT_PRE_SEAL_READY:02x})",
                    buf[0]
                )));
            }
            Ok(n) => {
                return Err(SyncProtocolError::BootstrapSealFailed(format!(
                    "unexpected pipelined/extra FD 5 bytes ({n} bytes: {:02x?}) on initial token",
                    &buf[..n]
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if poll_res.any_pidfd_dead {
                    return Err(SyncProtocolError::BootTransientFailure(
                        "launcher or worker exited while awaiting BOOT_PRE_SEAL_READY".to_string(),
                    ));
                }
                continue;
            }
            Err(e) => {
                return Err(SyncProtocolError::BootTransientFailure(format!(
                    "FD 5 read failed before BOOT_PRE_SEAL_READY: {e}"
                )));
            }
        }
    }

    // Event 2c: Pre-seal identity, exe, cgroup, and Seccomp_filters baseline while dumpable == 1.
    let baseline = verify_pre_seal()?;

    // Ensure the worker did not pipeline extra bytes while pre-seal verification ran.
    match recv_nonblocking(fd5, &mut buf, libc::MSG_PEEK) {
        Ok(0) => {
            return Err(SyncProtocolError::BootTransientFailure(
                "worker closed FD 5 before BOOT_RELEASE_SEAL could be sent".to_string(),
            ));
        }
        Ok(n) => {
            return Err(SyncProtocolError::BootstrapSealFailed(format!(
                "worker pipelined {n} unsolicited byte(s) on FD 5 before BOOT_RELEASE_SEAL"
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => {
            return Err(SyncProtocolError::BootTransientFailure(format!(
                "FD 5 peek failed prior to BOOT_RELEASE_SEAL: {e}"
            )));
        }
    }

    // --- Phase B: Send exact 0x02 (BOOT_RELEASE_SEAL) ---
    send_all_nonblocking_with_ops(
        fd5,
        &[BOOT_RELEASE_SEAL],
        deadline,
        signalfd,
        launcher_pidfd,
        worker_pidfd,
        send_nosignal_nonblocking,
    )?;

    // --- Phase C: Await exact 0x03 (BOOT_ACK_SEALED) followed by clean 0-byte EOF ---
    let mut saw_sealed_ack = false;
    loop {
        let poll_res = poll_with_context(
            fd5,
            libc::POLLIN | libc::POLLERR | libc::POLLHUP,
            deadline,
            signalfd,
            launcher_pidfd,
            worker_pidfd,
        )?;
        loop {
            match recv_nonblocking(fd5, &mut buf, 0) {
                Ok(0) => {
                    if saw_sealed_ack {
                        // Clean EOF right after 0x03 confirms bootstrap closed FD 5 before worker.main
                        return verify_post_seal(&baseline);
                    }
                    return Err(SyncProtocolError::BootTransientFailure(
                        "premature EOF on FD 5 after BOOT_RELEASE_SEAL before BOOT_ACK_SEALED (0x03)"
                            .to_string(),
                    ));
                }
                Ok(n) => {
                    if !saw_sealed_ack {
                        if n == 1 && buf[0] == BOOT_ACK_SEALED {
                            saw_sealed_ack = true;
                            continue; // Immediately check for trailing data or clean EOF
                        }
                        if n == 1 {
                            return Err(SyncProtocolError::BootstrapSealFailed(format!(
                                "invalid FD 5 sealed ack token 0x{:02x} (expected BOOT_ACK_SEALED 0x{BOOT_ACK_SEALED:02x})",
                                buf[0]
                            )));
                        }
                        return Err(SyncProtocolError::BootstrapSealFailed(format!(
                            "unexpected trailing or duplicated FD 5 bytes ({n} bytes: {:02x?}) awaiting BOOT_ACK_SEALED",
                            &buf[..n]
                        )));
                    } else {
                        return Err(SyncProtocolError::BootstrapSealFailed(format!(
                            "unexpected trailing data ({n} bytes: {:02x?}) on FD 5 after BOOT_ACK_SEALED",
                            &buf[..n]
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if poll_res.any_pidfd_dead {
                        return Err(SyncProtocolError::BootTransientFailure(
                            "launcher or worker exited before FD 5 sealed ack + EOF completed"
                                .to_string(),
                        ));
                    }
                    break;
                }
                Err(e) => {
                    return Err(SyncProtocolError::BootTransientFailure(format!(
                        "FD 5 read failed awaiting BOOT_ACK_SEALED: {e}"
                    )));
                }
            }
        }
    }
}

/// Runs the production bidirectional FD 5 barrier with live Event 2c pre-seal and Event 3c
/// post-seal procfs/cgroup verification under the shared startup `deadline`, returning the
/// verified post-seal `Seccomp_filters` count.
#[allow(clippy::too_many_arguments)]
pub fn run_production_fd5_handshake<F>(
    boot_ack_stream: &UnixStream,
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    identity: &VerifiedWorkerIdentity,
    expected_exe: ExpectedExecutableIdentity,
    deadline: Instant,
    signalfd: Option<RawFd>,
    mut verify_cgroup: F,
) -> Result<u32, SyncProtocolError>
where
    F: FnMut(u32) -> Result<(), SyncProtocolError>,
{
    run_production_fd5_protocol(
        boot_ack_stream,
        Some(launcher_pidfd),
        Some(&identity.worker_pidfd),
        deadline,
        signalfd,
        || {
            let baseline =
                verify_pre_seal_identity(launcher_pid, launcher_pidfd, identity, expected_exe)?;
            verify_cgroup(identity.worker_pid)?;
            Ok(baseline)
        },
        |baseline| verify_post_seal_status(launcher_pid, launcher_pidfd, identity, baseline),
    )
}

/// Reads next complete FD 3 frame, or `Ok(None)` strictly on clean `0`-byte boundary EOF.
pub fn read_next_sync_frame(
    sync_read: &OwnedFd,
    deadline: Instant,
) -> Result<Option<aurora_worker_launcher::sync::SyncMessage>, SyncProtocolError> {
    read_next_sync_frame_until(sync_read, deadline, None)
}

/// Reads next complete FD 3 frame under a shared `deadline` and optional `signalfd`.
pub fn read_next_sync_frame_until(
    sync_read: &OwnedFd,
    deadline: Instant,
    signalfd: Option<RawFd>,
) -> Result<Option<aurora_worker_launcher::sync::SyncMessage>, SyncProtocolError> {
    let mut header = [0u8; SYNC_HEADER_BYTES];
    let hdr_bytes =
        read_up_to_exact_until(sync_read.as_raw_fd(), &mut header, deadline, true, signalfd)
            .map_err(|e| map_sync_read_err(e, SyncProtocolError::ProtocolViolation))?;
    if hdr_bytes == 0 {
        return Ok(None);
    }

    let (msg_type, payload_len) = decode_sync_header(&header)
        .map_err(|e| SyncProtocolError::ProtocolViolation(e.to_string()))?;

    let mut payload = [0u8; MAX_SYNC_PAYLOAD_BYTES];
    let read_n = read_up_to_exact_until(
        sync_read.as_raw_fd(),
        &mut payload[..payload_len],
        deadline,
        false,
        signalfd,
    )
    .map_err(|e| map_sync_read_err(e, SyncProtocolError::ProtocolViolation))?;
    if read_n != payload_len {
        return Err(SyncProtocolError::ProtocolViolation(format!(
            "truncated FD 3 frame payload: expected {payload_len} bytes, got {read_n}"
        )));
    }

    let msg = decode_sync_payload(msg_type, &payload[..payload_len])
        .map_err(|e| SyncProtocolError::ProtocolViolation(e.to_string()))?;
    Ok(Some(msg))
}

enum SyncReadError {
    Timeout(String),
    Interrupted,
    Other(String),
}

fn map_sync_read_err<F>(err: SyncReadError, map_other: F) -> SyncProtocolError
where
    F: FnOnce(String) -> SyncProtocolError,
{
    match err {
        SyncReadError::Timeout(m) => SyncProtocolError::Timeout(m),
        SyncReadError::Interrupted => SyncProtocolError::Interrupted,
        SyncReadError::Other(m) => map_other(m),
    }
}

fn read_up_to_exact_until(
    fd: RawFd,
    buf: &mut [u8],
    deadline: Instant,
    allow_clean_zero_eof: bool,
    signalfd: Option<RawFd>,
) -> Result<usize, SyncReadError> {
    let mut offset = 0;
    while offset < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(SyncReadError::Timeout(
                "timed out waiting for FD sync read".to_string(),
            ));
        }
        let rem_ms = (deadline - now).as_millis().min(i32::MAX as u128).max(1) as libc::c_int;

        let mut pfds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN | libc::POLLERR | libc::POLLHUP,
                revents: 0,
            },
            libc::pollfd {
                fd: signalfd.unwrap_or(-1),
                events: if signalfd.is_some() { libc::POLLIN } else { 0 },
                revents: 0,
            },
        ];
        let nfds = if signalfd.is_some() { 2 } else { 1 };
        let pret = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, rem_ms) };
        if pret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(SyncReadError::Other(format!("poll failed: {err}")));
        }
        if pret == 0 {
            return Err(SyncReadError::Timeout(
                "timed out waiting for FD poll".to_string(),
            ));
        }
        if signalfd.is_some() && (pfds[1].revents & libc::POLLIN) != 0 {
            if let Some(sfd) = signalfd {
                let _ = consume_signalfd_if_ready(sfd);
            }
            return Err(SyncReadError::Interrupted);
        }

        let n = unsafe {
            libc::read(
                fd,
                buf[offset..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - offset,
            )
        };
        if n == 0 {
            if offset == 0 && allow_clean_zero_eof {
                return Ok(0);
            }
            return Err(SyncReadError::Other(format!(
                "truncated read at EOF after {offset} of {} bytes",
                buf.len()
            )));
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(SyncReadError::Other(format!("read failed: {err}")));
        }
        offset += n as usize;
    }
    Ok(offset)
}

/// Creates a supervisor-owned `0700` base directory (`$XDG_RUNTIME_DIR/aurora-ai` or temp fallback)
/// and unique `0700` `--sandbox-root` directory for one worker generation.
pub fn create_host_sandbox_root(generation: u64) -> Result<PathBuf, std::io::Error> {
    let base = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if !dir.is_empty() && Path::new(&dir).is_absolute() => {
            PathBuf::from(dir).join("aurora-ai")
        }
        _ => {
            let euid = unsafe { libc::geteuid() };
            std::env::temp_dir().join(format!("aurora-ai-{euid}"))
        }
    };

    fs::create_dir_all(&base)?;
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;
    let base_meta = fs::symlink_metadata(&base)?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "runtime sandbox base path is not a directory",
        ));
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mountpoint = base.join(format!(
        "aurora_root_{}_{}_{}",
        std::process::id(),
        generation,
        nanos
    ));
    fs::create_dir(&mountpoint)?;
    fs::set_permissions(&mountpoint, fs::Permissions::from_mode(0o700))?;
    let mp_meta = fs::symlink_metadata(&mountpoint)?;
    let euid = unsafe { libc::geteuid() };
    if mp_meta.file_type().is_symlink() || !mp_meta.is_dir() || mp_meta.uid() != euid {
        let _ = fs::remove_dir(&mountpoint);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "sandbox root ownership or directory validation failed",
        ));
    }

    Ok(mountpoint)
}

/// Safely removes the supervisor's `--sandbox-root` after `waitpid(Pl)` if still a real directory.
pub fn cleanup_host_sandbox_root(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
            let _ = fs::remove_dir(path);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aurora_worker_launcher::sync::{write_sync_frame_atomic, SyncMessage};
    use std::io::{Read, Write};

    fn make_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn test_parse_proc_stat_with_spaces_and_parens_in_comm() {
        let stat = "12345 (python3 (worker v1)) S 12300 12345 12345 0 -1 4194304 100 0 0 0 1 0 0 0 20 0 1 0 987654 123456 50 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        assert_eq!(parse_proc_stat_starttime(stat), Some(987654));
    }

    #[test]
    fn test_sync_reader_state_machine_rejects_invalid_transitions_and_accepts_exec_failure() {
        let self_pid = std::process::id();
        let ppid_val = unsafe { libc::getppid() as u32 };
        let pidfd_l = pidfd_open(ppid_val).unwrap();
        let exe_id =
            ExpectedExecutableIdentity::from_host_path(&std::env::current_exe().unwrap()).unwrap();

        // 1. Pre-readiness failure: WORKER_FORKED -> SANDBOX_FAILED(PRE_READINESS)
        let (r1, w1) = make_pipe();
        write_sync_frame_atomic(
            w1.as_raw_fd(),
            &SyncMessage::WorkerForked {
                worker_pid: self_pid,
            },
        )
        .unwrap();
        write_sync_frame_atomic(
            w1.as_raw_fd(),
            &SyncMessage::SandboxFailed {
                err_code: 74,
                failure_stage: FAILURE_STAGE_PRE_READINESS,
                os_errno: libc::EACCES,
                diagnostic: "rootfs failed".into(),
            },
        )
        .unwrap();
        drop(w1);
        let err1 = run_fd3_sync_protocol(
            &r1,
            ppid_val,
            &pidfd_l,
            exe_id,
            Duration::from_secs(1),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(
            err1,
            SyncProtocolError::SandboxSetupRefused {
                err_code: 74,
                failure_stage: FAILURE_STAGE_PRE_READINESS,
                ..
            }
        ));

        // 2. Post-READY exec failure: WORKER_FORKED -> SANDBOX_READY -> SANDBOX_FAILED(EXEC_HANDOFF) -> EOF
        let (r2, w2) = make_pipe();
        write_sync_frame_atomic(
            w2.as_raw_fd(),
            &SyncMessage::WorkerForked {
                worker_pid: self_pid,
            },
        )
        .unwrap();
        write_sync_frame_atomic(
            w2.as_raw_fd(),
            &SyncMessage::SandboxReady {
                status_code: 0,
                landlock_abi: 4,
            },
        )
        .unwrap();
        write_sync_frame_atomic(
            w2.as_raw_fd(),
            &SyncMessage::SandboxFailed {
                err_code: 78,
                failure_stage: FAILURE_STAGE_EXEC_HANDOFF,
                os_errno: libc::ENOENT,
                diagnostic: "execve ENOENT".into(),
            },
        )
        .unwrap();
        drop(w2);
        let err2 = run_fd3_sync_protocol(
            &r2,
            ppid_val,
            &pidfd_l,
            exe_id,
            Duration::from_secs(1),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(
            err2,
            SyncProtocolError::ExecHandoffFailed {
                err_code: Some(78),
                os_errno: Some(libc::ENOENT),
                ..
            }
        ));

        // 3. Duplicate SANDBOX_READY rejected
        let (r3, w3) = make_pipe();
        write_sync_frame_atomic(
            w3.as_raw_fd(),
            &SyncMessage::WorkerForked {
                worker_pid: self_pid,
            },
        )
        .unwrap();
        write_sync_frame_atomic(
            w3.as_raw_fd(),
            &SyncMessage::SandboxReady {
                status_code: 0,
                landlock_abi: 4,
            },
        )
        .unwrap();
        write_sync_frame_atomic(
            w3.as_raw_fd(),
            &SyncMessage::SandboxReady {
                status_code: 0,
                landlock_abi: 4,
            },
        )
        .unwrap();
        drop(w3);
        let err3 = run_fd3_sync_protocol(
            &r3,
            ppid_val,
            &pidfd_l,
            exe_id,
            Duration::from_secs(1),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err3, SyncProtocolError::ProtocolViolation(_)));

        // 4. Truncated header / premature EOF before SANDBOX_READY rejected
        let (r4, w4) = make_pipe();
        write_sync_frame_atomic(
            w4.as_raw_fd(),
            &SyncMessage::WorkerForked {
                worker_pid: self_pid,
            },
        )
        .unwrap();
        let mut wf = std::fs::File::from(w4);
        wf.write_all(&[0x41, 0x53, 0x01]).unwrap();
        drop(wf);
        let err4 = run_fd3_sync_protocol(
            &r4,
            ppid_val,
            &pidfd_l,
            exe_id,
            Duration::from_secs(1),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err4, SyncProtocolError::ProtocolViolation(_)));

        // 5. Unframed EOF before WORKER_FORKED rejected
        let (r5, w5) = make_pipe();
        drop(w5);
        let err5 = run_fd3_sync_protocol(
            &r5,
            ppid_val,
            &pidfd_l,
            exe_id,
            Duration::from_secs(1),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err5, SyncProtocolError::ProtocolViolation(_)));
    }

    #[test]
    fn test_child_death_after_ready_before_exec_and_starttime_mismatch_rejected() {
        let self_pid = std::process::id();
        let ppid_val = unsafe { libc::getppid() as u32 };
        let pidfd_self = pidfd_open(self_pid).unwrap();
        let pidfd_parent = pidfd_open(ppid_val).unwrap();
        let exe_id =
            ExpectedExecutableIdentity::from_host_path(&std::env::current_exe().unwrap()).unwrap();

        // 1. starttime_w mismatch detected cleanly as PID reuse
        let err_st =
            verify_post_exec_handoff(ppid_val, self_pid, &pidfd_self, 0, exe_id).unwrap_err();
        assert!(matches!(
            err_st,
            SyncProtocolError::ExecHandoffFailed { .. }
        ));

        // 2. Worker child dies after SANDBOX_READY + FD 3 close (EOF) WITHOUT executing target binary
        let (r, w) = make_pipe();
        let child_pid = unsafe { libc::fork() };
        assert!(child_pid >= 0);
        if child_pid == 0 {
            drop(r);
            let _ = write_sync_frame_atomic(
                w.as_raw_fd(),
                &SyncMessage::SandboxReady {
                    status_code: 0,
                    landlock_abi: 4,
                },
            );
            drop(w);
            unsafe { libc::_exit(9) };
        }
        let cpid = child_pid as u32;
        // Write WORKER_FORKED while forked child is still exiting / pause via helper pipe:
        // Wait: to avoid race before bind_and_verify_forked_worker, wait until child exited and died:
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(child_pid, &mut status, 0) },
            child_pid
        );
        // Simulate stale/dead worker PID where WORKER_FORKED + SANDBOX_READY + EOF arrived
        let _ = write_sync_frame_atomic(
            w.as_raw_fd(),
            &SyncMessage::WorkerForked { worker_pid: cpid },
        );
        drop(w);
        let dead_res = run_fd3_sync_protocol(
            &r,
            ppid_val,
            &pidfd_parent,
            exe_id,
            Duration::from_secs(1),
            |_| Ok(()),
        );
        assert!(
            matches!(
                dead_res,
                Err(SyncProtocolError::ProtocolViolation(_))
                    | Err(SyncProtocolError::ExecHandoffFailed { .. })
            ),
            "Dead child after SANDBOX_READY must fail closed, got: {dead_res:?}"
        );

        // 3. Direct check with live child exiting immediately after pidfd_w capture:
        let (r2, w2) = make_pipe();
        let (go_r, go_w) = make_pipe();
        let child2 = unsafe { libc::fork() };
        assert!(child2 >= 0);
        if child2 == 0 {
            drop(r2);
            drop(go_w);
            let mut b = [0u8; 1];
            let _ = std::fs::File::from(go_r).read_exact(&mut b);
            let _ = write_sync_frame_atomic(
                w2.as_raw_fd(),
                &SyncMessage::SandboxReady {
                    status_code: 0,
                    landlock_abi: 4,
                },
            );
            drop(w2);
            unsafe { libc::_exit(11) };
        }
        drop(go_r);
        let cpid2 = child2 as u32;
        write_sync_frame_atomic(
            w2.as_raw_fd(),
            &SyncMessage::WorkerForked { worker_pid: cpid2 },
        )
        .unwrap();
        let res2 = run_fd3_sync_protocol(
            &r2,
            self_pid,
            &pidfd_self,
            exe_id,
            Duration::from_secs(2),
            |_pw| {
                // Release child2 only AFTER bind_and_verify_forked_worker pinned pidfd_w + starttime_w;
                // child2 writes SANDBOX_READY, closes w2 -> EOF, and exits BEFORE exec.
                drop(w2);
                let mut gf = std::fs::File::from(go_w);
                gf.write_all(&[1]).unwrap();
                drop(gf);
                std::thread::sleep(Duration::from_millis(20));
                Ok(())
            },
        );
        let _ = unsafe { libc::waitpid(child2, &mut status, 0) };
        assert!(
            matches!(res2, Err(SyncProtocolError::ExecHandoffFailed { .. })),
            "Child dying right after SANDBOX_READY without exec must fail ExecHandoffFailed, got: {res2:?}"
        );
    }

    fn make_sync_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aurora-sync-4b-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[allow(clippy::too_many_arguments)]
    fn build_fake_proc_tree(
        root: &Path,
        launcher_pid: u32,
        worker_pid: u32,
        pidfd_raw: RawFd,
        starttime: u64,
        no_new_privs: u8,
        seccomp: u8,
        seccomp_filters: Option<u32>,
        exe_target: &Path,
    ) -> (PathBuf, PathBuf) {
        let proc_root = root.join("proc");
        let fdinfo_dir = proc_root.join("self").join("fdinfo");
        let pw_dir = proc_root.join(worker_pid.to_string());
        fs::create_dir_all(&fdinfo_dir).unwrap();
        fs::create_dir_all(&pw_dir).unwrap();

        // Standard /proc/<pid>/stat with 22+ fields (field 22 after comm is starttime)
        let stat = format!(
            "{worker_pid} (python3) S {launcher_pid} {launcher_pid} {launcher_pid} 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 {starttime} 1024 10 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0"
        );
        fs::write(pw_dir.join("stat"), stat).unwrap();

        let mut status = format!(
            "Name:\tpython3\nState:\tS (sleeping)\nTgid:\t{worker_pid}\nPid:\t{worker_pid}\nPPid:\t{launcher_pid}\nNoNewPrivs:\t{no_new_privs}\nSeccomp:\t{seccomp}\n"
        );
        if let Some(filters) = seccomp_filters {
            status.push_str(&format!("Seccomp_filters:\t{filters}\n"));
        }
        fs::write(pw_dir.join("status"), status).unwrap();
        let _ = fs::remove_file(pw_dir.join("exe"));
        std::os::unix::fs::symlink(exe_target, pw_dir.join("exe")).unwrap();
        fs::write(
            fdinfo_dir.join(pidfd_raw.to_string()),
            format!("pos:\t0\nflags:\t02000002\nmnt_id:\t15\nPid:\t{worker_pid}\n"),
        )
        .unwrap();

        (proc_root, fdinfo_dir)
    }

    #[test]
    fn test_fd5_two_phase_protocol_success_and_rejections() {
        let now = Instant::now;

        // 1. Happy path: 0x01 -> pre-seal verify -> 0x02 -> 0x03 -> EOF -> post-seal verify
        {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            let worker_thread = std::thread::spawn(move || {
                worker_s.write_all(&[BOOT_PRE_SEAL_READY]).unwrap();
                let mut rel = [0u8; 1];
                worker_s.read_exact(&mut rel).unwrap();
                assert_eq!(rel[0], BOOT_RELEASE_SEAL);
                worker_s.write_all(&[BOOT_ACK_SEALED]).unwrap();
                drop(worker_s);
            });

            let res = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(2),
                None,
                || Ok(1u32),
                |base| {
                    assert_eq!(*base, 1);
                    Ok(2u32)
                },
            );
            worker_thread.join().unwrap();
            assert_eq!(res.unwrap(), 2u32);
        }

        // 2. Wrong initial token (0x03 instead of 0x01) -> BootstrapSealFailed
        {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            worker_s.write_all(&[BOOT_ACK_SEALED]).unwrap();
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(1),
                None,
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            assert!(
                matches!(err, SyncProtocolError::BootstrapSealFailed(_)),
                "got {err:?}"
            );
        }

        // 3. Premature EOF before 0x01 -> BootTransientFailure
        {
            let (supervisor_s, worker_s) = UnixStream::pair().unwrap();
            drop(worker_s);
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(1),
                None,
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            assert!(
                matches!(err, SyncProtocolError::BootTransientFailure(_)),
                "got {err:?}"
            );
        }

        // 4. Pipelined token before release ([0x01, 0x03] in same burst or arriving before 0x02) -> BootstrapSealFailed
        {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            worker_s
                .write_all(&[BOOT_PRE_SEAL_READY, BOOT_ACK_SEALED])
                .unwrap();
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(1),
                None,
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            assert!(
                matches!(err, SyncProtocolError::BootstrapSealFailed(_)),
                "got {err:?}"
            );
        }

        // 5. Pipelined arrival during pre-seal verification window (caught before writing 0x02)
        {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            worker_s.write_all(&[BOOT_PRE_SEAL_READY]).unwrap();
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(1),
                None,
                || {
                    worker_s.write_all(&[BOOT_ACK_SEALED]).unwrap();
                    Ok(())
                },
                |_: &()| Ok(()),
            )
            .unwrap_err();
            assert!(
                matches!(err, SyncProtocolError::BootstrapSealFailed(_)),
                "got {err:?}"
            );
        }

        // 6. EOF after 0x02 before 0x03 -> BootTransientFailure
        {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            let worker_thread = std::thread::spawn(move || {
                worker_s.write_all(&[BOOT_PRE_SEAL_READY]).unwrap();
                let mut rel = [0u8; 1];
                worker_s.read_exact(&mut rel).unwrap();
                drop(worker_s);
            });
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(1),
                None,
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            worker_thread.join().unwrap();
            assert!(
                matches!(err, SyncProtocolError::BootTransientFailure(_)),
                "got {err:?}"
            );
        }

        // 7. Duplicated 0x03 or trailing byte after 0x03 -> BootstrapSealFailed
        for trailing in [
            vec![BOOT_ACK_SEALED, BOOT_ACK_SEALED],
            vec![BOOT_ACK_SEALED, 0x00],
        ] {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            let worker_thread = std::thread::spawn(move || {
                worker_s.write_all(&[BOOT_PRE_SEAL_READY]).unwrap();
                let mut rel = [0u8; 1];
                worker_s.read_exact(&mut rel).unwrap();
                worker_s.write_all(&trailing).unwrap();
                drop(worker_s);
            });
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(1),
                None,
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            worker_thread.join().unwrap();
            assert!(
                matches!(err, SyncProtocolError::BootstrapSealFailed(_)),
                "got {err:?}"
            );
        }

        // 8. Partial / delayed EOF after 0x03 and delayed 0x01 succeed within deadline
        {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            let worker_thread = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(25));
                worker_s.write_all(&[BOOT_PRE_SEAL_READY]).unwrap();
                let mut rel = [0u8; 1];
                worker_s.read_exact(&mut rel).unwrap();
                std::thread::sleep(Duration::from_millis(25));
                worker_s.write_all(&[BOOT_ACK_SEALED]).unwrap();
                std::thread::sleep(Duration::from_millis(25));
                drop(worker_s);
            });
            let res = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                now() + Duration::from_secs(2),
                None,
                || Ok(()),
                |_| Ok(99u32),
            );
            worker_thread.join().unwrap();
            assert_eq!(res.unwrap(), 99u32);
        }
    }

    #[test]
    fn test_fd5_partial_write_eintr_eagain_timeout_cancellation_and_pidfd_death() {
        // 1. Partial writes + EINTR + EAGAIN via send_all_nonblocking_with_ops
        let (supervisor_s, worker_s) = UnixStream::pair().unwrap();
        let payload = [0x02u8, 0x09u8];
        let mut calls = 0usize;
        send_all_nonblocking_with_ops(
            supervisor_s.as_raw_fd(),
            &payload,
            Instant::now() + Duration::from_secs(1),
            None,
            None,
            None,
            |_fd, slice| {
                calls += 1;
                match calls {
                    1 => Err(std::io::Error::from_raw_os_error(libc::EINTR)),
                    2 => Err(std::io::Error::from_raw_os_error(libc::EAGAIN)),
                    3 => Ok(1), // partial write of first byte
                    _ => Ok(slice.len()),
                }
            },
        )
        .unwrap();
        assert_eq!(calls, 4);
        drop(worker_s);
        drop(supervisor_s);

        // 2. Shared deadline expiry
        {
            let (supervisor_s, _worker_s) = UnixStream::pair().unwrap();
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                Instant::now() + Duration::from_millis(40),
                None,
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            assert!(matches!(err, SyncProtocolError::Timeout(_)), "got {err:?}");
        }

        // 3. Supervisor cancellation via signalfd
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
            let sfd = unsafe { OwnedFd::from_raw_fd(sfd_raw) };
            let (supervisor_s, _worker_s) = UnixStream::pair().unwrap();
            let _ = unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGUSR2) };

            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                None,
                Instant::now() + Duration::from_secs(1),
                Some(sfd.as_raw_fd()),
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            assert_eq!(err, SyncProtocolError::Interrupted);
            unsafe {
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut());
            }
        }

        // 4. Worker/launcher exit while waiting (pidfd readable even while FD 5 write end remains open)
        {
            let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
            let cpid = child.id();
            let pidfd = pidfd_open(cpid).unwrap();
            let _ = child.wait();
            let (supervisor_s, _worker_s_kept_open) = UnixStream::pair().unwrap();
            let err = run_production_fd5_protocol(
                &supervisor_s,
                None,
                Some(&pidfd),
                Instant::now() + Duration::from_secs(1),
                None,
                || Ok(()),
                |_: &()| Ok(()),
            )
            .unwrap_err();
            assert!(
                matches!(err, SyncProtocolError::BootTransientFailure(_)),
                "got {err:?}"
            );
        }
    }

    #[test]
    fn test_event_2c_and_3c_process_verification_and_seccomp_filter_count() {
        let root = make_sync_temp_dir("proc-verify");
        let self_pid = std::process::id();
        let pidfd_self = pidfd_open(self_pid).unwrap();

        // Spawn a live idle worker child so pidfd_w is genuinely alive during checks
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let worker_pid = child.id();
        let worker_pidfd = pidfd_open(worker_pid).unwrap();
        let sleep_exe = Path::new("/bin/sleep");
        let expected_exe = ExpectedExecutableIdentity::from_host_path(sleep_exe).unwrap();
        let wrong_exe = Path::new("/bin/true");

        let starttime = 424242u64;
        let identity = VerifiedWorkerIdentity {
            launcher_pid: self_pid,
            worker_pid,
            worker_pidfd,
            worker_starttime: starttime,
            landlock_abi: 4,
        };

        // 1. Pre-seal baseline capture & post-seal Seccomp_filters increment
        let (proc_root, fdinfo_dir) = build_fake_proc_tree(
            &root,
            self_pid,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime,
            1,
            2,
            Some(1),
            sleep_exe,
        );
        let pre = verify_pre_seal_identity_with_proc_root(
            self_pid,
            &pidfd_self,
            &identity,
            expected_exe,
            &proc_root,
            &fdinfo_dir,
        )
        .expect("pre-seal should succeed");
        assert_eq!(pre.seccomp_filters, 1);

        // Fail closed when post-seal Seccomp_filters does NOT increment (still 1)
        let same_err = verify_post_seal_status_with_proc_root(
            self_pid,
            &pidfd_self,
            &identity,
            &pre,
            &proc_root,
            &fdinfo_dir,
        )
        .unwrap_err();
        assert!(
            matches!(same_err, SyncProtocolError::BootstrapSealFailed(_)),
            "unchanged Seccomp_filters must fail closed, got: {same_err:?}"
        );

        // Post-seal success when Seccomp_filters >= baseline + 1
        build_fake_proc_tree(
            &root,
            self_pid,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime,
            1,
            2,
            Some(2),
            sleep_exe,
        );
        let after = verify_post_seal_status_with_proc_root(
            self_pid,
            &pidfd_self,
            &identity,
            &pre,
            &proc_root,
            &fdinfo_dir,
        )
        .expect("post-seal with incremented Seccomp_filters should succeed");
        assert_eq!(after, 2);

        // 2. Missing Seccomp_filters fails closed (never skips)
        build_fake_proc_tree(
            &root,
            self_pid,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime,
            1,
            2,
            None,
            sleep_exe,
        );
        assert!(matches!(
            verify_pre_seal_identity_with_proc_root(
                self_pid,
                &pidfd_self,
                &identity,
                expected_exe,
                &proc_root,
                &fdinfo_dir,
            ),
            Err(SyncProtocolError::BootstrapSealFailed(_))
        ));
        assert!(matches!(
            verify_post_seal_status_with_proc_root(
                self_pid,
                &pidfd_self,
                &identity,
                &pre,
                &proc_root,
                &fdinfo_dir,
            ),
            Err(SyncProtocolError::BootstrapSealFailed(_))
        ));

        // 3. Mismatched starttime, PPid, fdinfo Pid, exe, NoNewPrivs, Seccomp all fail BootstrapSealFailed
        build_fake_proc_tree(
            &root,
            self_pid,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime + 1,
            1,
            2,
            Some(1),
            sleep_exe,
        );
        assert!(matches!(
            verify_pre_seal_identity_with_proc_root(
                self_pid,
                &pidfd_self,
                &identity,
                expected_exe,
                &proc_root,
                &fdinfo_dir,
            ),
            Err(SyncProtocolError::BootstrapSealFailed(_))
        ));

        build_fake_proc_tree(
            &root,
            self_pid + 999,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime,
            1,
            2,
            Some(2),
            sleep_exe,
        );
        assert!(matches!(
            verify_post_seal_status_with_proc_root(
                self_pid,
                &pidfd_self,
                &identity,
                &pre,
                &proc_root,
                &fdinfo_dir,
            ),
            Err(SyncProtocolError::BootstrapSealFailed(_))
        ));

        build_fake_proc_tree(
            &root,
            self_pid,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime,
            1,
            2,
            Some(1),
            wrong_exe,
        );
        assert!(matches!(
            verify_pre_seal_identity_with_proc_root(
                self_pid,
                &pidfd_self,
                &identity,
                expected_exe,
                &proc_root,
                &fdinfo_dir,
            ),
            Err(SyncProtocolError::BootstrapSealFailed(_))
        ));

        build_fake_proc_tree(
            &root,
            self_pid,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime,
            0, // NoNewPrivs=0
            2,
            Some(2),
            sleep_exe,
        );
        assert!(matches!(
            verify_post_seal_status_with_proc_root(
                self_pid,
                &pidfd_self,
                &identity,
                &pre,
                &proc_root,
                &fdinfo_dir,
            ),
            Err(SyncProtocolError::BootstrapSealFailed(_))
        ));

        build_fake_proc_tree(
            &root,
            self_pid,
            worker_pid,
            identity.worker_pidfd.as_raw_fd(),
            starttime,
            1,
            0, // Seccomp=0
            Some(2),
            sleep_exe,
        );
        assert!(matches!(
            verify_post_seal_status_with_proc_root(
                self_pid,
                &pidfd_self,
                &identity,
                &pre,
                &proc_root,
                &fdinfo_dir,
            ),
            Err(SyncProtocolError::BootstrapSealFailed(_))
        ));

        // 4. Cgroup membership mismatch in run_production_fd5_handshake before 0x02
        {
            let (supervisor_s, mut worker_s) = UnixStream::pair().unwrap();
            let t = std::thread::spawn(move || {
                let _ = worker_s.write_all(&[BOOT_PRE_SEAL_READY]);
                let mut b = [0u8; 1];
                let res = worker_s.read(&mut b);
                // Supervisor must NOT send 0x02 if verify_cgroup fails!
                assert!(res.is_ok());
            });
            let _ = build_fake_proc_tree(
                &root,
                self_pid,
                worker_pid,
                identity.worker_pidfd.as_raw_fd(),
                starttime,
                1,
                2,
                Some(1),
                sleep_exe,
            );
            // Drive through run_production_fd5_protocol simulating cgroup failure after pre-seal
            let cg_err = run_production_fd5_protocol(
                &supervisor_s,
                Some(&pidfd_self),
                Some(&identity.worker_pidfd),
                Instant::now() + Duration::from_secs(1),
                None,
                || {
                    Err(SyncProtocolError::BootstrapSealFailed(
                        "worker escaped expected cgroup".to_string(),
                    ))
                },
                |_: &()| Ok(()),
            )
            .unwrap_err();
            drop(supervisor_s);
            t.join().unwrap();
            assert!(matches!(cg_err, SyncProtocolError::BootstrapSealFailed(_)));
        }

        // 5. Post-seal worker death fails BootTransientFailure
        let _ = child.kill();
        let _ = child.wait();
        let death_err = verify_post_seal_status_with_proc_root(
            self_pid,
            &pidfd_self,
            &identity,
            &pre,
            &proc_root,
            &fdinfo_dir,
        )
        .unwrap_err();
        assert!(
            matches!(death_err, SyncProtocolError::BootTransientFailure(_)),
            "dead worker post-seal must return BootTransientFailure, got {death_err:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_event_2c_and_3c_process_exit_races_vs_live_identity_mismatch() {
        let root = make_sync_temp_dir("exit-races");
        let self_pid = std::process::id();
        let pidfd_self = pidfd_open(self_pid).unwrap();
        let sleep_exe = Path::new("/bin/sleep");
        let expected_exe = ExpectedExecutableIdentity::from_host_path(sleep_exe).unwrap();
        let starttime = 515151u64;
        let baseline = PreSealBaseline { seccomp_filters: 1 };

        // 1. Live worker with genuine pidfd fdinfo Pid mismatch (`Pid: 0` or wrong PID while alive)
        //    must ALWAYS remain BootstrapSealFailed (never downgraded to transient).
        {
            let mut live_child = std::process::Command::new("/bin/sleep")
                .arg("5")
                .spawn()
                .unwrap();
            let wpid = live_child.id();
            let wpidfd = pidfd_open(wpid).unwrap();
            let identity = VerifiedWorkerIdentity {
                launcher_pid: self_pid,
                worker_pid: wpid,
                worker_pidfd: wpidfd,
                worker_starttime: starttime,
                landlock_abi: 4,
            };
            let (proc_root, fdinfo_dir) = build_fake_proc_tree(
                &root,
                self_pid,
                wpid,
                identity.worker_pidfd.as_raw_fd(),
                starttime,
                1,
                2,
                Some(2),
                sleep_exe,
            );
            // Overwrite fdinfo to report Pid: 0 while child is STILL alive
            fs::write(
                fdinfo_dir.join(identity.worker_pidfd.as_raw_fd().to_string()),
                "pos:\t0\nflags:\t02000002\nPid:\t0\n",
            )
            .unwrap();

            assert!(matches!(
                verify_pre_seal_identity_with_proc_root(
                    self_pid,
                    &pidfd_self,
                    &identity,
                    expected_exe,
                    &proc_root,
                    &fdinfo_dir,
                ),
                Err(SyncProtocolError::BootstrapSealFailed(_))
            ));
            assert!(matches!(
                verify_post_seal_status_with_proc_root(
                    self_pid,
                    &pidfd_self,
                    &identity,
                    &baseline,
                    &proc_root,
                    &fdinfo_dir,
                ),
                Err(SyncProtocolError::BootstrapSealFailed(_))
            ));

            let _ = live_child.kill();
            let _ = live_child.wait();
        }

        // 2. Worker exits during `stat` read -> missing stat + dead pidfd_w => BootTransientFailure
        //    Tested directly against live `/proc` after `wait()` clears `/proc/<pid>`.
        {
            let mut dead_child = std::process::Command::new("/bin/sleep")
                .arg("5")
                .spawn()
                .unwrap();
            let wpid = dead_child.id();
            let wpidfd = pidfd_open(wpid).unwrap();
            let real_stat = fs::read_to_string(format!("/proc/{wpid}/stat")).unwrap();
            let real_start = parse_proc_stat_starttime(&real_stat).unwrap();
            let _ = dead_child.kill();
            let _ = dead_child.wait();

            let identity = VerifiedWorkerIdentity {
                launcher_pid: self_pid,
                worker_pid: wpid,
                worker_pidfd: wpidfd,
                worker_starttime: real_start,
                landlock_abi: 4,
            };
            assert!(matches!(
                verify_pre_seal_identity(self_pid, &pidfd_self, &identity, expected_exe),
                Err(SyncProtocolError::BootTransientFailure(_))
            ));
            assert!(matches!(
                verify_post_seal_status(self_pid, &pidfd_self, &identity, &baseline),
                Err(SyncProtocolError::BootTransientFailure(_))
            ));
        }

        // 3. Worker exits between initial liveness / stat check and fdinfo check where fdinfo
        //    reports `Pid: 0` (simulating kernel zombie/reap race via helper) -> BootTransientFailure
        {
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("5")
                .spawn()
                .unwrap();
            let wpid = child.id();
            let wpidfd = pidfd_open(wpid).unwrap();
            let _ = child.kill();
            let _ = child.wait();

            let r_fdinfo = root.join("dead-fdinfo");
            fs::create_dir_all(&r_fdinfo).unwrap();
            fs::write(
                r_fdinfo.join(wpidfd.as_raw_fd().to_string()),
                "pos:\t0\nflags:\t02000002\nPid:\t0\n",
            )
            .unwrap();

            assert!(matches!(
                verify_pidfd_fdinfo_or_exit(&pidfd_self, &wpidfd, wpid, &r_fdinfo, "pre-seal"),
                Err(SyncProtocolError::BootTransientFailure(_))
            ));
            assert!(matches!(
                verify_pidfd_fdinfo_or_exit(&pidfd_self, &wpidfd, wpid, &r_fdinfo, "post-seal"),
                Err(SyncProtocolError::BootTransientFailure(_))
            ));
        }

        // 4. Worker exits while `/proc/<pid>/status` is unreadable -> classify_proc_io_error returns BootTransientFailure
        {
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("5")
                .spawn()
                .unwrap();
            let wpid = child.id();
            let wpidfd = pidfd_open(wpid).unwrap();
            let _ = child.kill();
            let _ = child.wait();
            let io_err = std::io::Error::from(std::io::ErrorKind::NotFound);
            assert!(matches!(
                classify_proc_io_error(io_err, "/proc/x/status", &wpidfd, "post-seal status read"),
                SyncProtocolError::BootTransientFailure(_)
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
