//! Host-side FD 3 binary sync state machine, FD 5 boot-ack reader, pidfd/procfs identity proof,
//! `/proc/<Pw>/exe` device/inode verification, and `0700` `--sandbox-root` lifecycle management.

use aurora_worker_launcher::sync::{
    decode_sync_header, decode_sync_payload, BOOT_ACK_ENTERED, FAILURE_STAGE_EXEC_HANDOFF,
    FAILURE_STAGE_PRE_READINESS, MAX_SYNC_PAYLOAD_BYTES, SYNC_HEADER_BYTES,
};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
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

/// Failure classification from FD 3 sync protocol or post-ready exec handoff verification.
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
    /// `/proc/<Pw>/exe` identity verification failed.
    ExecHandoffFailed {
        err_code: Option<u32>,
        os_errno: Option<i32>,
        detail: String,
    },
    /// Protocol framing violation, invalid state transition, premature/unframed EOF, or timeout.
    ProtocolViolation(String),
    /// Boot acknowledgement failure on FD 5.
    BootAckFailed(String),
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
            Self::ProtocolViolation(m) => write!(f, "FD 3 sync protocol violation: {m}"),
            Self::BootAckFailed(m) => write!(f, "FD 5 boot ack failure: {m}"),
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

/// Parses `Pid`, `Tgid`, `PPid`, `NoNewPrivs`, and `Seccomp` from `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatusFields {
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub no_new_privs: u32,
    pub seccomp: u32,
}

pub fn parse_proc_status(raw: &str) -> Option<ProcStatusFields> {
    let mut pid = None;
    let mut tgid = None;
    let mut ppid = None;
    let mut nnp = None;
    let mut seccomp = None;

    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim() {
                "Pid" => pid = val.parse::<u32>().ok(),
                "Tgid" => tgid = val.parse::<u32>().ok(),
                "PPid" => ppid = val.parse::<u32>().ok(),
                "NoNewPrivs" => nnp = val.parse::<u32>().ok(),
                "Seccomp" => seccomp = val.parse::<u32>().ok(),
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
    })
}

/// Reads `/proc/self/fdinfo/<pidfd>` and parses `Pid:`.
pub fn read_pidfd_fdinfo_pid(pidfd: &OwnedFd) -> Option<u32> {
    let raw = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim() == "Pid" {
                return v.trim().parse::<u32>().ok();
            }
        }
    }
    None
}

/// Executes Steps 4–7 of the PID identity proof immediately after `WORKER_FORKED(Pw)`:
/// opens `pidfd_w`, checks `/proc/<Pw>/status` `PPid == Pl`, captures `starttime_w` & `fdinfo`,
/// and verifies both `pidfd_l` and `pidfd_w` remain live around inspection.
pub fn bind_and_verify_forked_worker(
    launcher_pid: u32,
    launcher_pidfd: &OwnedFd,
    worker_pid: u32,
) -> Result<(OwnedFd, u64), SyncProtocolError> {
    if !is_pidfd_alive(launcher_pidfd).unwrap_or(false) {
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

    if !is_pidfd_alive(launcher_pidfd).unwrap_or(false)
        || !is_pidfd_alive(&pidfd_w).unwrap_or(false)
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
    if !is_pidfd_alive(pidfd_w).unwrap_or(false) {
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

    if !is_pidfd_alive(pidfd_w).unwrap_or(false) {
        return Err(SyncProtocolError::ExecHandoffFailed {
            err_code: None,
            os_errno: None,
            detail: "worker exited during /proc/<Pw>/exe verification".to_string(),
        });
    }

    Ok(())
}

/// Runs the strict FD 3 binary sync state machine on `sync_read`.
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
    use aurora_worker_launcher::sync::SyncMessage;

    let deadline = Instant::now() + timeout;

    // Step 1: Expect WORKER_FORKED(Pw)
    let first = read_next_sync_frame(sync_read, deadline)?.ok_or_else(|| {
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
    let second = read_next_sync_frame(sync_read, deadline)?.ok_or_else(|| {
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
            if read_next_sync_frame(sync_read, deadline)?.is_some() {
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
    // - None (0-byte clean EOF -> verify post-exec identity), OR
    // - Terminal SANDBOX_FAILED(stage=0x02 EXEC_HANDOFF) -> 0-byte EOF (startup failure)
    match read_next_sync_frame(sync_read, deadline)? {
        None => {
            verify_post_exec_handoff(
                launcher_pid,
                worker_pid,
                &pidfd_w,
                starttime_w,
                expected_exe,
            )?;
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
            if read_next_sync_frame(sync_read, deadline)?.is_some() {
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

/// Waits for `0x02` (`BOOT_ACK_ENTERED`) on FD 5 (`boot_ack_read`) before deadline.
pub fn wait_for_boot_ack(
    boot_ack_read: &OwnedFd,
    timeout: Duration,
) -> Result<(), SyncProtocolError> {
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1];
    let n = read_up_to_exact(boot_ack_read.as_raw_fd(), &mut buf, deadline, false)
        .map_err(SyncProtocolError::BootAckFailed)?;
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

/// Reads next complete FD 3 frame, or `Ok(None)` strictly on clean `0`-byte boundary EOF.
pub fn read_next_sync_frame(
    sync_read: &OwnedFd,
    deadline: Instant,
) -> Result<Option<aurora_worker_launcher::sync::SyncMessage>, SyncProtocolError> {
    let mut header = [0u8; SYNC_HEADER_BYTES];
    let hdr_bytes = read_up_to_exact(sync_read.as_raw_fd(), &mut header, deadline, true)
        .map_err(SyncProtocolError::ProtocolViolation)?;
    if hdr_bytes == 0 {
        return Ok(None);
    }

    let (msg_type, payload_len) = decode_sync_header(&header)
        .map_err(|e| SyncProtocolError::ProtocolViolation(e.to_string()))?;

    let mut payload = [0u8; MAX_SYNC_PAYLOAD_BYTES];
    let read_n = read_up_to_exact(
        sync_read.as_raw_fd(),
        &mut payload[..payload_len],
        deadline,
        false,
    )
    .map_err(SyncProtocolError::ProtocolViolation)?;
    if read_n != payload_len {
        return Err(SyncProtocolError::ProtocolViolation(format!(
            "truncated FD 3 frame payload: expected {payload_len} bytes, got {read_n}"
        )));
    }

    let msg = decode_sync_payload(msg_type, &payload[..payload_len])
        .map_err(|e| SyncProtocolError::ProtocolViolation(e.to_string()))?;
    Ok(Some(msg))
}

fn read_up_to_exact(
    fd: RawFd,
    buf: &mut [u8],
    deadline: Instant,
    allow_clean_zero_eof: bool,
) -> Result<usize, String> {
    let mut offset = 0;
    while offset < buf.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err("timed out waiting for FD sync read".to_string());
        }
        let rem_ms = (deadline - now).as_millis().min(i32::MAX as u128).max(1) as libc::c_int;

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLERR | libc::POLLHUP,
            revents: 0,
        };
        let pret = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if pret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll failed: {err}"));
        }
        if pret == 0 {
            return Err("timed out waiting for FD poll".to_string());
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
            return Err(format!(
                "truncated read at EOF after {offset} of {} bytes",
                buf.len()
            ));
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("read failed: {err}"));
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
}
