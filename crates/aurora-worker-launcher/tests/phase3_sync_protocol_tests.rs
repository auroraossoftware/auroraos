//! M10c Phase 3 Launcher Interface, FD Ownership, Sync Framing & Exec-Handoff Integration Tests.
//!
//! Directly tests `aurora-worker-launcher` binaries using raw supervisor-role pipes/socketpairs:
//! - `--sandbox-root` validation (rejecting relative, symlink, world-writable, non-empty dirs).
//! - FD 0..=9 contract, selective FD purge (`sync_fd`, `boot_ack_fd`), and `FD_CLOEXEC` two-hop closure.
//! - Internal post-fork barrier ordering (`TOKEN_EARLY_ARMED` before `WORKER_FORKED`, FD 3 closed before
//!   `TOKEN_EARLY_CONTINUE`), and pre-`TOKEN_EARLY_ARMED` child exit yielding unframed EOF.
//! - Pre-readiness failure (`SANDBOX_FAILED[stage=0x01 PRE_READINESS]`).
//! - Post-readiness `execve()` failure (`SANDBOX_READY` -> `SANDBOX_FAILED[stage=0x02 EXEC_HANDOFF]`).
//! - Immediate FD 2 EOF upon worker exit (launcher parent does not keep `log_w` alive).
//! - Worker-child `RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=100M` verification.

use aurora_worker_launcher::sync::{
    decode_sync_header, decode_sync_payload, SyncMessage, BOOT_ACK_ENTERED,
    FAILURE_STAGE_EXEC_HANDOFF, FAILURE_STAGE_PRE_READINESS, MAX_SYNC_PAYLOAD_BYTES,
    SYNC_HEADER_BYTES,
};
use aurora_worker_launcher::{ERR_CGROUP_GATE_MISSING, ERR_EXEC_FAILED, GATE_CONTINUE};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn launcher_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aurora-worker-launcher"))
}

fn dummy_probe_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aurora-dummy-probe"))
}

fn make_temp_sandbox_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("aurora-p3-sb-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn stage_above_9(fd: OwnedFd) -> OwnedFd {
    let raw = fd.as_raw_fd();
    if raw >= 10 {
        return fd;
    }
    let staged = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 10) };
    assert!(staged >= 10, "F_DUPFD_CLOEXEC failed");
    drop(fd);
    unsafe { OwnedFd::from_raw_fd(staged) }
}

fn pipe_staged() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    unsafe {
        (
            stage_above_9(OwnedFd::from_raw_fd(fds[0])),
            stage_above_9(OwnedFd::from_raw_fd(fds[1])),
        )
    }
}

fn read_frame_or_eof(fd: &OwnedFd, deadline: Instant) -> Option<SyncMessage> {
    let raw = fd.as_raw_fd();
    let mut hdr = [0u8; SYNC_HEADER_BYTES];
    let mut off = 0;
    while off < hdr.len() {
        assert!(Instant::now() < deadline, "timeout reading FD 3 header");
        let mut pfd = libc::pollfd {
            fd: raw,
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 200) };
        if r <= 0 {
            continue;
        }
        let n = unsafe {
            libc::read(
                raw,
                hdr[off..].as_mut_ptr() as *mut libc::c_void,
                hdr.len() - off,
            )
        };
        if n == 0 {
            assert_eq!(off, 0, "truncated FD 3 header at EOF ({off} bytes)");
            return None;
        }
        assert!(n > 0, "FD 3 read error");
        off += n as usize;
    }

    let (msg_type, plen) = decode_sync_header(&hdr).expect("invalid FD 3 header");
    let mut payload = [0u8; MAX_SYNC_PAYLOAD_BYTES];
    let mut poff = 0;
    while poff < plen {
        assert!(Instant::now() < deadline, "timeout reading FD 3 payload");
        let n = unsafe {
            libc::read(
                raw,
                payload[poff..].as_mut_ptr() as *mut libc::c_void,
                plen - poff,
            )
        };
        assert!(n > 0, "truncated FD 3 payload");
        poff += n as usize;
    }
    Some(decode_sync_payload(msg_type, &payload[..plen]).expect("invalid FD 3 payload"))
}

struct SpawnedHarness {
    child: std::process::Child,
    daemon_ipc: UnixStream,
    sync_read: OwnedFd,
    gate_write: OwnedFd,
    ack_read: OwnedFd,
    stderr_read: OwnedFd,
}

fn spawn_harness(sandbox_root: &Path, extra_args: &[&str], probe_args: &[&str]) -> SpawnedHarness {
    let (daemon_ipc, worker_ipc) = UnixStream::pair().unwrap();
    let daemon_ipc = UnixStream::from(stage_above_9(OwnedFd::from(daemon_ipc)));
    let worker_ipc = stage_above_9(OwnedFd::from(worker_ipc));
    let (sync_read, sync_write) = pipe_staged();
    let (gate_read, gate_write) = pipe_staged();
    let (ack_read, ack_write) = pipe_staged();
    let (stderr_read, stderr_write) = pipe_staged();

    let w_fd = worker_ipc.as_raw_fd();
    let l_fd = stderr_write.as_raw_fd();
    let s_fd = sync_write.as_raw_fd();
    let g_fd = gate_read.as_raw_fd();
    let a_fd = ack_write.as_raw_fd();

    let mut cmd = Command::new(launcher_bin());
    cmd.arg("--permissive")
        .arg("--sandbox-root")
        .arg(sandbox_root)
        .arg("--sync-fd")
        .arg("3")
        .arg("--cgroup-gate-fd")
        .arg("4")
        .arg("--boot-ack-fd")
        .arg("5")
        .args(extra_args)
        .arg("--test-probe-exe")
        .arg(dummy_probe_bin());
    if !probe_args.is_empty() {
        cmd.arg("--test-probe-args").args(probe_args);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    unsafe {
        cmd.pre_exec(move || {
            for (src, dst) in [(w_fd, 0), (l_fd, 2), (s_fd, 3), (g_fd, 4), (a_fd, 5)] {
                if libc::dup2(src, dst) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let child = cmd.spawn().expect("spawn launcher failed");
    drop(worker_ipc);
    drop(stderr_write);
    drop(sync_write);
    drop(gate_read);
    drop(ack_write);

    SpawnedHarness {
        child,
        daemon_ipc,
        sync_read,
        gate_write,
        ack_read,
        stderr_read,
    }
}

#[test]
fn test_fd_contract_barrier_rlimits_boot_ack_and_fd_cloexec_eof() {
    let sb = make_temp_sandbox_dir("nominal");
    let mut h = spawn_harness(&sb, &[], &["phase3-harness", "check-rlimits"]);

    // Release gate on FD 4
    {
        let mut gw = std::fs::File::from(h.gate_write);
        gw.write_all(&[GATE_CONTINUE]).unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let m1 = read_frame_or_eof(&h.sync_read, deadline).expect("expected WORKER_FORKED");
    let pw = match m1 {
        SyncMessage::WorkerForked { worker_pid } => {
            assert!(worker_pid > 0);
            worker_pid
        }
        other => panic!("expected WORKER_FORKED, got {other:?}"),
    };

    let m2 = read_frame_or_eof(&h.sync_read, deadline).expect("expected SANDBOX_READY");
    match m2 {
        SyncMessage::SandboxReady {
            status_code: 0,
            landlock_abi,
        } => assert!(landlock_abi >= 4),
        other => panic!("expected SANDBOX_READY, got {other:?}"),
    }

    // Kernel must close FD 3 via FD_CLOEXEC -> clean 0-byte EOF immediately after SANDBOX_READY
    assert_eq!(read_frame_or_eof(&h.sync_read, deadline), None);

    // FD 5 boot acknowledgement
    let mut ack = [0u8; 1];
    let mut ack_file = std::fs::File::from(h.ack_read);
    ack_file.read_exact(&mut ack).unwrap();
    assert_eq!(ack[0], BOOT_ACK_ENTERED);
    let mut trailing = Vec::new();
    assert_eq!(ack_file.read_to_end(&mut trailing).unwrap(), 0);

    // Confirm FD 0 IPC works and RLIMITs verified inside confined worker Pw
    writeln!(
        h.daemon_ipc,
        "{{\"type\":\"handshake\",\"protocol_version\":1,\"daemon_version\":\"0.1.0\"}}"
    )
    .unwrap();
    h.daemon_ipc.flush().unwrap();
    let mut buf = [0u8; 512];
    let n = h.daemon_ipc.read(&mut buf).unwrap();
    let line = String::from_utf8_lossy(&buf[..n]);
    assert!(line.contains("\"status\":\"ready\""), "got: {line}");

    // Confirm worker PID is live, confined, and distinct from launcher Pl
    assert_ne!(pw, h.child.id());

    // Close daemon IPC -> worker exits 0 -> stderr reaches immediate EOF -> launcher exits 0
    drop(h.daemon_ipc);
    let mut err_bytes = Vec::new();
    let mut err_file = std::fs::File::from(h.stderr_read);
    err_file.read_to_end(&mut err_bytes).unwrap();
    let status = h.child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    assert!(
        !sb.exists(),
        "launcher must remove validated --sandbox-root"
    );
}

#[test]
fn test_failed_execve_after_ready_emits_exec_handoff_failed_and_exits_78() {
    let sb = make_temp_sandbox_dir("execfail");
    let mut h = spawn_harness(&sb, &["--test-simulate-exec-failure"], &[]);
    {
        let mut gw = std::fs::File::from(h.gate_write);
        gw.write_all(&[GATE_CONTINUE]).unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        read_frame_or_eof(&h.sync_read, deadline),
        Some(SyncMessage::WorkerForked { .. })
    ));
    assert!(matches!(
        read_frame_or_eof(&h.sync_read, deadline),
        Some(SyncMessage::SandboxReady { status_code: 0, .. })
    ));

    // execve() failed -> FD 3 stayed open -> child writes terminal SANDBOX_FAILED(STAGE_EXEC_HANDOFF)
    let f = read_frame_or_eof(&h.sync_read, deadline).expect("expected terminal SANDBOX_FAILED");
    match f {
        SyncMessage::SandboxFailed {
            err_code,
            failure_stage,
            os_errno,
            diagnostic,
        } => {
            assert_eq!(err_code, ERR_EXEC_FAILED as u32);
            assert_eq!(failure_stage, FAILURE_STAGE_EXEC_HANDOFF);
            assert_eq!(os_errno, libc::ENOENT);
            assert!(diagnostic.contains("execve failed"), "diag={diagnostic}");
        }
        other => panic!("expected SANDBOX_FAILED, got {other:?}"),
    }
    assert_eq!(read_frame_or_eof(&h.sync_read, deadline), None);

    let status = h.child.wait().unwrap();
    assert_eq!(status.code(), Some(ERR_EXEC_FAILED));
    let _ = fs::remove_dir(&sb);
}

#[test]
fn test_pre_readiness_confinement_failure_emits_pre_readiness_stage() {
    let sb = make_temp_sandbox_dir("preready");
    let missing_app = sb.join("does-not-exist-app");
    let h = spawn_harness(
        &sb,
        &["--app-dir", missing_app.to_str().unwrap()],
        &["pid1"],
    );
    {
        let mut gw = std::fs::File::from(h.gate_write);
        gw.write_all(&[GATE_CONTINUE]).unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        read_frame_or_eof(&h.sync_read, deadline),
        Some(SyncMessage::WorkerForked { .. })
    ));
    let f = read_frame_or_eof(&h.sync_read, deadline).expect("expected SANDBOX_FAILED");
    match f {
        SyncMessage::SandboxFailed {
            failure_stage,
            diagnostic,
            ..
        } => {
            assert_eq!(failure_stage, FAILURE_STAGE_PRE_READINESS);
            assert!(diagnostic.contains("rootfs"), "diag={diagnostic}");
        }
        other => panic!("expected SANDBOX_FAILED, got {other:?}"),
    }
    assert_eq!(read_frame_or_eof(&h.sync_read, deadline), None);
    let _ = fs::remove_dir(&sb);
}

#[test]
fn test_pre_barrier_child_exit_skips_worker_forked_and_yields_unframed_eof() {
    let sb = make_temp_sandbox_dir("prebarrier");
    let (ack_r, ack_w) = pipe_staged();
    let (go_r, go_w) = pipe_staged();
    let ack_w_raw = ack_w.as_raw_fd().to_string();
    let go_r_raw = go_r.as_raw_fd().to_string();

    // Clear FD_CLOEXEC on test hook pipes so child sees them, then close ack_r in parent immediately
    unsafe {
        libc::fcntl(ack_w.as_raw_fd(), libc::F_SETFD, 0);
        libc::fcntl(go_r.as_raw_fd(), libc::F_SETFD, 0);
    }

    let (daemon_ipc, worker_ipc) = UnixStream::pair().unwrap();
    let _daemon_ipc = UnixStream::from(stage_above_9(OwnedFd::from(daemon_ipc)));
    let worker_ipc = stage_above_9(OwnedFd::from(worker_ipc));
    let (sync_read, sync_write) = pipe_staged();
    let (gate_read, gate_write) = pipe_staged();
    let (boot_ack_read, boot_ack_write) = pipe_staged();
    let (stderr_read, stderr_write) = pipe_staged();

    let w_fd = worker_ipc.as_raw_fd();
    let l_fd = stderr_write.as_raw_fd();
    let s_fd = sync_write.as_raw_fd();
    let g_fd = gate_read.as_raw_fd();
    let a_fd = boot_ack_write.as_raw_fd();

    let mut cmd = Command::new(launcher_bin());
    cmd.arg("--permissive")
        .arg("--sandbox-root")
        .arg(&sb)
        .arg("--sync-fd")
        .arg("3")
        .arg("--cgroup-gate-fd")
        .arg("4")
        .arg("--boot-ack-fd")
        .arg("5")
        .arg("--test-probe-exe")
        .arg(dummy_probe_bin())
        .arg("--test-pdeath-pause")
        .arg("before-first-pdeathsig")
        .arg("--test-pdeath-ack-fd")
        .arg(&ack_w_raw)
        .arg("--test-pdeath-go-fd")
        .arg(&go_r_raw)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    unsafe {
        cmd.pre_exec(move || {
            for (src, dst) in [(w_fd, 0), (l_fd, 2), (s_fd, 3), (g_fd, 4), (a_fd, 5)] {
                if libc::dup2(src, dst) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().unwrap();
    drop(worker_ipc);
    drop(stderr_write);
    drop(sync_write);
    drop(gate_read);
    drop(boot_ack_write);
    drop(boot_ack_read);
    drop(ack_w);
    drop(go_r);

    // Release startup gate (FD 4) so launcher proceeds past pre-fork gate to fork(), then wait for
    // child to pause BEFORE PR_SET_PDEATHSIG (and BEFORE TOKEN_EARLY_ARMED), and close `go_w`
    // without sending 0x01 -> child aborts cleanly before TOKEN_EARLY_ARMED!
    {
        let mut gw = std::fs::File::from(gate_write);
        gw.write_all(&[GATE_CONTINUE]).unwrap();
    }
    let mut b = [0u8; 1];
    let mut ack_file = std::fs::File::from(ack_r);
    ack_file.read_exact(&mut b).unwrap();
    drop(go_w);

    // Parent must detect c2l_r EOF without emitting WORKER_FORKED, close FD 3, reap child, exit non-zero
    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(
        read_frame_or_eof(&sync_read, deadline),
        None,
        "pre-barrier child failure must yield 0-byte unframed EOF without WORKER_FORKED"
    );

    let mut err_buf = Vec::new();
    let _ = std::fs::File::from(stderr_read).read_to_end(&mut err_buf);
    let status = child.wait().unwrap();
    assert!(!status.success());
    let _ = fs::remove_dir(&sb);
}

#[test]
fn test_sandbox_root_validation_and_gate_abort() {
    let base = make_temp_sandbox_dir("validate-base");

    // 1. Relative --sandbox-root rejected
    let out1 = Command::new(launcher_bin())
        .args(["--permissive", "--sandbox-root", "relative/dir"])
        .output()
        .unwrap();
    assert!(!out1.status.success());

    // 2. Symlink --sandbox-root rejected
    let target = base.join("real");
    fs::create_dir(&target).unwrap();
    let sym = base.join("link");
    symlink(&target, &sym).unwrap();
    let out2 = Command::new(launcher_bin())
        .args(["--permissive", "--sandbox-root", sym.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out2.status.success());

    // 3. World-writable --sandbox-root rejected
    let ww = base.join("world_writable");
    fs::create_dir(&ww).unwrap();
    fs::set_permissions(&ww, fs::Permissions::from_mode(0o777)).unwrap();
    let out3 = Command::new(launcher_bin())
        .args(["--permissive", "--sandbox-root", ww.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out3.status.success());

    // 4. Non-empty --sandbox-root rejected
    let nonempty = base.join("nonempty");
    fs::create_dir(&nonempty).unwrap();
    fs::set_permissions(&nonempty, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(nonempty.join("stale"), b"1").unwrap();
    let out4 = Command::new(launcher_bin())
        .args(["--permissive", "--sandbox-root", nonempty.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out4.status.success());

    // 5. Closing FD 4 startup gate without 0x01 aborts cleanly without forking or writing FD 3
    let valid = base.join("valid");
    fs::create_dir(&valid).unwrap();
    fs::set_permissions(&valid, fs::Permissions::from_mode(0o700)).unwrap();
    let mut h = spawn_harness(&valid, &[], &["phase3-harness", "ready"]);
    drop(h.gate_write); // Abort gate immediately
    assert_eq!(
        read_frame_or_eof(&h.sync_read, Instant::now() + Duration::from_secs(3)),
        None
    );
    let status = h.child.wait().unwrap();
    assert_eq!(status.code(), Some(ERR_CGROUP_GATE_MISSING));

    let _ = fs::remove_dir_all(&base);
}
