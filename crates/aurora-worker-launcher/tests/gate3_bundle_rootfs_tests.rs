//! M10c Phase 4 Gate 3 Integration Tests: Production Mode, Trusted Bundle & Scoped Rootfs.
//!
//! Verifies:
//! - Explicit `--mode production` vs `--mode launcher-probe` separation and backward compatibility.
//! - Exact production invocation `/usr/bin/python3 -I -S -B /app/worker/bootstrap.py`.
//! - Scoped `/app/worker` RO/nosuid/nodev/!noexec bind mount (hiding `.git`, `docs`, `crates`, `target`).
//! - Fail-closed bundle validation (missing files, symlinks, wrong type, writable perms, bad/empty/
//!   truncated/wrong-arch ELF, `noexec` source mount) emitting `SANDBOX_FAILED(PRE_READINESS)` and
//!   never emitting `SANDBOX_READY`.
//! - Probe rootfs backward compatibility.

use aurora_worker_launcher::rootfs::{
    construct_and_pivot_rootfs_for_mode, validate_and_pin_worker_bundle, RootfsTarget,
};
use aurora_worker_launcher::sync::{
    decode_sync_header, decode_sync_payload, SyncMessage, BOOT_ACK_ENTERED, BOOT_ACK_SEALED,
    BOOT_PRE_SEAL_READY, BOOT_RELEASE_SEAL, FAILURE_STAGE_PRE_READINESS, MAX_SYNC_PAYLOAD_BYTES,
    SYNC_HEADER_BYTES,
};
use aurora_worker_launcher::{ERR_ROOTFS_FAILED, GATE_CONTINUE, GATE_READY};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const REQUIRED_FILES: [&str; 5] = [
    "__init__.py",
    "bootstrap.py",
    "aurora_seal.so",
    "main.py",
    "protocol.py",
];

fn launcher_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aurora-worker-launcher"))
}

fn dummy_probe_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aurora-dummy-probe"))
}

fn repo_worker_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("worker")
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aurora-g3-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn make_temp_sandbox_dir(tag: &str) -> PathBuf {
    let dir = make_temp_dir(&format!("sb-{tag}"));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn minimal_valid_elf64_so() -> Vec<u8> {
    let mut buf = vec![0u8; 120];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf
}

fn stage_minimal_bundle(tag: &str, use_real_worker_artifacts: bool) -> PathBuf {
    let app_dir = make_temp_dir(&format!("app-{tag}"));
    let worker_dir = app_dir.join("worker");
    fs::create_dir(&worker_dir).unwrap();
    fs::set_permissions(&worker_dir, fs::Permissions::from_mode(0o755)).unwrap();

    if use_real_worker_artifacts {
        let src_worker = repo_worker_dir();
        for name in REQUIRED_FILES {
            let src = src_worker.join(name);
            let dst = worker_dir.join(name);
            fs::copy(&src, &dst).unwrap();
            let mode = if name == "aurora_seal.so" {
                0o755
            } else {
                0o644
            };
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode)).unwrap();
        }
    } else {
        for name in REQUIRED_FILES {
            let dst = worker_dir.join(name);
            if name == "aurora_seal.so" {
                fs::write(&dst, minimal_valid_elf64_so()).unwrap();
                fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
            } else {
                fs::write(&dst, b"# stub\n").unwrap();
                fs::set_permissions(&dst, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
    }
    app_dir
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

struct ProductionHarness {
    child: std::process::Child,
    daemon_ipc: UnixStream,
    sync_read: OwnedFd,
    gate_write: OwnedFd,
    gate_ready_read: OwnedFd,
    boot_ack_sup: UnixStream,
    stderr_read: OwnedFd,
}

fn spawn_production_launcher(sandbox_root: &Path, app_dir: &Path) -> ProductionHarness {
    let (daemon_ipc, worker_ipc) = UnixStream::pair().unwrap();
    let daemon_ipc = UnixStream::from(stage_above_9(OwnedFd::from(daemon_ipc)));
    let worker_ipc = stage_above_9(OwnedFd::from(worker_ipc));

    let (boot_ack_sup, boot_ack_wrk) = UnixStream::pair().unwrap();
    let boot_ack_sup = UnixStream::from(stage_above_9(OwnedFd::from(boot_ack_sup)));
    let boot_ack_wrk = stage_above_9(OwnedFd::from(boot_ack_wrk));

    let (sync_read, sync_write) = pipe_staged();
    let (gate_read, gate_write) = pipe_staged();
    let (gate_ready_read, gate_ready_write) = pipe_staged();
    let (stderr_read, stderr_write) = pipe_staged();

    let w_fd = worker_ipc.as_raw_fd();
    let l_fd = stderr_write.as_raw_fd();
    let s_fd = sync_write.as_raw_fd();
    let g_fd = gate_read.as_raw_fd();
    let a_fd = boot_ack_wrk.as_raw_fd();
    let gr_fd = gate_ready_write.as_raw_fd();

    let mut cmd = Command::new(launcher_bin());
    cmd.arg("--permissive")
        .arg("--mode")
        .arg("production")
        .arg("--app-dir")
        .arg(app_dir)
        .arg("--sandbox-root")
        .arg(sandbox_root)
        .arg("--sync-fd")
        .arg("3")
        .arg("--cgroup-gate-fd")
        .arg("4")
        .arg("--boot-ack-fd")
        .arg("5")
        .arg("--gate-ready-fd")
        .arg(gr_fd.to_string())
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
            let flags = libc::fcntl(gr_fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(gr_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }

    let child = cmd.spawn().expect("spawn production launcher failed");
    drop(worker_ipc);
    drop(stderr_write);
    drop(sync_write);
    drop(gate_read);
    drop(boot_ack_wrk);
    drop(gate_ready_write);

    ProductionHarness {
        child,
        daemon_ipc,
        sync_read,
        gate_write,
        gate_ready_read,
        boot_ack_sup,
        stderr_read,
    }
}

fn release_gate(h: &mut ProductionHarness) {
    let mut ready = [0u8; 1];
    std::fs::File::from(unsafe { OwnedFd::from_raw_fd(libc::dup(h.gate_ready_read.as_raw_fd())) })
        .read_exact(&mut ready)
        .unwrap();
    assert_eq!(ready[0], GATE_READY);
    let mut gw =
        std::fs::File::from(unsafe { OwnedFd::from_raw_fd(libc::dup(h.gate_write.as_raw_fd())) });
    gw.write_all(&[GATE_CONTINUE]).unwrap();
}

fn assert_pre_readiness_failure(app_dir: &Path, expected_diag_substr: &str) {
    let sb = make_temp_sandbox_dir("fail");
    let mut h = spawn_production_launcher(&sb, app_dir);
    release_gate(&mut h);

    let deadline = Instant::now() + Duration::from_secs(5);
    let m1 = read_frame_or_eof(&h.sync_read, deadline).expect("expected WORKER_FORKED");
    assert!(matches!(m1, SyncMessage::WorkerForked { .. }));

    let m2 = read_frame_or_eof(&h.sync_read, deadline).expect("expected SANDBOX_FAILED");
    match m2 {
        SyncMessage::SandboxFailed {
            err_code,
            failure_stage,
            diagnostic,
            ..
        } => {
            assert_eq!(err_code, ERR_ROOTFS_FAILED as u32);
            assert_eq!(failure_stage, FAILURE_STAGE_PRE_READINESS);
            assert!(
                diagnostic.contains(expected_diag_substr),
                "Expected diagnostic containing '{expected_diag_substr}', got '{diagnostic}'"
            );
        }
        other => panic!("Expected SANDBOX_FAILED (never SANDBOX_READY), got {other:?}"),
    }
    assert_eq!(read_frame_or_eof(&h.sync_read, deadline), None);

    let mut err_bytes = Vec::new();
    let _ = std::fs::File::from(h.stderr_read).read_to_end(&mut err_bytes);
    let status = h.child.wait().unwrap();
    assert_eq!(status.code(), Some(ERR_ROOTFS_FAILED));
    assert!(
        !sb.exists(),
        "launcher must clean up --sandbox-root on bundle validation failure"
    );
}

#[test]
fn test_explicit_mode_separation_and_probe_backward_compatibility() {
    let app_dir = stage_minimal_bundle("mode-sep", false);

    // 1. Missing --mode and --test-probe-exe must fail closed (exit 2)
    let out1 = Command::new(launcher_bin())
        .args([
            "--permissive",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(2));

    // 2. --mode production without --app-dir must fail closed (exit 2)
    let out2 = Command::new(launcher_bin())
        .args([
            "--permissive",
            "--mode",
            "production",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(2));

    // 2b. --mode production missing --sync-fd, missing --boot-ack-fd, missing both, or conflicting FDs
    for bad_args in [
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--boot-ack-fd",
            "5",
        ],
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "3",
        ],
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
        ],
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "3",
        ],
    ] {
        let out = Command::new(launcher_bin())
            .args(&bad_args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "Expected exit 2 for {bad_args:?}"
        );
    }

    // 3. --mode production with --test-probe-exe must fail closed (exit 2)
    let out3 = Command::new(launcher_bin())
        .args([
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
            "--test-probe-exe",
            dummy_probe_bin().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(2));

    // 3b. --mode production with non-fixed descriptors, duplicate options, or closed external FDs
    // must fail closed before any launch work (exit 2).
    for bad_prod in [
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "10",
            "--boot-ack-fd",
            "5",
        ],
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "11",
        ],
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ],
        vec![
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
            "--gate-ready-fd",
            "6",
        ],
    ] {
        let out = Command::new(launcher_bin())
            .args(&bad_prod)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "args={bad_prod:?}");
    }

    // Closed FD 3, closed FD 5, or closed strict FD 4 must fail pre-launch descriptor validation (exit 2)
    for (strict_flag, args) in [
        (
            "--permissive",
            vec![
                "--permissive",
                "--mode",
                "production",
                "--app-dir",
                app_dir.to_str().unwrap(),
                "--sync-fd",
                "3",
                "--boot-ack-fd",
                "5",
            ],
        ),
        (
            "--strict",
            vec![
                "--strict",
                "--mode",
                "production",
                "--app-dir",
                app_dir.to_str().unwrap(),
                "--sync-fd",
                "3",
                "--cgroup-gate-fd",
                "4",
                "--boot-ack-fd",
                "5",
            ],
        ),
    ] {
        let mut cmd = Command::new(launcher_bin());
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                // Deliberately close FD 3, 4, 5 so external production FDs are absent
                libc::close(3);
                libc::close(4);
                libc::close(5);
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "closed production FDs under {strict_flag} must fail pre-launch with exit 2"
        );
    }

    // 4. LauncherProbe rootfs mode remains backward compatible
    let out4 = Command::new(launcher_bin())
        .args([
            "--permissive",
            "--app-dir",
            app_dir.to_str().unwrap(),
            "--test-probe-exe",
            dummy_probe_bin().to_str().unwrap(),
            "--test-probe-args",
            "rootfs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out4.status.code(),
        Some(0),
        "Probe rootfs regressed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out4.stdout),
        String::from_utf8_lossy(&out4.stderr)
    );

    let _ = fs::remove_dir_all(&app_dir);
}

#[test]
fn test_production_mode_launches_isolated_python_bootstrap_and_loads_seal_so() {
    let src_seal = repo_worker_dir().join("aurora_seal.so");
    assert!(
        src_seal.exists(),
        "Expected built worker/aurora_seal.so at {}",
        src_seal.display()
    );

    let app_dir = stage_minimal_bundle("prod-run", true);
    let sb = make_temp_sandbox_dir("prod-run");
    let mut h = spawn_production_launcher(&sb, &app_dir);
    release_gate(&mut h);

    let deadline = Instant::now() + Duration::from_secs(5);
    let pw = match read_frame_or_eof(&h.sync_read, deadline).expect("WORKER_FORKED") {
        SyncMessage::WorkerForked { worker_pid } => worker_pid,
        other => panic!("expected WORKER_FORKED, got {other:?}"),
    };
    match read_frame_or_eof(&h.sync_read, deadline).expect("SANDBOX_READY") {
        SyncMessage::SandboxReady {
            status_code: 0,
            landlock_abi,
        } => assert!(landlock_abi >= 4),
        other => panic!("expected SANDBOX_READY, got {other:?}"),
    }
    assert_eq!(read_frame_or_eof(&h.sync_read, deadline), None);

    // 1. Read BOOT_PRE_SEAL_READY (0x01) on FD 5 while mm->dumpable == 1.
    h.boot_ack_sup
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut tok = [0u8; 1];
    h.boot_ack_sup.read_exact(&mut tok).unwrap();
    assert_eq!(tok[0], BOOT_PRE_SEAL_READY);

    // Verify exact production Python argv via /proc/<Pw>/cmdline while dumpable == 1.
    let cmdline_bytes = fs::read(format!("/proc/{pw}/cmdline")).unwrap();
    let cmdline_args: Vec<&str> = cmdline_bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| std::str::from_utf8(s).unwrap())
        .collect();
    assert_eq!(
        cmdline_args,
        vec![
            "/usr/bin/python3",
            "-I",
            "-S",
            "-B",
            "/app/worker/bootstrap.py"
        ]
    );

    // 2. Send BOOT_RELEASE_SEAL (0x02) -> Python dlopen()s aurora_seal.so, seals, sends 0x03 + EOF.
    h.boot_ack_sup.write_all(&[BOOT_RELEASE_SEAL]).unwrap();
    h.boot_ack_sup.read_exact(&mut tok).unwrap();
    assert_eq!(tok[0], BOOT_ACK_SEALED);
    let mut tail = Vec::new();
    assert_eq!(h.boot_ack_sup.read_to_end(&mut tail).unwrap(), 0);

    // 3. Complete ADR-003 IPC handshake and a direct noop turn over FD 0.
    h.daemon_ipc
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    writeln!(
        h.daemon_ipc,
        "{{\"type\":\"handshake\",\"protocol_version\":1,\"daemon_version\":\"0.1.0\"}}"
    )
    .unwrap();
    h.daemon_ipc.flush().unwrap();

    let mut ipc_reader = BufReader::new(h.daemon_ipc.try_clone().unwrap());
    let mut line = String::new();
    ipc_reader.read_line(&mut line).unwrap();
    assert!(
        line.contains("\"type\": \"handshake_response\"") && line.contains("\"status\": \"ready\""),
        "got: {line}"
    );

    writeln!(
        h.daemon_ipc,
        "{{\"type\":\"request_turn\",\"protocol_version\":1,\"turn_id\":\"turn-g3\",\"prompt\":\"noop direct_reply\",\"available_capabilities\":[]}}"
    )
    .unwrap();
    h.daemon_ipc.flush().unwrap();
    line.clear();
    ipc_reader.read_line(&mut line).unwrap();
    assert!(line.contains("\"type\": \"complete_turn\""), "got: {line}");
    assert!(line.contains("\"status\": \"success\""), "got: {line}");

    drop(ipc_reader);
    drop(h.daemon_ipc);

    let mut err_bytes = Vec::new();
    let _ = std::fs::File::from(h.stderr_read).read_to_end(&mut err_bytes);
    let status = h.child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&err_bytes)
    );
    assert!(!sb.exists());
    let _ = fs::remove_dir_all(&app_dir);
}

#[test]
fn test_production_rootfs_mounts_only_worker_ro_nosuid_nodev_exec_and_hides_repo_dirs() {
    let app_dir = stage_minimal_bundle("scoped-rootfs", true);
    // Add simulated repository siblings that MUST NOT be exposed inside `/app`.
    for sibling in [".git", "docs", "crates", "target"] {
        let p = app_dir.join(sibling);
        fs::create_dir(&p).unwrap();
        fs::write(p.join("secret.txt"), b"must-not-be-exposed").unwrap();
    }

    // Append rootfs self-checks onto real worker/main.py inside the temporary staged bundle.
    let real_main = fs::read_to_string(repo_worker_dir().join("main.py")).unwrap();
    let probe_main = format!(
        r#"{real_main}

import stat as _g3_stat

_g3_orig_main = main

def main(args=None):
    # 1. /app must have mode 0555 and contain ONLY 'worker'
    app_st = os.stat("/app")
    assert _g3_stat.S_IMODE(app_st.st_mode) == 0o555, oct(app_st.st_mode)
    assert os.listdir("/app") == ["worker"], os.listdir("/app")
    for hidden in (".git", "docs", "crates", "target"):
        assert not os.path.exists(f"/app/{{hidden}}"), hidden

    # 2. /proc/self/mountinfo must show /app/worker with ro,nosuid,nodev and without noexec
    with open("/proc/self/mountinfo", "r", encoding="utf-8") as mf:
        mountinfo = mf.read()
    worker_opts = None
    for line in mountinfo.splitlines():
        pre = line.split(" - ")[0].split()
        if pre[4] == "/app/worker":
            worker_opts = set(pre[5].split(","))
        assert pre[4] != "/app", f"/app itself must not be a mountpoint: {{line}}"
    assert worker_opts is not None, mountinfo
    assert {{"ro", "nosuid", "nodev"}}.issubset(worker_opts), worker_opts
    assert "noexec" not in worker_opts, worker_opts

    # 3. statvfs("/app/worker") must lack ST_NOEXEC (8) and have ST_RDONLY (1), ST_NOSUID (2), ST_NODEV (4)
    vfs = os.statvfs("/app/worker")
    assert (vfs.f_flag & 1) != 0 and (vfs.f_flag & 2) != 0 and (vfs.f_flag & 4) != 0, hex(vfs.f_flag)
    assert (vfs.f_flag & 8) == 0, hex(vfs.f_flag)

    # 4. Write attempts on /app and /app/worker must fail with EROFS or EACCES
    import errno as _g3_errno
    for p in ("/app/.probe_w", "/app/worker/.probe_w"):
        try:
            open(p, "w").close()
        except OSError as exc:
            assert exc.errno in (_g3_errno.EROFS, _g3_errno.EACCES), exc
        else:
            raise AssertionError(f"Write unexpectedly succeeded on {{p}}")

    # 5. aurora_seal dumpable == 0
    import aurora_seal
    assert aurora_seal.get_dumpable() == 0

    return _g3_orig_main(args)
"#
    );
    let main_p = app_dir.join("worker/main.py");
    fs::write(&main_p, probe_main).unwrap();
    fs::set_permissions(&main_p, fs::Permissions::from_mode(0o644)).unwrap();

    let sb = make_temp_sandbox_dir("scoped-rootfs");
    let mut h = spawn_production_launcher(&sb, &app_dir);
    release_gate(&mut h);

    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        read_frame_or_eof(&h.sync_read, deadline),
        Some(SyncMessage::WorkerForked { .. })
    ));
    assert!(matches!(
        read_frame_or_eof(&h.sync_read, deadline),
        Some(SyncMessage::SandboxReady { status_code: 0, .. })
    ));
    assert_eq!(read_frame_or_eof(&h.sync_read, deadline), None);

    h.boot_ack_sup
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut tok = [0u8; 1];
    h.boot_ack_sup.read_exact(&mut tok).unwrap();
    assert_eq!(tok[0], BOOT_PRE_SEAL_READY);
    h.boot_ack_sup.write_all(&[BOOT_RELEASE_SEAL]).unwrap();
    h.boot_ack_sup.read_exact(&mut tok).unwrap();
    assert_eq!(tok[0], BOOT_ACK_SEALED);
    let mut tail = Vec::new();
    assert_eq!(h.boot_ack_sup.read_to_end(&mut tail).unwrap(), 0);

    writeln!(
        h.daemon_ipc,
        "{{\"type\":\"handshake\",\"protocol_version\":1,\"daemon_version\":\"0.1.0\"}}"
    )
    .unwrap();
    h.daemon_ipc.flush().unwrap();
    let mut reader = BufReader::new(h.daemon_ipc);
    let mut line = String::new();
    if let Err(e) = reader.read_line(&mut line) {
        let mut err_bytes = Vec::new();
        let _ = std::fs::File::from(h.stderr_read).read_to_end(&mut err_bytes);
        panic!(
            "handshake read_line failed ({e}); stderr={}",
            String::from_utf8_lossy(&err_bytes)
        );
    }
    assert!(line.contains("\"status\": \"ready\""), "got: {line}");
    drop(reader);

    let mut err_bytes = Vec::new();
    let _ = std::fs::File::from(h.stderr_read).read_to_end(&mut err_bytes);
    let status = h.child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&err_bytes)
    );
    let _ = fs::remove_dir_all(&app_dir);
}

#[test]
fn test_fail_closed_bundle_validation_via_launcher_sync_protocol() {
    // 1. Missing each required file
    for missing in REQUIRED_FILES {
        let app = stage_minimal_bundle("missing", false);
        fs::remove_file(app.join("worker").join(missing)).unwrap();
        assert_pre_readiness_failure(&app, "missing");
        let _ = fs::remove_dir_all(&app);
    }

    // 2. Symlinked worker dir and symlinked file
    let sym_dir = stage_minimal_bundle("symdir", false);
    let moved = sym_dir.join("worker_real");
    fs::rename(sym_dir.join("worker"), &moved).unwrap();
    symlink(&moved, sym_dir.join("worker")).unwrap();
    assert_pre_readiness_failure(&sym_dir, "symlink");
    let _ = fs::remove_dir_all(&sym_dir);

    let sym_file = stage_minimal_bundle("symfile", false);
    fs::remove_file(sym_file.join("worker/bootstrap.py")).unwrap();
    symlink(
        sym_file.join("worker/main.py"),
        sym_file.join("worker/bootstrap.py"),
    )
    .unwrap();
    assert_pre_readiness_failure(&sym_file, "symlink");
    let _ = fs::remove_dir_all(&sym_file);

    // 3. Wrong file type (directory, FIFO, socket where regular file expected)
    let wrong_type = stage_minimal_bundle("wrongtype", false);
    fs::remove_file(wrong_type.join("worker/main.py")).unwrap();
    fs::create_dir(wrong_type.join("worker/main.py")).unwrap();
    assert_pre_readiness_failure(&wrong_type, "directory");
    let _ = fs::remove_dir_all(&wrong_type);

    let fifo_bundle = stage_minimal_bundle("fifo-e2e", false);
    let fifo_p = fifo_bundle.join("worker/protocol.py");
    fs::remove_file(&fifo_p).unwrap();
    let fifo_c = std::ffi::CString::new(fifo_p.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
    assert_pre_readiness_failure(&fifo_bundle, "FIFO");
    let _ = fs::remove_dir_all(&fifo_bundle);

    let sock_bundle = stage_minimal_bundle("sock-e2e", false);
    let sock_p = sock_bundle.join("worker/protocol.py");
    fs::remove_file(&sock_p).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&sock_p).unwrap();
    assert_pre_readiness_failure(&sock_bundle, "socket");
    drop(listener);
    let _ = fs::remove_dir_all(&sock_bundle);

    // 3b. Unapproved entries inside worker/ rejected by strict allowlist
    for extra in [
        "test_worker.py",
        "Makefile",
        "aurora_seal.c",
        "bootstrap.pyc",
    ] {
        let extra_bundle = stage_minimal_bundle("unapproved-file", false);
        let extra_p = extra_bundle.join("worker").join(extra);
        fs::write(&extra_p, b"unapproved\n").unwrap();
        fs::set_permissions(&extra_p, fs::Permissions::from_mode(0o644)).unwrap();
        assert_pre_readiness_failure(&extra_bundle, "Unapproved entry");
        let _ = fs::remove_dir_all(&extra_bundle);
    }
    let pycache_bundle = stage_minimal_bundle("unapproved-pycache", false);
    let pycache_dir = pycache_bundle.join("worker/__pycache__");
    fs::create_dir(&pycache_dir).unwrap();
    fs::set_permissions(&pycache_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_pre_readiness_failure(&pycache_bundle, "Unapproved entry");
    let _ = fs::remove_dir_all(&pycache_bundle);

    // 4. Group/world writable permissions
    let writable_file = stage_minimal_bundle("wfile", false);
    fs::set_permissions(
        writable_file.join("worker/protocol.py"),
        fs::Permissions::from_mode(0o664),
    )
    .unwrap();
    assert_pre_readiness_failure(&writable_file, "write permission");
    let _ = fs::remove_dir_all(&writable_file);

    let writable_dir = stage_minimal_bundle("wdir", false);
    fs::set_permissions(
        writable_dir.join("worker"),
        fs::Permissions::from_mode(0o775),
    )
    .unwrap();
    assert_pre_readiness_failure(&writable_dir, "write permission");
    let _ = fs::remove_dir_all(&writable_dir);

    // 5. Malformed, wrong-arch, empty, and truncated aurora_seal.so
    let bad_elf = stage_minimal_bundle("badelf", false);
    fs::write(
        bad_elf.join("worker/aurora_seal.so"),
        b"not-an-elf-file-at-all-padded-to-64-bytes-000000000000000000000000",
    )
    .unwrap();
    assert_pre_readiness_failure(&bad_elf, "magic");
    let _ = fs::remove_dir_all(&bad_elf);

    let wrong_arch = stage_minimal_bundle("wrongarch", false);
    let mut elf = minimal_valid_elf64_so();
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    fs::write(wrong_arch.join("worker/aurora_seal.so"), &elf).unwrap();
    assert_pre_readiness_failure(&wrong_arch, "EM_X86_64");
    let _ = fs::remove_dir_all(&wrong_arch);

    let empty_so = stage_minimal_bundle("emptyso", false);
    fs::write(empty_so.join("worker/aurora_seal.so"), b"").unwrap();
    assert_pre_readiness_failure(&empty_so, "empty");
    let _ = fs::remove_dir_all(&empty_so);

    let trunc_so = stage_minimal_bundle("truncso", false);
    let mut trunc = minimal_valid_elf64_so();
    trunc.truncate(80);
    fs::write(trunc_so.join("worker/aurora_seal.so"), &trunc).unwrap();
    assert_pre_readiness_failure(&trunc_so, "truncated");
    let _ = fs::remove_dir_all(&trunc_so);
}

#[test]
fn test_fail_closed_on_noexec_source_bundle_mount() {
    // Stage a real bundle on an isolated MS_NOEXEC tmpfs inside a dedicated child namespace,
    // then run aurora-worker-launcher --mode production against it and confirm refusal.
    let (out_r, mut out_w) = {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe { (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1])) }
    };

    let pivot_host = make_temp_dir("noexec-pivot");
    let host_uid = unsafe { libc::getuid() };
    let host_gid = unsafe { libc::getgid() };
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);

    if pid == 0 {
        drop(out_r);
        let run = || -> Result<String, String> {
            if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
                return Err(format!("unshare: {}", std::io::Error::last_os_error()));
            }
            fs::write("/proc/self/uid_map", format!("0 {host_uid} 1\n"))
                .map_err(|e| format!("uid_map: {e}"))?;
            fs::write("/proc/self/setgroups", "deny\n").map_err(|e| format!("setgroups: {e}"))?;
            fs::write("/proc/self/gid_map", format!("0 {host_gid} 1\n"))
                .map_err(|e| format!("gid_map: {e}"))?;

            let slash_c = std::ffi::CString::new("/").unwrap();
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    slash_c.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(format!("MS_PRIVATE /: {}", std::io::Error::last_os_error()));
            }

            // Pivot into a tmpfs root owned by uid 0 inside this fixture userns so `/` and
            // `/noexec_bundle` have trusted ownership `0`, while `/noexec_bundle` has MS_NOEXEC.
            let pivot_c = std::ffi::CString::new(pivot_host.to_str().unwrap()).unwrap();
            let tmpfs_c = std::ffi::CString::new("tmpfs").unwrap();
            let root_opts = std::ffi::CString::new("mode=0755").unwrap();
            if unsafe {
                libc::mount(
                    tmpfs_c.as_ptr(),
                    pivot_c.as_ptr(),
                    tmpfs_c.as_ptr(),
                    0,
                    root_opts.as_ptr() as *const libc::c_void,
                )
            } != 0
            {
                return Err(format!(
                    "mount root tmpfs: {}",
                    std::io::Error::last_os_error()
                ));
            }

            for sub in [
                "usr",
                "lib",
                "lib64",
                "bin",
                "proc",
                "dev",
                "tmp",
                "noexec_bundle",
                "put_old",
            ] {
                let p = pivot_host.join(sub);
                fs::create_dir(&p).map_err(|e| format!("mkdir {sub}: {e}"))?;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("chmod {sub}: {e}"))?;
            }
            for bind_sub in ["usr", "lib", "lib64", "bin", "proc", "dev"] {
                let src = format!("/{bind_sub}");
                let src_path = Path::new(&src);
                let dst = pivot_host.join(bind_sub);
                if src_path.is_symlink() {
                    fs::remove_dir(&dst).map_err(|e| format!("rmdir {bind_sub}: {e}"))?;
                    let target = fs::read_link(src_path).map_err(|e| format!("readlink: {e}"))?;
                    symlink(target, &dst).map_err(|e| format!("symlink: {e}"))?;
                } else {
                    let s_c = std::ffi::CString::new(src.as_str()).unwrap();
                    let d_c = std::ffi::CString::new(dst.to_str().unwrap()).unwrap();
                    if unsafe {
                        libc::mount(
                            s_c.as_ptr(),
                            d_c.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND | libc::MS_REC,
                            std::ptr::null(),
                        )
                    } != 0
                    {
                        return Err(format!("bind {src}: {}", std::io::Error::last_os_error()));
                    }
                }
            }

            let launcher_copy = pivot_host.join("tmp/launcher_bin");
            fs::copy(launcher_bin(), &launcher_copy).map_err(|e| format!("copy launcher: {e}"))?;
            fs::set_permissions(&launcher_copy, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod launcher: {e}"))?;

            let noexec_host = pivot_host.join("noexec_bundle");
            let noexec_c = std::ffi::CString::new(noexec_host.to_str().unwrap()).unwrap();
            if unsafe {
                libc::mount(
                    tmpfs_c.as_ptr(),
                    noexec_c.as_ptr(),
                    tmpfs_c.as_ptr(),
                    libc::MS_NOEXEC | libc::MS_NOSUID | libc::MS_NODEV,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(format!(
                    "mount noexec tmpfs: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let worker_dir = noexec_host.join("worker");
            fs::create_dir(&worker_dir).map_err(|e| format!("mkdir worker: {e}"))?;
            fs::set_permissions(&worker_dir, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod worker: {e}"))?;
            for name in REQUIRED_FILES {
                let p = worker_dir.join(name);
                if name == "aurora_seal.so" {
                    fs::write(&p, minimal_valid_elf64_so()).map_err(|e| format!("write: {e}"))?;
                } else {
                    fs::write(&p, b"# stub\n").map_err(|e| format!("write: {e}"))?;
                }
                fs::set_permissions(&p, fs::Permissions::from_mode(0o644))
                    .map_err(|e| format!("chmod: {e}"))?;
            }

            let put_old_c =
                std::ffi::CString::new(pivot_host.join("put_old").to_str().unwrap()).unwrap();
            if unsafe { libc::syscall(libc::SYS_pivot_root, pivot_c.as_ptr(), put_old_c.as_ptr()) }
                != 0
            {
                return Err(format!("pivot_root: {}", std::io::Error::last_os_error()));
            }
            if unsafe { libc::chdir(slash_c.as_ptr()) } != 0 {
                return Err(format!("chdir: {}", std::io::Error::last_os_error()));
            }
            let old_c = std::ffi::CString::new("/put_old").unwrap();
            let _ = unsafe { libc::umount2(old_c.as_ptr(), libc::MNT_DETACH) };

            let sb = PathBuf::from("/tmp/sb");
            fs::create_dir(&sb).map_err(|e| format!("mkdir sb: {e}"))?;
            fs::set_permissions(&sb, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod sb: {e}"))?;

            let (sync_read, sync_write) = pipe_staged();
            let (gate_read, gate_write) = pipe_staged();
            let (gate_ready_read, gate_ready_write) = pipe_staged();
            let (boot_ack_sup, boot_ack_wrk) =
                UnixStream::pair().map_err(|e| format!("pair: {e}"))?;
            let _boot_ack_sup = UnixStream::from(stage_above_9(OwnedFd::from(boot_ack_sup)));
            let boot_ack_wrk = stage_above_9(OwnedFd::from(boot_ack_wrk));
            let s_fd = sync_write.as_raw_fd();
            let g_fd = gate_read.as_raw_fd();
            let a_fd = boot_ack_wrk.as_raw_fd();
            let gr_fd = gate_ready_write.as_raw_fd();

            let mut cmd = Command::new("/tmp/launcher_bin");
            cmd.arg("--permissive")
                .arg("--mode")
                .arg("production")
                .arg("--app-dir")
                .arg("/noexec_bundle")
                .arg("--sandbox-root")
                .arg(&sb)
                .arg("--sync-fd")
                .arg("3")
                .arg("--cgroup-gate-fd")
                .arg("4")
                .arg("--boot-ack-fd")
                .arg("5")
                .arg("--gate-ready-fd")
                .arg(gr_fd.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            unsafe {
                cmd.pre_exec(move || {
                    for (src, dst) in [(s_fd, 3), (g_fd, 4), (a_fd, 5)] {
                        if libc::dup2(src, dst) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    let flags = libc::fcntl(gr_fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(gr_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                    Ok(())
                });
            }
            let mut child = cmd.spawn().map_err(|e| format!("spawn: {e}"))?;
            drop(sync_write);
            drop(gate_read);
            drop(boot_ack_wrk);
            drop(gate_ready_write);

            let mut rb = [0u8; 1];
            let mut r_file = std::fs::File::from(gate_ready_read);
            r_file
                .read_exact(&mut rb)
                .map_err(|e| format!("gate_ready: {e}"))?;
            let mut gw = std::fs::File::from(gate_write);
            gw.write_all(&[GATE_CONTINUE])
                .map_err(|e| format!("gate_cont: {e}"))?;
            drop(gw);

            let deadline = Instant::now() + Duration::from_secs(5);
            let m1 = read_frame_or_eof(&sync_read, deadline).ok_or("missing WORKER_FORKED")?;
            if !matches!(m1, SyncMessage::WorkerForked { .. }) {
                return Err(format!("unexpected m1: {m1:?}"));
            }
            let m2 = read_frame_or_eof(&sync_read, deadline).ok_or("missing SANDBOX_FAILED")?;
            let diag = match m2 {
                SyncMessage::SandboxFailed {
                    err_code,
                    failure_stage,
                    diagnostic,
                    ..
                } => {
                    if err_code != ERR_ROOTFS_FAILED as u32
                        || failure_stage != FAILURE_STAGE_PRE_READINESS
                    {
                        return Err(format!(
                            "unexpected err_code={err_code}, stage={failure_stage}, diag={diagnostic}"
                        ));
                    }
                    diagnostic
                }
                other => return Err(format!("expected SANDBOX_FAILED, got {other:?}")),
            };
            let status = child.wait().map_err(|e| format!("wait: {e}"))?;
            Ok(format!("code={:?}|diag={diag}", status.code()))
        };

        match run() {
            Ok(s) => {
                let _ = out_w.write_all(s.as_bytes());
                drop(out_w);
                unsafe { libc::_exit(0) };
            }
            Err(e) => {
                let _ = out_w.write_all(e.as_bytes());
                drop(out_w);
                unsafe { libc::_exit(1) };
            }
        }
    }

    drop(out_w);
    let mut out_s = String::new();
    let mut r = out_r;
    r.read_to_string(&mut out_s).unwrap();
    let mut st: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    let _ = fs::remove_dir_all(&pivot_host);
    assert!(
        libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
        "noexec fixture child failed: {out_s}"
    );
    assert!(out_s.contains("noexec"), "got: {out_s}");
}

#[test]
fn test_production_descriptor_preservation_fd3_fd4_fd5_and_closes_stray_fds() {
    let app_dir = stage_minimal_bundle("fd-preserve-prod", true);

    // Append FD hygiene assertion to staged worker/main.py to verify steady-state worker FDs
    let real_main = fs::read_to_string(repo_worker_dir().join("main.py")).unwrap();
    let probed_main = format!(
        r#"{real_main}

_fd_orig_main = main

def main(args=None):
    for forbidden_fd in (3, 4, 5, 15):
        try:
            os.fstat(forbidden_fd)
        except OSError:
            pass
        else:
            raise AssertionError(f"forbidden FD {{forbidden_fd}} leaked into steady-state worker")
    return _fd_orig_main(args)
"#
    );
    let main_p = app_dir.join("worker/main.py");
    fs::write(&main_p, probed_main).unwrap();
    fs::set_permissions(&main_p, fs::Permissions::from_mode(0o644)).unwrap();

    let sb = make_temp_sandbox_dir("fd-preserve-prod");
    let (daemon_ipc, worker_ipc) = UnixStream::pair().unwrap();
    let daemon_ipc = UnixStream::from(stage_above_9(OwnedFd::from(daemon_ipc)));
    let worker_ipc = stage_above_9(OwnedFd::from(worker_ipc));

    let (boot_ack_sup, boot_ack_wrk) = UnixStream::pair().unwrap();
    let mut boot_ack_sup = UnixStream::from(stage_above_9(OwnedFd::from(boot_ack_sup)));
    let boot_ack_wrk = stage_above_9(OwnedFd::from(boot_ack_wrk));

    let (sync_read, sync_write) = pipe_staged();
    let (gate_read, gate_write) = pipe_staged();
    let (gate_ready_read, gate_ready_write) = pipe_staged();
    let (stderr_read, stderr_write) = pipe_staged();
    let (stray_read, stray_write) = pipe_staged();

    let w_fd = worker_ipc.as_raw_fd();
    let l_fd = stderr_write.as_raw_fd();
    let s_fd = sync_write.as_raw_fd();
    let g_fd = gate_read.as_raw_fd();
    let a_fd = boot_ack_wrk.as_raw_fd();
    let gr_fd = gate_ready_write.as_raw_fd();
    let stray_w_fd = stray_write.as_raw_fd();

    let mut cmd = Command::new(launcher_bin());
    cmd.arg("--strict")
        .arg("--mode")
        .arg("production")
        .arg("--app-dir")
        .arg(&app_dir)
        .arg("--sandbox-root")
        .arg(&sb)
        .arg("--sync-fd")
        .arg("3")
        .arg("--cgroup-gate-fd")
        .arg("4")
        .arg("--boot-ack-fd")
        .arg("5")
        .arg("--gate-ready-fd")
        .arg(gr_fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    unsafe {
        cmd.pre_exec(move || {
            for (src, dst) in [
                (w_fd, 0),
                (l_fd, 2),
                (s_fd, 3),
                (g_fd, 4),
                (a_fd, 5),
                (stray_w_fd, 15),
            ] {
                if libc::dup2(src, dst) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            for clear_fd in [gr_fd, 15] {
                let flags = libc::fcntl(clear_fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(clear_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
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
    drop(boot_ack_wrk);
    drop(gate_ready_write);
    drop(stray_write);

    // 1. FD 4 (cgroup gate) survives launcher init and coordinates strict startup gate
    let mut ready_b = [0u8; 1];
    std::fs::File::from(gate_ready_read)
        .read_exact(&mut ready_b)
        .unwrap();
    assert_eq!(ready_b[0], GATE_READY);
    let mut gw = std::fs::File::from(gate_write);
    gw.write_all(&[GATE_CONTINUE]).unwrap();
    drop(gw);

    // 2. FD 3 (sync) survives setup/rootfs/purge and emits WORKER_FORKED -> SANDBOX_READY -> EOF
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        read_frame_or_eof(&sync_read, deadline),
        Some(SyncMessage::WorkerForked { .. })
    ));
    assert!(matches!(
        read_frame_or_eof(&sync_read, deadline),
        Some(SyncMessage::SandboxReady { status_code: 0, .. })
    ));
    assert_eq!(read_frame_or_eof(&sync_read, deadline), None);

    // 3. FD 5 (boot_ack) survives rootfs/purge/execve and completes two-phase seal
    boot_ack_sup
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut tok = [0u8; 1];
    boot_ack_sup.read_exact(&mut tok).unwrap();
    assert_eq!(tok[0], BOOT_PRE_SEAL_READY);
    boot_ack_sup.write_all(&[BOOT_RELEASE_SEAL]).unwrap();
    boot_ack_sup.read_exact(&mut tok).unwrap();
    assert_eq!(tok[0], BOOT_ACK_SEALED);
    let mut ack_tail = Vec::new();
    assert_eq!(boot_ack_sup.read_to_end(&mut ack_tail).unwrap(), 0);

    // 4. IPC handshake succeeds cleanly over FD 0 (and staged main.py verifies FDs 3, 4, 5, 15 are closed in Python)
    let mut daemon_ipc = daemon_ipc;
    daemon_ipc
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    writeln!(
        daemon_ipc,
        "{{\"type\":\"handshake\",\"protocol_version\":1,\"daemon_version\":\"0.1.0\"}}"
    )
    .unwrap();
    daemon_ipc.flush().unwrap();
    let mut reader = BufReader::new(daemon_ipc);
    let mut line = String::new();
    if let Err(e) = reader.read_line(&mut line) {
        let mut err_bytes = Vec::new();
        let _ = std::fs::File::from(stderr_read).read_to_end(&mut err_bytes);
        panic!(
            "handshake read_line failed ({e}); stderr={}",
            String::from_utf8_lossy(&err_bytes)
        );
    }
    assert!(line.contains("\"status\": \"ready\""), "got: {line}");
    drop(reader);

    let mut err_bytes = Vec::new();
    let _ = std::fs::File::from(stderr_read).read_to_end(&mut err_bytes);
    let status = child.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&err_bytes)
    );
    let mut stray_buf = Vec::new();
    assert_eq!(
        std::fs::File::from(stray_read)
            .read_to_end(&mut stray_buf)
            .unwrap(),
        0
    );
    assert!(!sb.exists());
    let _ = fs::remove_dir_all(&app_dir);
}

#[test]
fn test_construct_rootfs_preserves_explicit_fds_across_setup_purge() {
    let app_dir = stage_minimal_bundle("direct-purge", false);
    let host_uid = unsafe { libc::getuid() };
    let host_gid = unsafe { libc::getgid() };

    for is_production in [true, false] {
        let sb = make_temp_sandbox_dir("direct-purge-sb");
        let pinned = if is_production {
            Some(validate_and_pin_worker_bundle(&app_dir, host_uid).unwrap())
        } else {
            None
        };

        let mut d1 = [-1; 2];
        let mut d2 = [-1; 2];
        let mut d3 = [-1; 2];
        assert_eq!(unsafe { libc::pipe(d1.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(d2.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(d3.as_mut_ptr()) }, 0);
        let d1_r = unsafe { OwnedFd::from_raw_fd(d1[0]) };
        let d1_w = unsafe { OwnedFd::from_raw_fd(d1[1]) };
        let d2_r = unsafe { OwnedFd::from_raw_fd(d2[0]) };
        let d2_w = unsafe { OwnedFd::from_raw_fd(d2[1]) };
        let d3_r = unsafe { OwnedFd::from_raw_fd(d3[0]) };
        let d3_w = unsafe { OwnedFd::from_raw_fd(d3[1]) };

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);

        if pid == 0 {
            drop(d1_r);
            drop(d2_r);
            drop(d3_r);

            // Stage pipe write ends >= 20 first so dup2(keep_a/keep_b/stray) cannot clobber sources
            let s1 = unsafe { libc::fcntl(d1_w.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
            let s2 = unsafe { libc::fcntl(d2_w.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
            let s3 = unsafe { libc::fcntl(d3_w.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
            drop(d1_w);
            drop(d2_w);
            drop(d3_w);
            assert!(s1 >= 20 && s2 >= 20 && s3 >= 20);

            // Production preserves 3 & 5 while closing 12; LauncherProbe preserves 10 & 11 while closing 12.
            let (keep_a, keep_b): (i32, i32) = if is_production { (3, 5) } else { (10, 11) };
            let stray_fd: i32 = 12;
            unsafe {
                libc::dup2(s1, keep_a);
                libc::dup2(s2, keep_b);
                libc::dup2(s3, stray_fd);
                libc::close(s1);
                libc::close(s2);
                libc::close(s3);
            }

            let probe_exe_path = dummy_probe_bin();
            let setup_ns = || -> Result<(), String> {
                if unsafe {
                    libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID)
                } != 0
                {
                    return Err(format!("unshare: {}", std::io::Error::last_os_error()));
                }
                fs::write("/proc/self/uid_map", format!("1000 {host_uid} 1\n"))
                    .map_err(|e| format!("uid_map: {e}"))?;
                fs::write("/proc/self/setgroups", "deny\n")
                    .map_err(|e| format!("setgroups: {e}"))?;
                fs::write("/proc/self/gid_map", format!("1000 {host_gid} 1\n"))
                    .map_err(|e| format!("gid_map: {e}"))?;
                Ok(())
            };

            match setup_ns() {
                Err(e) => {
                    let _ =
                        unsafe { libc::write(keep_a, e.as_ptr() as *const libc::c_void, e.len()) };
                    unsafe { libc::_exit(1) };
                }
                Ok(()) => {
                    // Fork PID 1 inside the new PID namespace so mounting private /proc succeeds
                    let gpid = unsafe { libc::fork() };
                    if gpid < 0 {
                        let e = format!("fork grandchild: {}", std::io::Error::last_os_error());
                        let _ = unsafe {
                            libc::write(keep_a, e.as_ptr() as *const libc::c_void, e.len())
                        };
                        unsafe { libc::_exit(1) };
                    } else if gpid == 0 {
                        let target = match pinned {
                            Some(p) => RootfsTarget::Production {
                                app_dir: &app_dir,
                                pinned_bundle: Box::new(p),
                            },
                            None => RootfsTarget::LauncherProbe {
                                app_dir: Some(&app_dir),
                                probe_exe: &probe_exe_path,
                                force_mount_fallback: false,
                            },
                        };
                        let run = || -> Result<(), String> {
                            let preserve = [keep_a, keep_b];
                            construct_and_pivot_rootfs_for_mode(false, &sb, target, &preserve)
                                .map_err(|e| format!("rootfs: {e}"))?;

                            if unsafe { libc::fcntl(keep_a, libc::F_GETFD) } < 0 {
                                return Err(format!(
                                    "preserved FD {keep_a} was unexpectedly closed"
                                ));
                            }
                            if unsafe { libc::fcntl(keep_b, libc::F_GETFD) } < 0 {
                                return Err(format!(
                                    "preserved FD {keep_b} was unexpectedly closed"
                                ));
                            }
                            if unsafe { libc::fcntl(stray_fd, libc::F_GETFD) } >= 0 {
                                return Err(format!(
                                    "stray setup FD {stray_fd} survived setup purge unexpectedly"
                                ));
                            }
                            Ok(())
                        };
                        match run() {
                            Ok(()) => {
                                let ok = b"OK";
                                let _ = unsafe {
                                    libc::write(
                                        keep_a,
                                        ok.as_ptr() as *const libc::c_void,
                                        ok.len(),
                                    )
                                };
                                let _ = unsafe {
                                    libc::write(
                                        keep_b,
                                        ok.as_ptr() as *const libc::c_void,
                                        ok.len(),
                                    )
                                };
                                unsafe { libc::_exit(0) };
                            }
                            Err(e) => {
                                let _ = unsafe {
                                    libc::write(keep_a, e.as_ptr() as *const libc::c_void, e.len())
                                };
                                unsafe { libc::_exit(1) };
                            }
                        }
                    } else {
                        unsafe {
                            libc::close(keep_a);
                            libc::close(keep_b);
                            libc::close(stray_fd);
                        }
                        let mut gst: libc::c_int = 0;
                        unsafe { libc::waitpid(gpid, &mut gst, 0) };
                        unsafe {
                            libc::_exit(if libc::WIFEXITED(gst) && libc::WEXITSTATUS(gst) == 0 {
                                0
                            } else {
                                1
                            })
                        };
                    }
                }
            }
        }

        drop(pinned);
        drop(d1_w);
        drop(d2_w);
        drop(d3_w);
        let mut out_a = String::new();
        let mut out_b = String::new();
        let mut out_stray = Vec::new();
        std::fs::File::from(d1_r)
            .read_to_string(&mut out_a)
            .unwrap();
        std::fs::File::from(d2_r)
            .read_to_string(&mut out_b)
            .unwrap();
        std::fs::File::from(d3_r)
            .read_to_end(&mut out_stray)
            .unwrap();
        let mut st: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        let _ = fs::remove_dir_all(&sb);
        assert_eq!(
            out_a, "OK",
            "direct setup/purge test failed (is_production={is_production}): {out_a}"
        );
        assert_eq!(out_b, "OK");
        assert!(out_stray.is_empty());
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
    }

    let _ = fs::remove_dir_all(&app_dir);
}

#[test]
fn test_launcher_probe_alternate_sync_and_boot_ack_fds_survive_purge() {
    fn stage_20(fd: OwnedFd) -> OwnedFd {
        let d = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
        assert!(d >= 20);
        drop(fd);
        unsafe { OwnedFd::from_raw_fd(d) }
    }

    // 1. Alternate --sync-fd 10 (>= 10) survives rootfs purge and runs full phase3-harness (boot ack FD 5)
    {
        let sb = make_temp_sandbox_dir("probe-alt-sync");
        let (daemon_ipc, worker_ipc) = UnixStream::pair().unwrap();
        let mut daemon_ipc = UnixStream::from(stage_20(OwnedFd::from(daemon_ipc)));
        let worker_ipc = stage_20(OwnedFd::from(worker_ipc));

        let (sync_read, sync_write) = pipe_staged();
        let (gate_read, gate_write) = pipe_staged();
        let (ack_read, ack_write) = pipe_staged();
        let (stderr_read, stderr_write) = pipe_staged();

        let stderr_write = stage_20(stderr_write);
        let sync_write = stage_20(sync_write);
        let gate_read = stage_20(gate_read);
        let ack_write = stage_20(ack_write);

        let w_fd = worker_ipc.as_raw_fd();
        let l_fd = stderr_write.as_raw_fd();
        let s_fd = sync_write.as_raw_fd();
        let g_fd = gate_read.as_raw_fd();
        let a_fd = ack_write.as_raw_fd();

        let mut cmd = Command::new(launcher_bin());
        cmd.arg("--strict")
            .arg("--mode")
            .arg("launcher-probe")
            .arg("--sandbox-root")
            .arg(&sb)
            .arg("--sync-fd")
            .arg("10")
            .arg("--cgroup-gate-fd")
            .arg("4")
            .arg("--boot-ack-fd")
            .arg("5")
            .arg("--test-probe-exe")
            .arg(dummy_probe_bin())
            .arg("--test-probe-args")
            .arg("phase3-harness")
            .arg("ready")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        unsafe {
            cmd.pre_exec(move || {
                for (src, dst) in [(w_fd, 0), (l_fd, 2), (g_fd, 4), (a_fd, 5), (s_fd, 10)] {
                    if libc::dup2(src, dst) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                let flags = libc::fcntl(10, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(10, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().unwrap();
        drop(worker_ipc);
        drop(stderr_write);
        drop(sync_write);
        drop(gate_read);
        drop(ack_write);

        let mut gw = std::fs::File::from(gate_write);
        gw.write_all(&[GATE_CONTINUE]).unwrap();
        drop(gw);

        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            read_frame_or_eof(&sync_read, deadline),
            Some(SyncMessage::WorkerForked { .. })
        ));
        assert!(matches!(
            read_frame_or_eof(&sync_read, deadline),
            Some(SyncMessage::SandboxReady { status_code: 0, .. })
        ));
        assert_eq!(read_frame_or_eof(&sync_read, deadline), None);

        let mut ack = [0u8; 1];
        let mut ack_file = std::fs::File::from(ack_read);
        ack_file.read_exact(&mut ack).unwrap();
        assert_eq!(ack[0], BOOT_ACK_ENTERED);
        let mut trailing = Vec::new();
        assert_eq!(ack_file.read_to_end(&mut trailing).unwrap(), 0);

        writeln!(
            daemon_ipc,
            "{{\"type\":\"handshake\",\"protocol_version\":1,\"daemon_version\":\"0.1.0\"}}"
        )
        .unwrap();
        daemon_ipc.flush().unwrap();
        let mut buf = [0u8; 256];
        let n = daemon_ipc.read(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("\"status\":\"ready\""));
        drop(daemon_ipc);

        let mut err_bytes = Vec::new();
        let _ = std::fs::File::from(stderr_read).read_to_end(&mut err_bytes);
        let status = child.wait().unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&err_bytes)
        );
        assert!(!sb.exists());
    }

    // 2. Alternate --sync-fd 10 and --boot-ack-fd 11 both survive setup/purge in LauncherProbe
    {
        let sb = make_temp_sandbox_dir("probe-alt-both");
        let (sync_read, sync_write) = pipe_staged();
        let (gate_read, gate_write) = pipe_staged();
        let (ack_read, ack_write) = pipe_staged();
        let (stderr_read, stderr_write) = pipe_staged();

        let stderr_write = stage_20(stderr_write);
        let sync_write = stage_20(sync_write);
        let gate_read = stage_20(gate_read);
        let ack_write = stage_20(ack_write);

        let l_fd = stderr_write.as_raw_fd();
        let s_fd = sync_write.as_raw_fd();
        let g_fd = gate_read.as_raw_fd();
        let a_fd = ack_write.as_raw_fd();

        let mut cmd = Command::new(launcher_bin());
        cmd.arg("--strict")
            .arg("--mode")
            .arg("launcher-probe")
            .arg("--sandbox-root")
            .arg(&sb)
            .arg("--sync-fd")
            .arg("10")
            .arg("--cgroup-gate-fd")
            .arg("4")
            .arg("--boot-ack-fd")
            .arg("11")
            .arg("--test-probe-exe")
            .arg(dummy_probe_bin())
            .arg("--test-probe-args")
            .arg("pid1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        unsafe {
            cmd.pre_exec(move || {
                for (src, dst) in [(l_fd, 2), (g_fd, 4), (s_fd, 10), (a_fd, 11)] {
                    if libc::dup2(src, dst) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for clear_fd in [10, 11] {
                    let flags = libc::fcntl(clear_fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(clear_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().unwrap();
        drop(stderr_write);
        drop(sync_write);
        drop(gate_read);
        drop(ack_write);

        let mut gw = std::fs::File::from(gate_write);
        gw.write_all(&[GATE_CONTINUE]).unwrap();
        drop(gw);

        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(matches!(
            read_frame_or_eof(&sync_read, deadline),
            Some(SyncMessage::WorkerForked { .. })
        ));
        assert!(matches!(
            read_frame_or_eof(&sync_read, deadline),
            Some(SyncMessage::SandboxReady { status_code: 0, .. })
        ));
        assert_eq!(read_frame_or_eof(&sync_read, deadline), None);

        let mut ack_tail = Vec::new();
        assert_eq!(
            std::fs::File::from(ack_read)
                .read_to_end(&mut ack_tail)
                .unwrap(),
            0
        );

        let mut err_bytes = Vec::new();
        let _ = std::fs::File::from(stderr_read).read_to_end(&mut err_bytes);
        let status = child.wait().unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&err_bytes)
        );
        assert!(!sb.exists());
    }
}
