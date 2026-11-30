//! Milestone 10c Phase 2 Integration Tests: Landlock LSM & Seccomp Stage 1.
//!
//! All fatal `SECCOMP_RET_KILL_PROCESS` checks execute inside controlled child processes
//! spawned via `aurora-worker-launcher` (so the Cargo test runner is never terminated).
//!
//! Independent network verification architecture:
//! - Seccomp socket restrictions: verified through full launcher confinement (`EPERM`).
//! - Landlock TCP restrictions: verified in a dedicated controlled child process that applies
//!   `aurora_worker_launcher::landlock::apply_landlock(false)` without Seccomp (`EACCES`).
//! - Network namespace isolation (`CLONE_NEWNET`): verified in a separate controlled child
//!   process creating userns + idmap (`setgroups=deny`) + `ns::unshare_net_ns()` without Seccomp.

use aurora_worker_launcher::caps::{
    apply_security_locks, get_cap_last_cap, purge_all_capabilities,
};
use aurora_worker_launcher::idmap::configure_default_idmap;
use aurora_worker_launcher::landlock::{apply_landlock, probe_landlock_abi, MIN_LANDLOCK_ABI};
use aurora_worker_launcher::ns::{
    unshare_mount_ns, unshare_net_ns, unshare_pid_ns, unshare_user_ns,
};
use aurora_worker_launcher::rootfs::{
    construct_and_pivot_rootfs_with_options, create_unique_sandbox_root,
};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn get_launcher_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aurora-worker-launcher"))
}

fn get_dummy_probe_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aurora-dummy-probe"))
}

fn create_pipe() -> (File, File) {
    let mut fds = [-1; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(ret, 0, "pipe() failed");
    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
}

unsafe fn clear_cloexec(fd: RawFd) {
    let flags = libc::fcntl(fd, libc::F_GETFD);
    if flags >= 0 {
        libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
}

fn run_launcher_probe_args(probe_args: &[&str], app_dir: Option<&Path>) -> Output {
    let launcher_bin = get_launcher_bin();
    let probe_bin = get_dummy_probe_bin();

    let (gate_r, mut gate_w) = create_pipe();
    let (mut ready_r, ready_w) = create_pipe();

    let gate_r_fd = gate_r.as_raw_fd();
    let ready_w_fd = ready_w.as_raw_fd();

    let mut cmd = Command::new(&launcher_bin);
    cmd.arg("--strict");
    cmd.arg("--cgroup-gate-fd").arg(gate_r_fd.to_string());
    cmd.arg("--gate-ready-fd").arg(ready_w_fd.to_string());
    if let Some(dir) = app_dir {
        cmd.arg("--app-dir").arg(dir);
    }
    cmd.arg("--test-probe-exe").arg(&probe_bin);
    cmd.arg("--test-probe-args");
    for arg in probe_args {
        cmd.arg(arg);
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(move || {
            clear_cloexec(gate_r_fd);
            clear_cloexec(ready_w_fd);
            Ok(())
        });
    }

    let child = cmd.spawn().expect("Failed to spawn launcher");
    drop(gate_r);
    drop(ready_w);

    let mut ready_buf = [0u8; 1];
    ready_r
        .read_exact(&mut ready_buf)
        .expect("Failed to read GATE_READY");
    assert_eq!(ready_buf[0], 0x01);

    gate_w
        .write_all(&[0x01])
        .expect("Failed to write GATE_CONTINUE");
    drop(gate_w);

    child
        .wait_with_output()
        .expect("Failed to wait on launcher")
}

fn assert_killed_by_sigsys(probe_args: &[&str], label: &str) {
    let output = run_launcher_probe_args(probe_args, None);
    let sig = output.status.signal();
    assert_eq!(
        sig,
        Some(libc::SIGSYS),
        "Expected {label} ({probe_args:?}) to be terminated by SIGSYS via SECCOMP_RET_KILL_PROCESS, got status={:?}, stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ============================================================================
// 1. Landlock Real-Kernel Enforcement Tests (ABI v4 on Linux 6.8)
// ============================================================================
#[test]
fn test_landlock_abi_probed_and_fs_rules_enforced() {
    let live_abi = probe_landlock_abi().expect("Landlock must be supported on host kernel");
    assert!(
        live_abi >= MIN_LANDLOCK_ABI,
        "Expected Landlock ABI >= {MIN_LANDLOCK_ABI}, got {live_abi}"
    );

    let temp_app = std::env::temp_dir().join(format!("aurora-ll-app-{}", std::process::id()));
    fs::create_dir_all(&temp_app).expect("mkdir temp_app");
    fs::write(temp_app.join("worker_code.py"), b"print('ok')\n").expect("write temp app file");

    let out = run_launcher_probe_args(&["landlock-fs"], Some(&temp_app));
    let _ = fs::remove_dir_all(&temp_app);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "landlock-fs probe failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_LANDLOCK_FS_OK"));
}

#[test]
fn test_landlock_allows_isolated_python3_execution_and_threading() {
    let out = run_launcher_probe_args(&["python-exec-check"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "/usr/bin/python3 -I -S -B execution failed under Landlock+Seccomp: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_PYTHON_EXEC_OK"));
}

#[test]
fn test_landlock_tcp_bind_and_connect_denied_without_seccomp() {
    let (mut err_r, mut err_w) = create_pipe();
    let sandbox_dir = create_unique_sandbox_root().expect("create_unique_sandbox_root failed");
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");

    if pid == 0 {
        drop(err_r);
        let prepare_ns = || -> Result<u32, String> {
            let host_uid = unsafe { libc::getuid() };
            let host_gid = unsafe { libc::getgid() };
            unshare_user_ns().map_err(|e| format!("unshare_user_ns: {e}"))?;
            configure_default_idmap(host_uid, host_gid).map_err(|e| format!("idmap: {e}"))?;
            unshare_net_ns().map_err(|e| format!("unshare_net_ns: {e}"))?;

            // Bring loopback UP inside this child's private netns so connect(127.0.0.1:...) reaches
            // Landlock's hook_socket_connect (returning EACCES) rather than failing early with ENETUNREACH.
            unsafe {
                let ctl = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
                if ctl < 0 {
                    return Err(format!("ctl socket: {}", std::io::Error::last_os_error()));
                }
                let mut ifr: libc::ifreq = std::mem::zeroed();
                let lo = b"lo\0";
                std::ptr::copy_nonoverlapping(
                    lo.as_ptr() as *const libc::c_char,
                    ifr.ifr_name.as_mut_ptr(),
                    lo.len(),
                );
                if libc::ioctl(ctl, libc::SIOCGIFFLAGS, &mut ifr) != 0 {
                    libc::close(ctl);
                    return Err(format!("SIOCGIFFLAGS: {}", std::io::Error::last_os_error()));
                }
                ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                if libc::ioctl(ctl, libc::SIOCSIFFLAGS, &mut ifr) != 0 {
                    libc::close(ctl);
                    return Err(format!("SIOCSIFFLAGS: {}", std::io::Error::last_os_error()));
                }
                libc::close(ctl);
            }

            let cap_last = get_cap_last_cap();
            // Unshare PID namespace before forking grandchild so private procfs subset=pid succeeds
            unshare_pid_ns().map_err(|e| format!("unshare_pid_ns: {e}"))?;
            Ok(cap_last)
        };

        let cap_last = match prepare_ns() {
            Ok(c) => c,
            Err(msg) => {
                let _ = err_w.write_all(msg.as_bytes());
                drop(err_w);
                unsafe { libc::_exit(1) };
            }
        };

        let grandchild = unsafe { libc::fork() };
        if grandchild < 0 {
            let msg = format!("grandchild fork: {}", std::io::Error::last_os_error());
            let _ = err_w.write_all(msg.as_bytes());
            drop(err_w);
            unsafe { libc::_exit(1) };
        }
        if grandchild > 0 {
            let mut gstatus: libc::c_int = 0;
            unsafe { libc::waitpid(grandchild, &mut gstatus, 0) };
            if libc::WIFEXITED(gstatus) && libc::WEXITSTATUS(gstatus) == 0 {
                drop(err_w);
                unsafe { libc::_exit(0) };
            }
            let msg = format!("grandchild exited with status {gstatus}");
            let _ = err_w.write_all(msg.as_bytes());
            drop(err_w);
            unsafe { libc::_exit(1) };
        }

        // Grandchild calls construct_and_pivot_rootfs_with_options -> purge_setup_fds(10),
        // which closes all inherited FDs >= 10. Relinquish Rust ownership of err_w first so
        // no File/OwnedFd destructor runs on an invalidated FD, and close it explicitly.
        let err_w_fd = err_w.as_raw_fd();
        std::mem::forget(err_w);
        unsafe { libc::close(err_w_fd) };

        let run_grandchild = || -> Result<(), String> {
            unshare_mount_ns().map_err(|e| format!("unshare_mount_ns: {e}"))?;
            construct_and_pivot_rootfs_with_options(true, &sandbox_dir, None, None, false)
                .map_err(|e| format!("rootfs: {e}"))?;
            purge_all_capabilities(cap_last).map_err(|e| format!("caps: {e}"))?;
            apply_security_locks().map_err(|e| format!("locks: {e}"))?;

            // Apply Landlock WITHOUT Seccomp Stage 1
            let spec = apply_landlock(false).map_err(|e| format!("apply_landlock: {e}"))?;
            if spec.abi < MIN_LANDLOCK_ABI {
                return Err(format!("unexpected ABI {}", spec.abi));
            }

            // 1. TCP bind must be denied by Landlock with EACCES
            match TcpListener::bind("127.0.0.1:0") {
                Ok(_) => {
                    return Err("TcpListener::bind unexpectedly succeeded under Landlock".into())
                }
                Err(e) if e.raw_os_error() == Some(libc::EACCES) => {}
                Err(e) => return Err(format!("Expected EACCES on TCP bind, got {e:?}")),
            }

            // 2. TCP connect must be denied by Landlock with EACCES
            let addr: SocketAddr = "127.0.0.1:18080".parse().unwrap();
            match TcpStream::connect(addr) {
                Ok(_) => {
                    return Err("TcpStream::connect unexpectedly succeeded under Landlock".into())
                }
                Err(e) if e.raw_os_error() == Some(libc::EACCES) => {}
                Err(e) => return Err(format!("Expected EACCES on TCP connect, got {e:?}")),
            }

            Ok(())
        };

        match run_grandchild() {
            Ok(()) => unsafe { libc::_exit(0) },
            Err(msg) => {
                eprintln!("landlock tcp grandchild failed: {msg}");
                unsafe { libc::_exit(1) };
            }
        }
    }

    drop(err_w);
    let mut err_msg = String::new();
    err_r.read_to_string(&mut err_msg).unwrap();
    let mut status: libc::c_int = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    let _ = fs::remove_dir(&sandbox_dir);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "Landlock TCP test child failed (status={status}): {err_msg}"
    );
}

#[test]
fn test_landlock_fails_closed_without_nonewprivs() {
    let (mut err_r, mut err_w) = create_pipe();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");

    if pid == 0 {
        drop(err_r);
        let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        if nnp == 1 {
            // Already inherited from parent environment; skip vacuously with exit 2
            unsafe { libc::_exit(2) };
        }
        match apply_landlock(false) {
            Ok(_) => {
                let _ = err_w.write_all(b"apply_landlock succeeded without NoNewPrivs");
                unsafe { libc::_exit(1) };
            }
            Err(_) => unsafe { libc::_exit(0) },
        }
    }

    drop(err_w);
    let mut msg = String::new();
    err_r.read_to_string(&mut msg).unwrap();
    let mut status: libc::c_int = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    let code = libc::WEXITSTATUS(status);
    assert!(
        libc::WIFEXITED(status) && (code == 0 || code == 2),
        "Expected fail-closed exit 0 (got code={code}): {msg}"
    );
}

// ============================================================================
// 2. Independent Network Namespace Isolation Test (Without Seccomp)
// ============================================================================
#[test]
fn test_independent_network_namespace_isolation_without_seccomp() {
    let (mut err_r, mut err_w) = create_pipe();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");

    if pid == 0 {
        drop(err_r);
        let run = || -> Result<(), String> {
            // Step 2: Create unprivileged user namespace
            let host_uid = unsafe { libc::getuid() };
            let host_gid = unsafe { libc::getgid() };
            unshare_user_ns().map_err(|e| format!("unshare_user_ns: {e}"))?;

            // Step 3: Configure UID/GID mappings including setgroups=deny before gid_map
            configure_default_idmap(host_uid, host_gid).map_err(|e| format!("idmap: {e}"))?;

            // Step 4: Create network namespace via ns::unshare_net_ns()
            unshare_net_ns().map_err(|e| format!("unshare_net_ns: {e}"))?;

            // Step 5: Verify only loopback 'lo' exists and is DOWN
            let mut ifaces = Vec::new();
            unsafe {
                let idx_ptr = libc::if_nameindex();
                if idx_ptr.is_null() {
                    return Err("if_nameindex returned null".into());
                }
                let mut curr = idx_ptr;
                while (*curr).if_index != 0 {
                    if let Ok(name) = std::ffi::CStr::from_ptr((*curr).if_name).to_str() {
                        ifaces.push(name.to_string());
                    }
                    curr = curr.add(1);
                }
                libc::if_freenameindex(idx_ptr);
            }
            if ifaces != ["lo"] {
                return Err(format!("Expected only ['lo'], got {ifaces:?}"));
            }

            unsafe {
                let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
                if sock < 0 {
                    return Err(format!(
                        "socket failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut ifr: libc::ifreq = std::mem::zeroed();
                let lo = b"lo\0";
                std::ptr::copy_nonoverlapping(
                    lo.as_ptr() as *const libc::c_char,
                    ifr.ifr_name.as_mut_ptr(),
                    lo.len(),
                );
                let ret = libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut ifr);
                let ioctl_err = std::io::Error::last_os_error();
                libc::close(sock);
                if ret != 0 {
                    return Err(format!("SIOCGIFFLAGS failed: {ioctl_err}"));
                }
                if (ifr.ifr_ifru.ifru_flags & libc::IFF_UP as libc::c_short) != 0 {
                    return Err("Loopback 'lo' unexpectedly UP".into());
                }
            }

            // Step 6: Verify lack of external network connectivity (ENETUNREACH)
            for addr in ["127.0.0.1:80", "192.0.2.1:80"] {
                match TcpStream::connect(addr) {
                    Ok(_) => return Err(format!("Unexpected connection to {addr}")),
                    Err(e)
                        if e.raw_os_error() == Some(libc::ENETUNREACH)
                            || e.kind() == ErrorKind::NetworkUnreachable => {}
                    Err(e) => {
                        return Err(format!(
                            "Expected ENETUNREACH connecting to {addr}, got {e:?}"
                        ))
                    }
                }
            }

            Ok(())
        };

        match run() {
            Ok(()) => {
                drop(err_w);
                unsafe { libc::_exit(0) };
            }
            Err(msg) => {
                let _ = err_w.write_all(msg.as_bytes());
                drop(err_w);
                unsafe { libc::_exit(1) };
            }
        }
    }

    drop(err_w);
    let mut err_msg = String::new();
    err_r.read_to_string(&mut err_msg).unwrap();
    let mut status: libc::c_int = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "Independent CLONE_NEWNET test failed (status={status}): {err_msg}"
    );
}

// ============================================================================
// 3. Seccomp Stage 1 Real-Kernel Enforcement Tests
// ============================================================================
#[test]
fn test_seccomp_clone3_enosys_and_pthread_create_succeeds() {
    let out = run_launcher_probe_args(&["seccomp-clone-ok"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "seccomp-clone-ok failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_SECCOMP_CLONE_OK"));
}

#[test]
fn test_seccomp_clone_four_rejection_conditions_trigger_sigsys() {
    for mode in [
        "upper-bits",
        "missing-thread",
        "missing-vm",
        "disallowed-userns",
        "disallowed-child-settid",
        "exit-signal",
    ] {
        assert_killed_by_sigsys(&["seccomp-clone-kill", mode], &format!("clone({mode})"));
    }
}

#[test]
fn test_seccomp_forbidden_syscalls_and_x32_trigger_sigsys() {
    for mode in ["fork", "vfork", "unshare", "setns", "x32"] {
        assert_killed_by_sigsys(&["seccomp-kill", mode], mode);
    }
}

#[test]
fn test_seccomp_prctl_kill_policies_trigger_sigsys() {
    for mode in [
        "prctl-pdeathsig",
        "prctl-pdeathsig-upper",
        "prctl-cap-ambient",
        "prctl-dumpable-1",
        "prctl-dumpable-upper",
        "prctl-mdwe-get-upper",
        "prctl-mdwe-set-upper",
    ] {
        assert_killed_by_sigsys(&["seccomp-kill", mode], mode);
    }
}

#[test]
fn test_seccomp_sys_seccomp_upper_bits_trigger_sigsys() {
    for mode in ["seccomp-op-upper", "seccomp-flags-upper"] {
        assert_killed_by_sigsys(&["seccomp-kill", mode], mode);
    }
}

#[test]
fn test_seccomp_prctl_allowed_operations_succeed() {
    let out = run_launcher_probe_args(&["seccomp-prctl-ok"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "seccomp-prctl-ok failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_SECCOMP_PRCTL_OK"));
}

#[test]
fn test_seccomp_socket_iouring_and_unapproved_prctl_return_eperm() {
    let out = run_launcher_probe_args(&["seccomp-eperm"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "seccomp-eperm failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_SECCOMP_EPERM_OK"));
}

#[test]
fn test_seccomp_inherited_ipc_socketpair_compatible_and_scm_rights_denied() {
    let launcher_bin = get_launcher_bin();
    let probe_bin = get_dummy_probe_bin();

    let (daemon_sock, worker_sock) = UnixStream::pair().expect("UnixStream::pair failed");
    let (gate_r, mut gate_w) = create_pipe();
    let (mut ready_r, ready_w) = create_pipe();

    let gate_r_fd = gate_r.as_raw_fd();
    let ready_w_fd = ready_w.as_raw_fd();
    let worker_owned: OwnedFd = worker_sock.into();

    let mut cmd = Command::new(&launcher_bin);
    cmd.arg("--strict");
    cmd.arg("--cgroup-gate-fd").arg(gate_r_fd.to_string());
    cmd.arg("--gate-ready-fd").arg(ready_w_fd.to_string());
    cmd.arg("--test-probe-exe").arg(&probe_bin);
    cmd.arg("--test-probe-args").arg("seccomp-ipc-compat");
    cmd.stdin(Stdio::from(worker_owned));
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    unsafe {
        cmd.pre_exec(move || {
            clear_cloexec(gate_r_fd);
            clear_cloexec(ready_w_fd);
            Ok(())
        });
    }

    let child = cmd.spawn().expect("Failed to spawn launcher");
    drop(gate_r);
    drop(ready_w);

    let mut ready_buf = [0u8; 1];
    ready_r.read_exact(&mut ready_buf).unwrap();
    assert_eq!(ready_buf[0], 0x01);
    gate_w.write_all(&[0x01]).unwrap();
    drop(gate_w);

    let mut writer = daemon_sock.try_clone().unwrap();
    writer.write_all(b"PING_IPC\n").unwrap();
    writer.flush().unwrap();

    let mut reader = BufReader::new(daemon_sock);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "PONG_IPC_OK\n");

    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "seccomp-ipc-compat failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_SECCOMP_IPC_OK"));
}

#[test]
fn test_seccomp_stage2_filter_stacking_preserves_stage1() {
    let out = run_launcher_probe_args(&["seccomp-stage2-stack"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "seccomp-stage2-stack failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_SECCOMP_STAGE2_STACK_OK"));
}

#[test]
fn test_mdwe_wx_enforcement_and_mount_boundaries() {
    let out = run_launcher_probe_args(&["mdwe-wx"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "mdwe-wx failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_MDWE_WX_OK"));
}

#[test]
fn test_seccomp_blocks_ptrace_bpf_process_vm_and_userfaultfd() {
    let out = run_launcher_probe_args(&["seccomp-audit-eperm"], None);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "seccomp-audit-eperm failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(stdout.contains("PROBE_SECCOMP_AUDIT_EPERM_OK"));
}

#[test]
fn test_cli_still_rejects_arbitrary_probe_executables() {
    let launcher_bin = get_launcher_bin();
    let out = Command::new(&launcher_bin)
        .arg("--test-probe-exe")
        .arg("/usr/bin/env")
        .output()
        .expect("Failed to run launcher");
    assert_eq!(out.status.code(), Some(2));
}
