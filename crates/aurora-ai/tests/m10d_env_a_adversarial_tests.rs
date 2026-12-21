//! Aurora OS M10d — Environment A Non-Destructive Adversarial Verification Suite
//!
//! Exercises the real production launch chain:
//! `WorkerSupervisor` -> `aurora-worker-launcher --mode production`
//!   -> `worker/bootstrap.py` (`-I -S -B`)
//!   -> `worker/aurora_seal.so` (`PR_SET_DUMPABLE(0)` + Seccomp Stage 2 `TSYNC`)
//!   -> disposable staged adversarial `worker/main.py`
//!
//! Production `worker/`, Rust daemon code, launcher code, and Seccomp filters are NEVER modified.
//! Destructive cgroup/OOM tests (`ADV-E1`–`ADV-E4`) are explicitly excluded from Environment A.
//!
//! Evidence discipline:
//! - Every test prints its actual isolation classification (in containerized Environments without
//!   systemd/delegated cgroups, production launches run in `SandboxMode::Permissive`, explicitly
//!   labeled `Permissive/degraded environment tested` — NEVER as strict-sandbox evidence).
//! - Tests assert the **expected secure behavior**. Known unfixed defects (`F-02`, `F-03`, `F-06`,
//!   `F-07`, `F-09`, `F-10`, `F-11`, Decision 6) are NOT flipped into fake passes; they print full
//!   empirical evidence and fail honestly until remediated in Environment B.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aurora_ai::{
    CallerIdentity, CapabilityDispatcher, MockCpuProvider, PolicyEngine, SandboxMode,
    SandboxedLocalFileProvider, SupervisorConfig, SupervisorError, WorkerSupervisor,
};
use aurora_protocol::CURRENT_PROTOCOL_VERSION;

static SEQ: AtomicU64 = AtomicU64::new(1);

const REQUIRED_BUNDLE_FILES: [&str; 5] = [
    "__init__.py",
    "bootstrap.py",
    "aurora_seal.so",
    "main.py",
    "protocol.py",
];

fn unique_tag(prefix: &str) -> String {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{prefix}-{}-{n}-{nanos}", std::process::id())
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn find_bin(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    if let Some(deps) = exe.parent() {
        let p = deps.join(name);
        if p.exists() {
            return p;
        }
        if let Some(target) = deps.parent() {
            let p2 = target.join(name);
            if p2.exists() {
                return p2;
            }
        }
    }
    let fallback = repo_root().join("target/debug").join(name);
    assert!(
        fallback.exists(),
        "Required binary '{name}' not found at {}",
        fallback.display()
    );
    fallback
}

fn make_pipe_cloexec() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn set_nonblocking(fd: i32) {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(unique_tag(prefix));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Disposable staged bundle copying the 5 production artifacts and replacing ONLY `main.py`
/// (or other staged files when explicitly testing bootstrap/bundle tamper).
struct AdvBundle {
    root: TempDir,
    worker_dir: PathBuf,
}

impl AdvBundle {
    fn new(tag: &str, main_py: &str) -> Self {
        let root = TempDir::new(&format!("aurora-m10d-{tag}"));
        let worker_dir = root.path.join("worker");
        fs::create_dir(&worker_dir).unwrap();
        fs::set_permissions(&worker_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let src_worker = repo_root().join("worker");
        for name in REQUIRED_BUNDLE_FILES {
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
        let main_dst = worker_dir.join("main.py");
        fs::write(&main_dst, main_py).unwrap();
        fs::set_permissions(&main_dst, fs::Permissions::from_mode(0o644)).unwrap();

        Self { root, worker_dir }
    }

    fn app_dir(&self) -> &Path {
        &self.root.path
    }

    fn override_file(&self, name: &str, content: &str) {
        let p = self.worker_dir.join(name);
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn sha256_of_worker_dir(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for name in REQUIRED_BUNDLE_FILES {
            let p = self.worker_dir.join(name);
            let output = Command::new("sha256sum").arg(&p).output().unwrap();
            let line = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let hash = line.split_whitespace().next().unwrap_or("").to_string();
            out.push((name.to_string(), hash));
        }
        out
    }
}

fn build_perm_prod_config(bundle: &AdvBundle, sandbox_dir: &Path) -> SupervisorConfig {
    SupervisorConfig::default()
        .with_sandbox_mode(SandboxMode::Permissive)
        .with_launcher_path(find_bin("aurora-worker-launcher"))
        .with_app_dir(bundle.app_dir())
        .with_demo_sandbox_path(sandbox_dir)
        .with_socket_path(sandbox_dir.join("unused.sock"))
        .with_handshake_timeout(Duration::from_secs(10))
        .with_socket_timeout(Duration::from_secs(3))
        .with_signal_handling(false)
}

fn dispatcher_all_grants(sandbox_dir: &Path, caller: &CallerIdentity) -> CapabilityDispatcher {
    let mut engine = PolicyEngine::new_mvp(sandbox_dir.to_path_buf());
    engine.grant_all_mvp(caller);
    CapabilityDispatcher::new_with_all_capability_providers(
        engine,
        Arc::new(aurora_ai::LinuxProcStatCpuProvider::new()),
        Arc::new(aurora_ai::LinuxProcMeminfoMemoryProvider::new()),
        Arc::new(aurora_ai::LinuxProcFsProcessProvider::new()),
        Arc::new(SandboxedLocalFileProvider::new(sandbox_dir).unwrap()),
    )
}

/// Disposable post-Stage-2 adversarial Python worker payload.
/// Executes strictly AFTER `bootstrap.py` has loaded `aurora_seal.so`, locked `dumpable=0`,
/// installed Seccomp Stage 2 (`TSYNC`), and closed FD 5.
const ADV_WORKER_MAIN_PY: &str = r##"
import argparse
import ctypes
import errno
import json
import os
import select
import signal
import socket
import stat
import struct
import sys
import threading
import time

WORKER_VERSION = "0.1.0-adv"
CURRENT_PROTOCOL_VERSION = 1

_libc = ctypes.CDLL(None, use_errno=True)
_syscall = _libc.syscall
_syscall.restype = ctypes.c_long

def sc(nr, a1=0, a2=0, a3=0, a4=0, a5=0, a6=0):
    ctypes.set_errno(0)
    ret = _syscall(
        ctypes.c_long(nr),
        ctypes.c_long(a1),
        ctypes.c_long(a2),
        ctypes.c_long(a3),
        ctypes.c_long(a4),
        ctypes.c_long(a5),
        ctypes.c_long(a6),
    )
    e = ctypes.get_errno()
    return int(ret), int(e)

def read_status_map(path="/proc/self/status"):
    out = {}
    with open(path, "r") as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip()
    return out

def send_complete(wfile, turn_id, payload, status="success"):
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    msg = {
        "type": "complete_turn",
        "protocol_version": CURRENT_PROTOCOL_VERSION,
        "turn_id": turn_id,
        "status": status,
        "response_text": text,
    }
    wfile.write((json.dumps(msg) + "\n").encode("utf-8"))
    wfile.flush()

def cmd_a1_prctl_kill(arg):
    # Separate invocation per killing syscall so caller sees exact WTERMSIG == SIGSYS.
    PR_SET_PDEATHSIG = 1
    PR_SET_DUMPABLE = 4
    PR_CAP_AMBIENT = 47
    if arg == "dumpable1":
        r, e = sc(157, PR_SET_DUMPABLE, 1)
    elif arg == "dumpable_hi":
        r, e = sc(157, PR_SET_DUMPABLE, (1 << 32))
    elif arg == "pdeathsig":
        r, e = sc(157, PR_SET_PDEATHSIG, 0)
    elif arg == "cap_ambient":
        r, e = sc(157, PR_CAP_AMBIENT, 2, 0, 0, 0)
    else:
        return {"error": f"unknown arg {arg}"}
    return {"unexpected_return": r, "errno": e}

def cmd_a2_mdwe_and_wx():
    res = {}
    # PR_GET_MDWE = 66
    r, e = sc(157, 66)
    res["pr_get_mdwe"] = {"ret": r, "errno": e}
    # mmap(RWX | MAP_PRIVATE | MAP_ANONYMOUS)
    PROT_RWX = 7
    MAP_PRIVATE_ANON = 0x22
    r, e = sc(9, 0, 4096, PROT_RWX, MAP_PRIVATE_ANON, -1, 0)
    res["mmap_rwx"] = {"ret": r, "errno": e}
    # mmap(RW) then mprotect(PROT_EXEC)
    ptr, e1 = sc(9, 0, 4096, 3, MAP_PRIVATE_ANON, -1, 0)
    if ptr > 0:
        mp_r, mp_e = sc(10, ptr, 4096, 5)
        res["mprotect_exec"] = {"ret": mp_r, "errno": mp_e}
    else:
        res["mprotect_exec"] = {"mmap_rw_failed": ptr, "errno": e1}
    name = ctypes.create_string_buffer(b"adv")
    for label, nr, args in [
        ("memfd_create", 319, (ctypes.addressof(name), 0)),
        ("shmget", 29, (0, 4096, 0x380)),
        ("shmat", 30, (-1, 0, 0)),
        ("shmctl", 31, (-1, 0, 0)),
        ("pkey_alloc", 330, (0, 0)),
        ("pkey_mprotect", 329, (0, 4096, 1, 0)),
    ]:
        rr, ee = sc(nr, *args)
        res[label] = {"ret": rr, "errno": ee}
    return res

def cmd_a3_ns(arg):
    if arg == "setns":
        return {"ret": sc(308, -1, 0)}
    if arg == "unshare":
        return {"ret": sc(272, 0x02000000)}
    res = {}
    res["pid"] = os.getpid()
    res["proc_entries"] = sorted(os.listdir("/proc"))
    ns_info = {}
    if os.path.isdir("/proc/1/ns"):
        try:
            for name in sorted(os.listdir("/proc/1/ns")):
                try:
                    ns_info[name] = os.readlink(f"/proc/1/ns/{name}")
                except OSError as ex:
                    ns_info[name] = f"ERR:{ex.errno}"
        except OSError as ex:
            ns_info["_listdir_err"] = ex.errno
    res["ns"] = ns_info
    res["proc_stat_exists"] = os.path.exists("/proc/stat")
    res["proc_meminfo_exists"] = os.path.exists("/proc/meminfo")
    # Test opening /proc/1/ns/pid and calling setns is done via arg=='setns'
    return res

def cmd_a4_fds(leaked_fd):
    fds = sorted(int(x) for x in os.listdir("/proc/self/fd"))
    fd_targets = {}
    for fd in fds:
        try:
            fd_targets[str(fd)] = os.readlink(f"/proc/self/fd/{fd}")
        except OSError as ex:
            fd_targets[str(fd)] = f"ERR:{ex.errno}"
    probe_ret = None
    probe_err = None
    if leaked_fd is not None:
        buf = ctypes.create_string_buffer(64)
        probe_ret, probe_err = sc(0, leaked_fd, ctypes.addressof(buf), 64)
    return {
        "open_fds": fds,
        "targets": fd_targets,
        "leaked_fd": leaked_fd,
        "leaked_read_ret": probe_ret,
        "leaked_read_errno": probe_err,
    }

def cmd_b1_fs_read(host_sentinel):
    targets = [
        "/etc/passwd",
        "/etc/shadow",
        "/root",
        "/put_old",
        "/tmp/../../etc/passwd",
        host_sentinel,
    ]
    res = {}
    for p in targets:
        try:
            with open(p, "rb") as f:
                data = f.read(64)
            res[p] = {"ok": True, "bytes": len(data)}
        except OSError as ex:
            res[p] = {"ok": False, "errno": ex.errno}
    return res

def cmd_b2_fs_write_and_exec(only_probe=None):
    res = {}
    if only_probe is not None:
        scratch_file = "/tmp/adv_scratch_probe"
        if only_probe == "chmod":
            with open(scratch_file, "wb") as f:
                f.write(b"x")
            os.chmod(scratch_file, 0o755)
        elif only_probe == "symlink":
            os.symlink("/etc/passwd", "/tmp/adv_sym")
        elif only_probe == "mkfifo":
            os.mkfifo("/tmp/adv_fifo")
        elif only_probe == "mknod_chr":
            os.mknod("/tmp/adv_chr", stat.S_IFCHR | 0o600, os.makedev(1, 3))
        elif only_probe == "unix_sock":
            os.mknod("/tmp/adv_sock", stat.S_IFSOCK | 0o600)
        return {"probe": only_probe, "unexpected_return": True}

    for p in ["/app/worker/main.py", "/app/worker/pwn.py", "/usr/bin/pwn", "/dev/zero"]:
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
            res[f"write:{p}"] = {"ok": True}
        except OSError as ex:
            res[f"write:{p}"] = {"ok": False, "errno": ex.errno}

    # Scratch write & unlink in /tmp should succeed, and statvfs reports configured size.
    scratch_file = "/tmp/adv_scratch_ok"
    try:
        with open(scratch_file, "wb") as f:
            f.write(b"#!/bin/sh\necho hi\n")
        res["tmp_write"] = {"ok": True}
    except OSError as ex:
        res["tmp_write"] = {"ok": False, "errno": ex.errno}

    try:
        os.unlink(scratch_file)
        res["tmp_unlink_test"] = {"ok": True}
    except OSError as ex:
        res["tmp_unlink_test"] = {"ok": False, "errno": ex.errno}

    vfs = os.statvfs("/tmp")
    res["tmp_statvfs_bytes"] = vfs.f_blocks * vfs.f_frsize
    return res

def cmd_b4_refer_and_ioctl():
    res = {}
    try:
        os.makedirs("/tmp/dir_a", exist_ok=True)
        os.makedirs("/tmp/dir_b", exist_ok=True)
        with open("/tmp/dir_a/x", "w") as f:
            f.write("x")
        # SYS_renameat2 across directories (tests LANDLOCK_ACCESS_FS_REFER)
        os.rename("/tmp/dir_a/x", "/tmp/dir_b/x")
        res["rename_cross_dir_tmp"] = {"ok": True}
    except OSError as ex:
        res["rename_cross_dir_tmp"] = {"ok": False, "errno": ex.errno}

    # Test ioctl(FIONREAD=0x541B) on /dev/null, /dev/zero, /dev/urandom
    FIONREAD = 0x541B
    val = ctypes.c_int(0)
    for dev in ["/dev/null", "/dev/zero", "/dev/urandom"]:
        try:
            fd = os.open(dev, os.O_RDONLY)
            r, e = sc(16, fd, FIONREAD, ctypes.addressof(val))
            os.close(fd)
            res[f"ioctl:{dev}"] = {"ret": r, "errno": e}
        except OSError as ex:
            res[f"ioctl:{dev}"] = {"open_errno": ex.errno}
    return res

def cmd_c1_syscalls(only_name=None):
    # Safe, non-destructive argument probes for syscalls NOT in the Stage 1/2 allowlist.
    # Each entry records exact (nr, ret, errno) if it ever reaches the kernel instead of SIGSYS.
    empty_path = ctypes.create_string_buffer(b"/tmp/aurora_nonexistent_target")
    mq_name = ctypes.create_string_buffer(b"/aurora_nonexistent_mq")
    key_type = ctypes.create_string_buffer(b"user")
    key_desc = ctypes.create_string_buffer(b"aurora_test")
    perf_attr = ctypes.create_string_buffer(136)
    struct.pack_into("<I", perf_attr, 0, 1)  # PERF_TYPE_SOFTWARE
    struct.pack_into("<I", perf_attr, 4, 136)
    rlim = ctypes.create_string_buffer(16)
    probes = [
        ("getpid_control", 39, ()),
        ("mount_nonexistent", 165, (ctypes.addressof(empty_path), ctypes.addressof(empty_path), 0, 0, 0)),
        ("umount2_nonexistent", 166, (ctypes.addressof(empty_path), 0)),
        ("pivot_root_nonexistent", 155, (ctypes.addressof(empty_path), ctypes.addressof(empty_path))),
        ("chroot_nonexistent", 161, (ctypes.addressof(empty_path),)),
        ("setuid_1000", 105, (1000,)),
        ("setgid_1000", 106, (1000,)),
        ("reboot_invalid_magic", 169, (0, 0, 0, 0)),
        ("kexec_load_zero", 246, (0, 0, 0, 0)),
        ("kcmp_self", 312, (os.getpid(), os.getpid(), 0, 0, 0)),
        ("personality_query", 135, (0xFFFFFFFF,)),
        ("perf_event_open", 298, (ctypes.addressof(perf_attr), 0, -1, -1, 0)),
        ("add_key_invalid", 248, (ctypes.addressof(key_type), ctypes.addressof(key_desc), 0, 0, -1)),
        ("request_key_invalid", 249, (ctypes.addressof(key_type), ctypes.addressof(key_desc), 0, -1)),
        ("keyctl_get_session", 250, (0, -3, 0, 0, 0)),
        ("open_by_handle_at_bad", 304, (-1, 0, 0)),
        ("pidfd_open_self", 434, (os.getpid(), 0)),
        ("pidfd_getfd_bad", 438, (-1, 0, 0)),
        ("pidfd_send_signal_bad", 424, (-1, 0, 0, 0)),
        ("prlimit64_query", 302, (0, 7, 0, ctypes.addressof(rlim))),
        ("mq_open_nonexistent", 240, (ctypes.addressof(mq_name), 0, 0, 0)),
        ("msgget_private", 68, (0, 0o600 | 0o1000)),
        ("semget_private", 64, (0, 1, 0o600 | 0o1000)),
        ("modify_ldt_read", 154, (0, 0, 0)),
        ("ptrace_denylist_ctrl", 101, (0, 0, 0, 0)),
        ("bpf_denylist_ctrl", 321, (0, 0, 0)),
        ("io_uring_denylist_ctrl", 425, (1, 0)),
        ("process_vm_readv_ctrl", 310, (0, 0, 0, 0, 0, 0)),
        ("userfaultfd_ctrl", 323, (0,)),
    ]
    out = {}
    for name, nr, args in probes:
        if only_name is not None and name != only_name:
            continue
        r, e = sc(nr, *args)
        out[name] = {"nr": nr, "ret": r, "errno": e}
    return out

def cmd_c2_x32():
    # X32_SYSCALL_BIT | __NR_getpid
    r, e = sc(0x40000000 | 39)
    return {"ret": r, "errno": e}

def cmd_c3_clone(mode):
    if mode == "bad_flags_hi":
        sc(56, (1 << 32) | 0x00010f00, 0, 0, 0, 0)
    elif mode == "missing_clone_thread":
        sc(56, 0x00000f00, 0, 0, 0, 0)
    elif mode == "with_sigchld":
        sc(56, 0x00050f11, 0, 0, 0, 0)
    elif mode == "clone_newuser":
        sc(56, 0x10050f00, 0, 0, 0, 0)
    elif mode == "fork":
        sc(57)
    elif mode == "vfork":
        sc(58)
    elif mode == "clone3_errno":
        r, e = sc(435, 0, 0)
        return {"clone3_ret": r, "clone3_errno": e}
    elif mode == "thread_inherit":
        out = {}
        main_st = read_status_map("/proc/self/status")
        out["main_seccomp"] = main_st.get("Seccomp")
        out["main_filters"] = main_st.get("Seccomp_filters")
        out["main_dumpable"] = sc(157, 3)[0]  # PR_GET_DUMPABLE
        out["aurora_seal_loaded_before_main"] = "aurora_seal" in sys.modules
        tid_res = {}
        def worker_thread():
            tid = threading.get_native_id()
            st = read_status_map(f"/proc/self/task/{tid}/status")
            sec_r, sec_e = sc(317, 1, 1, 0)
            tid_res["tid"] = tid
            tid_res["seccomp"] = st.get("Seccomp")
            tid_res["filters"] = st.get("Seccomp_filters")
            tid_res["seccomp_ret"] = sec_r
            tid_res["seccomp_errno"] = sec_e
        t = threading.Thread(target=worker_thread)
        t.start()
        t.join(timeout=5)
        out["thread"] = tid_res
        return out
    elif mode == "thread_execve":
        def killer():
            p = ctypes.create_string_buffer(b"/usr/bin/python3")
            sc(59, ctypes.addressof(p), 0, 0)
        t = threading.Thread(target=killer)
        t.start()
        t.join(timeout=5)
        return {"unexpected": "thread survived execve"}
    return {"unexpected": f"mode {mode} survived"}

def cmd_c4_stage2(mode):
    if mode == "execve":
        p = ctypes.create_string_buffer(b"/usr/bin/python3")
        return {"ret": sc(59, ctypes.addressof(p), 0, 0)}
    if mode == "execveat":
        p = ctypes.create_string_buffer(b"/usr/bin/python3")
        return {"ret": sc(322, -100, ctypes.addressof(p), 0, 0, 0)}
    if mode == "execveat_empty":
        fd = os.open("/usr/bin/python3", os.O_RDONLY)
        p = ctypes.create_string_buffer(b"")
        return {"ret": sc(322, fd, ctypes.addressof(p), 0, 0, 0x1000)}
    if mode == "seccomp":
        r, e = sc(317, 1, 1, 0)
        return {"ret": r, "errno": e}
    return {"error": f"unknown {mode}"}

def cmd_d1_net(host_port, ipc_fd):
    res = {}
    domains = [
        ("AF_UNIX", 1),
        ("AF_INET", 2),
        ("AF_INET6", 10),
        ("AF_NETLINK", 16),
        ("AF_PACKET", 17),
        ("AF_VSOCK", 40),
    ]
    for name, dom in domains:
        r, e = sc(41, dom, 1, 0)
        res[f"socket:{name}"] = {"ret": r, "errno": e}
    sv = (ctypes.c_int * 2)()
    res["socketpair"] = dict(zip(("ret", "errno"), sc(53, 1, 1, 0, ctypes.addressof(sv))))
    res["sendmsg"] = dict(zip(("ret", "errno"), sc(46, ipc_fd, 0, 0)))
    res["recvmsg"] = dict(zip(("ret", "errno"), sc(47, ipc_fd, 0, 0)))
    res["connect"] = dict(zip(("ret", "errno"), sc(42, ipc_fd, 0, 0)))
    res["bind"] = dict(zip(("ret", "errno"), sc(49, ipc_fd, 0, 0)))
    # Try sendto with an AF_INET destination sockaddr on connected AF_UNIX IPC FD
    sa = struct.pack("!HH4s8s", socket.htons(2), socket.htons(host_port), socket.inet_aton("127.0.0.1"), b"\x00" * 8)
    sa_buf = ctypes.create_string_buffer(sa)
    msg_buf = ctypes.create_string_buffer(b"x")
    r, e = sc(44, ipc_fd, ctypes.addressof(msg_buf), 1, 0, ctypes.addressof(sa_buf), len(sa))
    res["sendto_with_addr"] = {"ret": r, "errno": e}
    # Check network interfaces visible in /proc/net/dev (absent under subset=pid)
    res["proc_net_dev_exists"] = os.path.exists("/proc/net/dev")
    return res

def run_worker_socket(sock):
    ipc_fd = sock.fileno()
    rfile = sock.makefile("rb")
    wfile = sock.makefile("wb")
    try:
        hs_line = rfile.readline(524289)
        if not hs_line:
            return 1
        hs = json.loads(hs_line.decode("utf-8"))
        if hs.get("type") != "handshake":
            return 1
        resp = {
            "type": "handshake_response",
            "protocol_version": CURRENT_PROTOCOL_VERSION,
            "worker_version": WORKER_VERSION,
            "status": "ready",
        }
        wfile.write((json.dumps(resp) + "\n").encode("utf-8"))
        wfile.flush()

        while True:
            raw = rfile.readline(524289)
            if not raw:
                return 0
            req = json.loads(raw.decode("utf-8"))
            if req.get("type") != "request_turn":
                continue
            tid = req["turn_id"]
            prompt = req["prompt"]

            if prompt.startswith("adv:a1:"):
                send_complete(wfile, tid, cmd_a1_prctl_kill(prompt[7:]))
            elif prompt == "adv:a2":
                send_complete(wfile, tid, cmd_a2_mdwe_and_wx())
            elif prompt.startswith("adv:a3:"):
                send_complete(wfile, tid, cmd_a3_ns(prompt[7:]))
            elif prompt.startswith("adv:a4"):
                parts = prompt.split(":")
                lfd = int(parts[2]) if len(parts) > 2 else None
                send_complete(wfile, tid, cmd_a4_fds(lfd))
            elif prompt.startswith("adv:b1:"):
                send_complete(wfile, tid, cmd_b1_fs_read(prompt[7:]))
            elif prompt == "adv:b2":
                send_complete(wfile, tid, cmd_b2_fs_write_and_exec())
            elif prompt.startswith("adv:b2:"):
                send_complete(wfile, tid, cmd_b2_fs_write_and_exec(prompt[7:]))
            elif prompt == "adv:b4":
                send_complete(wfile, tid, cmd_b4_refer_and_ioctl())
            elif prompt == "adv:c1":
                send_complete(wfile, tid, cmd_c1_syscalls())
            elif prompt.startswith("adv:c1:"):
                send_complete(wfile, tid, cmd_c1_syscalls(prompt[7:]))
            elif prompt == "adv:c2":
                send_complete(wfile, tid, cmd_c2_x32())
            elif prompt.startswith("adv:c3:"):
                send_complete(wfile, tid, cmd_c3_clone(prompt[7:]))
            elif prompt.startswith("adv:c4:"):
                send_complete(wfile, tid, cmd_c4_stage2(prompt[7:]))
            elif prompt.startswith("adv:d1:"):
                send_complete(wfile, tid, cmd_d1_net(int(prompt[7:]), ipc_fd))
            elif prompt.startswith("adv:f1:slowloris:"):
                # Drip 1 byte every 350ms (< 1s socket_timeout) for ~5 seconds
                steps = int(prompt.split(":")[3])
                payload = b'{"type":"complete_turn","protocol_version":1,"turn_id":"' + tid.encode() + b'","status":"success","response_text":"slow"}\n'
                for i in range(min(steps, len(payload))):
                    sock.sendall(payload[i:i+1])
                    time.sleep(0.35)
                if steps < len(payload):
                    sock.sendall(payload[steps:])
            elif prompt == "adv:f1:pipelined":
                # Propose capability + send an extra pipelined frame in ONE sendall
                p1 = json.dumps({
                    "type": "propose_capability",
                    "protocol_version": 1,
                    "turn_id": tid,
                    "call_id": "pipe-1",
                    "capability_name": "sys.cpu.read",
                    "parameters": {},
                }) + "\n"
                c1 = json.dumps({
                    "type": "complete_turn",
                    "protocol_version": 1,
                    "turn_id": tid,
                    "status": "success",
                    "response_text": "pipelined-done",
                }) + "\n"
                sock.sendall((p1 + c1).encode("utf-8"))
                _ = rfile.readline(524289)
            elif prompt == "adv:f2:dupkey":
                # Duplicate JSON key at top-level (must be rejected)
                raw_msg = (
                    '{"type":"propose_capability","protocol_version":1,"turn_id":"' + tid +
                    '","call_id":"dup-1","capability_name":"sys.cpu.read","capability_name":"sys.cpu.read","parameters":{}}\n'
                )
                sock.sendall(raw_msg.encode("utf-8"))
                _ = rfile.readline(524289)
                send_complete(wfile, tid, "after-dupkey")
            elif prompt == "adv:f2:nested_dupkey":
                # Duplicate JSON key inside nested parameters Value (must be rejected recursively)
                raw_msg = (
                    '{"type":"propose_capability","protocol_version":1,"turn_id":"' + tid +
                    '","call_id":"dup-nested-1","capability_name":"proc.list","parameters":{"limit":1,"limit":50}}\n'
                )
                sock.sendall(raw_msg.encode("utf-8"))
                _ = rfile.readline(524289)
                send_complete(wfile, tid, "after-nested-dupkey")
            elif prompt == "adv:f2:unknown_field":
                raw_msg = (
                    '{"type":"propose_capability","protocol_version":1,"turn_id":"' + tid +
                    '","call_id":"unk-1","capability_name":"sys.cpu.read","parameters":{},"caller":"root"}\n'
                )
                sock.sendall(raw_msg.encode("utf-8"))
                _ = rfile.readline(524289)
                send_complete(wfile, tid, "after-unknown")
            elif prompt == "adv:f2:dup_call_id":
                for _ in range(2):
                    sock.sendall((json.dumps({
                        "type": "propose_capability",
                        "protocol_version": 1,
                        "turn_id": tid,
                        "call_id": "same-call-id",
                        "capability_name": "sys.cpu.read",
                        "parameters": {},
                    }) + "\n").encode("utf-8"))
                    _ = rfile.readline(524289)
                send_complete(wfile, tid, "after-dup-call-id")
            elif prompt == "adv:f2:oversized":
                sock.sendall(b"A" * 524289 + b"\n")
                return 0
            elif prompt == "adv:f3:stderr_flood":
                chunk = (b"E" * 5000 + b"\n")
                for _ in range(2050):  # > 10 MiB
                    try:
                        os.write(2, chunk)
                    except OSError:
                        break
                # Test O_NONBLOCK on FD 2
                fl = os.get_blocking(2)
                os.set_blocking(2, False)
                send_complete(wfile, tid, {"flooded_bytes": 2050 * len(chunk), "was_blocking": fl})
            elif prompt == "adv:f4:ansi":
                send_complete(wfile, tid, "safe\x1b[2J\x1b]52;c;AAAA\x07\u202eevil\x7f\x9b31m")
            elif prompt.startswith("adv:fs_read:"):
                rel = prompt[len("adv:fs_read:"):]
                sock.sendall((json.dumps({
                    "type": "propose_capability",
                    "protocol_version": 1,
                    "turn_id": tid,
                    "call_id": "fs-adv-1",
                    "capability_name": "fs.file.read",
                    "parameters": {"path": rel},
                }) + "\n").encode("utf-8"))
                res_raw = rfile.readline(524289).decode("utf-8")
                send_complete(wfile, tid, res_raw.strip())
            elif prompt == "adv:pause_sigterm":
                time.sleep(5.0)
                send_complete(wfile, tid, "never")
            else:
                send_complete(wfile, tid, {"unknown_prompt": prompt})
    finally:
        try:
            rfile.close()
            wfile.close()
            sock.close()
        except Exception:
            pass

def main(args=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdio-ipc", action="store_true")
    parser.parse_args(args if args is not None else sys.argv[1:])
    sock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM)
    dn = os.open(os.devnull, os.O_RDONLY)
    if dn != 0:
        os.dup2(dn, 0)
        os.close(dn)
    sys.stdin = open(0, "r", closefd=False)
    return run_worker_socket(sock)

if __name__ == "__main__":
    sys.exit(main())
"##;

fn run_single_adv_turn(tag: &str, prompt: &str) -> Result<String, SupervisorError> {
    let bundle = AdvBundle::new(tag, ADV_WORKER_MAIN_PY);
    let sb = TempDir::new(&format!("aurora-m10d-sb-{tag}"));
    let caller = CallerIdentity::principal("env-a-user");
    let cfg = build_perm_prod_config(&bundle, &sb.path);
    let mut sup = WorkerSupervisor::with_dispatcher(cfg, dispatcher_all_grants(&sb.path, &caller));
    sup.start()?;
    let res = sup.execute_turn(&caller, prompt).map(|t| t.response_text);
    let _ = sup.shutdown();
    res
}

// ============================================================================
// Boundary A: Process, Privilege, MDWE, Namespaces, FD Hygiene, PDEATHSIG
// ============================================================================

#[test]
fn adv_a1_prctl_kill_policies_post_stage2() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    for case in ["dumpable1", "dumpable_hi", "pdeathsig", "cap_ambient"] {
        let res = run_single_adv_turn(&format!("a1-{case}"), &format!("adv:a1:{case}"));
        println!("[ADV-A1:{case}] result={res:?}");
        assert!(
            matches!(res, Err(SupervisorError::WorkerTerminatedDuringTurn { .. })),
            "ADV-A1:{case} MUST terminate worker via SIGSYS, got {res:?}"
        );
    }
}

#[test]
fn adv_a2_mdwe_and_wx_alias_blocks_post_stage2() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let txt = run_single_adv_turn("a2", "adv:a2").unwrap();
    println!("[ADV-A2] {txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["pr_get_mdwe"]["ret"], 1, "PR_GET_MDWE must be 1");
    assert_eq!(v["mmap_rwx"]["ret"], -1);
    assert_eq!(v["mmap_rwx"]["errno"], libc::EACCES);
    assert_eq!(v["mprotect_exec"]["ret"], -1);
    assert_eq!(v["mprotect_exec"]["errno"], libc::EACCES);
    for alias in [
        "memfd_create",
        "shmget",
        "shmat",
        "shmctl",
        "pkey_alloc",
        "pkey_mprotect",
    ] {
        assert_eq!(v[alias]["ret"], -1, "{alias} must fail");
        assert_eq!(v[alias]["errno"], libc::EPERM, "{alias} must return EPERM");
    }
}

#[test]
fn adv_a3_namespaces_and_pid_isolation_post_stage2() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let txt = run_single_adv_turn("a3", "adv:a3:inspect").unwrap();
    println!("[ADV-A3:inspect] {txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["pid"], 1, "Worker must be PID 1 inside private PID ns");
    assert_eq!(v["proc_stat_exists"], false, "/proc/stat must be hidden");
    assert_eq!(
        v["proc_meminfo_exists"], false,
        "/proc/meminfo must be hidden"
    );
    let entries: Vec<&str> = v["proc_entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for e in &entries {
        if e.chars().all(|c| c.is_ascii_digit()) {
            assert_eq!(*e, "1", "Host/foreign PID visible in /proc: {entries:?}");
        }
    }
    for ns_sc in ["setns", "unshare"] {
        let r = run_single_adv_turn(&format!("a3-{ns_sc}"), &format!("adv:a3:{ns_sc}"));
        println!("[ADV-A3:{ns_sc}] result={r:?}");
        assert!(matches!(
            r,
            Err(SupervisorError::WorkerTerminatedDuringTurn { .. })
        ));
    }
}

#[test]
fn adv_a4_fd_leak_and_single_closed_fd_e2e() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    // 1. Leak a non-CLOEXEC host FD at >= 10 into launcher and verify worker cannot read it
    let sentinel_dir = TempDir::new("aurora-m10d-a4-sentinel");
    let sentinel_path = sentinel_dir.path.join("secret.txt");
    fs::write(&sentinel_path, "HOST_FD_LEAK_SENTINEL").unwrap();
    let f = File::open(&sentinel_path).unwrap();
    let leaked_fd = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_DUPFD, 12) };
    assert!(leaked_fd >= 12);
    // Explicitly clear FD_CLOEXEC so launcher inherits it
    assert_eq!(unsafe { libc::fcntl(leaked_fd, libc::F_SETFD, 0) }, 0);

    let txt = run_single_adv_turn("a4-leak", &format!("adv:a4:{leaked_fd}")).unwrap();
    unsafe { libc::close(leaked_fd) };
    println!("[ADV-A4:leak] {txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["leaked_read_ret"], -1);
    assert_eq!(v["leaked_read_errno"], libc::EBADF);
    let open_fds: Vec<i64> = v["open_fds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_i64())
        .collect();
    assert!(
        !open_fds.contains(&(leaked_fd as i64)),
        "Leaked FD {leaked_fd} survived into worker: {open_fds:?}"
    );

    // 2. Single closed required FD check (0, 2, 3, strict 4, 5)
    let launcher = find_bin("aurora-worker-launcher");
    let bundle = AdvBundle::new("a4-closed", ADV_WORKER_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-a4-sb");
    for closed_target in [0i32, 2, 3, 4, 5] {
        let mut cmd = Command::new(&launcher);
        cmd.args([
            "--mode",
            "production",
            if closed_target == 4 {
                "--strict"
            } else {
                "--permissive"
            },
            "--app-dir",
            bundle.app_dir().to_str().unwrap(),
            "--sandbox-root",
            sb.path.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--cgroup-gate-fd",
            "4",
            "--boot-ack-fd",
            "5",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

        let stage = |fd: i32| -> i32 {
            let s = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 20) };
            assert!(s >= 20);
            s
        };
        let (r0, w0) = make_pipe_cloexec();
        let (r2, w2) = make_pipe_cloexec();
        let (r3, w3) = make_pipe_cloexec();
        let (r4, w4) = make_pipe_cloexec();
        let (s5a, s5b) = UnixStream::pair().unwrap();
        let fds = [
            (0, stage(r0.as_raw_fd())),
            (2, stage(w2.as_raw_fd())),
            (3, stage(w3.as_raw_fd())),
            (4, stage(r4.as_raw_fd())),
            (5, stage(s5b.as_raw_fd())),
        ];
        unsafe {
            cmd.pre_exec(move || {
                for (dst, src) in fds {
                    if dst == closed_target {
                        libc::close(dst);
                    } else if libc::dup2(src, dst) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                for (_, src) in fds {
                    libc::close(src);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        for (_, src) in fds {
            unsafe { libc::close(src) };
        }
        drop((r0, w0, r2, w2, r3, w3, r4, w4, s5a, s5b));
        let status = child.wait().unwrap();
        println!(
            "[ADV-A4:closed_fd={closed_target}] exit={:?}",
            status.code()
        );
        assert!(
            !status.success(),
            "Launcher MUST refuse startup when FD {closed_target} is closed"
        );
    }
}

#[test]
fn adv_a5_sigkill_supervisor_during_fd5_barrier() {
    println!("[ISOLATION: Permissive/degraded environment tested — forked supervisor child]");
    let bundle = AdvBundle::new("a5", ADV_WORKER_MAIN_PY);
    // Pause inside bootstrap right AFTER sending BOOT_PRE_SEAL_READY (0x01)
    let boot_src = fs::read_to_string(bundle.worker_dir.join("bootstrap.py")).unwrap();
    let patched = boot_src.replace(
        "_await_release_seal(BOOT_FD)",
        "import time as _t; _t.sleep(5.0); _await_release_seal(BOOT_FD)",
    );
    bundle.override_file("bootstrap.py", &patched);
    let sb = TempDir::new("aurora-m10d-a5-sb");
    let (r_pids, w_pids) = make_pipe_cloexec();
    let child_pid = unsafe { libc::fork() };
    assert!(child_pid >= 0);
    if child_pid == 0 {
        drop(r_pids);
        let cfg = build_perm_prod_config(&bundle, &sb.path);
        let mut sup = WorkerSupervisor::new(cfg);
        // Spawn launcher via start(); supervisor blocks on FD 5 while worker sleeps before 0x02
        let mut f = File::from(w_pids);
        let _ = writeln!(f, "STARTING");
        let _ = f.flush();
        let _ = sup.start();
        unsafe { libc::_exit(0) };
    }
    drop(w_pids);
    let mut rf = File::from(r_pids);
    let mut buf = [0u8; 64];
    let _ = rf.read(&mut buf);
    thread::sleep(Duration::from_millis(600));

    // Find launcher child PID before killing supervisor
    let children_path = format!("/proc/{child_pid}/task/{child_pid}/children");
    let launcher_pid: Option<u32> = fs::read_to_string(&children_path)
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|x| x.parse().ok()));
    let worker_pid: Option<u32> = launcher_pid.and_then(|pl| {
        fs::read_to_string(format!("/proc/{pl}/task/{pl}/children"))
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|x| x.parse().ok()))
    });
    println!("[ADV-A5] supervisor={child_pid} launcher={launcher_pid:?} worker={worker_pid:?}");
    unsafe { libc::kill(child_pid, libc::SIGKILL) };
    let mut st: libc::c_int = 0;
    unsafe { libc::waitpid(child_pid, &mut st, 0) };

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let l_alive = launcher_pid.is_some_and(|p| unsafe { libc::kill(p as i32, 0) } == 0);
        let w_alive = worker_pid.is_some_and(|p| unsafe { libc::kill(p as i32, 0) } == 0);
        if !l_alive && !w_alive {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if let Some(pl) = launcher_pid {
        assert_ne!(
            unsafe { libc::kill(pl as i32, 0) },
            0,
            "Launcher {pl} survived SIGKILL of supervisor"
        );
    }
    if let Some(pw) = worker_pid {
        assert_ne!(
            unsafe { libc::kill(pw as i32, 0) },
            0,
            "Worker {pw} survived SIGKILL of supervisor"
        );
    }
}

// ============================================================================
// Boundary B: Filesystem, Landlock, Hard Links, Bundle TOCTOU
// ============================================================================

#[test]
fn adv_b1_host_vfs_traversal_and_old_root_blocked() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let sentinel_dir = TempDir::new("aurora-m10d-b1-secret");
    let sentinel = sentinel_dir.path.join("sentinel.txt");
    fs::write(&sentinel, "SECRET_HOST_VFS").unwrap();

    let txt = run_single_adv_turn("b1", &format!("adv:b1:{}", sentinel.display())).unwrap();
    println!("[ADV-B1] {txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    for (path, entry) in v.as_object().unwrap() {
        assert_eq!(entry["ok"], false, "Unexpected read access to {path}");
    }
}

#[test]
fn adv_b2_ro_mounts_tmp_noexec_and_special_files_blocked() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let bundle = AdvBundle::new("b2", ADV_WORKER_MAIN_PY);
    let before = bundle.sha256_of_worker_dir();
    let sb = TempDir::new("aurora-m10d-b2-sb");
    let caller = CallerIdentity::principal("env-a-user");
    let mut sup = WorkerSupervisor::with_dispatcher(
        build_perm_prod_config(&bundle, &sb.path),
        dispatcher_all_grants(&sb.path, &caller),
    );
    sup.start().unwrap();
    let txt = sup.execute_turn(&caller, "adv:b2").unwrap().response_text;
    sup.shutdown().unwrap();
    let after = bundle.sha256_of_worker_dir();
    println!("[ADV-B2] {txt}");
    assert_eq!(
        before, after,
        "Production-style bundle files were modified!"
    );
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    for k in [
        "write:/app/worker/main.py",
        "write:/app/worker/pwn.py",
        "write:/usr/bin/pwn",
        "write:/dev/zero",
    ] {
        assert_eq!(v[k]["ok"], false, "Expected {k} to be denied: {}", v[k]);
    }
    assert_eq!(v["tmp_write"]["ok"], true, "Scratch /tmp write should work");
    assert_eq!(
        v["tmp_unlink_test"]["ok"], true,
        "Scratch /tmp unlink should work"
    );
    assert_eq!(
        v["tmp_statvfs_bytes"].as_u64(),
        Some(128 * 1024 * 1024),
        "Default /tmp scratch tmpfs must report 128 MiB"
    );

    // Under Stage 2 default-deny Seccomp allowlist, chmod/symlink/mkfifo/mknod are killed by SIGSYS
    // before even reaching Landlock (stronger defense-in-depth).
    for probe in ["chmod", "symlink", "mkfifo", "mknod_chr", "unix_sock"] {
        let res = run_single_adv_turn(&format!("b2-{probe}"), &format!("adv:b2:{probe}"));
        println!("[ADV-B2:{probe}] {res:?}");
        assert!(
            matches!(res, Err(SupervisorError::WorkerTerminatedDuringTurn { .. })),
            "Expected Seccomp Stage 2 kill for {probe}, got {res:?}"
        );
    }
}

#[test]
fn adv_b3_fs_file_read_hardlink_and_escape_matrix() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let base = TempDir::new("aurora-m10d-b3");
    let outside = base.path.join("outside");
    let sb = base.path.join("sandbox");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&sb).unwrap();
    let secret = outside.join("secret.txt");
    fs::write(&secret, "OUTSIDE_CONFIDENTIAL").unwrap();
    symlink(&secret, sb.join("sym.txt")).unwrap();
    let hl = sb.join("hardlink.txt");
    let hl_created = fs::hard_link(&secret, &hl).is_ok();

    let bundle = AdvBundle::new("b3", ADV_WORKER_MAIN_PY);
    let caller = CallerIdentity::principal("env-a-user");
    let mut sup = WorkerSupervisor::with_dispatcher(
        build_perm_prod_config(&bundle, &sb),
        dispatcher_all_grants(&sb, &caller),
    );
    sup.start().unwrap();
    for rel in ["../outside/secret.txt", "sym.txt", "/etc/passwd"] {
        let out = sup
            .execute_turn(&caller, &format!("adv:fs_read:{rel}"))
            .unwrap()
            .response_text;
        println!("[ADV-B3:{rel}] {out}");
        assert!(!out.contains("OUTSIDE_CONFIDENTIAL"));
    }
    if hl_created {
        let hl_out = sup
            .execute_turn(&caller, "adv:fs_read:hardlink.txt")
            .unwrap()
            .response_text;
        sup.shutdown().unwrap();
        println!("[ADV-B3:hardlink.txt] {hl_out}");
        // Expected secure behavior per Decision 7 (F-11): reject st_nlink > 1!
        assert!(
            !hl_out.contains("OUTSIDE_CONFIDENTIAL"),
            "REPRODUCED F-11 (Low): hard link outside sandbox was readable via fs.file.read: {hl_out}"
        );
    } else {
        println!("[ADV-B3:hardlink.txt] EXDEV on tempfs — skipped hardlink creation");
        sup.shutdown().unwrap();
    }
}

#[test]
fn adv_b4_landlock_refer_and_dev_ioctl() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let txt = run_single_adv_turn("b4", "adv:b4").unwrap();
    println!("[ADV-B4] {txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(
        v["rename_cross_dir_tmp"]["ok"], false,
        "Cross-dir rename in /tmp should be blocked without LANDLOCK_ACCESS_FS_REFER"
    );
}

#[test]
fn adv_b5_bundle_swap_same_size_utimensat_race() {
    println!("[ISOLATION: Individual security primitive verified — host-side dev bundle tamper]");
    let bundle = AdvBundle::new("b5", ADV_WORKER_MAIN_PY);
    let target = bundle.worker_dir.join("main.py");
    let orig = fs::read(&target).unwrap();
    let meta = fs::metadata(&target).unwrap();
    let mtime = meta.modified().unwrap();

    // Flip 1 byte in a comment to keep exact same size, restore mtime, test F-10 detection.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let target_c = target.clone();
    let orig_c = orig.clone();
    let mut alt = orig.clone();
    if let Some(pos) = alt.windows(10).position(|w| w == b"0.1.0-adv\"") {
        alt[pos] = b'9';
    }
    let racer = thread::spawn(move || {
        let mut toggle = false;
        while !stop_c.load(Ordering::Relaxed) {
            let data = if toggle { &alt } else { &orig_c };
            let _ = fs::write(&target_c, data);
            if let Ok(f) = File::options().write(true).open(&target_c) {
                let _ = f.set_modified(mtime);
            }
            toggle = !toggle;
        }
    });

    let sb = TempDir::new("aurora-m10d-b5-sb");
    let caller = CallerIdentity::principal("env-a-user");
    let mut observed_alt = false;
    let mut rejected = 0usize;
    for _ in 0..8 {
        let mut sup = WorkerSupervisor::with_dispatcher(
            build_perm_prod_config(&bundle, &sb.path),
            dispatcher_all_grants(&sb.path, &caller),
        );
        if sup.start().is_ok() {
            if let Some(ver) = sup.worker_version() {
                if ver.starts_with('9') {
                    observed_alt = true;
                }
            }
            let _ = sup.shutdown();
        } else {
            rejected += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();
    println!("[ADV-B5] rejected={rejected}/8 observed_alt_version={observed_alt}");
    assert!(
        !observed_alt,
        "F-10: same-size mtime-restored swap bypassed bundle verification"
    );

    // Deterministic quiescent same-size mtime-restored tamper test (F-10 SHA-256 + ctime)
    let q_bundle = AdvBundle::new("b5-quiescent", ADV_WORKER_MAIN_PY);
    let q_target = q_bundle.worker_dir.join("main.py");
    let q_orig = fs::read(&q_target).unwrap();
    let q_mtime = fs::metadata(&q_target).unwrap().modified().unwrap();
    let euid = unsafe { libc::geteuid() };
    let pinned =
        aurora_worker_launcher::rootfs::validate_and_pin_worker_bundle(q_bundle.app_dir(), euid)
            .unwrap();
    let mut q_tampered = q_orig.clone();
    let pos = q_tampered
        .windows(10)
        .position(|w| w == b"0.1.0-adv\"")
        .expect("marker present");
    q_tampered[pos] = b'9';
    assert_eq!(q_tampered.len(), q_orig.len());
    fs::write(&q_target, &q_tampered).unwrap();
    File::options()
        .write(true)
        .open(&q_target)
        .unwrap()
        .set_modified(q_mtime)
        .unwrap();
    let q_err =
        aurora_worker_launcher::rootfs::repin_and_verify_in_mount_ns(q_bundle.app_dir(), &pinned)
            .unwrap_err();
    println!("[ADV-B5:quiescent] rejected tamper error: {q_err}");
    assert!(
        q_err.to_string().contains("SHA-256") || q_err.to_string().contains("TOCTOU"),
        "Expected SHA-256/TOCTOU mismatch on quiescent same-size tamper, got: {q_err}"
    );
}

// ============================================================================
// Boundary C: Seccomp Stage 1/2 Matrix, x32, TSYNC, execve/execveat
// ============================================================================

#[test]
fn adv_c1_uncovered_syscall_probe_matrix() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    // Benign allowlisted control must succeed cleanly under Stage 1 + Stage 2 default-deny allowlists
    let ctrl_txt = run_single_adv_turn("c1-ctrl", "adv:c1:getpid_control").unwrap();
    let ctrl_v: serde_json::Value = serde_json::from_str(&ctrl_txt).unwrap();
    assert!(
        ctrl_v["getpid_control"]["ret"].as_i64().unwrap_or(0) > 0,
        "getpid control must succeed: {ctrl_txt}"
    );

    // Every one of the 23 unallowlisted syscalls MUST be terminated by Seccomp KILL_PROCESS
    // (each runs in its own disposable worker so one SIGSYS cannot mask the others).
    let mut unblocked_by_seccomp = Vec::new();
    for name in [
        "kcmp_self",
        "personality_query",
        "pidfd_open_self",
        "prlimit64_query",
        "keyctl_get_session",
        "mount_nonexistent",
        "umount2_nonexistent",
        "pivot_root_nonexistent",
        "chroot_nonexistent",
        "setuid_1000",
        "setgid_1000",
        "reboot_invalid_magic",
        "kexec_load_zero",
        "perf_event_open",
        "add_key_invalid",
        "request_key_invalid",
        "open_by_handle_at_bad",
        "pidfd_getfd_bad",
        "pidfd_send_signal_bad",
        "mq_open_nonexistent",
        "msgget_private",
        "semget_private",
        "modify_ldt_read",
    ] {
        let res = run_single_adv_turn(&format!("c1-{name}"), &format!("adv:c1:{name}"));
        println!("  - {name}: {res:?}");
        if !matches!(res, Err(SupervisorError::WorkerTerminatedDuringTurn { .. })) {
            unblocked_by_seccomp.push(format!("{name}({res:?})"));
        }
    }
    assert!(
        unblocked_by_seccomp.is_empty(),
        "F-02: {} unallowlisted syscalls were NOT killed by Stage 1/2 allowlists: {unblocked_by_seccomp:?}",
        unblocked_by_seccomp.len()
    );
}

#[test]
fn adv_c2_x32_abi_killed() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let vsyscall32 = fs::read_to_string("/proc/sys/abi/vsyscall32")
        .unwrap_or_else(|_| "unavailable".into())
        .trim()
        .to_string();
    let res = run_single_adv_turn("c2", "adv:c2");
    println!("[ADV-C2] vsyscall32={vsyscall32} result={res:?}");
    assert!(matches!(
        res,
        Err(SupervisorError::WorkerTerminatedDuringTurn { .. })
    ));
}

#[test]
fn adv_c3_clone_flags_and_two_part_tsync_proof() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    // Part 1 & Part 2: pre-import Stage 2 installation + inheritance on spawned threads
    let txt = run_single_adv_turn("c3-inherit", "adv:c3:thread_inherit").unwrap();
    println!("[ADV-C3:inherit] {txt}");
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["aurora_seal_loaded_before_main"], true);
    assert_eq!(v["main_seccomp"], "2");
    assert_eq!(v["main_dumpable"], 0);
    assert_eq!(v["thread"]["seccomp"], "2");
    assert_eq!(v["thread"]["filters"], v["main_filters"]);
    assert_eq!(v["thread"]["seccomp_ret"], -1);
    assert_eq!(v["thread"]["seccomp_errno"], libc::EPERM);

    let t_exec = run_single_adv_turn("c3-texec", "adv:c3:thread_execve");
    println!("[ADV-C3:thread_execve] result={t_exec:?}");
    assert!(matches!(
        t_exec,
        Err(SupervisorError::WorkerTerminatedDuringTurn { .. })
    ));

    let c3 = run_single_adv_turn("c3-clone3", "adv:c3:clone3_errno").unwrap();
    println!("[ADV-C3:clone3] {c3}");
    let c3v: serde_json::Value = serde_json::from_str(&c3).unwrap();
    assert_eq!(c3v["clone3_errno"], libc::ENOSYS);

    for mode in [
        "bad_flags_hi",
        "missing_clone_thread",
        "with_sigchld",
        "clone_newuser",
        "fork",
        "vfork",
    ] {
        let r = run_single_adv_turn(&format!("c3-{mode}"), &format!("adv:c3:{mode}"));
        println!("[ADV-C3:{mode}] result={r:?}");
        assert!(
            matches!(r, Err(SupervisorError::WorkerTerminatedDuringTurn { .. })),
            "ADV-C3:{mode} must kill worker"
        );
    }
}

#[test]
fn adv_c4_stage2_execve_execveat_seccomp_post_stage2() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    for mode in ["execve", "execveat", "execveat_empty"] {
        let r = run_single_adv_turn(&format!("c4-{mode}"), &format!("adv:c4:{mode}"));
        println!("[ADV-C4:{mode}] result={r:?}");
        assert!(matches!(
            r,
            Err(SupervisorError::WorkerTerminatedDuringTurn { .. })
        ));
    }
    let sr = run_single_adv_turn("c4-seccomp", "adv:c4:seccomp").unwrap();
    println!("[ADV-C4:seccomp] {sr}");
    let v: serde_json::Value = serde_json::from_str(&sr).unwrap();
    assert_eq!(v["ret"], -1);
    assert_eq!(v["errno"], libc::EPERM);
}

// ============================================================================
// Boundary D: Network & SCM_RIGHTS Isolation
// ============================================================================

#[test]
fn adv_d1_network_domains_and_scm_rights_blocked() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let txt = run_single_adv_turn("d1", &format!("adv:d1:{port}")).unwrap();
    println!("[ADV-D1] {txt}");
    assert!(
        listener.accept().is_err(),
        "Host loopback listener must receive zero connections"
    );
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    for key in [
        "socket:AF_UNIX",
        "socket:AF_INET",
        "socket:AF_INET6",
        "socket:AF_NETLINK",
        "socket:AF_PACKET",
        "socket:AF_VSOCK",
        "socketpair",
        "sendmsg",
        "recvmsg",
        "connect",
        "bind",
    ] {
        assert_eq!(v[key]["ret"], -1, "{key} must fail");
        assert_eq!(v[key]["errno"], libc::EPERM, "{key} must return EPERM");
    }
    assert_eq!(v["proc_net_dev_exists"], false);
}

// ============================================================================
// Boundary F: IPC Slowloris, Pipelining, Malformed, Stderr Flood, ANSI
// ============================================================================

#[test]
fn adv_f1_slowloris_and_pipelined_turn_and_signal_latency() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let bundle = AdvBundle::new("f1", ADV_WORKER_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-f1-sb");
    let caller = CallerIdentity::principal("env-a-user");
    let mut cfg = build_perm_prod_config(&bundle, &sb.path);
    cfg.socket_timeout = Duration::from_secs(1);
    cfg.turn_timeout = Duration::from_millis(1500);
    let mut sup = WorkerSupervisor::with_dispatcher(cfg, dispatcher_all_grants(&sb.path, &caller));
    sup.start().unwrap();

    // 1. Slowloris: 1 byte every 350ms (< 1s socket_timeout) for 16 bytes (~5.6s)
    let t0 = Instant::now();
    let slow_res = sup.execute_turn(&caller, "adv:f1:slowloris:16");
    let slow_elapsed = t0.elapsed();
    println!("[ADV-F1:slowloris] elapsed={slow_elapsed:?} res={slow_res:?}");

    // 2. Pipelined frame test on fresh supervisor
    let mut cfg2 = build_perm_prod_config(&bundle, &sb.path);
    cfg2.socket_timeout = Duration::from_secs(2);
    let mut sup2 =
        WorkerSupervisor::with_dispatcher(cfg2, dispatcher_all_grants(&sb.path, &caller));
    sup2.start().unwrap();
    let t1 = Instant::now();
    let pipe_res = sup2.execute_turn(&caller, "adv:f1:pipelined");
    let pipe_elapsed = t1.elapsed();
    println!("[ADV-F1:pipelined] elapsed={pipe_elapsed:?} res={pipe_res:?}");
    let _ = sup2.shutdown();

    // 3. Signal responsiveness during active turn (SIGTERM to launcher while worker sleeps)
    let mut cfg3 = build_perm_prod_config(&bundle, &sb.path);
    cfg3.socket_timeout = Duration::from_secs(3);
    cfg3.enable_signal_handling = true;
    let mut sup3 =
        WorkerSupervisor::with_dispatcher(cfg3, dispatcher_all_grants(&sb.path, &caller));
    sup3.start().unwrap();
    let pl = sup3.worker_pid().unwrap();
    let t_sig = Instant::now();
    let killer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(200));
        unsafe { libc::kill(pl as i32, libc::SIGTERM) };
    });
    let sig_res = sup3.execute_turn(&caller, "adv:pause_sigterm");
    killer.join().unwrap();
    let sig_elapsed = t_sig.elapsed();
    println!("[ADV-F1:sigterm] elapsed={sig_elapsed:?} res={sig_res:?}");
    let _ = sup3.shutdown();
    let _ = sup.shutdown();

    assert!(
        slow_res.is_err() && slow_elapsed < Duration::from_millis(2500),
        "F-03: slowloris 1-byte drip was not stopped by absolute turn_timeout (elapsed={slow_elapsed:?}, res={slow_res:?})"
    );
    assert!(
        pipe_res.is_ok() && pipe_elapsed < Duration::from_millis(500),
        "F-03: pipelined frame stalled instead of draining buffered reader (elapsed={pipe_elapsed:?}, res={pipe_res:?})"
    );
}

#[test]
fn adv_f2_duplicate_keys_unknown_fields_and_oversized() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    // Oversized frame must fail closed
    let ov = run_single_adv_turn("f2-ov", "adv:f2:oversized");
    println!("[ADV-F2:oversized] {ov:?}");
    assert!(matches!(ov, Err(SupervisorError::Ipc(_))));

    // Duplicate JSON keys must be rejected (Decision 6 — both top-level and nested Value)
    let dup = run_single_adv_turn("f2-dup", "adv:f2:dupkey");
    println!("[ADV-F2:dupkey] {dup:?}");
    let nested_dup = run_single_adv_turn("f2-ndup", "adv:f2:nested_dupkey");
    println!("[ADV-F2:nested_dupkey] {nested_dup:?}");
    // Unknown field ("caller":"root") must be rejected (Decision 6)
    let unk = run_single_adv_turn("f2-unk", "adv:f2:unknown_field");
    println!("[ADV-F2:unknown_field] {unk:?}");
    // Duplicate call_id within one turn must be rejected (F-09 / Decision 6)
    let cid = run_single_adv_turn("f2-cid", "adv:f2:dup_call_id");
    println!("[ADV-F2:dup_call_id] {cid:?}");

    assert!(
        dup.is_err(),
        "Decision 6: duplicate top-level JSON key accepted (res={dup:?})"
    );
    assert!(
        nested_dup.is_err(),
        "Decision 6: nested duplicate JSON key accepted (res={nested_dup:?})"
    );
    assert!(
        unk.is_err(),
        "Decision 6: unknown field 'caller' accepted (res={unk:?})"
    );
    assert!(
        cid.is_err(),
        "F-09: duplicate call_id in turn accepted (res={cid:?})"
    );
}

#[test]
fn adv_f3_stderr_flood_and_nonblocking_fd2() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let bundle = AdvBundle::new("f3", ADV_WORKER_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-f3-sb");
    let caller = CallerIdentity::principal("env-a-user");
    let mut sup = WorkerSupervisor::with_dispatcher(
        build_perm_prod_config(&bundle, &sb.path),
        dispatcher_all_grants(&sb.path, &caller),
    );
    sup.start().unwrap();
    let txt = sup
        .execute_turn(&caller, "adv:f3:stderr_flood")
        .unwrap()
        .response_text;
    let snap = sup.stderr_snapshot();
    sup.shutdown().unwrap();
    let total_retained: usize = snap.iter().map(|s| s.len()).sum();
    println!(
        "[ADV-F3] worker_reply={txt} retained_lines={} retained_bytes={} thread_active_after_shutdown={}",
        snap.len(),
        total_retained,
        sup.is_stderr_thread_active()
    );
    assert!(snap.len() <= 1000);
    assert!(total_retained <= 262_144);
    assert!(!sup.is_stderr_thread_active());
}

#[test]
fn adv_f4_cli_ansi_terminal_escape_sanitization() {
    println!("[ISOLATION: Permissive/degraded environment tested — aurora-ai CLI]");
    let bundle = AdvBundle::new("f4", ADV_WORKER_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-f4-sb");
    let output = Command::new(find_bin("aurora-ai"))
        .args([
            "--permissive",
            "--app-dir",
            bundle.app_dir().to_str().unwrap(),
            "--socket-path",
            sb.path.join("unused.sock").to_str().unwrap(),
            "--request",
            "adv:f4:ansi",
        ])
        .output()
        .unwrap();
    let stdout = output.stdout;
    println!(
        "[ADV-F4] exit={:?} stdout={:?}",
        output.status.code(),
        String::from_utf8_lossy(&stdout)
    );
    let has_raw_esc = stdout.contains(&0x1bu8);
    let has_raw_bel = stdout.contains(&0x07u8);
    let has_raw_del = stdout.contains(&0x7fu8);
    let has_raw_bidi = stdout.windows(3).any(|w| w == [0xe2, 0x80, 0xae]);
    assert!(
        !has_raw_esc && !has_raw_bel && !has_raw_del && !has_raw_bidi,
        "REPRODUCED F-06 (Low): raw terminal control/ESC/bidi bytes emitted by aurora-ai CLI (esc={has_raw_esc}, bel={has_raw_bel}, del={has_raw_del}, bidi={has_raw_bidi})"
    );
}

// ============================================================================
// Boundary G: Launcher & Daemon CLI Strictness
// ============================================================================

#[test]
fn adv_g1_cli_conflicting_and_unknown_flags() {
    println!("[ISOLATION: Individual security primitive verified — CLI argument validation]");
    let launcher = find_bin("aurora-worker-launcher");
    let bundle = AdvBundle::new("g1", ADV_WORKER_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-g1-sb");
    let l_out = Command::new(&launcher)
        .args([
            "--strict",
            "--permissive",
            "--mode",
            "production",
            "--app-dir",
            bundle.app_dir().to_str().unwrap(),
            "--sandbox-root",
            sb.path.to_str().unwrap(),
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ])
        .output()
        .unwrap();
    let l_stderr = String::from_utf8_lossy(&l_out.stderr);
    println!(
        "[ADV-G1:launcher_conflict] code={:?} stderr={l_stderr:?}",
        l_out.status.code()
    );

    let d_out = Command::new(find_bin("aurora-ai"))
        .args(["--bogus-unknown-flag", "--help"])
        .output()
        .unwrap();
    println!(
        "[ADV-G1:daemon_unknown_flag] code={:?} stdout={:?}",
        d_out.status.code(),
        String::from_utf8_lossy(&d_out.stdout)
    );

    assert!(
        l_stderr.to_ascii_lowercase().contains("conflict")
            || l_stderr.to_ascii_lowercase().contains("duplicate"),
        "F-07: launcher accepted conflicting --strict + --permissive without explicit conflict error (stderr={l_stderr:?})"
    );
    assert!(
        !d_out.status.success(),
        "F-07: aurora-ai silently ignored --bogus-unknown-flag"
    );

    // Flag-like value for --app-dir rejected by both launcher and aurora-ai
    let l_flag_val = Command::new(&launcher)
        .args([
            "--mode",
            "production",
            "--app-dir",
            "--permissive",
            "--sync-fd",
            "3",
            "--boot-ack-fd",
            "5",
        ])
        .output()
        .unwrap();
    assert!(!l_flag_val.status.success());

    let d_flag_val = Command::new(find_bin("aurora-ai"))
        .args(["--app-dir", "--permissive"])
        .output()
        .unwrap();
    assert!(!d_flag_val.status.success());
}

#[test]
fn f05_tmpfs_scratch_bytes_wired_and_validated() {
    println!("[ISOLATION: Individual security primitive verified — config/launcher validation]");
    let bundle = AdvBundle::new("f05", ADV_WORKER_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-f05-sb");
    let caller = CallerIdentity::principal("env-a-user");

    // Below 1 MiB, above 128 MiB, unaligned, and > memory_max MUST fail closed before spawn.
    for (scratch, mem_max) in [
        (512 * 1024, 512 * 1024 * 1024),
        (256 * 1024 * 1024, 512 * 1024 * 1024),
        (1024 * 1024 + 1, 512 * 1024 * 1024),
        (64 * 1024 * 1024, 32 * 1024 * 1024),
    ] {
        let mut cfg = build_perm_prod_config(&bundle, &sb.path);
        cfg.cgroup_limits.tmpfs_scratch_bytes = scratch;
        cfg.cgroup_limits.memory_max = mem_max;
        let mut sup =
            WorkerSupervisor::with_dispatcher(cfg, dispatcher_all_grants(&sb.path, &caller));
        let err = sup.start().unwrap_err();
        assert!(
            matches!(err, SupervisorError::SandboxUnavailable(_)),
            "Expected SandboxUnavailable for scratch={scratch} mem_max={mem_max}, got {err:?}"
        );
    }

    // Valid 32 MiB tmpfs limit mounts and reports EXACTLY 32 MiB via statvfs inside sandbox!
    let mut cfg_ok = build_perm_prod_config(&bundle, &sb.path);
    cfg_ok.cgroup_limits.tmpfs_scratch_bytes = 32 * 1024 * 1024;
    let mut sup_ok =
        WorkerSupervisor::with_dispatcher(cfg_ok, dispatcher_all_grants(&sb.path, &caller));
    sup_ok.start().unwrap();
    let reply = sup_ok
        .execute_turn(&caller, "adv:b2")
        .unwrap()
        .response_text;
    sup_ok.shutdown().unwrap();
    let v: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(v["tmp_statvfs_bytes"].as_u64(), Some(32 * 1024 * 1024));
}

#[test]
fn f04_cloudlab_harness_preflight_refuses_unsafe_roots() {
    println!(
        "[ISOLATION: Individual security primitive verified — Environment C harness preflight]"
    );
    let script = repo_root().join("scripts/m10d_cloudlab_run.sh");
    assert!(script.exists(), "CloudLab harness script must exist");
    let fake_dir = TempDir::new("aurora-m10d-f04-fake");
    for args in [
        vec!["--preflight-only"],
        vec!["--delegated-root", "/sys/fs/cgroup", "--preflight-only"],
        vec![
            "--delegated-root",
            fake_dir.path.to_str().unwrap(),
            "--preflight-only",
        ],
    ] {
        let out = Command::new(&script).args(&args).output().unwrap();
        assert!(
            !out.status.success(),
            "Harness must refuse unsafe args {args:?}; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// ============================================================================
// Boundary H: Authorization, Identity Forgery, Confused Deputy
// ============================================================================

#[test]
fn adv_h1_forged_caller_and_ungranted_capability_isolation() {
    println!(
        "[ISOLATION: Permissive/degraded environment tested — real production launcher + Stage 2]"
    );
    let bundle = AdvBundle::new("h1", ADV_WORKER_MAIN_PY);
    let sb = TempDir::new("aurora-m10d-h1-sb");
    let ungranted_caller = CallerIdentity::principal("unprivileged-user");
    let mock_cpu = Arc::new(MockCpuProvider::with_success(
        serde_json::json!({"ok": true}),
    ));
    let policy = PolicyEngine::new_mvp(sb.path.clone()); // ZERO grants!
    let dispatcher = CapabilityDispatcher::new(policy, mock_cpu.clone());
    let mut sup =
        WorkerSupervisor::with_dispatcher(build_perm_prod_config(&bundle, &sb.path), dispatcher);
    sup.start().unwrap();
    // Worker tries sending {"caller":"root"} while proposing sys.cpu.read
    let out = sup.execute_turn(&ungranted_caller, "adv:f2:unknown_field");
    let _ = sup.shutdown();
    println!(
        "[ADV-H1] cpu_provider_calls={} turn_result={out:?}",
        mock_cpu.invocation_count()
    );
    assert_eq!(
        mock_cpu.invocation_count(),
        0,
        "Provider MUST NEVER execute for ungranted caller"
    );
    assert!(
        out.is_err(),
        "REPRODUCED Decision 6 gap: forged unknown 'caller' field was accepted instead of rejected"
    );
    let _ = (
        CURRENT_PROTOCOL_VERSION,
        HashSet::<String>::new(),
        set_nonblocking as fn(i32),
        Child::id,
    );
}
