//! Seccomp Stage 1 BPF filter construction, verification, and installation.
//!
//! Enforces a **default-deny allowlist** (`SECCOMP_RET_KILL_PROCESS` default) in strict
//! conformance with SEC-REQ-05 and ADR-004 (x86_64 only):
//! - `AUDIT_ARCH_X86_64` architecture validation and x32 ABI syscall killing.
//! - `SYS_clone3` -> `ENOSYS` (glibc fallback to `clone`).
//! - `SYS_clone` full 64-bit `args[0]` four-part validation (upper 32 bits zero, mandatory thread
//!   flags present, `(flags & ~CLONE_ALLOWED_THREAD_MASK) == 0`, and exit-signal byte zero).
//! - Unconditional `SECCOMP_RET_KILL_PROCESS` on `fork`, `vfork`, `unshare`, `setns`, and all
//!   unallowlisted syscalls.
//! - Narrow `EPERM` exceptions for socket/SCM_RIGHTS/io_uring/W^X-alias/introspection syscalls
//!   (including `socket`/`connect` required by glibc NSS `/var/run/nscd/socket` probing under
//!   sanitized `env_clean`).
//! - Full 64-bit `SYS_prctl` policy (`PR_SET_PDEATHSIG` / `PR_CAP_AMBIENT` -> `KILL_PROCESS`,
//!   `PR_SET_DUMPABLE` allowed strictly for 64-bit `arg2 == 0` and killed otherwise,
//!   `PR_GET_DUMPABLE` / `PR_GET_MDWE` / `PR_SET_NAME` / `PR_GET_NAME` allowed, others -> `EPERM`).
//! - Full 64-bit `SYS_seccomp` policy permitting only `SECCOMP_SET_MODE_FILTER | TSYNC` for
//!   Phase 4 Stage 2 sealing.
//! - `SYS_prlimit64` allowed strictly for read-only self-query (`arg0 == 0 && arg2 == 0` across
//!   full 64 bits); all other invocations killed. (Removed entirely in Stage 2.)
//! - Explicit measured Stage 1 allowlist covering Python 3.12.3 bootstrap, native seal loading,
//!   and `aurora-dummy-probe` validation. Initial `execve`/`execveat` remain allowed solely in
//!   Stage 1 and are permanently killed in Stage 2.

use crate::bpf::{BpfBuilder, BPF_AND, BPF_JGE, BPF_JGT};
use crate::LauncherError;
use std::fs;
use std::mem;

/// x86_64 audit architecture constant (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// x32 syscall ABI bit in `seccomp_data.nr`.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Byte offsets within little-endian x86_64 `struct seccomp_data`.
pub const SECCOMP_DATA_NR_OFFSET: u32 = 0;
pub const SECCOMP_DATA_ARCH_OFFSET: u32 = 4;
pub const SECCOMP_DATA_ARG0_LO_OFFSET: u32 = 16;
pub const SECCOMP_DATA_ARG0_HI_OFFSET: u32 = 20;
pub const SECCOMP_DATA_ARG1_LO_OFFSET: u32 = 24;
pub const SECCOMP_DATA_ARG1_HI_OFFSET: u32 = 28;
pub const SECCOMP_DATA_ARG2_LO_OFFSET: u32 = 32;
pub const SECCOMP_DATA_ARG2_HI_OFFSET: u32 = 36;

/// Measured Stage 1 allowlist (x86_64 Linux 6.8, Python 3.12.3 bootstrap + `aurora-dummy-probe`).
/// Syscalls requiring argument inspection (`clone`, `prctl`, `seccomp`, `prlimit64`) and
/// `ERRNO` exceptions (`clone3`, `socket`..`userfaultfd`) are handled separately.
/// `execve`/`execveat` are permitted ONLY in Stage 1 and permanently killed in Stage 2.
pub const STAGE1_ALLOW_SYSCALLS: &[libc::c_long] = &[
    // Initial exec & process lifecycle
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_gettid,
    libc::SYS_kill,
    libc::SYS_tgkill,
    libc::SYS_capget,
    libc::SYS_wait4,
    // Memory & TLS/thread bootstrap
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_madvise,
    libc::SYS_arch_prctl,
    libc::SYS_set_tid_address,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    // File/dir I/O & metadata (Landlock enforces exact path permissions)
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_openat,
    libc::SYS_close,
    libc::SYS_lseek,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_stat,
    libc::SYS_lstat,
    libc::SYS_statx,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_getdents64,
    libc::SYS_readlink,
    libc::SYS_readlinkat,
    libc::SYS_access,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_getcwd,
    libc::SYS_dup,
    libc::SYS_dup2,
    libc::SYS_dup3,
    libc::SYS_fcntl,
    libc::SYS_ioctl,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rmdir,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_ftruncate,
    libc::SYS_truncate,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_chmod,
    libc::SYS_fchmod,
    libc::SYS_umask,
    libc::SYS_utimensat,
    libc::SYS_pipe,
    libc::SYS_pipe2,
    libc::SYS_close_range,
    // Signals, waiting, timers, scheduling, RNG, and scalar IPC on inherited FD 0
    libc::SYS_futex,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_clock_gettime,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_yield,
    libc::SYS_getrandom,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_recvfrom,
    libc::SYS_sendto,
    libc::SYS_shutdown,
];

/// Mandatory `clone(2)` flags required for all permitted thread creation.
pub const CLONE_MANDATORY_THREAD_FLAGS: u32 = (libc::CLONE_THREAD
    | libc::CLONE_VM
    | libc::CLONE_FS
    | libc::CLONE_FILES
    | libc::CLONE_SIGHAND
    | libc::CLONE_SYSVSEM) as u32;

/// Complete mask of allowed `clone(2)` thread flags (`CLONE_CHILD_SETTID` intentionally excluded).
pub const CLONE_ALLOWED_THREAD_MASK: u32 = CLONE_MANDATORY_THREAD_FLAGS
    | (libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID
        | libc::CLONE_DETACHED) as u32;

/// `prctl(2)` option numbers inspected by Stage 1.
pub const PR_SET_PDEATHSIG: u32 = libc::PR_SET_PDEATHSIG as u32;
pub const PR_GET_DUMPABLE: u32 = libc::PR_GET_DUMPABLE as u32;
pub const PR_SET_DUMPABLE: u32 = libc::PR_SET_DUMPABLE as u32;
pub const PR_SET_NAME: u32 = libc::PR_SET_NAME as u32;
pub const PR_GET_NAME: u32 = libc::PR_GET_NAME as u32;
pub const PR_CAP_AMBIENT: u32 = libc::PR_CAP_AMBIENT as u32;
pub const PR_GET_MDWE: u32 = 66;

/// `seccomp(2)` operation and flag constants (`linux/seccomp.h`).
pub const SECCOMP_SET_MODE_FILTER: u32 = 1;
pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;

/// Seccomp `SECCOMP_RET_ERRNO` helper encoding `errno` into the low 16 bits.
pub const fn seccomp_ret_errno(errno: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | ((errno as u32) & libc::SECCOMP_RET_DATA)
}

/// Verifies the current process has strictly `Threads:\t1` in `/proc/self/status`.
pub fn assert_single_threaded(context: &str) -> Result<(), LauncherError> {
    let status = fs::read_to_string("/proc/self/status").map_err(|e| {
        LauncherError::SecurityLock(format!(
            "Failed to read /proc/self/status for single-thread check ({context}): {e}"
        ))
    })?;
    let threads = status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|val| val.trim().parse::<u32>().ok())
        .ok_or_else(|| {
            LauncherError::SecurityLock(format!(
                "Missing or invalid Threads count in /proc/self/status ({context})"
            ))
        })?;
    if threads != 1 {
        return Err(LauncherError::SecurityLock(format!(
            "Expected single-threaded execution (Threads == 1) before {context}, found Threads == {threads}"
        )));
    }
    Ok(())
}

/// Builds and validates the complete default-deny Seccomp Stage 1 classic BPF filter.
pub fn build_stage1_filter() -> Result<Vec<libc::sock_filter>, LauncherError> {
    let mut b = BpfBuilder::new();

    let lbl_kill = b.new_label();
    let lbl_enosys = b.new_label();
    let lbl_eperm = b.new_label();
    let lbl_allow = b.new_label();
    let lbl_clone = b.new_label();
    let lbl_prctl = b.new_label();
    let lbl_prctl_set_dumpable = b.new_label();
    let lbl_seccomp = b.new_label();
    let lbl_prlimit64 = b.new_label();

    let jeq = libc::BPF_JEQ as u16;
    let jset = libc::BPF_JSET as u16;

    // 1. Validate audit architecture == AUDIT_ARCH_X86_64
    b.ld_abs_w(SECCOMP_DATA_ARCH_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, AUDIT_ARCH_X86_64, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // 2. Reject x32 ABI syscalls (nr & __X32_SYSCALL_BIT != 0 -> KILL_PROCESS)
    b.ld_abs_w(SECCOMP_DATA_NR_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jset, X32_SYSCALL_BIT, Some(lbl_kill), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // 3. Process creation & namespace modification rules
    b.jump_if(jeq, libc::SYS_clone3 as u32, Some(lbl_enosys), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, libc::SYS_clone as u32, Some(lbl_clone), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    for kill_nr in [
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_unshare,
        libc::SYS_setns,
    ] {
        b.jump_if(jeq, kill_nr as u32, Some(lbl_kill), None)
            .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    }

    // 4. Socket (including glibc NSS /var/run/nscd/socket probe), descriptor-passing (SCM_RIGHTS),
    //    io_uring, W^X memory-alias/PKU, and introspection/fault denials (EPERM)
    for eperm_nr in [
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvmsg,
        libc::SYS_recvmmsg,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_memfd_create,
        libc::SYS_shmget,
        libc::SYS_shmat,
        libc::SYS_shmctl,
        libc::SYS_pkey_mprotect,
        libc::SYS_pkey_alloc,
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_process_vm_writev,
        libc::SYS_process_vm_readv,
        libc::SYS_userfaultfd,
        libc::SYS_symlink,
        libc::SYS_symlinkat,
    ] {
        b.jump_if(jeq, eperm_nr as u32, Some(lbl_eperm), None)
            .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    }

    // 5. Argument-level prctl, seccomp, and read-only self prlimit64 inspection
    b.jump_if(jeq, libc::SYS_prctl as u32, Some(lbl_prctl), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, libc::SYS_seccomp as u32, Some(lbl_seccomp), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, libc::SYS_prlimit64 as u32, Some(lbl_prlimit64), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // 6. Measured Stage 1 syscall allowlist (SEC-REQ-05 default-deny)
    for &allow_nr in STAGE1_ALLOW_SYSCALLS {
        b.jump_if(jeq, allow_nr as u32, Some(lbl_allow), None)
            .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    }

    // 7. Default-deny: ALL unallowlisted syscalls terminate the process group (KILL_PROCESS)
    b.jump_to(lbl_kill)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // --- SYS_clone four-part 64-bit args[0] validation ---
    b.bind_label(lbl_clone)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    // (a) Upper 32 bits of flags must be zero: (flags >> 32) == 0
    b.ld_abs_w(SECCOMP_DATA_ARG0_HI_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    // (b) All mandatory thread flags must be present
    b.ld_abs_w(SECCOMP_DATA_ARG0_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.alu_and_k(CLONE_MANDATORY_THREAD_FLAGS)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, CLONE_MANDATORY_THREAD_FLAGS, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    // (c) No disallowed flags: (flags & ~CLONE_ALLOWED_THREAD_MASK) == 0
    b.ld_abs_w(SECCOMP_DATA_ARG0_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jset, !CLONE_ALLOWED_THREAD_MASK, Some(lbl_kill), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    // (d) Exit-signal byte must equal zero: (flags & 0xFF) == 0
    b.jump_if(jset, 0xFF, Some(lbl_kill), Some(lbl_allow))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // --- SYS_prctl full 64-bit option & arg2 validation ---
    b.bind_label(lbl_prctl)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    // Full 64-bit option check: upper 32 bits must be zero (blocks (1<<32)|PR_* bypasses)
    b.ld_abs_w(SECCOMP_DATA_ARG0_HI_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG0_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, PR_SET_PDEATHSIG, Some(lbl_kill), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, PR_CAP_AMBIENT, Some(lbl_kill), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, PR_SET_DUMPABLE, Some(lbl_prctl_set_dumpable), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, PR_GET_DUMPABLE, Some(lbl_allow), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, PR_GET_MDWE, Some(lbl_allow), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, PR_SET_NAME, Some(lbl_allow), None)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, PR_GET_NAME, Some(lbl_allow), Some(lbl_eperm))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // PR_SET_DUMPABLE: allow strictly when complete 64-bit arg2 == 0; kill all nonzero values
    b.bind_label(lbl_prctl_set_dumpable)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG1_HI_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG1_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, Some(lbl_allow), Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // --- SYS_seccomp full 64-bit operation & flags validation ---
    // Permit solely SECCOMP_SET_MODE_FILTER with exact flag SECCOMP_FILTER_FLAG_TSYNC.
    b.bind_label(lbl_seccomp)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG0_HI_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG0_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, SECCOMP_SET_MODE_FILTER, None, Some(lbl_eperm))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG1_HI_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG1_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(
        jeq,
        SECCOMP_FILTER_FLAG_TSYNC,
        Some(lbl_allow),
        Some(lbl_eperm),
    )
    .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // --- SYS_prlimit64 read-only self-query only (arg0 == 0 && arg2 == 0, full 64-bit) ---
    // Required solely by Python 3.12 interpreter initialization; removed entirely in Stage 2.
    b.bind_label(lbl_prlimit64)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG0_HI_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG0_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG2_HI_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, None, Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ld_abs_w(SECCOMP_DATA_ARG2_LO_OFFSET)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.jump_if(jeq, 0, Some(lbl_allow), Some(lbl_kill))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    // --- Return actions ---
    b.bind_label(lbl_kill)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ret_k(libc::SECCOMP_RET_KILL_PROCESS)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    b.bind_label(lbl_enosys)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ret_k(seccomp_ret_errno(libc::ENOSYS))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    b.bind_label(lbl_eperm)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ret_k(seccomp_ret_errno(libc::EPERM))
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    b.bind_label(lbl_allow)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;
    b.ret_k(libc::SECCOMP_RET_ALLOW)
        .map_err(|e| LauncherError::SecurityLock(e.to_string()))?;

    b.build()
        .map_err(|e| LauncherError::SecurityLock(format!("Seccomp BPF build failed: {e}")))
}

/// Installs the Seccomp Stage 1 filter using `SECCOMP_FILTER_FLAG_TSYNC`.
///
/// Preconditions enforced fail-closed:
/// - `Threads == 1` verified in `/proc/self/status`.
/// - `PR_GET_NO_NEW_PRIVS == 1` verified (established by Phase 1 `caps::apply_security_locks`).
/// - `seccomp()` syscall must return exactly `0` (negative errors and positive TIDs fail closed).
pub fn install_stage1_filter() -> Result<(), LauncherError> {
    assert_single_threaded("seccomp stage 1 installation")?;

    let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    if nnp != 1 {
        return Err(LauncherError::SecurityLock(format!(
            "PR_GET_NO_NEW_PRIVS must be 1 before seccomp installation, got {nnp}"
        )));
    }

    let mut insns = build_stage1_filter()?;
    let len_u16 = u16::try_from(insns.len()).map_err(|_| {
        LauncherError::SecurityLock(format!(
            "Seccomp BPF filter length {} exceeds u16::MAX",
            insns.len()
        ))
    })?;

    let prog = libc::sock_fprog {
        len: len_u16,
        filter: insns.as_mut_ptr(),
    };

    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER as libc::c_ulong,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &prog as *const libc::sock_fprog,
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::SecurityLock(format!(
            "seccomp(SECCOMP_SET_MODE_FILTER, TSYNC) failed: ret={ret}, errno={errno}"
        )));
    }

    Ok(())
}

/// Little-endian representation of `struct seccomp_data` for pure-Rust BPF unit verification.
#[derive(Clone, Copy, Debug)]
pub struct SeccompData {
    pub nr: u32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(&self.nr.to_le_bytes());
        buf[4..8].copy_from_slice(&self.arch.to_le_bytes());
        buf[8..16].copy_from_slice(&self.instruction_pointer.to_le_bytes());
        for (i, arg) in self.args.iter().enumerate() {
            let start = 16 + i * 8;
            buf[start..start + 8].copy_from_slice(&arg.to_le_bytes());
        }
        buf
    }
}

/// Pure-Rust cBPF interpreter evaluating `insns` over `data` (matches Linux kernel semantics).
pub fn evaluate_bpf(insns: &[libc::sock_filter], data: &SeccompData) -> Result<u32, String> {
    crate::bpf::validate_program(insns).map_err(|e| e.to_string())?;
    let bytes = data.to_le_bytes();
    let mut acc: u32 = 0;
    let mut pc: usize = 0;

    while pc < insns.len() {
        let insn = insns[pc];
        let class = (insn.code & 0x07) as u32;
        match class {
            c if c == libc::BPF_LD => {
                let mode = (insn.code & 0xe0) as u32;
                let size = (insn.code & 0x18) as u32;
                if mode == libc::BPF_ABS && size == libc::BPF_W {
                    let off = insn.k as usize;
                    if off + 4 > bytes.len() {
                        return Err(format!("BPF_LD out-of-bounds offset {off}"));
                    }
                    acc = u32::from_le_bytes([
                        bytes[off],
                        bytes[off + 1],
                        bytes[off + 2],
                        bytes[off + 3],
                    ]);
                    pc += 1;
                } else {
                    return Err(format!("Unsupported BPF_LD code 0x{:04x}", insn.code));
                }
            }
            c if c == libc::BPF_ALU => {
                let op = insn.code & 0xf0;
                let src = (insn.code & 0x08) as u32;
                if op == BPF_AND && src == libc::BPF_K {
                    acc &= insn.k;
                    pc += 1;
                } else {
                    return Err(format!("Unsupported BPF_ALU code 0x{:04x}", insn.code));
                }
            }
            c if c == libc::BPF_JMP => {
                let op = insn.code & 0xf0;
                if op == crate::bpf::BPF_JA {
                    pc += 1 + insn.k as usize;
                } else {
                    let cond = match op {
                        o if o == libc::BPF_JEQ as u16 => acc == insn.k,
                        o if o == BPF_JGT => acc > insn.k,
                        o if o == BPF_JGE => acc >= insn.k,
                        o if o == libc::BPF_JSET as u16 => (acc & insn.k) != 0,
                        _ => return Err(format!("Unsupported BPF_JMP code 0x{:04x}", insn.code)),
                    };
                    let delta = if cond { insn.jt } else { insn.jf } as usize;
                    pc += 1 + delta;
                }
            }
            c if c == libc::BPF_RET => {
                let rval = (insn.code & 0x18) as u32;
                if rval == libc::BPF_K {
                    return Ok(insn.k);
                }
                return Err(format!("Unsupported BPF_RET code 0x{:04x}", insn.code));
            }
            _ => {
                return Err(format!(
                    "Unsupported BPF class at pc={pc}: 0x{:04x}",
                    insn.code
                ))
            }
        }
    }

    Err("BPF evaluation exited without BPF_RET".to_string())
}

// Verify Struct/Layout alignment at compile time
const _: () = {
    assert!(mem::size_of::<libc::sock_filter>() == 8);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_data(nr: u32, args: [u64; 6]) -> SeccompData {
        SeccompData {
            nr,
            arch: AUDIT_ARCH_X86_64,
            instruction_pointer: 0x400000,
            args,
        }
    }

    #[test]
    fn test_stage1_arch_and_x32_validation() {
        let prog = build_stage1_filter().unwrap();

        // Wrong architecture (i386) -> KILL_PROCESS
        let mut bad_arch = mk_data(libc::SYS_read as u32, [0; 6]);
        bad_arch.arch = 0x4000_0003; // AUDIT_ARCH_I386
        assert_eq!(
            evaluate_bpf(&prog, &bad_arch).unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // x32 syscall bit set on benign syscall -> KILL_PROCESS
        let x32_read = mk_data(X32_SYSCALL_BIT | (libc::SYS_read as u32), [0; 6]);
        assert_eq!(
            evaluate_bpf(&prog, &x32_read).unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // Native x86_64 read -> ALLOW
        let ok_read = mk_data(libc::SYS_read as u32, [0; 6]);
        assert_eq!(
            evaluate_bpf(&prog, &ok_read).unwrap(),
            libc::SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn test_stage1_process_creation_and_four_part_clone_policy() {
        let prog = build_stage1_filter().unwrap();

        // clone3 -> ENOSYS
        assert_eq!(
            evaluate_bpf(&prog, &mk_data(libc::SYS_clone3 as u32, [0; 6])).unwrap(),
            seccomp_ret_errno(libc::ENOSYS)
        );

        // fork, vfork, unshare, setns -> KILL_PROCESS
        for nr in [
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_unshare,
            libc::SYS_setns,
        ] {
            assert_eq!(
                evaluate_bpf(&prog, &mk_data(nr as u32, [0; 6])).unwrap(),
                libc::SECCOMP_RET_KILL_PROCESS
            );
        }

        // Valid glibc pthread_create thread clone flags -> ALLOW
        let valid_flags = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID) as u64;
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(libc::SYS_clone as u32, [valid_flags, 0, 0, 0, 0, 0])
            )
            .unwrap(),
            libc::SECCOMP_RET_ALLOW
        );

        // Condition 1: Upper 32 bits nonzero -> KILL_PROCESS
        let upper_nonzero = valid_flags | (1u64 << 32);
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(libc::SYS_clone as u32, [upper_nonzero, 0, 0, 0, 0, 0])
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // Condition 2: Missing each mandatory thread flag -> KILL_PROCESS
        for missing in [
            libc::CLONE_THREAD,
            libc::CLONE_VM,
            libc::CLONE_FS,
            libc::CLONE_FILES,
            libc::CLONE_SIGHAND,
            libc::CLONE_SYSVSEM,
        ] {
            let flags = valid_flags & !(missing as u64);
            assert_eq!(
                evaluate_bpf(
                    &prog,
                    &mk_data(libc::SYS_clone as u32, [flags, 0, 0, 0, 0, 0])
                )
                .unwrap(),
                libc::SECCOMP_RET_KILL_PROCESS,
                "Expected KILL_PROCESS when mandatory flag 0x{missing:x} omitted"
            );
        }

        // Condition 3: Disallowed flags including CLONE_CHILD_SETTID & CLONE_NEW* -> KILL_PROCESS
        const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
        for disallowed in [
            libc::CLONE_NEWUSER as u64,
            libc::CLONE_NEWNS as u64,
            libc::CLONE_VFORK as u64,
            libc::CLONE_PARENT as u64,
            CLONE_CHILD_SETTID,
        ] {
            let flags = valid_flags | disallowed;
            assert_eq!(
                evaluate_bpf(
                    &prog,
                    &mk_data(libc::SYS_clone as u32, [flags, 0, 0, 0, 0, 0])
                )
                .unwrap(),
                libc::SECCOMP_RET_KILL_PROCESS,
                "Expected KILL_PROCESS for disallowed flag 0x{disallowed:x}"
            );
        }

        // Condition 4: Nonzero exit-signal byte -> KILL_PROCESS
        let with_sigchld = valid_flags | (libc::SIGCHLD as u64);
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(libc::SYS_clone as u32, [with_sigchld, 0, 0, 0, 0, 0])
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );
    }

    #[test]
    fn test_stage1_network_io_uring_memory_and_execve_policy() {
        let prog = build_stage1_filter().unwrap();

        for nr in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvmsg,
            libc::SYS_recvmmsg,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_memfd_create,
            libc::SYS_shmget,
            libc::SYS_shmat,
            libc::SYS_shmctl,
            libc::SYS_pkey_mprotect,
            libc::SYS_pkey_alloc,
            libc::SYS_ptrace,
            libc::SYS_bpf,
            libc::SYS_process_vm_writev,
            libc::SYS_process_vm_readv,
            libc::SYS_userfaultfd,
        ] {
            assert_eq!(
                evaluate_bpf(&prog, &mk_data(nr as u32, [0; 6])).unwrap(),
                seccomp_ret_errno(libc::EPERM),
                "Expected EPERM for syscall {nr}"
            );
        }

        // Verify newly restricted syscalls return EPERM regardless of argument bits
        for (nr, args) in [
            (
                libc::SYS_ptrace,
                [libc::PTRACE_TRACEME as u64, 0, 0, 0, 0, 0],
            ),
            (
                libc::SYS_ptrace,
                [libc::PTRACE_ATTACH as u64, 1, 0, 0, 0, 0],
            ),
            (libc::SYS_bpf, [0, 0, 0, 0, 0, 0]),
            (libc::SYS_process_vm_writev, [1, 0, 1, 0, 1, 0]),
            (libc::SYS_process_vm_readv, [1, 0, 1, 0, 1, 0]),
            (
                libc::SYS_userfaultfd,
                [1 /* UFFD_USER_MODE_ONLY */, 0, 0, 0, 0, 0],
            ),
        ] {
            assert_eq!(
                evaluate_bpf(&prog, &mk_data(nr as u32, args)).unwrap(),
                seccomp_ret_errno(libc::EPERM),
                "Expected EPERM for syscall {nr} with args {args:?}"
            );
        }

        // Scalar IPC, fcntl, and initial execve remain allowed
        for allowed_nr in [
            libc::SYS_sendto,
            libc::SYS_recvfrom,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            libc::SYS_fcntl,
            libc::SYS_execve,
            libc::SYS_execveat,
        ] {
            assert_eq!(
                evaluate_bpf(&prog, &mk_data(allowed_nr as u32, [0; 6])).unwrap(),
                libc::SECCOMP_RET_ALLOW,
                "Expected ALLOW for syscall {allowed_nr}"
            );
        }
    }

    #[test]
    fn test_stage1_sys_seccomp_argument_policy() {
        let prog = build_stage1_filter().unwrap();

        // Only SECCOMP_SET_MODE_FILTER with exact flag SECCOMP_FILTER_FLAG_TSYNC is permitted
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_seccomp as u32,
                    [
                        SECCOMP_SET_MODE_FILTER as u64,
                        SECCOMP_FILTER_FLAG_TSYNC as u64,
                        0,
                        0,
                        0,
                        0,
                    ]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_ALLOW
        );

        // Nonzero upper 32 bits in operation or flags -> KILL_PROCESS
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_seccomp as u32,
                    [
                        (1u64 << 32) | (SECCOMP_SET_MODE_FILTER as u64),
                        SECCOMP_FILTER_FLAG_TSYNC as u64,
                        0,
                        0,
                        0,
                        0,
                    ]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_seccomp as u32,
                    [
                        SECCOMP_SET_MODE_FILTER as u64,
                        (1u64 << 32) | (SECCOMP_FILTER_FLAG_TSYNC as u64),
                        0,
                        0,
                        0,
                        0,
                    ]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // Other seccomp operations -> EPERM
        for op in [0u64, 2, 3, 99] {
            assert_eq!(
                evaluate_bpf(
                    &prog,
                    &mk_data(
                        libc::SYS_seccomp as u32,
                        [op, SECCOMP_FILTER_FLAG_TSYNC as u64, 0, 0, 0, 0]
                    )
                )
                .unwrap(),
                seccomp_ret_errno(libc::EPERM),
                "Expected EPERM for seccomp operation {op}"
            );
        }

        // Disallowed flags for SECCOMP_SET_MODE_FILTER -> EPERM
        // LOG=2, SPEC_ALLOW=4, NEW_LISTENER=8, TSYNC_ESRCH=16, WAIT_KILLABLE_RECV=32
        for bad_flags in [
            0u64,
            1 << 1,
            1 << 2,
            1 << 3,
            1 << 4,
            1 << 5,
            (SECCOMP_FILTER_FLAG_TSYNC as u64) | (1 << 1),
            (SECCOMP_FILTER_FLAG_TSYNC as u64) | (1 << 2),
            (SECCOMP_FILTER_FLAG_TSYNC as u64) | (1 << 3),
            0xFFFF_0001u64,
        ] {
            assert_eq!(
                evaluate_bpf(
                    &prog,
                    &mk_data(
                        libc::SYS_seccomp as u32,
                        [SECCOMP_SET_MODE_FILTER as u64, bad_flags, 0, 0, 0, 0]
                    )
                )
                .unwrap(),
                seccomp_ret_errno(libc::EPERM),
                "Expected EPERM for seccomp flags 0x{bad_flags:x}"
            );
        }
    }

    #[test]
    fn test_stage1_prctl_full_64bit_policy() {
        let prog = build_stage1_filter().unwrap();

        // PR_SET_PDEATHSIG -> KILL_PROCESS (including 64-bit upper-word bypass attempt)
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [PR_SET_PDEATHSIG as u64, 0, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [(1u64 << 32) | (PR_SET_PDEATHSIG as u64), 0, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // PR_CAP_AMBIENT -> KILL_PROCESS
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [PR_CAP_AMBIENT as u64, 0, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // PR_SET_DUMPABLE: 0 -> ALLOW, 1 -> KILL_PROCESS, (1<<32) -> KILL_PROCESS
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [PR_SET_DUMPABLE as u64, 0, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [PR_SET_DUMPABLE as u64, 1, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [PR_SET_DUMPABLE as u64, 1u64 << 32, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // PR_GET_DUMPABLE, PR_GET_MDWE, PR_SET_NAME, PR_GET_NAME -> ALLOW
        for opt in [PR_GET_DUMPABLE, PR_GET_MDWE, PR_SET_NAME, PR_GET_NAME] {
            assert_eq!(
                evaluate_bpf(
                    &prog,
                    &mk_data(libc::SYS_prctl as u32, [opt as u64, 0, 0, 0, 0, 0])
                )
                .unwrap(),
                libc::SECCOMP_RET_ALLOW
            );
        }

        // PR_SET_MDWE (65) -> EPERM (and upper-word bypass -> KILL_PROCESS)
        assert_eq!(
            evaluate_bpf(&prog, &mk_data(libc::SYS_prctl as u32, [65, 1, 0, 0, 0, 0])).unwrap(),
            seccomp_ret_errno(libc::EPERM)
        );
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(libc::SYS_prctl as u32, [(1u64 << 32) | 65, 1, 0, 0, 0, 0])
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // 64-bit upper-word bypass on allowed option -> KILL_PROCESS
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [(1u64 << 32) | (PR_GET_MDWE as u64), 0, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(
                    libc::SYS_prctl as u32,
                    [(1u64 << 32) | (PR_GET_DUMPABLE as u64), 0, 0, 0, 0, 0]
                )
            )
            .unwrap(),
            libc::SECCOMP_RET_KILL_PROCESS
        );

        // Unapproved prctl option (e.g., PR_SET_TIMERSLACK = 29, PR_GET_NO_NEW_PRIVS = 39) -> EPERM
        assert_eq!(
            evaluate_bpf(&prog, &mk_data(libc::SYS_prctl as u32, [29, 0, 0, 0, 0, 0])).unwrap(),
            seccomp_ret_errno(libc::EPERM)
        );
        assert_eq!(
            evaluate_bpf(&prog, &mk_data(libc::SYS_prctl as u32, [39, 0, 0, 0, 0, 0])).unwrap(),
            seccomp_ret_errno(libc::EPERM)
        );
    }

    #[test]
    fn test_stage1_default_deny_allowlist_and_prlimit64_policy() {
        let prog = build_stage1_filter().unwrap();

        // All 22 unallowlisted dangerous/non-essential syscalls -> KILL_PROCESS
        for nr in [
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_reboot,
            libc::SYS_kexec_load,
            libc::SYS_kcmp,
            libc::SYS_personality,
            libc::SYS_perf_event_open,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_keyctl,
            libc::SYS_open_by_handle_at,
            libc::SYS_pidfd_open,
            libc::SYS_pidfd_getfd,
            libc::SYS_pidfd_send_signal,
            libc::SYS_mq_open,
            libc::SYS_msgget,
            libc::SYS_semget,
            libc::SYS_modify_ldt,
        ] {
            assert_eq!(
                evaluate_bpf(&prog, &mk_data(nr as u32, [0; 6])).unwrap(),
                libc::SECCOMP_RET_KILL_PROCESS,
                "Expected KILL_PROCESS for unallowlisted syscall {nr}"
            );
        }

        // prlimit64: read-only self-query (pid==0, new_limit==0) -> ALLOW; mutation or other pid -> KILL_PROCESS
        assert_eq!(
            evaluate_bpf(
                &prog,
                &mk_data(libc::SYS_prlimit64 as u32, [0, 7, 0, 0x1000, 0, 0])
            )
            .unwrap(),
            libc::SECCOMP_RET_ALLOW
        );
        for bad_args in [
            [1, 7, 0, 0x1000, 0, 0],
            [1u64 << 32, 7, 0, 0x1000, 0, 0],
            [0, 7, 0x2000, 0, 0, 0],
            [0, 7, 1u64 << 32, 0, 0, 0],
        ] {
            assert_eq!(
                evaluate_bpf(&prog, &mk_data(libc::SYS_prlimit64 as u32, bad_args)).unwrap(),
                libc::SECCOMP_RET_KILL_PROCESS,
                "Expected KILL_PROCESS for non-readonly prlimit64 args {bad_args:?}"
            );
        }
    }
}
