/*
 * Aurora OS Worker Native Sealing Extension (aurora_seal)
 *
 * Exposes post-exec process hardening primitives for worker/bootstrap.py:
 * - set_nondumpable(): re-locks PR_SET_DUMPABLE(0) after execve() and verifies PR_GET_DUMPABLE == 0.
 * - get_dumpable(): inspects PR_GET_DUMPABLE.
 * - apply_stage2_seal(): installs permanent default-deny Seccomp Stage 2 BPF allowlist
 *   with TSYNC (SECCOMP_RET_KILL_PROCESS default), conforming to SEC-REQ-05 and ADR-004
 *   (x86_64 Linux only). Permanently kills execve, execveat, prlimit64, wrong architecture,
 *   x32 syscalls, and all unallowlisted syscalls, while returning EPERM for SYS_seccomp and
 *   the documented socket/SCM_RIGHTS/io_uring/W^X-alias/introspection exception set, and
 *   ENOSYS for SYS_clone3.
 *
 * Built against Python Stable ABI (Py_LIMITED_API 0x030A0000).
 * Never calls PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS, or PR_SET_SECCOMP
 * (which Stage 1 Seccomp explicitly denies with EPERM).
 */

#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030A0000
#include <Python.h>

#if !defined(__x86_64__)
#error "aurora_seal Stage 2 Seccomp-BPF filter requires x86_64 (AUDIT_ARCH_X86_64)"
#endif

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif

#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#define AURORA_X32_SYSCALL_BIT 0x40000000U
#define STAGE2_MAX_INSNS 256

static pthread_mutex_t g_seal_mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_stage2_sealed = 0;

/*
 * Explicit EPERM exception set (cumulative with Stage 1).
 * Preserves clean EPERM semantics for network/SCM_RIGHTS/io_uring/memory-alias/introspection
 * probes and prevents any subsequent SYS_seccomp call from replacing or relaxing filters.
 */
static const unsigned int STAGE2_EPERM_SYSCALLS[] = {
    __NR_seccomp,
    __NR_socket,
    __NR_socketpair,
    __NR_connect,
    __NR_bind,
    __NR_listen,
    __NR_accept,
    __NR_accept4,
    __NR_sendmsg,
    __NR_sendmmsg,
    __NR_recvmsg,
    __NR_recvmmsg,
    __NR_io_uring_setup,
    __NR_io_uring_enter,
    __NR_io_uring_register,
    __NR_memfd_create,
    __NR_shmget,
    __NR_shmat,
    __NR_shmctl,
    __NR_pkey_mprotect,
    __NR_pkey_alloc,
    __NR_ptrace,
    __NR_bpf,
    __NR_process_vm_writev,
    __NR_process_vm_readv,
    __NR_userfaultfd,
};

/*
 * Measured Stage 2 steady-state allowlist (x86_64 Linux 6.8, Python 3.12.3).
 * Explicitly EXCLUDES execve, execveat, prlimit64, fork, vfork, unshare, setns,
 * mount/umount2/pivot_root/chroot, setuid/setgid, reboot/kexec_load, kcmp, personality,
 * perf_event_open, keyring syscalls, open_by_handle_at, pidfd_*, mq_open, SysV IPC,
 * modify_ldt, and all other unallowlisted syscalls -> SECCOMP_RET_KILL_PROCESS.
 * SYS_clone and SYS_prctl remain strictly argument-filtered by cumulative Stage 1.
 */
static const unsigned int STAGE2_ALLOW_SYSCALLS[] = {
    /* Process / identity / lifecycle (no execve, no execveat, no prlimit64) */
    __NR_exit,
    __NR_exit_group,
    __NR_getpid,
    __NR_getppid,
    __NR_getuid,
    __NR_geteuid,
    __NR_getgid,
    __NR_getegid,
    __NR_gettid,
    __NR_kill,
    __NR_tgkill,
    /* Threading & prctl (argument-enforced cumulatively by Stage 1) */
    __NR_clone,
    __NR_prctl,
    /* Memory & TLS */
    __NR_brk,
    __NR_mmap,
    __NR_mprotect,
    __NR_munmap,
    __NR_madvise,
    __NR_arch_prctl,
    __NR_set_tid_address,
    __NR_set_robust_list,
    __NR_rseq,
    /* File/dir I/O & metadata (Landlock enforces exact path permissions) */
    __NR_read,
    __NR_write,
    __NR_pread64,
    __NR_pwrite64,
    __NR_readv,
    __NR_writev,
    __NR_openat,
    __NR_close,
    __NR_lseek,
    __NR_fstat,
    __NR_newfstatat,
    __NR_stat,
    __NR_lstat,
    __NR_statx,
    __NR_statfs,
    __NR_fstatfs,
    __NR_getdents64,
    __NR_readlink,
    __NR_readlinkat,
    __NR_access,
    __NR_faccessat,
    __NR_faccessat2,
    __NR_getcwd,
    __NR_dup,
    __NR_dup2,
    __NR_dup3,
    __NR_fcntl,
    __NR_ioctl,
    __NR_mkdir,
    __NR_mkdirat,
    __NR_unlink,
    __NR_unlinkat,
    __NR_rmdir,
    __NR_rename,
    __NR_renameat,
    __NR_renameat2,
    /* Signals, timers, scheduling, RNG, and scalar IPC on inherited FD 0 */
    __NR_futex,
    __NR_rt_sigaction,
    __NR_rt_sigprocmask,
    __NR_rt_sigreturn,
    __NR_sigaltstack,
    __NR_poll,
    __NR_ppoll,
    __NR_epoll_create1,
    __NR_epoll_ctl,
    __NR_epoll_wait,
    __NR_epoll_pwait,
    __NR_clock_gettime,
    __NR_nanosleep,
    __NR_clock_nanosleep,
    __NR_sched_getaffinity,
    __NR_sched_yield,
    __NR_getrandom,
    __NR_getsockname,
    __NR_getpeername,
    __NR_recvfrom,
    __NR_sendto,
    __NR_shutdown,
};

static PyObject *
aurora_seal_set_nondumpable(PyObject *self, PyObject *args)
{
    (void)self;
    (void)args;

    if (prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) != 0) {
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }

    int dumpable = prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
    if (dumpable < 0) {
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }
    if (dumpable != 0) {
        PyErr_Format(
            PyExc_RuntimeError,
            "PR_GET_DUMPABLE returned %d after PR_SET_DUMPABLE(0), expected 0",
            dumpable
        );
        return NULL;
    }

    return PyLong_FromLong(0L);
}

static PyObject *
aurora_seal_get_dumpable(PyObject *self, PyObject *args)
{
    (void)self;
    (void)args;

    int dumpable = prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
    if (dumpable < 0) {
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }

    return PyLong_FromLong((long)dumpable);
}

static int
build_stage2_filter(struct sock_filter *out, size_t max_insns, unsigned short *out_len)
{
    const size_t n_eperm = sizeof(STAGE2_EPERM_SYSCALLS) / sizeof(STAGE2_EPERM_SYSCALLS[0]);
    const size_t n_allow = sizeof(STAGE2_ALLOW_SYSCALLS) / sizeof(STAGE2_ALLOW_SYSCALLS[0]);
    /*
     * Layout:
     *   [0] ld   arch
     *   [1] jeq  AUDIT_ARCH_X86_64 -> +0, else -> ret_kill
     *   [2] ld   nr
     *   [3] jset X32_SYSCALL_BIT   -> ret_kill, else -> +0
     *   [4] jeq  __NR_clone3       -> ret_enosys, else -> +0
     *   [5 .. 5+n_eperm-1] jeq eperm[i] -> ret_eperm
     *   [5+n_eperm .. 5+n_eperm+n_allow-1] jeq allow[i] -> ret_allow
     *   [ret_kill]   ret SECCOMP_RET_KILL_PROCESS
     *   [ret_enosys] ret SECCOMP_RET_ERRNO | ENOSYS
     *   [ret_eperm]  ret SECCOMP_RET_ERRNO | EPERM
     *   [ret_allow]  ret SECCOMP_RET_ALLOW
     */
    const size_t ret_kill_idx = 5 + n_eperm + n_allow;
    const size_t ret_enosys_idx = ret_kill_idx + 1;
    const size_t ret_eperm_idx = ret_kill_idx + 2;
    const size_t ret_allow_idx = ret_kill_idx + 3;
    const size_t total = ret_kill_idx + 4;

    if (total > max_insns || total > 255) {
        return -1;
    }

    size_t pc = 0;
    out[pc++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, arch)
    );
    out[pc] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, (unsigned char)(ret_kill_idx - (pc + 1))
    );
    pc++;

    out[pc++] = (struct sock_filter)BPF_STMT(
        BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, nr)
    );
    out[pc] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JSET | BPF_K, AURORA_X32_SYSCALL_BIT, (unsigned char)(ret_kill_idx - (pc + 1)), 0
    );
    pc++;

    out[pc] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)__NR_clone3, (unsigned char)(ret_enosys_idx - (pc + 1)), 0
    );
    pc++;

    for (size_t i = 0; i < n_eperm; i++) {
        out[pc] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, STAGE2_EPERM_SYSCALLS[i], (unsigned char)(ret_eperm_idx - (pc + 1)), 0
        );
        pc++;
    }

    for (size_t i = 0; i < n_allow; i++) {
        out[pc] = (struct sock_filter)BPF_JUMP(
            BPF_JMP | BPF_JEQ | BPF_K, STAGE2_ALLOW_SYSCALLS[i], (unsigned char)(ret_allow_idx - (pc + 1)), 0
        );
        pc++;
    }

    out[pc++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
    out[pc++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
    out[pc++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    out[pc++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    if (pc != total) {
        return -1;
    }

    *out_len = (unsigned short)total;
    return 0;
}

static PyObject *
aurora_seal_apply_stage2_seal(PyObject *self, PyObject *args)
{
    (void)self;
    (void)args;

    struct sock_filter stage2_filter[STAGE2_MAX_INSNS];
    unsigned short filter_len = 0;
    if (build_stage2_filter(stage2_filter, STAGE2_MAX_INSNS, &filter_len) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "Failed to assemble Stage 2 Seccomp-BPF allowlist");
        return NULL;
    }

    int lock_rc = pthread_mutex_lock(&g_seal_mutex);
    if (lock_rc != 0) {
        errno = lock_rc;
        PyErr_SetFromErrno(PyExc_OSError);
        return NULL;
    }

    if (atomic_load_explicit(&g_stage2_sealed, memory_order_acquire) == 1) {
        pthread_mutex_unlock(&g_seal_mutex);
        return PyLong_FromLong(0L);
    }

    struct sock_fprog prog = {
        .len = filter_len,
        .filter = stage2_filter,
    };

    errno = 0;
    long ret = syscall(
        SYS_seccomp,
        (unsigned long)SECCOMP_SET_MODE_FILTER,
        (unsigned long)SECCOMP_FILTER_FLAG_TSYNC,
        &prog
    );
    int saved_errno = errno;

    if (ret != 0) {
        pthread_mutex_unlock(&g_seal_mutex);
        if (ret < 0) {
            errno = saved_errno;
            PyErr_SetFromErrno(PyExc_OSError);
        } else {
            PyErr_Format(
                PyExc_RuntimeError,
                "seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC) failed on thread tid=%ld",
                ret
            );
        }
        return NULL;
    }

    atomic_store_explicit(&g_stage2_sealed, 1, memory_order_release);
    pthread_mutex_unlock(&g_seal_mutex);

    return PyLong_FromLong(0L);
}

static PyMethodDef aurora_seal_methods[] = {
    {
        "set_nondumpable",
        aurora_seal_set_nondumpable,
        METH_NOARGS,
        "Set PR_SET_DUMPABLE(0) and verify PR_GET_DUMPABLE == 0."
    },
    {
        "get_dumpable",
        aurora_seal_get_dumpable,
        METH_NOARGS,
        "Return current PR_GET_DUMPABLE value."
    },
    {
        "apply_stage2_seal",
        aurora_seal_apply_stage2_seal,
        METH_NOARGS,
        "Install permanent default-deny Seccomp Stage 2 allowlist filter with TSYNC."
    },
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef aurora_seal_module = {
    PyModuleDef_HEAD_INIT,
    "aurora_seal",
    "Aurora OS native post-exec worker sealing module.",
    -1,
    aurora_seal_methods,
    NULL,
    NULL,
    NULL,
    NULL
};

PyMODINIT_FUNC
PyInit_aurora_seal(void)
{
    return PyModule_Create(&aurora_seal_module);
}
