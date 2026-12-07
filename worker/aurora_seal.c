/*
 * Aurora OS Worker Native Sealing Extension (aurora_seal)
 *
 * Exposes post-exec process hardening primitives for worker/bootstrap.py:
 * - set_nondumpable(): re-locks PR_SET_DUMPABLE(0) after execve() and verifies PR_GET_DUMPABLE == 0.
 * - get_dumpable(): inspects PR_GET_DUMPABLE.
 * - apply_stage2_seal(): installs permanent Seccomp Stage 2 BPF filter with TSYNC
 *   killing SYS_execve, SYS_execveat, wrong architecture, and x32 syscalls, and
 *   denying subsequent SYS_seccomp calls with EPERM.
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

static pthread_mutex_t g_seal_mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_stage2_sealed = 0;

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

static PyObject *
aurora_seal_apply_stage2_seal(PyObject *self, PyObject *args)
{
    (void)self;
    (void)args;

    /*
     * Stage 2 cumulative Seccomp-BPF program:
     *   [0] ld   seccomp_data.arch
     *   [1] jeq  AUDIT_ARCH_X86_64 -> [2], else -> [7] (KILL_PROCESS)
     *   [2] ld   seccomp_data.nr
     *   [3] jset X32_SYSCALL_BIT   -> [7] (KILL_PROCESS), else -> [4]
     *   [4] jeq  __NR_execve       -> [7] (KILL_PROCESS), else -> [5]
     *   [5] jeq  __NR_execveat     -> [7] (KILL_PROCESS), else -> [6]
     *   [6] jeq  __NR_seccomp      -> [8] (EPERM),        else -> [9] (ALLOW)
     *   [7] ret  SECCOMP_RET_KILL_PROCESS
     *   [8] ret  SECCOMP_RET_ERRNO | EPERM
     *   [9] ret  SECCOMP_RET_ALLOW
     */
    static struct sock_filter stage2_filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, AURORA_X32_SYSCALL_BIT, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)__NR_execve, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)__NR_execveat, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)__NR_seccomp, 1, 2),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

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
        .len = (unsigned short)(sizeof(stage2_filter) / sizeof(stage2_filter[0])),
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
        "Install permanent Seccomp Stage 2 filter with TSYNC."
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
