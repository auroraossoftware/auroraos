"""Focused Gate 1 tests for the native aurora_seal C extension.

All irreversible state transitions (PR_SET_DUMPABLE(0), PR_SET_NO_NEW_PRIVS(1),
and Seccomp Stage 2 installation) execute strictly inside disposable child
processes so the test runner and host shell remain completely unaffected.
"""

import os
import signal
import subprocess
import sys
import unittest

WORKER_DIR = os.path.dirname(os.path.abspath(__file__))
SEAL_SO_PATH = os.path.join(WORKER_DIR, "aurora_seal.so")
CANONICAL_PYTHON = "/usr/bin/python3"


def _run_disposable(script: str) -> subprocess.CompletedProcess:
    py = CANONICAL_PYTHON if os.path.exists(CANONICAL_PYTHON) else sys.executable
    return subprocess.run(
        [py, "-I", "-S", "-B", "-c", script],
        capture_output=True,
        text=True,
        timeout=10,
    )


class TestAuroraSealNativeExtension(unittest.TestCase):
    def test_loads_in_isolated_canonical_python_and_exposes_exact_api(self):
        script = f"""
import importlib.util
spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
exported = sorted(n for n in dir(mod) if not n.startswith("__"))
assert exported == ["apply_stage2_seal", "get_dumpable", "set_nondumpable"], exported
print("API_OK")
"""
        res = _run_disposable(script)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("API_OK", res.stdout)

    def test_set_nondumpable_and_get_dumpable_in_disposable_child(self):
        script = f"""
import importlib.util
spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
before = mod.get_dumpable()
assert before in (0, 1), before
ret = mod.set_nondumpable()
assert ret == 0, ret
after = mod.get_dumpable()
assert after == 0, after
print("DUMPABLE_OK")
"""
        res = _run_disposable(script)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("DUMPABLE_OK", res.stdout)

    def test_apply_stage2_seal_fails_closed_without_no_new_privs(self):
        import ctypes

        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        nnp = libc.prctl(39, 0, 0, 0, 0)  # PR_GET_NO_NEW_PRIVS
        if nnp == 1:
            self.skipTest("parent environment already enforces PR_GET_NO_NEW_PRIVS == 1")

        script = f"""
import ctypes, importlib.util
libc = ctypes.CDLL("libc.so.6", use_errno=True)
assert libc.prctl(39, 0, 0, 0, 0) == 0

spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

for attempt in (1, 2):
    try:
        mod.apply_stage2_seal()
    except OSError:
        pass
    else:
        raise AssertionError(f"apply_stage2_seal unexpectedly succeeded on attempt {{attempt}} without NNP")
print("FAIL_CLOSED_NO_NNP_OK")
"""
        res = _run_disposable(script)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("FAIL_CLOSED_NO_NNP_OK", res.stdout)

    def test_apply_stage2_seal_fails_closed_on_tsync_divergent_thread_nonzero_return(self):
        script = f"""
import ctypes, importlib.util, threading

class SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]

class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(SockFilter)),
    ]

libc = ctypes.CDLL("libc.so.6", use_errno=True)
PR_SET_NO_NEW_PRIVS = 38
SYS_seccomp = 317
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_RET_ALLOW = 0x7FFF0000
BPF_RET_K = 0x06

assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0

spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

ready = threading.Event()
stop = threading.Event()

def divergent_thread():
    insn = (SockFilter * 1)(SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))
    prog = SockFprog(1, insn)
    # Install a filter on this thread ONLY (flags=0) so TSYNC from main thread diverges
    rc = libc.syscall(
        ctypes.c_long(SYS_seccomp),
        ctypes.c_ulong(SECCOMP_SET_MODE_FILTER),
        ctypes.c_ulong(0),
        ctypes.byref(prog),
    )
    assert rc == 0, f"thread seccomp(0) failed: {{rc}}"
    ready.set()
    stop.wait(timeout=5.0)

t = threading.Thread(target=divergent_thread)
t.start()
assert ready.wait(timeout=5.0)

try:
    for attempt in (1, 2):
        try:
            mod.apply_stage2_seal()
        except RuntimeError as exc:
            assert "tid=" in str(exc), str(exc)
        else:
            raise AssertionError(f"apply_stage2_seal unexpectedly succeeded on attempt {{attempt}} despite TSYNC divergence")
finally:
    stop.set()
    t.join(timeout=5.0)

print("TSYNC_FAIL_CLOSED_OK")
"""
        res = _run_disposable(script)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("TSYNC_FAIL_CLOSED_OK", res.stdout)

    def test_stage2_kills_direct_execve_without_fork(self):
        script = f"""
import ctypes, importlib.util, os
libc = ctypes.CDLL("libc.so.6", use_errno=True)
PR_SET_NO_NEW_PRIVS = 38
assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0

spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert mod.set_nondumpable() == 0
assert mod.get_dumpable() == 0
assert mod.apply_stage2_seal() == 0

os.execve({CANONICAL_PYTHON!r}, [{CANONICAL_PYTHON!r}, "-c", "import sys; sys.exit(42)"], {{}})
"""
        res = _run_disposable(script)
        self.assertEqual(
            res.returncode,
            -signal.SIGSYS,
            msg=f"Expected -SIGSYS, got rc={res.returncode}, stdout={res.stdout}, stderr={res.stderr}",
        )

    def test_stage2_kills_direct_execveat_via_fd_without_fork(self):
        script = f"""
import ctypes, importlib.util, os
libc = ctypes.CDLL("libc.so.6", use_errno=True)
PR_SET_NO_NEW_PRIVS = 38
assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0

spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert mod.set_nondumpable() == 0
assert mod.apply_stage2_seal() == 0

fd = os.open({CANONICAL_PYTHON!r}, os.O_RDONLY)
os.execve(fd, [{CANONICAL_PYTHON!r}, "-c", "import sys; sys.exit(42)"], {{}})
"""
        res = _run_disposable(script)
        self.assertEqual(
            res.returncode,
            -signal.SIGSYS,
            msg=f"Expected -SIGSYS, got rc={res.returncode}, stdout={res.stdout}, stderr={res.stderr}",
        )

    def test_stage2_kills_direct_ctypes_execveat_at_fdcwd_without_fork(self):
        script = f"""
import ctypes, importlib.util
libc = ctypes.CDLL("libc.so.6", use_errno=True)
PR_SET_NO_NEW_PRIVS = 38
SYS_execveat = 322
AT_FDCWD = -100
assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0

spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert mod.set_nondumpable() == 0
assert mod.apply_stage2_seal() == 0

path = ctypes.c_char_p({CANONICAL_PYTHON!r}.encode("utf-8"))
argv = (ctypes.c_char_p * 2)(path, None)
envp = (ctypes.c_char_p * 1)(None)
libc.syscall(
    ctypes.c_long(SYS_execveat),
    ctypes.c_int(AT_FDCWD),
    path,
    argv,
    envp,
    ctypes.c_int(0),
)
"""
        res = _run_disposable(script)
        self.assertEqual(
            res.returncode,
            -signal.SIGSYS,
            msg=f"Expected -SIGSYS from SYS_execveat, got rc={res.returncode}, stdout={res.stdout}, stderr={res.stderr}",
        )

    def test_stage2_blocks_subsequent_seccomp_with_eperm_and_preserves_idempotency(self):
        script = f"""
import ctypes, errno, importlib.util

class SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]

class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_uint16),
        ("filter", ctypes.POINTER(SockFilter)),
    ]

libc = ctypes.CDLL("libc.so.6", use_errno=True)
PR_SET_NO_NEW_PRIVS = 38
SYS_seccomp = 317
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_TSYNC = 1
SECCOMP_RET_ALLOW = 0x7FFF0000
BPF_RET_K = 0x06

assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0

spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert mod.set_nondumpable() == 0
assert mod.get_dumpable() == 0
assert mod.apply_stage2_seal() == 0
# Repeated in-process call must be safely idempotent (returning 0)
assert mod.apply_stage2_seal() == 0

# Raw SYS_seccomp with a valid sock_fprog must return -1 with EPERM
insn = (SockFilter * 1)(SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))
prog = SockFprog(1, insn)
ctypes.set_errno(0)
ret = libc.syscall(
    ctypes.c_long(SYS_seccomp),
    ctypes.c_ulong(SECCOMP_SET_MODE_FILTER),
    ctypes.c_ulong(SECCOMP_FILTER_FLAG_TSYNC),
    ctypes.byref(prog),
)
err = ctypes.get_errno()
assert ret == -1, f"expected -1 from subsequent seccomp, got {{ret}}"
assert err == errno.EPERM, f"expected EPERM ({{errno.EPERM}}), got {{err}}"
print("SECCOMP_EPERM_AND_IDEMPOTENT_OK")
"""
        res = _run_disposable(script)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("SECCOMP_EPERM_AND_IDEMPOTENT_OK", res.stdout)

    def test_stage2_kills_x32_abi_syscall(self):
        script = f"""
import ctypes, importlib.util
libc = ctypes.CDLL("libc.so.6", use_errno=True)
PR_SET_NO_NEW_PRIVS = 38
assert libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0

spec = importlib.util.spec_from_file_location("aurora_seal", {SEAL_SO_PATH!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert mod.set_nondumpable() == 0
assert mod.apply_stage2_seal() == 0

X32_BIT = 0x40000000
SYS_getpid = 39
libc.syscall(ctypes.c_long(X32_BIT | SYS_getpid))
"""
        res = _run_disposable(script)
        self.assertEqual(
            res.returncode,
            -signal.SIGSYS,
            msg=f"Expected -SIGSYS on x32 syscall, got rc={res.returncode}, stderr={res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
