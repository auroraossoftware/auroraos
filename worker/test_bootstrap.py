"""Focused Gate 2 tests for worker/bootstrap.py and worker/main.py stdio IPC.

All tests execute worker/bootstrap.py inside disposable child processes against
a temporary staged application bundle so neither the test runner nor the host
shell ever installs Seccomp Stage 2 or sets PR_SET_DUMPABLE(0).
"""

import ctypes
import errno
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
import unittest

from worker.protocol import CURRENT_PROTOCOL_VERSION

WORKER_DIR = os.path.dirname(os.path.abspath(__file__))
SEAL_SO_PATH = os.path.join(WORKER_DIR, "aurora_seal.so")
CANONICAL_PYTHON = "/usr/bin/python3"

BOOT_PRE_SEAL_READY = b"\x01"
BOOT_RELEASE_SEAL = b"\x02"
BOOT_ACK_SEALED = b"\x03"

PR_SET_NO_NEW_PRIVS = 38
_LIBC = ctypes.CDLL("libc.so.6", use_errno=True)


def _python_bin() -> str:
    return CANONICAL_PYTHON if os.path.exists(CANONICAL_PYTHON) else sys.executable


def _compile_test_seal_so(out_path: str, c_source: str) -> None:
    include_dir = sysconfig.get_path("include")
    if not include_dir:
        raise RuntimeError("Failed to determine Python include directory")
    src_path = out_path + ".c"
    with open(src_path, "w", encoding="utf-8") as f:
        f.write(c_source)
    subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-O2",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{include_dir}",
            "-shared",
            src_path,
            "-o",
            out_path,
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def _stage_bundle(
    tmp_dir: str,
    seal_so_source: str | None = SEAL_SO_PATH,
    main_py_content: str | None = None,
) -> tuple[str, str, str]:
    worker_dir = os.path.join(tmp_dir, "worker")
    os.makedirs(worker_dir, exist_ok=True)
    for fname in ("__init__.py", "bootstrap.py", "protocol.py"):
        shutil.copy2(os.path.join(WORKER_DIR, fname), os.path.join(worker_dir, fname))
    if main_py_content is None:
        shutil.copy2(os.path.join(WORKER_DIR, "main.py"), os.path.join(worker_dir, "main.py"))
    else:
        with open(os.path.join(worker_dir, "main.py"), "w", encoding="utf-8") as f:
            f.write(main_py_content)
    if seal_so_source is not None:
        shutil.copy2(seal_so_source, os.path.join(worker_dir, "aurora_seal.so"))
    return tmp_dir, worker_dir, os.path.join(worker_dir, "bootstrap.py")


class DisposableBootstrapProcess:
    """Manages a disposable child running bootstrap.py with controlled FD 0 and FD 5."""

    def __init__(
        self,
        script_path: str,
        flags: tuple[str, ...] = ("-I", "-S", "-B"),
        provide_fd5: bool = True,
        occupy_fd3: bool = False,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.ipc_parent, ipc_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        if provide_fd5:
            self.fd5_parent, fd5_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        else:
            self.fd5_parent, fd5_child = None, None

        self.stdout_r, stdout_w = os.pipe()
        self.stderr_r, stderr_w = os.pipe()
        extra_r, extra_w = os.pipe() if occupy_fd3 else (None, None)

        env = {
            "PYTHONUNBUFFERED": "1",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
        }
        if extra_env:
            env.update(extra_env)

        py = _python_bin()
        argv = [py, *flags, script_path]

        self.pid = os.fork()
        if self.pid == 0:
            try:
                _LIBC.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)

                # Stage FDs >= 20 first to prevent aliasing with 0, 1, 2, 3, 5.
                os.dup2(ipc_child.fileno(), 20)
                os.dup2(stdout_w, 21)
                os.dup2(stderr_w, 22)
                if fd5_child is not None:
                    os.dup2(fd5_child.fileno(), 23)
                if extra_r is not None:
                    os.dup2(extra_r, 24)

                os.dup2(20, 0)
                os.dup2(21, 1)
                os.dup2(22, 2)
                if fd5_child is not None:
                    os.dup2(23, 5)
                if extra_r is not None:
                    os.dup2(24, 3)

                if fd5_child is None:
                    os.closerange(4 if extra_r is not None else 3, 6)
                else:
                    os.closerange(4 if extra_r is not None else 3, 5)
                os.closerange(6, 65536)

                os.execve(py, argv, env)
            except BaseException:
                os._exit(127)

        ipc_child.close()
        if fd5_child is not None:
            fd5_child.close()
        os.close(stdout_w)
        os.close(stderr_w)
        if extra_r is not None:
            os.close(extra_r)
        if extra_w is not None:
            os.close(extra_w)

        self.ipc_parent.settimeout(5.0)
        if self.fd5_parent is not None:
            self.fd5_parent.settimeout(5.0)
        self._exit_status: int | None = None

    def recv_fd5(self, n: int = 16) -> bytes:
        assert self.fd5_parent is not None
        return self.fd5_parent.recv(n)

    def send_fd5(self, data: bytes) -> None:
        assert self.fd5_parent is not None
        self.fd5_parent.sendall(data)

    def close_fd5(self) -> None:
        if self.fd5_parent is not None:
            self.fd5_parent.close()
            self.fd5_parent = None

    def wait(self, timeout: float = 5.0) -> int:
        if self._exit_status is not None:
            return self._exit_status
        deadline = time.monotonic() + timeout
        while True:
            waited_pid, status = os.waitpid(self.pid, os.WNOHANG)
            if waited_pid == self.pid:
                if os.WIFEXITED(status):
                    self._exit_status = os.WEXITSTATUS(status)
                elif os.WIFSIGNALED(status):
                    self._exit_status = -os.WTERMSIG(status)
                else:
                    self._exit_status = status
                return self._exit_status
            if time.monotonic() >= deadline:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
                raise TimeoutError(f"Child process {self.pid} timed out")
            time.sleep(0.01)

    def read_outputs(self) -> tuple[str, str]:
        def _drain(fd: int) -> str:
            chunks = []
            while True:
                data = os.read(fd, 4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode("utf-8", errors="replace")

        return _drain(self.stdout_r), _drain(self.stderr_r)

    def cleanup(self) -> None:
        if self._exit_status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                self.wait(timeout=2.0)
            except Exception:
                pass
        for sock in (self.ipc_parent, self.fd5_parent):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        for fd in (self.stdout_r, self.stderr_r):
            try:
                os.close(fd)
            except Exception:
                pass


def _do_ipc_handshake_and_noop_turn(ipc_sock: socket.socket) -> dict:
    f = ipc_sock.makefile("rwb", buffering=0)
    try:
        hs = {
            "type": "handshake",
            "protocol_version": CURRENT_PROTOCOL_VERSION,
            "daemon_version": "0.1.0",
        }
        f.write((json.dumps(hs) + "\n").encode("utf-8"))
        resp_raw = f.readline()
        if not resp_raw:
            raise AssertionError("EOF waiting for handshake_response")
        resp = json.loads(resp_raw.decode("utf-8").strip())
        if resp.get("type") != "handshake_response" or resp.get("status") != "ready":
            raise AssertionError(f"Unexpected handshake response: {resp}")

        turn = {
            "type": "request_turn",
            "protocol_version": CURRENT_PROTOCOL_VERSION,
            "turn_id": "turn-gate2-1",
            "prompt": "noop direct_reply",
            "available_capabilities": [],
        }
        f.write((json.dumps(turn) + "\n").encode("utf-8"))
        comp_raw = f.readline()
        if not comp_raw:
            raise AssertionError("EOF waiting for complete_turn")
        return json.loads(comp_raw.decode("utf-8").strip())
    finally:
        f.close()


class TestBootstrapGate2(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_startup_ordering_blocks_before_release_and_seals_before_import(self):
        marker_path = os.path.join(self.tmp_dir.name, "import_events.json")
        probe_main = f"""
import errno
import json
import os
import sys

import aurora_seal

fd5_closed = False
try:
    os.fstat(5)
except OSError as exc:
    fd5_closed = (exc.errno == errno.EBADF)

main_mod = sys.modules["__main__"]
strong_ref_ok = getattr(main_mod, "_AURORA_SEAL_MODULE", None) is sys.modules.get("aurora_seal")

# Confirm Seccomp Stage 2 blocks subsequent SYS_seccomp with EPERM.
import ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]
class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(SockFilter))]
insn = (SockFilter * 1)(SockFilter(0x06, 0, 0, 0x7FFF0000))
prog = SockFprog(1, insn)
ctypes.set_errno(0)
seccomp_rc = libc.syscall(ctypes.c_long(317), ctypes.c_ulong(1), ctypes.c_ulong(1), ctypes.byref(prog))
seccomp_errno = ctypes.get_errno()

payload = {{
    "import_ns": __import__("time").monotonic_ns(),
    "fd5_closed": fd5_closed,
    "dumpable": aurora_seal.get_dumpable(),
    "strong_ref_ok": strong_ref_ok,
    "seccomp_rc": seccomp_rc,
    "seccomp_errno": seccomp_errno,
    "argv": None,
}}

with open({marker_path!r}, "w", encoding="utf-8") as f:
    json.dump(payload, f)

def main(argv=None):
    payload["argv"] = argv
    payload["main_ns"] = __import__("time").monotonic_ns()
    with open({marker_path!r}, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return 0
"""
        _, _, boot_script = _stage_bundle(self.tmp_dir.name, main_py_content=probe_main)
        proc = DisposableBootstrapProcess(boot_script)
        try:
            # 1. Wait for 0x01 while bootstrap blocks awaiting 0x02.
            tok1 = proc.recv_fd5()
            self.assertEqual(tok1, BOOT_PRE_SEAL_READY)

            # Give child a moment to ensure it stays blocked and does not import worker.main.
            time.sleep(0.05)
            self.assertFalse(os.path.exists(marker_path), "worker.main imported before BOOT_RELEASE_SEAL")
            with open(f"/proc/{proc.pid}/maps", "r", encoding="utf-8") as maps_file:
                maps_text = maps_file.read()
            self.assertNotIn("aurora_seal.so", maps_text)

            # 2. Release seal and verify 0x03 -> FD 5 EOF before worker.main imports.
            proc.send_fd5(BOOT_RELEASE_SEAL)
            tok3 = proc.recv_fd5()
            self.assertEqual(tok3, BOOT_ACK_SEALED)
            eof = proc.recv_fd5()
            self.assertEqual(eof, b"")
            ack_eof_ns = time.monotonic_ns()

            rc = proc.wait()
            stdout, stderr = proc.read_outputs()
            self.assertEqual(rc, 0, msg=f"stdout={stdout!r}, stderr={stderr!r}")

            with open(marker_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertTrue(data["fd5_closed"], "FD 5 must be closed before worker.main imports")
            self.assertEqual(data["dumpable"], 0)
            self.assertTrue(data["strong_ref_ok"])
            self.assertEqual(data["seccomp_rc"], -1)
            self.assertEqual(data["seccomp_errno"], errno.EPERM)
            self.assertEqual(data["argv"], ["--stdio-ipc"])
            self.assertGreaterEqual(data["import_ns"], ack_eof_ns - 50_000_000)
            self.assertGreaterEqual(data["main_ns"], data["import_ns"])
        finally:
            proc.cleanup()

    def test_successful_full_bootstrap_stage2_and_stdio_ipc_handshake(self):
        _, _, boot_script = _stage_bundle(self.tmp_dir.name)
        proc = DisposableBootstrapProcess(boot_script)
        try:
            self.assertEqual(proc.recv_fd5(), BOOT_PRE_SEAL_READY)
            proc.send_fd5(BOOT_RELEASE_SEAL)
            self.assertEqual(proc.recv_fd5(), BOOT_ACK_SEALED)
            self.assertEqual(proc.recv_fd5(), b"")
            proc.close_fd5()

            comp = _do_ipc_handshake_and_noop_turn(proc.ipc_parent)
            self.assertEqual(comp["type"], "complete_turn")
            self.assertEqual(comp["status"], "success")
            self.assertIn("Direct worker response", comp["response_text"])

            # Closing IPC socket cleanly ends worker loop with exit code 0.
            proc.ipc_parent.close()
            rc = proc.wait()
            stdout, stderr = proc.read_outputs()
            self.assertEqual(rc, 0, msg=f"stdout={stdout!r}, stderr={stderr!r}")
        finally:
            proc.cleanup()

    def test_successful_bootstrap_does_not_assume_socket_fromfd_returns_fd3(self):
        _, _, boot_script = _stage_bundle(self.tmp_dir.name)
        # Occupy FD 3 so socket.fromfd(0, ...) cannot receive FD 3.
        proc = DisposableBootstrapProcess(boot_script, occupy_fd3=True)
        try:
            self.assertEqual(proc.recv_fd5(), BOOT_PRE_SEAL_READY)
            proc.send_fd5(BOOT_RELEASE_SEAL)
            self.assertEqual(proc.recv_fd5(), BOOT_ACK_SEALED)
            self.assertEqual(proc.recv_fd5(), b"")
            proc.close_fd5()

            comp = _do_ipc_handshake_and_noop_turn(proc.ipc_parent)
            self.assertEqual(comp["status"], "success")
            proc.ipc_parent.close()
            self.assertEqual(proc.wait(), 0)
        finally:
            proc.cleanup()

    def test_stage2_kills_execve_after_bootstrap_seal(self):
        exec_main = f"""
import os
def main(argv=None):
    os.execve({CANONICAL_PYTHON!r}, [{CANONICAL_PYTHON!r}, "-c", "import sys; sys.exit(42)"], {{}})
    return 0
"""
        _, _, boot_script = _stage_bundle(self.tmp_dir.name, main_py_content=exec_main)
        proc = DisposableBootstrapProcess(boot_script)
        try:
            self.assertEqual(proc.recv_fd5(), BOOT_PRE_SEAL_READY)
            proc.send_fd5(BOOT_RELEASE_SEAL)
            self.assertEqual(proc.recv_fd5(), BOOT_ACK_SEALED)
            self.assertEqual(proc.recv_fd5(), b"")
            proc.close_fd5()

            rc = proc.wait()
            self.assertEqual(rc, -signal.SIGSYS)
        finally:
            proc.cleanup()

    def test_sigterm_exits_143_on_real_worker_and_runs_cleanup(self):
        # 1. Verify SIGTERM against unmodified worker/main.py exits with 143 and closes IPC cleanly.
        _, _, boot_script = _stage_bundle(self.tmp_dir.name)
        proc = DisposableBootstrapProcess(boot_script)
        try:
            self.assertEqual(proc.recv_fd5(), BOOT_PRE_SEAL_READY)
            proc.send_fd5(BOOT_RELEASE_SEAL)
            self.assertEqual(proc.recv_fd5(), BOOT_ACK_SEALED)
            self.assertEqual(proc.recv_fd5(), b"")
            proc.close_fd5()

            f = proc.ipc_parent.makefile("rwb", buffering=0)
            f.write(
                (json.dumps({
                    "type": "handshake",
                    "protocol_version": CURRENT_PROTOCOL_VERSION,
                    "daemon_version": "0.1.0",
                }) + "\n").encode("utf-8")
            )
            resp = json.loads(f.readline().decode("utf-8").strip())
            self.assertEqual(resp["status"], "ready")

            os.kill(proc.pid, signal.SIGTERM)
            self.assertEqual(f.readline(), b"")
            f.close()

            rc = proc.wait()
            stdout, stderr = proc.read_outputs()
            self.assertEqual(rc, 143, msg=f"stdout={stdout!r}, stderr={stderr!r}")
        finally:
            proc.cleanup()

        # 2. Verify normal cleanup behavior (atexit + finally) executes before exit 143.
        cleanup_dir = os.path.join(self.tmp_dir.name, "cleanup_bundle")
        os.makedirs(cleanup_dir, exist_ok=True)
        cleanup_marker = os.path.join(self.tmp_dir.name, "cleanup_done")
        with open(os.path.join(WORKER_DIR, "main.py"), "r", encoding="utf-8") as src_f:
            real_main_src = src_f.read()
        wrapped_main_src = real_main_src + f"""
import atexit as _test_atexit

def _record_cleanup():
    with open({cleanup_marker!r}, "w", encoding="utf-8") as cf:
        cf.write("atexit_cleaned\\n")

_test_atexit.register(_record_cleanup)
_orig_main = main

def main(args=None):
    try:
        return _orig_main(args)
    finally:
        with open({cleanup_marker!r} + ".finally", "w", encoding="utf-8") as ff:
            ff.write("finally_cleaned\\n")
"""
        _, _, boot_script_2 = _stage_bundle(cleanup_dir, main_py_content=wrapped_main_src)
        proc2 = DisposableBootstrapProcess(boot_script_2)
        try:
            self.assertEqual(proc2.recv_fd5(), BOOT_PRE_SEAL_READY)
            proc2.send_fd5(BOOT_RELEASE_SEAL)
            self.assertEqual(proc2.recv_fd5(), BOOT_ACK_SEALED)
            self.assertEqual(proc2.recv_fd5(), b"")
            proc2.close_fd5()

            f2 = proc2.ipc_parent.makefile("rwb", buffering=0)
            f2.write(
                (json.dumps({
                    "type": "handshake",
                    "protocol_version": CURRENT_PROTOCOL_VERSION,
                    "daemon_version": "0.1.0",
                }) + "\n").encode("utf-8")
            )
            resp2 = json.loads(f2.readline().decode("utf-8").strip())
            self.assertEqual(resp2["status"], "ready")

            os.kill(proc2.pid, signal.SIGTERM)
            self.assertEqual(f2.readline(), b"")
            f2.close()

            rc2 = proc2.wait()
            self.assertEqual(rc2, 143)
            self.assertTrue(os.path.exists(cleanup_marker))
            self.assertTrue(os.path.exists(cleanup_marker + ".finally"))
        finally:
            proc2.cleanup()

    def _assert_fail_closed_after_release(
        self,
        seal_so_source: str | None,
        mutate_bundle=None,
        expect_pre_seal_ready: bool = True,
    ) -> str:
        marker_path = os.path.join(self.tmp_dir.name, "should_never_import")
        probe_main = f"""
with open({marker_path!r}, "w", encoding="utf-8") as f:
    f.write("IMPORTED")
def main(argv=None):
    return 0
"""
        _, worker_dir, boot_script = _stage_bundle(
            self.tmp_dir.name,
            seal_so_source=seal_so_source,
            main_py_content=probe_main,
        )
        if mutate_bundle is not None:
            mutate_bundle(worker_dir)

        proc = DisposableBootstrapProcess(boot_script)
        try:
            if expect_pre_seal_ready:
                self.assertEqual(proc.recv_fd5(), BOOT_PRE_SEAL_READY)
                proc.send_fd5(BOOT_RELEASE_SEAL)
                # Must never send BOOT_ACK_SEALED (0x03).
                tail = proc.recv_fd5()
                self.assertEqual(tail, b"", msg=f"Unexpected FD 5 data after failure: {tail!r}")
            rc = proc.wait()
            _, stderr = proc.read_outputs()
            self.assertNotEqual(rc, 0)
            self.assertFalse(os.path.exists(marker_path), "worker.main imported despite failure")
            return stderr
        finally:
            proc.cleanup()

    def test_fail_closed_missing_aurora_seal_so(self):
        stderr = self._assert_fail_closed_after_release(seal_so_source=None)
        self.assertIn("Fatal startup failure", stderr)

    def test_fail_closed_symlinked_aurora_seal_so(self):
        def symlink_seal(worker_dir: str) -> None:
            os.symlink(SEAL_SO_PATH, os.path.join(worker_dir, "aurora_seal.so"))

        stderr = self._assert_fail_closed_after_release(seal_so_source=None, mutate_bundle=symlink_seal)
        self.assertIn("regular non-symlink file", stderr)

    def test_fail_closed_corrupted_aurora_seal_so(self):
        def write_garbage(worker_dir: str) -> None:
            with open(os.path.join(worker_dir, "aurora_seal.so"), "wb") as f:
                f.write(b"\x7fELFnot_a_valid_shared_object")

        stderr = self._assert_fail_closed_after_release(seal_so_source=None, mutate_bundle=write_garbage)
        self.assertIn("Fatal startup failure", stderr)

    def test_fail_closed_abi_incompatible_aurora_seal_so(self):
        bad_abi_so = os.path.join(self.tmp_dir.name, "bad_abi.so")
        _compile_test_seal_so(
            bad_abi_so,
            """
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030A0000
#include <Python.h>
static PyObject *wrong_fn(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(0); }
static PyMethodDef methods[] = {{"wrong_fn", wrong_fn, METH_NOARGS, ""}, {NULL, NULL, 0, NULL}};
static struct PyModuleDef mod = {PyModuleDef_HEAD_INIT, "aurora_seal", "", -1, methods, NULL, NULL, NULL, NULL};
PyMODINIT_FUNC PyInit_aurora_seal(void) { return PyModule_Create(&mod); }
""",
        )
        stderr = self._assert_fail_closed_after_release(seal_so_source=bad_abi_so)
        self.assertIn("Fatal startup failure", stderr)

    def test_fail_closed_init_exception_clears_sys_modules_and_strong_ref(self):
        failing_init_so = os.path.join(self.tmp_dir.name, "fail_init.so")
        _compile_test_seal_so(
            failing_init_so,
            """
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030A0000
#include <Python.h>
PyMODINIT_FUNC PyInit_aurora_seal(void) {
    PyErr_SetString(PyExc_ImportError, "simulated native init failure");
    return NULL;
}
""",
        )
        # Exercise _load_aurora_seal directly inside a disposable child to inspect sys.modules & ref.
        _, worker_dir, _ = _stage_bundle(self.tmp_dir.name, seal_so_source=failing_init_so)
        seal_path = os.path.join(worker_dir, "aurora_seal.so")
        script = f"""
import sys
sys.path.insert(0, {worker_dir!r})
import bootstrap
try:
    bootstrap._load_aurora_seal({seal_path!r})
except ImportError:
    pass
else:
    raise AssertionError("Expected ImportError")
assert "aurora_seal" not in sys.modules, sys.modules.keys()
assert bootstrap._AURORA_SEAL_MODULE is None
print("CLEANUP_OK")
"""
        res = subprocess.run([_python_bin(), "-I", "-S", "-B", "-c", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("CLEANUP_OK", res.stdout)

        # Also exercise full bootstrap process failing closed with this extension.
        stderr = self._assert_fail_closed_after_release(seal_so_source=failing_init_so)
        self.assertIn("Fatal startup failure", stderr)

    def test_fail_closed_set_nondumpable_failure(self):
        fail_nondump_so = os.path.join(self.tmp_dir.name, "fail_nondump.so")
        _compile_test_seal_so(
            fail_nondump_so,
            """
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030A0000
#include <Python.h>
static PyObject *set_nondumpable(PyObject *s, PyObject *a) {
    (void)s; (void)a;
    PyErr_SetString(PyExc_OSError, "simulated set_nondumpable failure");
    return NULL;
}
static PyObject *get_dumpable(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(1); }
static PyObject *apply_stage2_seal(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(0); }
static PyMethodDef methods[] = {
    {"set_nondumpable", set_nondumpable, METH_NOARGS, ""},
    {"get_dumpable", get_dumpable, METH_NOARGS, ""},
    {"apply_stage2_seal", apply_stage2_seal, METH_NOARGS, ""},
    {NULL, NULL, 0, NULL}
};
static struct PyModuleDef mod = {PyModuleDef_HEAD_INIT, "aurora_seal", "", -1, methods, NULL, NULL, NULL, NULL};
PyMODINIT_FUNC PyInit_aurora_seal(void) { return PyModule_Create(&mod); }
""",
        )
        stderr = self._assert_fail_closed_after_release(seal_so_source=fail_nondump_so)
        self.assertIn("simulated set_nondumpable failure", stderr)

    def test_fail_closed_get_dumpable_nonzero(self):
        nonzero_dump_so = os.path.join(self.tmp_dir.name, "nonzero_dump.so")
        _compile_test_seal_so(
            nonzero_dump_so,
            """
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030A0000
#include <Python.h>
static PyObject *set_nondumpable(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(0); }
static PyObject *get_dumpable(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(1); }
static PyObject *apply_stage2_seal(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(0); }
static PyMethodDef methods[] = {
    {"set_nondumpable", set_nondumpable, METH_NOARGS, ""},
    {"get_dumpable", get_dumpable, METH_NOARGS, ""},
    {"apply_stage2_seal", apply_stage2_seal, METH_NOARGS, ""},
    {NULL, NULL, 0, NULL}
};
static struct PyModuleDef mod = {PyModuleDef_HEAD_INIT, "aurora_seal", "", -1, methods, NULL, NULL, NULL, NULL};
PyMODINIT_FUNC PyInit_aurora_seal(void) { return PyModule_Create(&mod); }
""",
        )
        stderr = self._assert_fail_closed_after_release(seal_so_source=nonzero_dump_so)
        self.assertIn("Expected get_dumpable() == 0", stderr)

    def test_fail_closed_stage2_installation_failure(self):
        fail_stage2_so = os.path.join(self.tmp_dir.name, "fail_stage2.so")
        _compile_test_seal_so(
            fail_stage2_so,
            """
#define PY_SSIZE_T_CLEAN
#define Py_LIMITED_API 0x030A0000
#include <Python.h>
static PyObject *set_nondumpable(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(0); }
static PyObject *get_dumpable(PyObject *s, PyObject *a) { (void)s; (void)a; return PyLong_FromLong(0); }
static PyObject *apply_stage2_seal(PyObject *s, PyObject *a) {
    (void)s; (void)a;
    PyErr_SetString(PyExc_RuntimeError, "simulated stage2 TSYNC failure");
    return NULL;
}
static PyMethodDef methods[] = {
    {"set_nondumpable", set_nondumpable, METH_NOARGS, ""},
    {"get_dumpable", get_dumpable, METH_NOARGS, ""},
    {"apply_stage2_seal", apply_stage2_seal, METH_NOARGS, ""},
    {NULL, NULL, 0, NULL}
};
static struct PyModuleDef mod = {PyModuleDef_HEAD_INIT, "aurora_seal", "", -1, methods, NULL, NULL, NULL, NULL};
PyMODINIT_FUNC PyInit_aurora_seal(void) { return PyModule_Create(&mod); }
""",
        )
        stderr = self._assert_fail_closed_after_release(seal_so_source=fail_stage2_so)
        self.assertIn("simulated stage2 TSYNC failure", stderr)

    def test_fail_closed_missing_or_invalid_release_token(self):
        marker_path = os.path.join(self.tmp_dir.name, "should_never_import")
        probe_main = f"""
with open({marker_path!r}, "w", encoding="utf-8") as f:
    f.write("IMPORTED")
def main(argv=None):
    return 0
"""
        _, _, boot_script = _stage_bundle(self.tmp_dir.name, main_py_content=probe_main)

        for bad_release in (None, b"\x99", b"\x03", b"\x02\x00"):
            proc = DisposableBootstrapProcess(boot_script)
            try:
                self.assertEqual(proc.recv_fd5(), BOOT_PRE_SEAL_READY)
                if bad_release is None:
                    proc.close_fd5()
                else:
                    proc.send_fd5(bad_release)
                    self.assertEqual(proc.recv_fd5(), b"")
                rc = proc.wait()
                self.assertNotEqual(rc, 0)
                self.assertFalse(os.path.exists(marker_path))
            finally:
                proc.cleanup()

    def test_fail_closed_broken_fd5(self):
        marker_path = os.path.join(self.tmp_dir.name, "should_never_import")
        probe_main = f"""
with open({marker_path!r}, "w", encoding="utf-8") as f:
    f.write("IMPORTED")
def main(argv=None):
    return 0
"""
        _, _, boot_script = _stage_bundle(self.tmp_dir.name, main_py_content=probe_main)
        # 1. FD 5 closed / not provided at all.
        proc = DisposableBootstrapProcess(boot_script, provide_fd5=False)
        try:
            rc = proc.wait()
            _, stderr = proc.read_outputs()
            self.assertNotEqual(rc, 0)
            self.assertIn("Fatal startup failure", stderr)
            self.assertFalse(os.path.exists(marker_path))
        finally:
            proc.cleanup()

        # 2. FD 5 peer closed before bootstrap writes 0x01.
        proc2 = DisposableBootstrapProcess(boot_script, provide_fd5=True)
        try:
            proc2.close_fd5()
            rc = proc2.wait()
            self.assertNotEqual(rc, 0)
            self.assertFalse(os.path.exists(marker_path))
        finally:
            proc2.cleanup()

    def test_fail_closed_failed_boot_ack_sealed_write(self):
        marker_path = os.path.join(self.tmp_dir.name, "should_never_import")
        probe_main = f"""
with open({marker_path!r}, "w", encoding="utf-8") as f:
    f.write("IMPORTED")
def main(argv=None):
    return 0
"""
        _, _, boot_script = _stage_bundle(self.tmp_dir.name, main_py_content=probe_main)
        proc = DisposableBootstrapProcess(boot_script)
        try:
            self.assertEqual(proc.recv_fd5(), BOOT_PRE_SEAL_READY)
            proc.send_fd5(BOOT_RELEASE_SEAL)
            # Close supervisor end of FD 5 immediately so writing 0x03 fails with EPIPE.
            proc.close_fd5()
            rc = proc.wait()
            _, stderr = proc.read_outputs()
            self.assertNotEqual(rc, 0)
            self.assertIn("Fatal startup failure", stderr)
            self.assertFalse(os.path.exists(marker_path))
        finally:
            proc.cleanup()

    def test_fail_closed_without_required_interpreter_flags_or_with_dirty_sys_path(self):
        marker_path = os.path.join(self.tmp_dir.name, "should_never_import")
        probe_main = f"""
with open({marker_path!r}, "w", encoding="utf-8") as f:
    f.write("IMPORTED")
def main(argv=None):
    return 0
"""
        _, worker_dir, boot_script = _stage_bundle(self.tmp_dir.name, main_py_content=probe_main)

        for flags in ((), ("-S", "-B"), ("-I", "-B"), ("-I", "-S")):
            proc = DisposableBootstrapProcess(boot_script, flags=flags)
            try:
                rc = proc.wait()
                _, stderr = proc.read_outputs()
                self.assertNotEqual(rc, 0, msg=f"flags={flags}")
                self.assertIn("Fatal startup failure", stderr)
                self.assertFalse(os.path.exists(marker_path))
            finally:
                proc.cleanup()

        # Verify dirty sys.path (e.g. /tmp or app_dir) is rejected before FD 5 or imports.
        dirty_check = f"""
import sys
sys.path.insert(0, {worker_dir!r})
import bootstrap
sys.path.append("/tmp")
try:
    bootstrap._verify_initial_sys_path({self.tmp_dir.name!r}, {worker_dir!r})
except RuntimeError:
    print("DIRTY_SYS_PATH_REJECTED")
else:
    raise AssertionError("Expected dirty sys.path rejection")
"""
        res = subprocess.run([_python_bin(), "-I", "-S", "-B", "-c", dirty_check], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("DIRTY_SYS_PATH_REJECTED", res.stdout)

    def test_worker_main_stdio_ipc_uses_fd0_even_with_env_and_rejects_non_socket(self):
        repo_root = os.path.dirname(WORKER_DIR)
        ipc_sup, ipc_wrk = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        py = _python_bin()
        env = {"AURORA_AI_IPC_FD": "999"}
        proc = subprocess.Popen(
            [py, "-m", "worker.main", "--stdio-ipc"],
            stdin=ipc_wrk,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=repo_root,
            env=env,
        )
        ipc_wrk.close()
        try:
            comp = _do_ipc_handshake_and_noop_turn(ipc_sup)
            self.assertEqual(comp["status"], "success")
            ipc_sup.close()
            rc = proc.wait(timeout=5)
            self.assertEqual(rc, 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
            proc.stdout.close()
            proc.stderr.close()
            try:
                ipc_sup.close()
            except Exception:
                pass

        # Non-socket stdin (/dev/null) with --stdio-ipc must fail cleanly with exit code 1.
        bad_res = subprocess.run(
            [py, "-m", "worker.main", "--stdio-ipc"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            cwd=repo_root,
            timeout=5,
        )
        self.assertEqual(bad_res.returncode, 1)
        self.assertIn("Failed to initialize IPC socket from FD 0", bad_res.stderr)


if __name__ == "__main__":
    unittest.main()
