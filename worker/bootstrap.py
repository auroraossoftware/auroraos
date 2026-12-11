"""Aurora OS Trusted Python Worker Bootstrap (M10c Phase 4).

Production entrypoint invoked as:
    /usr/bin/python3 -I -S -B /app/worker/bootstrap.py

Executes the two-phase FD 5 sealing barrier before importing any application code:
1. Verify isolated interpreter flags (-I -S -B) and stdlib-only sys.path.
2. Send BOOT_PRE_SEAL_READY (0x01) on FD 5 and block awaiting BOOT_RELEASE_SEAL (0x02).
3. Load aurora_seal.so via importlib.util with normal sys.modules semantics and retain
   a strong process-lifetime module reference (cleaning up on failure).
4. Re-lock PR_SET_DUMPABLE(0), verify get_dumpable() == 0, and install Seccomp Stage 2.
5. Register the PID 1 SIGTERM handler (exit status 143).
6. Send BOOT_ACK_SEALED (0x03) on FD 5 and close FD 5.
7. Only after sealing and FD 5 closure, append the application root to sys.path,
   import worker.main, and run worker.main.main(["--stdio-ipc"]).
"""

import importlib.util
import os
import signal
import stat
import sys
import sysconfig

BOOT_FD = 5
BOOT_PRE_SEAL_READY = b"\x01"
BOOT_RELEASE_SEAL = b"\x02"
BOOT_ACK_SEALED = b"\x03"

EXPECTED_SEAL_EXPORTS = ["apply_stage2_seal", "get_dumpable", "set_nondumpable"]

# Strong process-lifetime reference to the native sealing extension.
_AURORA_SEAL_MODULE = None


def _is_under_or_equal(path: str, parent: str) -> bool:
    """Return True if path equals parent or is located strictly inside parent."""
    if parent == os.sep:
        return path == os.sep
    parent_norm = parent.rstrip(os.sep)
    return path == parent_norm or path.startswith(parent_norm + os.sep)


def _verify_interpreter_flags() -> None:
    """Ensure Python started with -I -S -B isolation flags."""
    if sys.flags.isolated != 1:
        raise RuntimeError(f"Python must run in isolated mode (-I); isolated={sys.flags.isolated}")
    if sys.flags.no_site != 1:
        raise RuntimeError(f"Python must disable site initialization (-S); no_site={sys.flags.no_site}")
    if sys.flags.dont_write_bytecode != 1:
        raise RuntimeError(
            f"Python must disable bytecode writing (-B); dont_write_bytecode={sys.flags.dont_write_bytecode}"
        )


def _verify_initial_sys_path(app_dir: str, worker_dir: str) -> None:
    """Ensure sys.path contains only standard-library paths before sealing."""
    if not sys.path:
        raise RuntimeError("sys.path is unexpectedly empty")

    stdlib_raw = sysconfig.get_path("stdlib")
    platstdlib_raw = sysconfig.get_path("platstdlib")
    if not stdlib_raw or not platstdlib_raw:
        raise RuntimeError("Unable to determine Python stdlib paths")

    stdlib_dir = os.path.realpath(stdlib_raw)
    platstdlib_dir = os.path.realpath(platstdlib_raw)
    stdlib_zip = os.path.realpath(
        os.path.join(
            os.path.dirname(stdlib_dir),
            f"python{sys.version_info.major}{sys.version_info.minor}.zip",
        )
    )

    real_app_dir = os.path.realpath(app_dir)
    real_worker_dir = os.path.realpath(worker_dir)
    real_cwd = os.path.realpath(os.getcwd())

    forbidden_roots = (
        "/app",
        real_app_dir,
        real_worker_dir,
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        real_cwd,
    )

    for entry in sys.path:
        if not isinstance(entry, str) or not entry or not os.path.isabs(entry):
            raise RuntimeError(f"Non-absolute or empty sys.path entry before seal: {entry!r}")

        resolved = os.path.realpath(entry)
        parts = resolved.split(os.sep)
        if "site-packages" in parts or "dist-packages" in parts or ".local" in parts:
            raise RuntimeError(f"Third-party package path in sys.path before seal: {entry!r}")

        for forbidden in forbidden_roots:
            if _is_under_or_equal(resolved, forbidden):
                raise RuntimeError(f"Forbidden path in sys.path before seal: {entry!r}")

        in_stdlib = (
            resolved == stdlib_zip
            or _is_under_or_equal(resolved, stdlib_dir)
            or _is_under_or_equal(resolved, platstdlib_dir)
        )
        if not in_stdlib:
            raise RuntimeError(f"Unexpected non-stdlib sys.path entry before seal: {entry!r}")


def _resolve_bundle_paths() -> tuple[str, str, str]:
    """Resolve and validate the trusted worker directory, app root, and aurora_seal.so path."""
    script_abspath = os.path.abspath(__file__)
    if os.path.islink(script_abspath):
        raise RuntimeError(f"Bootstrap script must not be a symlink: {script_abspath}")

    worker_dir = os.path.dirname(script_abspath)
    if os.path.islink(worker_dir) or os.path.basename(worker_dir) != "worker":
        raise RuntimeError(f"Invalid bootstrap worker directory: {worker_dir}")

    app_dir = os.path.dirname(worker_dir)
    seal_path = os.path.join(worker_dir, "aurora_seal.so")
    return app_dir, worker_dir, seal_path


def _send_exact_token(fd: int, token: bytes, label: str) -> None:
    """Write a single-byte protocol token to fd, failing closed on short write or error."""
    written = os.write(fd, token)
    if written != len(token):
        raise OSError(f"Short write sending {label} on FD {fd}: wrote {written} of {len(token)} bytes")


def _await_release_seal(fd: int) -> None:
    """Block on fd awaiting exactly BOOT_RELEASE_SEAL (0x02)."""
    received = os.read(fd, 64)
    if received != BOOT_RELEASE_SEAL:
        if not received:
            raise RuntimeError(f"Unexpected EOF on FD {fd} while awaiting BOOT_RELEASE_SEAL")
        raise RuntimeError(
            f"Unexpected token on FD {fd} while awaiting BOOT_RELEASE_SEAL: {received!r}"
        )


def _load_aurora_seal(seal_path: str):
    """Load aurora_seal.so via importlib.util with sys.modules registration and cleanup on failure."""
    global _AURORA_SEAL_MODULE

    if "aurora_seal" in sys.modules:
        raise RuntimeError("aurora_seal is already registered in sys.modules before bootstrap load")

    st = os.lstat(seal_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Native seal module must be a regular non-symlink file: {seal_path}")

    spec = importlib.util.spec_from_file_location("aurora_seal", seal_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to construct module spec for {seal_path}")

    module = importlib.util.module_from_spec(spec)
    sys.modules["aurora_seal"] = module
    _AURORA_SEAL_MODULE = module
    try:
        spec.loader.exec_module(module)
        for name in EXPECTED_SEAL_EXPORTS:
            if not callable(getattr(module, name, None)):
                raise ImportError(f"aurora_seal missing required callable '{name}'")
        exported = sorted(name for name in dir(module) if not name.startswith("__"))
        if exported != EXPECTED_SEAL_EXPORTS:
            raise ImportError(f"aurora_seal exported unexpected symbols: {exported}")
    except BaseException:
        sys.modules.pop("aurora_seal", None)
        _AURORA_SEAL_MODULE = None
        module = None
        raise

    return module


def _apply_security_seal(seal_module) -> None:
    """Apply PR_SET_DUMPABLE(0), verify PR_GET_DUMPABLE == 0, and install Seccomp Stage 2."""
    nondump_rc = seal_module.set_nondumpable()
    if type(nondump_rc) is not int or nondump_rc != 0:
        raise RuntimeError(f"set_nondumpable() returned invalid value: {nondump_rc!r}")

    dumpable = seal_module.get_dumpable()
    if type(dumpable) is not int or dumpable != 0:
        raise RuntimeError(f"Expected get_dumpable() == 0 after sealing, got {dumpable!r}")

    stage2_rc = seal_module.apply_stage2_seal()
    if type(stage2_rc) is not int or stage2_rc != 0:
        raise RuntimeError(f"apply_stage2_seal() returned invalid value: {stage2_rc!r}")


def _handle_sigterm(signum: int, frame: object) -> None:
    """PID 1 SIGTERM handler exiting cleanly with status 143."""
    del signum, frame
    sys.exit(143)


def _register_sigterm_handler() -> None:
    """Install the PID 1 SIGTERM handler prior to application import."""
    signal.signal(signal.SIGTERM, _handle_sigterm)


def bootstrap() -> int:
    """Execute the pre-application sealing barrier and hand off to worker.main."""
    try:
        _verify_interpreter_flags()
        app_dir, worker_dir, seal_path = _resolve_bundle_paths()
        _verify_initial_sys_path(app_dir, worker_dir)

        if "worker" in sys.modules or "worker.main" in sys.modules:
            raise RuntimeError("Application module imported prior to sealing")

        os.fstat(BOOT_FD)
        _send_exact_token(BOOT_FD, BOOT_PRE_SEAL_READY, "BOOT_PRE_SEAL_READY")
        _await_release_seal(BOOT_FD)

        seal_module = _load_aurora_seal(seal_path)
        _apply_security_seal(seal_module)
        _register_sigterm_handler()

        _send_exact_token(BOOT_FD, BOOT_ACK_SEALED, "BOOT_ACK_SEALED")
        os.close(BOOT_FD)
    except SystemExit:
        raise
    except BaseException as exc:
        print(f"[bootstrap] Fatal startup failure: {exc}", file=sys.stderr)
        return 1

    if "worker" in sys.modules or "worker.main" in sys.modules:
        print("[bootstrap] Fatal startup failure: worker.main imported before handoff", file=sys.stderr)
        return 1

    if app_dir not in sys.path:
        sys.path.append(app_dir)

    import worker.main

    return worker.main.main(["--stdio-ipc"])


if __name__ == "__main__":
    sys.exit(bootstrap())
