# Milestone 10c Plan: Sandbox Implementation

* **Plan Status:** Approved
* **Execution Status:** Complete & Accepted — Phases 1–4 Complete & Accepted (Phase 4 Gates 0–3, 4a, 4b, & 4c Complete and Accepted)
* **Authorization Note:** Phases 1, 2, and 3 have passed all documented acceptance criteria (Phase 3 Final Acceptance recorded 2026-12-07 at revision `0bd9183a9a94d2f119d085ef09c3d9a8f692c8b4`). Within Phase 4, Gates 0–3 are complete and Gate 3 is formally accepted (2026-12-11), Gate 4a (`crates/aurora-ai` configuration, `resolve_app_dir()`, launcher preflight validation, and `--app-dir` CLI wiring) is formally accepted (2026-12-11 on baseline `8dfb809c47d9b6fb451561ed6ebffad8bd28c6a2` with Gate 4a working-tree changes), Gate 4b (`WorkerSupervisor` production `--mode production` launch, bidirectional FD 5 sealing barrier, Event 2c/3c checks, shared `handshake_timeout`, buffered IPC handshake, and corrective readiness hardening) is formally accepted (**2026-12-14** on baseline `83197c0bb2a55b1dfdb2c72b97c0f457c6784d9a` with Gate 4b working-tree changes), and **Gate 4c** (`crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs` and live CloudLab end-to-end production sandbox verification) is formally accepted (**2026-12-19** on baseline `ea8019edc2541481a5047bc0f91746c79c5a3410` — see Section 6.0c below; no production source changes were made). All M10c phases and gates are complete; Milestone 10d (adversarial testing and security audit) remains planned.
* **Date:** 2026-11-23
* **Last Updated:** 2026-12-19
* **Authoritative Architecture Context:**
  - [ADR-001: Core Daemon Language, Initial Worker Runtime, and Process Boundary](../../decisions/0001-core-daemon-and-worker-runtime-architecture.md)
  - [ADR-002: Capability and Permission Architecture](../../decisions/0002-capability-and-permission-architecture.md)
  - [ADR-003: Anonymous Socketpair IPC Transport](../../decisions/0003-socketpair-ipc-transport.md)
  - [ADR-004: Operating-System-Level Sandboxing and Confinement for AI Worker Processes](../../decisions/0004-worker-os-sandboxing-and-process-isolation.md)
  - [Milestone 10b Sandbox Architecture and Design Specification](../../architecture/m10b-sandbox-design.md)
  - [AI Worker Threat Model](../../security/worker-threat-model.md)
  - [Worker Security & Sandbox Requirements](../../security/worker-sandbox-requirements.md)
  - [Milestone 10a Plan](m10a-plan.md)
  - [Milestone 10b Plan](m10b-plan.md)
  - [Aurora OS Implementation Roadmap](../../roadmap.md)

---

## 1. Executive Summary & Security Invariant

Milestone 10c implements the accepted Option C sandbox architecture ([ADR-004](../../decisions/0004-worker-os-sandboxing-and-process-isolation.md)) and the authoritative design specification ([`docs/architecture/m10b-sandbox-design.md`](../../architecture/m10b-sandbox-design.md)) in production-grade code.

The governing **Milestone 10 Security Invariant** is:

> **"If the Python AI worker is completely compromised, it must not gain unrestricted access to the host system. It must operate within an explicitly defined, operating-system-enforced security boundary."**

### 1.1 Scope and Production Status Qualifications
- **Implementation Scope (M10c)**: Milestone 10c builds, integrates, and verifies the trusted native launcher, kernel security enforcement (Landlock + Seccomp Stage 1 & 2), cgroup v2 resource containment, and the isolated Python bootstrap runtime.
- **Verification Scope (M10d)**: Milestone 10d remains formally responsible for comprehensive adversarial penetration testing, exploit simulation, and external security auditing. Completion of Milestone 10c implements the architecture but **does not claim independent production security certification** prior to M10d completion.
- **Controlled Test Workloads**: Phase 1 and Phase 2 test suites may use controlled, lightweight dummy probe child processes to verify primitive boundaries. Actual AI application workloads are **strictly prohibited** from executing as production workers until all four mandatory sandbox phases are completed and integrated.

---

## 2. Phased Implementation Structure

To maintain absolute architectural safety, Milestone 10c proceeds across four strictly sequential phases:

```mermaid
flowchart TD
    P1["Phase 1: Native Trusted Launcher<br>- Standalone Rust launcher crate<br>- Namespaces (User, Net, Mount, PID)<br>- Cgroup gate pause -> Fork worker child (PID 1)<br>- Privileged setup: Rootfs, procfs (subset=pid) & pivot_root<br>- Detach old root -> Purge 5 cap sets (CAP_SETPCAP last)<br>- NoNewPrivs & Dumpable(0) -> Re-arm PDEATHSIG -> pdeath sync<br>- Explicit SIGTERM forwarding -> Proxy reaper"]
    
    P2["Phase 2: Kernel Security Enforcement<br>- Version-aware Landlock (ABI v4 baseline; ABI v5 ioctl & v6 scopes)<br>- Scoped execution strictly to python3/ld-linux<br>- Seccomp Stage 1 pre-exec filter<br>- clone3 ENOSYS & clone thread check<br>- Deny unshare, setns, fork, vfork, PR_SET_PDEATHSIG, nonzero PR_SET_DUMPABLE<br>- Permit PR_GET_DUMPABLE & PR_SET_DUMPABLE(0)"]
    
    P3["Phase 3: Supervisor & Resource Integration<br>- Surgical launcher FD/sync/sandbox-root/rlimit updates<br>- Cgroup v2 (systemd >= 253 scope or delegated subtree)<br>- Gate + bounded FD 3 sync + FD 5 reserved<br>- Joined stderr thread, M9 preservation & fixed test harness"]
    
    P4["Phase 4: Python Bootstrap Integration<br>- Isolated invocation: python3 -I -S -B /app/worker/bootstrap.py<br>- Canonical /app/worker bundle & TOCTOU validation<br>- Bidirectional FD 5 barrier (0x01 -> exe verify -> 0x02 -> seal -> 0x03)<br>- Native aurora_seal C extension (Stage 2 + Dumpable(0))<br>- SIGTERM handler & FD 0 IPC handshake"]

    P1 --> P2 --> P3 --> P4
```

No phase may begin until the preceding phase satisfies all acceptance criteria and passes verification tests.

---

## 3. Phase 1 — Native Trusted Launcher

### 3.1 Objectives
1. Construct the standalone native Rust executable `aurora-worker-launcher` in `crates/aurora-worker-launcher`.
2. Implement rootless Linux namespaces: `CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWNS`, `CLONE_NEWPID`.
3. Establish UID/GID mapping (container UID/GID 1000) with mandatory `setgroups` denial.
4. Enforce strict capability, cgroup gate, and lifecycle ordering, distinguishing launcher setup privileges from the final worker privilege state:
   - **Step 1 (Namespaces & ID Mapping)**: Unshare user, net, and mount namespaces. Deny `setgroups`, write `uid_map` and `gid_map` mapping host UID/GID to container UID/GID 1000. Unshare PID namespace (`CLONE_NEWPID`).
   - **Step 2 (Cgroup Startup Gate Pause)**: Before forking the worker child, the launcher pauses at the FD 4 startup gate (`read(gate_read, 1)`). The supervisor places the launcher PID into the per-worker cgroup (systemd transient scope or delegated cgroup subtree), confirms active controllers, and releases the gate by writing token `0x01` (`GATE_CONTINUE`). The launcher reads the token and closes FD 4.
   - **Step 3 (Worker Child Fork — PID 1 in ns)**: The launcher calls `fork()`. The first child process created after `CLONE_NEWPID` unsharing is born as **PID 1** in the new PID namespace. Crucially, the worker child automatically **inherits the already-established cgroup placement and resource constraints** from the launcher.
   - **Step 4 (Child Privileged Rootfs & Procfs Construction)**:
     - Worker child unshares an independent mount namespace (`unshare(CLONE_NEWNS)` with `MS_REC | MS_PRIVATE`).
     - Retains user-namespace-scoped setup capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_CHROOT`, `CAP_SETPCAP`).
     - Assembles sandbox root tmpfs (`size=64M,mode=0755,nosuid,nodev`).
     - Constructs mount directory skeleton (`/usr`, `/lib`, `/lib64`, `/bin`, `/dev`, `/proc`, `/tmp`, `/app`, `/put_old`).
     - Mounts read-only bind mounts on `/usr`, `/lib`, `/lib64`, and `/app`: preferred `mount_setattr(2)` with `AT_RECURSIVE` enforcing `MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV` without clearing existing restrictive attributes. On older kernels lacking `mount_setattr(2)`, the compatibility fallback must enumerate all mounts within the bound subtree, individually remount each mount enforcing `MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV | MS_NOSUID` while preserving all existing non-conflicting per-mount restrictions (never weakening existing `MS_NOEXEC` or `MS_NOSYMFOLLOW` protections), and verify every resulting mount—never claiming or relying on `MS_REC` as a recursive-remount mechanism. Strict mode must fail closed if the complete set of mount restrictions across the subtree cannot be preserved and verified.
     - Mounts minimal `/dev` tmpfs (`/dev/null` R/W, `/dev/zero` RO, `/dev/urandom` RO, symlink `random -> urandom`).
     - Mounts scratch storage at `/tmp` (`size=128M,mode=0700,nosuid,nodev,noexec`).
     - **Mounts Private Procfs with `subset=pid`**: Executes `mount("proc", "/proc", "proc", MS_NODEV | MS_NOSUID | MS_NOEXEC, "subset=pid")` while `CAP_SYS_ADMIN` is effective. Strict mode safely refuses startup (`ERR_PROCFS_SUBSET_PID_UNSUPPORTED`) if `subset=pid` is unsupported; permissive mode falls back to masking (`/dev/null` bind-mounted over `/proc/stat`, `/proc/meminfo`, `/proc/cpuinfo`).
     - Executes `pivot_root(sandbox_root, put_old)` and `chdir("/")`.
     - Detaches the old root via `umount2("/put_old", MNT_DETACH)` and removes `/put_old`.
   - **Step 5 (Strict Capability Purge Order & `CAP_SETPCAP` Retention)**:
     - Retains `CAP_SETPCAP` in the effective capability set until bounding set operations are complete.
     - Clears ambient capabilities: `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)`.
     - Drops every capability from the bounding set: loops from `0` to `CAP_LAST_CAP` calling `prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)` while `CAP_SETPCAP` remains effective.
     - Clears effective, permitted, and inheritable sets via `capset()` with zeroed 64-bit capability masks.
     - Verifies all five capability sets (bounding, ambient, inheritable, effective, permitted) are completely empty.
   - **Step 6 (Privilege Lock, Anti-Tracing & MDWE W^X Enforcement)**:
     - Applies `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` to permanently block privilege escalation.
     - Applies `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` and immediately verifies `prctl(PR_GET_DUMPABLE) == 0` before `execve()` to prevent pre-exec same-UID ptrace attachment and core dump memory leakage. (Note: Linux resets dumpability to `1` on ordinary `execve()` of a non-SUID binary; Phase 4 bootstrap immediately re-applies and re-verifies `PR_SET_DUMPABLE(0)` post-exec before application imports).
     - Applies `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)` in the confined worker child (before Landlock and Seccomp Stage 1, without `PR_MDWE_NO_INHERIT`) and immediately verifies `prctl(PR_GET_MDWE, 0, 0, 0, 0) == PR_MDWE_REFUSE_EXEC_GAIN` (`1`), failing closed if the kernel does not support MDWE or verification returns any other value. MDWE persists across `execve()` and blocks creating new executable anonymous mappings or adding `PROT_EXEC` to non-executable mappings; because MDWE does not independently prevent separate writable and executable aliases on shared memory objects, Stage 1 Seccomp additionally blocks alternative shared/memory-alias interfaces (`memfd_create`, `shmget`, `shmat`, `shmctl`, `pkey_mprotect`, `pkey_alloc`).
   - **Step 7 (Parent-Death Re-establishment & Handshake)**:
     - Re-establishes `prctl(PR_SET_PDEATHSIG, SIGKILL)` targeting the launcher process. (Explicitly closing the Linux kernel behavior where credential and capability transitions reset `PDEATHSIG` to 0).
     - Executes the two-way parent-death synchronization handshake (`TOKEN_ARMED` on `pdeath_c2l` $\to$ `TOKEN_CONTINUE` on `pdeath_l2c`), confirming launcher liveness.
   - **Step 8 (Proxy Reaping & Explicit Signal Forwarding)**:
     - Launcher closes its worker-side IPC socket (FD 0) post-fork.
     - Launcher monitors for termination signals from the supervisor. Upon receiving `SIGTERM`, launcher explicitly forwards `SIGTERM` to the worker child process ($P_w$), allowing the worker's registered SIGTERM handler to perform graceful shutdown.
     - Launcher blocks in `waitpid(Pw, &status, 0)` and mirrors the worker's exit status (`exit(WEXITSTATUS(status))`) or terminating signal (`raise(WTERMSIG(status))`).

### 3.2 Exact Expected Deliverables
- `crates/aurora-worker-launcher/Cargo.toml`: Minimal standalone crate definition.
- `crates/aurora-worker-launcher/src/main.rs`: Sequential setup orchestrator.
- `crates/aurora-worker-launcher/src/ns.rs`: Namespace unsharing and management.
- `crates/aurora-worker-launcher/src/idmap.rs`: User namespace UID/GID mapping and setgroups denial.
- `crates/aurora-worker-launcher/src/rootfs.rs`: Tmpfs root assembly, read-only bind mounts, minimal `/dev`, scratch `/tmp`, private procfs (`subset=pid`), `pivot_root`, and old-root detachment.
- `crates/aurora-worker-launcher/src/caps.rs`: Ordered 5-set capability purge with `CAP_SETPCAP` retention, `NoNewPrivs`, and `PR_SET_DUMPABLE(0)`.
- `crates/aurora-worker-launcher/src/pdeath.rs`: Post-credential `PR_SET_PDEATHSIG` establishment and two-way parent-death synchronization protocol (`pdeath_c2l`, `pdeath_l2c`).
- `crates/aurora-worker-launcher/src/reaper.rs`: Signal-forwarding reaper proxy loop: catches `SIGTERM` from supervisor, forwards to worker child, waits via `waitpid`, and mirrors exit code or signal.
- `crates/aurora-worker-launcher/tests/launcher_isolation_tests.rs`: Integration tests for Phase 1 primitives using controlled dummy probe processes.
- Workspace `Cargo.toml`: Addition of `crates/aurora-worker-launcher` to workspace members.

### 3.3 Proposed Source Files
- `crates/aurora-worker-launcher/Cargo.toml`
- `crates/aurora-worker-launcher/src/main.rs`
- `crates/aurora-worker-launcher/src/ns.rs`
- `crates/aurora-worker-launcher/src/idmap.rs`
- `crates/aurora-worker-launcher/src/rootfs.rs`
- `crates/aurora-worker-launcher/src/caps.rs`
- `crates/aurora-worker-launcher/src/pdeath.rs`
- `crates/aurora-worker-launcher/src/reaper.rs`
- `crates/aurora-worker-launcher/tests/launcher_isolation_tests.rs`
- `Cargo.toml` (workspace root update)

### 3.4 Dependencies
- Internal: None.
- External: `libc = "0.2"`. Zero async executors or multithreading runtimes.

### 3.5 Security Invariants
- Launcher executes strictly on a single operating system thread.
- User namespace disables `setgroups` before mapping GIDs.
- Launcher waits at the cgroup startup gate before forking the worker child; worker child inherits the verified cgroup limits.
- Worker child is born as PID 1 in the new PID namespace.
- Procfs is mounted with `subset=pid` while `CAP_SYS_ADMIN` is effective, before capability purging.
- `CAP_SETPCAP` is retained during bounding set drops and removed only during final `capset` clearing.
- All five capability sets are verified completely zeroed before moving to the execution boundary.
- `PR_SET_PDEATHSIG(SIGKILL)` is re-armed after all credential and capability modifications.
- Launcher explicitly forwards `SIGTERM` to worker child before reaping.
- `NoNewPrivs` locked permanently prior to worker execution.
- Pre-exec `PR_SET_DUMPABLE(0)` verified via `PR_GET_DUMPABLE == 0` prior to `execve()` (Linux resets dumpability to `1` on ordinary `execve()`; post-exec dumpability is re-established in Phase 4 bootstrap).
- Host root completely detached via `pivot_root` and `MNT_DETACH`.
- Network namespace contains the loopback interface `lo` in the DOWN state, with no non-loopback network interfaces.
- Strict mode fails closed if `subset=pid` is unsupported or if the complete set of read-only, `nosuid`, `nodev`, and existing non-conflicting mount restrictions (including `noexec` and `nosymfollow`) across any bound subtree cannot be enumerated, preserved, remounted, and verified.

### 3.6 Tests and Verification
- Unit and integration tests in `launcher_isolation_tests.rs` using controlled dummy probe processes:
  - Verify launcher halts at startup gate on FD 4 and resumes only upon token reception.
  - Verify worker child is PID 1 in its namespace and inherits parent's cgroup.
  - Verify UID/GID inside container maps to 1000.
  - Verify capability status in `/proc/self/status` shows zeroes across all 5 sets (`CapInh`, `CapPrm`, `CapEff`, `CapBnd`, `CapAmb`).
  - Verify `NoNewPrivs: 1` in `/proc/self/status` post-exec, and verify `PR_GET_DUMPABLE == 0` immediately after `PR_SET_DUMPABLE(0)` before `execve()` (with no post-exec `Dumpable: 0` assertion, as Linux resets dumpability to `1` on ordinary `execve()`).
  - Verify `/proc/stat` and `/proc/meminfo` return `ENOENT` inside sandbox.
  - Verify filesystem outside whitelist paths returns `ENOENT` or `EACCES`.
  - Verify launcher forwards `SIGTERM` to child and mirrors exit status 143 upon clean child termination.
  - Verify parent-death handshake completes reliably without deadlock.

### 3.7 Acceptance Criteria
- `cargo build -p aurora-worker-launcher` succeeds with zero warnings.
- `launcher_isolation_tests` pass 100%.
- Working tree clean of unapproved changes.

### 3.8 Dependencies on Preceding Phases
- None (baseline foundational phase).

### 3.9 Explicit Non-Goals
- No Landlock or Seccomp syscall filtering (Phase 2).
- No Cgroup v2 integration or D-Bus systemd scope (Phase 3).
- No Python bootstrap or `aurora_seal` integration (Phase 4).
- No execution of actual AI application workloads.

---

## 4. Phase 2 — Kernel Security Enforcement

### 4.1 Objectives
1. Implement version-aware Landlock LSM ruleset enforcement:
   - Dynamic runtime probing via `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
   - **Baseline (ABI v4)**: Minimum supported production baseline. Enforces complete ABI v4 rights: 15 filesystem access rights and 2 TCP network rights (`BIND_TCP`, `CONNECT_TCP`).
   - **Implemented ABI Scope (v4, v5, v6, v8)**:
     - **ABI v4 (Mandatory Baseline)**: Enforces all 15 ABI v4 `handled_access_fs` rights and both `handled_access_net` TCP rights (`LANDLOCK_ACCESS_NET_BIND_TCP`, `LANDLOCK_ACCESS_NET_CONNECT_TCP`) with a 16-byte `landlock_ruleset_attr`.
     - **ABI v5 (`LANDLOCK_ACCESS_FS_IOCTL_DEV`, `1 << 15`)**: When ABI $\ge 5$ is detected, include device ioctl handling in `handled_access_fs`, restricting device ioctls strictly to approved standard devices (`/dev/null`, `/dev/zero`, `/dev/urandom`). On ABI v4, device ioctl safety is independently enforced by the minimal `/dev` tmpfs (containing only `/dev/null`, `/dev/zero`, `/dev/urandom`, and `random -> urandom` with `MS_NOSUID | MS_NOEXEC`), `MS_NODEV` on `/`, `/usr`, `/app`, and `/tmp`, zero capabilities, and Seccomp Stage 1 filtering.
     - **ABI v6 (Scoping Restrictions, 24-byte `landlock_ruleset_attr`)**: When ABI $\ge 6$ is detected, apply `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` (`1 << 0`) and `LANDLOCK_SCOPE_SIGNAL` (`1 << 1`) in `scoped`. On ABI v4/v5, abstract UNIX sockets and cross-process signaling are independently blocked by the disconnected network namespace (`CLONE_NEWNET`), private PID namespace (`CLONE_NEWPID`), capability purge, and Seccomp Stage 1 (`SYS_socket`, `SYS_socketpair`).
     - **ABI 7 Assessment (Optional Logging Flags)**: ABI 7 introduced optional logging-control flags (`LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF`, `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON`, `LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF`). These logging flags are **intentionally unused** in M10c Phase 2 (no logging features or unnecessary ABI-specific code are added); on ABI 7 kernels, Landlock continues to use the existing ABI 6 24-byte `landlock_ruleset_attr` structure and scoped restrictions.
     - **ABI v8 (`LANDLOCK_RESTRICT_SELF_TSYNC`, `1 << 3`)**: When ABI $\ge 8$ is detected, optionally pass `LANDLOCK_RESTRICT_SELF_TSYNC` to `landlock_restrict_self()`. On ABI $< 8$, `flags = 0` is used and single-threaded confinement is guaranteed by asserting `Threads: 1` immediately prior to enforcement.
     - **ABI 11 Assessment (`LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS`)**: ABI 11's `LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS` flag is **not used** (and requires no ABI 11 implementation work) because Phase 1 (`caps::apply_security_locks()`) already sets `PR_SET_NO_NEW_PRIVS(1)` and verifies `PR_GET_NO_NEW_PRIVS == 1` prior to Landlock enforcement.
     - **Out-of-Scope ABI Features (ABI 9, 10, 12)**: Landlock ABI 9, 10, and 12 features remain outside the current M10c Phase 2 implementation scope and are **not** claimed as enforced by Landlock. Uncovered attack surfaces are mitigated by compensating controls: Seccomp Stage 1 & 2 syscall filtering, private User/Net/Mount/PID namespaces, `pivot_root` with `subset=pid` procfs, zeroed capability sets, `NoNewPrivs`, and `PR_SET_DUMPABLE(0)`.
   - **Scoped Binary Execution**: `LANDLOCK_ACCESS_FS_EXECUTE` (with `LANDLOCK_ACCESS_FS_READ_FILE`) is granted **strictly and exclusively** to the exact Python interpreter (`/usr/bin/python3`) and its exact ELF `PT_INTERP` dynamic linker (`/lib64/ld-linux*`, e.g., `/lib64/ld-linux-x86-64.so.2`). Execution from `/tmp`, `/dev`, `/app`, `/proc`, or arbitrary binaries/libraries under `/usr`, `/lib`, or `/lib64` is explicitly denied.
   - **Conditional Test-Probe Execution (`--test-probe-exe` Only)**: In controlled test-probe mode only (`config.probe_exe.is_some()`), grant `LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE` on `/probe_bin/probe_target`, where CLI validation strictly restricts the target to the approved `aurora-dummy-probe` test executable. This rule must **never** be granted in normal production mode (`config.probe_exe.is_none()`).
   - **Read-Only Runtime Paths**: `LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR` (without `EXECUTE` or write rights) granted to `/usr`, `/lib`, `/lib64`, and `/app`.
   - **Private Procfs Rule (`/proc`)**: Grant `LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR` (explicitly no `WRITE_FILE` or `EXECUTE`) on `/proc`. `/proc` remains protected by `mount(..., "proc", MS_NODEV | MS_NOSUID | MS_NOEXEC, "subset=pid")` (hiding host telemetry such as `/proc/stat`, `/proc/meminfo`, and `/proc/cpuinfo`). Because `/proc` omits `LANDLOCK_ACCESS_FS_WRITE_FILE`, Landlock denies writable opens (`O_RDWR`, `O_WRONLY`) of `/proc/self/mem` and `/proc/thread-self/mem` (`EACCES`), including during the post-exec `dumpable=1` window prior to Phase 4. **Known Limitation**: Landlock does not restrict every special object or read operation reachable through `/proc`; primary protection against cross-process and procfs abuse relies on private PID namespace isolation (`CLONE_NEWPID`), `subset=pid`, inherited descriptor hygiene, capability purging, `NoNewPrivs`, and `PR_SET_DUMPABLE(0)`.
   - **Writable Paths**: Restricted strictly to `/tmp` (scratch: `READ_FILE | WRITE_FILE | READ_DIR | MAKE_REG | MAKE_DIR | REMOVE_FILE | REMOVE_DIR | TRUNCATE`; no `EXECUTE`, `REFER`, device-node creation, socket/FIFO/symlink creation, or `IOCTL_DEV`) and `/dev/null` (`READ_FILE | WRITE_FILE | TRUNCATE`, plus `IOCTL_DEV` on ABI $\ge 5$).
   - **Read-Only Device Nodes**: Explicitly require Landlock to allow `LANDLOCK_ACCESS_FS_READ_FILE` (plus `IOCTL_DEV` on ABI $\ge 5$) while denying `LANDLOCK_ACCESS_FS_WRITE_FILE` on `/dev/zero`, `/dev/urandom`, and `/dev/random`.
2. Implement Seccomp Stage 1 BPF filter installed pre-exec in the worker child:
   - **Installation Ordering & Single-Thread Invariant**: Assert single-threaded state (`Threads: 1` in `/proc/self/status`) immediately before kernel confinement. Apply `PR_SET_MDWE(PR_MDWE_REFUSE_EXEC_GAIN)` (and verify via `PR_GET_MDWE`) in the worker security-lock phase before kernel confinement, install **Landlock first**, **Seccomp Stage 1 second** (after closing all Landlock temporary FDs), and invoke the initial **`execve()` last**.
   - **Argument-Restricted `SYS_seccomp` Filtering**: Stage 1 preserves `SYS_seccomp` solely so Phase 4 (`aurora_seal`) can install Seccomp Stage 2 with thread synchronization, while blocking all other seccomp operations and flag combinations:
     - Validate full 64-bit `operation` (`args[0]`): upper 32 bits != 0 triggers `SECCOMP_RET_KILL_PROCESS`; lower 32 bits == `SECCOMP_SET_MODE_FILTER` (`1`), otherwise `SECCOMP_RET_ERRNO(EPERM)`.
     - Validate full 64-bit `flags` (`args[1]`): upper 32 bits != 0 triggers `SECCOMP_RET_KILL_PROCESS`; lower 32 bits == `SECCOMP_FILTER_FLAG_TSYNC` (`1`) strictly, otherwise `SECCOMP_RET_ERRNO(EPERM)`. This permits only `SECCOMP_SET_MODE_FILTER` with exact flag `SECCOMP_FILTER_FLAG_TSYNC` and rejects `SECCOMP_FILTER_FLAG_SPEC_ALLOW`, `SECCOMP_FILTER_FLAG_NEW_LISTENER`, `SECCOMP_FILTER_FLAG_LOG`, `SECCOMP_FILTER_FLAG_TSYNC_ESRCH`, `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`, `0`, and any unknown flags.
   - **Seccomp `TSYNC` Return Check**: Any `seccomp()` call using `SECCOMP_FILTER_FLAG_TSYNC` succeeds **only** when its return value is `0`; any nonzero return (including a positive thread ID) must be treated as a fatal failure.
   - **Minimal BPF Builder Invariants**: Validate conditional jump 8-bit offsets (`jt`/`jf`) separately from `BPF_JA` 32-bit offsets (`k`), reject unresolved or out-of-bounds jump targets, enforce `<= BPF_MAXINSNS` (`4096`), and require explicit `BPF_RET` termination.
   - Verify audit architecture `arch == AUDIT_ARCH_X86_64` and unconditionally kill syscalls with `__X32_SYSCALL_BIT` set.
   - Intercept `SYS_clone3` and return `SECCOMP_RET_ERRNO(ENOSYS)` to force glibc fallback to classic `clone`.
   - Filter `SYS_clone`: enforce the complete four-part flag validation on `flags` (`args[0]`), triggering `SECCOMP_RET_KILL_PROCESS` on any violation:
     1. **Upper 32 bits zero**: `(flags >> 32) == 0` (the high 32-bit word of `args[0]` must equal zero).
     2. **Mandatory thread flags present**: `(flags & CLONE_MANDATORY_THREAD_FLAGS) == CLONE_MANDATORY_THREAD_FLAGS`, where `CLONE_MANDATORY_THREAD_FLAGS = CLONE_THREAD | CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_SYSVSEM`.
     3. **No disallowed flags**: `(flags & ~CLONE_ALLOWED_THREAD_MASK) == 0` must hold (i.e., if `(flags & ~CLONE_ALLOWED_THREAD_MASK) != 0`, trigger `SECCOMP_RET_KILL_PROCESS`), where `CLONE_ALLOWED_THREAD_MASK = CLONE_THREAD | CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_DETACHED`. Keep `CLONE_CHILD_SETTID` outside `CLONE_ALLOWED_THREAD_MASK` for the currently targeted runtime (reconsider only if a supported runtime demonstrably requires it and dedicated tests justify the change).
     4. **Exit-signal byte zero**: `(flags & 0xFF) == 0` (the low exit-signal byte must equal zero).
   - Deny process creation alternatives: explicitly block `SYS_fork` and `SYS_vfork` (`SECCOMP_RET_KILL_PROCESS`).
   - Deny namespace modification: explicitly block `SYS_unshare` and `SYS_setns` (`SECCOMP_RET_KILL_PROCESS`).
   - Deny `io_uring` syscalls (`SYS_io_uring_setup`, `SYS_io_uring_enter`, `SYS_io_uring_register`) with `EPERM`.
   - Deny alternative memory / shared-memory / protection-key syscalls (`SYS_memfd_create`, `SYS_shmget`, `SYS_shmat`, `SYS_shmctl`, `SYS_pkey_mprotect`, `SYS_pkey_alloc`) with `EPERM` so callers cannot bypass MDWE via separate writable/executable shared-memory or `memfd` aliases or memory-protection keys; keep `SYS_fcntl` allowed for Python runtime descriptor operations (`FD_CLOEXEC`, `O_NONBLOCK`, locking).
   - Deny tracing, eBPF, cross-memory, and userfaultfd syscalls (`SYS_ptrace`, `SYS_bpf`, `SYS_process_vm_writev`, `SYS_process_vm_readv`, `SYS_userfaultfd`) with `EPERM` directly in Stage 1 without relying on host sysctls (`ptrace_scope`, `vm.unprivileged_userfaultfd`, or `kernel.unprivileged_bpf_disabled`). (Note: on the tested Linux 6.8 host, `userfaultfd(UFFD_USER_MODE_ONLY)` succeeded prior to this Stage 1 rule; explicit Seccomp denial eliminates that surface.)
   - Deny socket creation and socketpair (`SYS_socket`, `SYS_socketpair`, `SYS_connect`, `SYS_bind`, `SYS_listen`, `SYS_accept`, `SYS_accept4`).
   - Deny message-based socket calls (`SYS_sendmsg`, `SYS_sendmmsg`, `SYS_recvmsg`, `SYS_recvmmsg`) to eliminate `SCM_RIGHTS` descriptor smuggling while preserving scalar stream I/O on the inherited IPC socketpair.
   - **Argument-Level `SYS_prctl` Filtering (Close Confinement-Modification Gaps)**:
     - The worker must **never** be permitted to weaken its security posture, clear parent-death containment, modify MDWE, or re-enable dumpability.
     - Intercept `SYS_prctl` with full 64-bit argument inspection (checking upper 32 bits of `option` and `arg2`):
       - If `option == PR_SET_PDEATHSIG` (1): trigger `SECCOMP_RET_KILL_PROCESS` (worker cannot disarm parent-death termination).
       - If `option == PR_SET_DUMPABLE` (4): permit strictly when complete 64-bit `arg2 == 0` (allowing Phase 4 bootstrap to re-lock non-dumpability post-exec); trigger `SECCOMP_RET_KILL_PROCESS` for any nonzero `arg2` (worker cannot enable memory dumping or ptrace attachment).
       - If `option == PR_CAP_AMBIENT` (47): trigger `SECCOMP_RET_KILL_PROCESS`.
       - If `option == PR_GET_DUMPABLE` (3): permit read-only inspection (required for Phase 4 bootstrap verification).
       - If `option == PR_GET_MDWE` (66): permit read-only inspection; do **not** permit `PR_SET_MDWE` (`65`, denied with `EPERM`).
       - Allow only genuinely necessary runtime options (e.g., `PR_SET_NAME` / `PR_GET_NAME` for thread naming). All unapproved options return `SECCOMP_RET_ERRNO(EPERM)`.
3. Formulate the exact Seccomp Stage 2 specification and shared BPF filter program constants for consumption by Phase 4.

### 4.2 Exact Expected Deliverables
- `crates/aurora-worker-launcher/src/landlock.rs`: Version-aware Landlock probing, ruleset construction, and enforcement across ABI v4, v5, v6, and v8.
- `crates/aurora-worker-launcher/src/seccomp.rs`: Seccomp Stage 1 BPF filter generator and installer with strict prctl argument inspection (permitting `PR_GET_DUMPABLE` and `PR_SET_DUMPABLE(0)`, killing nonzero `PR_SET_DUMPABLE` and `PR_SET_PDEATHSIG`), and namespace/fork denials.
- `crates/aurora-worker-launcher/src/bpf.rs`: Minimal, robust raw BPF instruction builder with separate 8-bit conditional / 32-bit `BPF_JA` jump validation.
- `crates/aurora-worker-launcher/tests/landlock_seccomp_tests.rs`: Comprehensive filter verification tests using controlled dummy probe processes.

### 4.3 Proposed Source Files
- `crates/aurora-worker-launcher/src/landlock.rs`
- `crates/aurora-worker-launcher/src/seccomp.rs`
- `crates/aurora-worker-launcher/src/bpf.rs`
- `crates/aurora-worker-launcher/tests/landlock_seccomp_tests.rs`

### 4.4 Dependencies
- Internal: Phase 1 launcher modules.
- External: `libc = "0.2"`.

### 4.5 Security Invariants
- Single-threaded state (`Threads: 1`) asserted immediately before kernel confinement; `PR_SET_MDWE(PR_MDWE_REFUSE_EXEC_GAIN)` applied and verified via `PR_GET_MDWE` before Landlock and Seccomp Stage 1 (without `PR_MDWE_NO_INHERIT`), failing closed if unsupported; Landlock installed first, Seccomp Stage 1 installed second, initial `execve()` executed last.
- Execution rights strictly limited to `/usr/bin/python3` and its exact ELF `PT_INTERP` dynamic linker (plus `/probe_bin/probe_target` exclusively when `config.probe_exe.is_some()` for `aurora-dummy-probe`, never in production mode); binary execution from `/tmp` and non-approved paths denied (`EACCES`).
- `/proc` Landlock rule limited to `READ_FILE | READ_DIR` with `subset=pid` and `MS_NODEV | MS_NOSUID | MS_NOEXEC`, supplemented by PID namespace isolation, descriptor hygiene, and `PR_SET_DUMPABLE(0)` for special procfs objects not covered by Landlock.
- Architecture check enforces `AUDIT_ARCH_X86_64`; x32 ABI calls killed with `SECCOMP_RET_KILL_PROCESS`.
- `SYS_clone3` returns `ENOSYS`; `SYS_clone` enforces upper-32-bit zeroing, mandatory `CLONE_THREAD` flags, `(flags & ~CLONE_ALLOWED_THREAD_MASK) == 0` (killing any `(flags & ~CLONE_ALLOWED_THREAD_MASK) != 0`, with `CLONE_CHILD_SETTID` excluded), and exit-signal byte `0`; `fork` and `vfork` are killed.
- `unshare` and `setns` unconditionally trigger `KILL_PROCESS`.
- `prctl(PR_SET_PDEATHSIG)` unconditionally triggers `KILL_PROCESS`; `prctl(PR_SET_DUMPABLE)` is permitted only when complete 64-bit `arg2 == 0` and triggers `KILL_PROCESS` for any nonzero `arg2`.
- `prctl(PR_GET_DUMPABLE)` and `prctl(PR_GET_MDWE)` permitted for read-only inspection (`PR_SET_MDWE` denied with `EPERM`).
- `SYS_seccomp` permits only `SECCOMP_SET_MODE_FILTER` (`args[0]`) with exact flag `SECCOMP_FILTER_FLAG_TSYNC` (`args[1]`), killing on nonzero upper 32 bits and returning `EPERM` on all other operations or flags (`SPEC_ALLOW`, `NEW_LISTENER`, `LOG`, `0`, etc.).
- Memory-alias / protection-key syscalls (`SYS_memfd_create`, `SYS_shmget`, `SYS_shmat`, `SYS_shmctl`, `SYS_pkey_mprotect`, `SYS_pkey_alloc`) and introspection/fault-handling syscalls (`SYS_ptrace`, `SYS_bpf`, `SYS_process_vm_writev`, `SYS_process_vm_readv`, `SYS_userfaultfd`) return `EPERM` directly under Stage 1 (mitigating separate writable/executable alias creation alongside MDWE and removing host-sysctl dependence); `SYS_fcntl` remains allowed.
- Observed host boundaries & limitations (Linux 6.8 Azure test kernel, `x86_64`): (a) Landlock denies `O_RDWR`/`O_WRONLY` opens of `/proc/self/mem` and `/proc/thread-self/mem` even while `dumpable=1`; (b) `/dev/zero` was successfully mapped `PROT_READ | PROT_EXEC` on the tested host despite `/dev` `MS_NOEXEC`, though no modification mechanism for that mapping was demonstrated (`UFFDIO_COPY`/`UFFDIO_ZEROPAGE` failed with `EFAULT`); (c) PKU hardware/kernel support (`pkey_alloc`/`pkey_mprotect`) is unavailable on the tested host, and in confinement those syscalls are blocked with `EPERM` by Seccomp Stage 1.
- Socket creation (`SYS_socket`, `SYS_socketpair`, `SYS_connect`, `SYS_bind`, `SYS_listen`, `SYS_accept`, `SYS_accept4`) and descriptor passing (`SCM_RIGHTS` via `sendmsg`/`sendmmsg`/`recvmsg`/`recvmmsg`) unconditionally blocked.
- `seccomp(..., SECCOMP_FILTER_FLAG_TSYNC, ...)` must return `0`; any nonzero return is treated as failure.
- Mandatory security controls fail closed in strict mode.

### 4.6 Tests and Verification
- Controlled dummy probe tests in `landlock_seccomp_tests.rs` (and Phase 1 probe compatibility updates in `dummy_probe.rs`):
  - Replace `std::process::Command` execution checks in `dummy_probe` (`probe_rootfs`) with direct `execve()` attempts where the expected outcome is denial (avoiding `fork`/`clone` triggers under Seccomp Stage 1).
  - **Independent Network, Landlock TCP, and Seccomp Socket Verification Architecture** (preserving unconditional Landlock and Seccomp enforcement in all production builds):
    - *Seccomp socket restrictions*: Update the normal `probe_network` test (running inside full launcher confinement) to expect `EPERM` from Seccomp when `socket(AF_INET, ...)` is attempted, and verify `socketpair`, `connect`, `bind`, `listen`, `accept`, `accept4`, and `sendmsg`/`recvmsg` return `EPERM`.
    - *Landlock TCP restrictions*: Use a dedicated controlled subprocess test helper in `landlock_seccomp_tests.rs` that sets `PR_SET_NO_NEW_PRIVS(1)` and applies Landlock via `aurora_worker_launcher::landlock` **without** Seccomp Stage 1 (in a test netns with loopback UP or an isolated port), verifying `bind()` and `connect()` are denied by Landlock with `EACCES`.
    - *Network namespace isolation (`CLONE_NEWNET`)*: Verify independently in a dedicated controlled test helper running without Seccomp only in that dedicated test child process (never creating any production Seccomp bypass):
      1. Run in a separate controlled child process.
      2. Create an unprivileged user namespace (`unshare_user_ns()`).
      3. Configure UID/GID mappings, including writing `deny` to `setgroups` before writing `gid_map` (`configure_default_idmap()`).
      4. Create the network namespace using `ns::unshare_net_ns()`.
      5. Verify loopback (`lo`) exists and is DOWN, with no non-loopback interfaces.
      6. Verify the expected lack of external network connectivity (`connect()` fails with `ENETUNREACH`).
  - Verify Landlock blocks file creation/write outside `/tmp` (`EROFS` or `EACCES`).
  - Verify Landlock allows `READ_FILE` while open-for-writing on `/dev/zero`, `/dev/urandom`, and `/dev/random` is denied (`EACCES`).
  - Verify Landlock/`noexec` blocks binary execution from `/tmp` (`EACCES`), and independently verify Landlock `EXECUTE` denial on a non-approved binary outside `/tmp` (e.g., under `/usr`, where `noexec` is not set) returns `EACCES`.
  - Verify `SYS_clone3` returns `ENOSYS` and valid thread creation (`pthread_create` via `clone` with `CLONE_MANDATORY_THREAD_FLAGS` and allowed thread flags, exit signal `0`) succeeds.
  - Verify all four `SYS_clone` rejection conditions independently trigger `SECCOMP_RET_KILL_PROCESS`:
    1. Upper 32 bits of `flags` nonzero (`(flags >> 32) != 0`).
    2. Missing mandatory thread flag (e.g., `clone` without `CLONE_THREAD`, or missing `CLONE_VM`/`CLONE_FS`/`CLONE_FILES`/`CLONE_SIGHAND`/`CLONE_SYSVSEM`).
    3. Disallowed flag set (`(flags & ~CLONE_ALLOWED_THREAD_MASK) != 0`, including `CLONE_NEW*`, `CLONE_VFORK`, `CLONE_PARENT`, and `CLONE_CHILD_SETTID`).
    4. Exit-signal byte nonzero (`(flags & 0xFF) != 0`, e.g., `SIGCHLD`).
  - Verify calling `fork()` or `vfork()` triggers `SECCOMP_RET_KILL_PROCESS`.
  - Verify calling `unshare()` or `setns()` triggers `SECCOMP_RET_KILL_PROCESS`.
  - Verify calling `prctl(PR_SET_PDEATHSIG, 0)` triggers `SECCOMP_RET_KILL_PROCESS`.
  - Verify calling `prctl(PR_SET_DUMPABLE, 0)` succeeds and calling `prctl(PR_SET_DUMPABLE, 1)` (or nonzero upper bits) triggers `SECCOMP_RET_KILL_PROCESS`.
  - Verify calling `prctl(PR_GET_DUMPABLE)` succeeds and returns 0.
  - Verify calling `prctl(PR_SET_NAME, ...)` succeeds.
  - Verify MDWE (`PR_GET_MDWE == PR_MDWE_REFUSE_EXEC_GAIN`) is active pre-exec and persists across `execve()`, `prctl(PR_SET_MDWE, ...)` returns `EPERM`, anonymous `mmap(PROT_READ | PROT_WRITE | PROT_EXEC)` fails (`EACCES`), `mprotect(RW -> RX)` fails (`EACCES`), Python stdlib/threading works normally under MDWE, `/dev/shm` does not exist and cannot be created/written inside the sandbox rootfs, `MS_NOEXEC` on `/tmp` blocks shared executable mappings (`EPERM`), and `/usr`/`/app` read-only mounts refuse writable opens (`EROFS`/`EACCES`).
  - Verify `SYS_memfd_create`, `SYS_shmget`, `SYS_shmat`, `SYS_shmctl`, `SYS_pkey_mprotect`, `SYS_pkey_alloc`, `SYS_ptrace` (`PTRACE_TRACEME`, `PTRACE_ATTACH`, `PTRACE_SEIZE`), `SYS_bpf`, `SYS_process_vm_writev`, `SYS_process_vm_readv`, and `SYS_userfaultfd` (`0` and `UFFD_USER_MODE_ONLY`) return `EPERM` directly from Seccomp Stage 1 (including `PTRACE_TRACEME` while `dumpable == 1`), while `SYS_fcntl` remains allowed.
  - Verify `SYS_seccomp` allows `SECCOMP_SET_MODE_FILTER` with exact `SECCOMP_FILTER_FLAG_TSYNC`, kills on nonzero upper 32 bits of `operation` or `flags`, and returns `EPERM` for non-filter operations or disallowed flags (`0`, `SPEC_ALLOW`, `NEW_LISTENER`, `LOG`, `TSYNC_ESRCH`, `WAIT_KILLABLE_RECV`, unknown flags).
  - Verify x32 system call invocation triggers `SECCOMP_RET_KILL_PROCESS`.
  - Verify `socket(AF_INET, ...)`, `accept`, `accept4`, and `sendmsg()` return `EPERM` (or kill process).
  - Verify BPF builder validates 8-bit conditional jumps separately from 32-bit `BPF_JA` offsets and rejects unresolved or out-of-bounds targets.

### 4.7 Acceptance Criteria
- Version-aware Landlock ruleset applies cleanly on host Linux 6.8 kernel (ABI v4).
- Seccomp Stage 1 active and verified with passing test suite.
- Zero regression in Phase 1 launcher capabilities.

### 4.8 Dependencies on Preceding Phases
- Phase 1 (requires launcher crate and rootfs mount assembly).

### 4.9 Explicit Non-Goals
- No supervisor D-Bus cgroup management (Phase 3).
- No Python bootstrap script or native C sealing extension (Phase 4).
- No execution of actual AI application workloads.

---

## 5. Phase 3 — Supervisor and Resource Integration

### 5.1 Objectives
1. **Surgical Launcher Interface Reconciliation (`crates/aurora-worker-launcher`) & `WorkerSupervisor` FD Contract**:
   - Update `WorkerSupervisor` (`crates/aurora-ai/src/supervisor.rs`) to spawn `aurora-worker-launcher` by default in production (`Strict` mode) while preserving existing Phase 1/2 launcher behavior when Phase 3 flags are omitted.
   - Reconcile the launcher CLI with `--sync-fd <fd>`, `--boot-ack-fd <fd>`, `--sandbox-root <dir>`, and optional `--app-dir <dir>` (keeping `--test-probe-exe` strictly restricted to `aurora-dummy-probe` and adding **no** general-purpose arbitrary-executable bypass).
   - **Authoritative Descriptor Contract**:

     | FD | Resource | Required Lifetime |
     | :---: | :--- | :--- |
     | **0** | `sp_worker` (IPC socket) | Preserved into Python (closed in launcher parent post-fork; duplicated via `socket.fromfd(0, ...)` without assuming FD 3; FD 0 redirected to `/dev/null`). |
     | **1** | `/dev/null` (stdout sink) | Redirected to `/dev/null` by launcher in production mode (stdout preserved only in controlled Phase 1/2 `--test-probe-exe` runs). |
     | **2** | `log_w` (stderr log pipe) | Retained by worker child and Python as sole active write end; **launcher parent closes its inherited FD 2 copy immediately post-fork** (replacing FD 2 with `/dev/null` via `dup2`/`dup3`); supervisor owns `log_r` in a dedicated reader thread that hits EOF on worker exit and joins deterministically. |
     | **3** | `sync_write` (sync pipe) | Preserved into launcher and worker child until successful `execve()` closes it via `FD_CLOEXEC`; strictly serialized across launcher parent then child by the internal post-fork barrier. |
     | **4** | `gate_read` (cgroup gate) | Consumed by launcher before namespace creation/`fork()`; closed immediately after reading `GATE_CONTINUE` (`0x01`). |
     | **5** | `boot_ack` (FD 5) | Preserved through launcher `execve()` and worker `execve()`. Phase 3 fixed `LauncherProbe` test harness uses unidirectional `0x02` (`BOOT_ACK_ENTERED`) + `close(5)`. Phase 4 production Python uses bidirectional `UnixStream::pair()` (`BOOT_PRE_SEAL_READY = 0x01` $\to$ `BOOT_RELEASE_SEAL = 0x02` $\to$ `BOOT_ACK_SEALED = 0x03` + `close(5)`). |
     | **6–9** | `pdeath` handshake pipes | Existing Phase 1 two-stage parent-death synchronization descriptors (`c2l_r`, `c2l_w`, `l2c_r`, `l2c_w`). |
     | **$\ge 10$** | Setup / `signalfd` handles | Launcher setup/reaper descriptors; closed before confinement (`restore_for_child` / `close_range(10, UINT_MAX, 0)`), never leaked into confined worker. |

   - **Two-Hop `FD_CLOEXEC` & Selective Purge Sequence**:
     1. Supervisor creates `sync_pipe`, `gate_pipe`, `boot_ack_pipe`, and `stderr_pipe` with `O_CLOEXEC`, drops parent copies of child write ends immediately after `Command::spawn()` (`log_w` is replaced/closed in launcher parent post-fork; `log_r` moves solely into the dedicated stderr reader thread), and in `pre_exec` duplicates child ends onto FDs `2, 3, 4, 5` (with `sp_worker` on FD 0) while clearing `FD_CLOEXEC` on FDs `3, 4, 5` for `execve(aurora-worker-launcher)`.
     2. Launcher waits on FD 4 before unsharing namespaces or calling `fork()`.
     3. Immediately post-fork, launcher parent closes FD 0, closes inherited FD 2 (`log_w`, replacing FD 2 with `/dev/null`), and closes FD 5; upon receiving `TOKEN_EARLY_ARMED` (`FD 6`), parent atomically writes `WORKER_FORKED(Pw)` on FD 3, closes FD 3, and **then** sends `TOKEN_EARLY_CONTINUE` (`FD 9`) to release the blocked child (on early-arm failure before `TOKEN_EARLY_ARMED`, parent closes FD 3 without emitting `WORKER_FORKED`, does not release child, reaps child, and exits non-zero).
     4. Worker child (blocked immediately after fork on `pdeath` Stage 1 until released) proceeds only after `TOKEN_EARLY_CONTINUE`: runs `close_range(10, UINT_MAX, 0)` after `pivot_root`, completes `pdeath` Stage 2 (closing FDs `6..=9`), and **selectively closes** any remaining descriptor `>= 3` except configured `sync_fd` (FD 3) and `boot_ack_fd` (FD 5) while keeping FD 2 (`log_w`) as the sole worker-side stderr write end (retaining full `purge_setup_fds(3)` when neither flag is set).
     5. Worker child retains FD 2, FD 3, and FD 5 while applying capability purge, security locks, MDWE, child `setrlimit`, Landlock, and Seccomp Stage 1 (atomically emitting `SANDBOX_FAILED` with `failure_stage = 0x01` `PRE_READINESS` on pre-readiness failure).
     6. Worker child marks FD 3 with `FD_CLOEXEC` (`fcntl(sync_fd, F_SETFD, FD_CLOEXEC)`) immediately before atomically emitting `SANDBOX_READY` and calling `execve()`.
     7. FD 2 and FD 5 remain without `FD_CLOEXEC` across `execve()`. Phase 3 `LauncherProbe` writes `0x02` (`BOOT_ACK_ENTERED`) and closes FD 5; Phase 4 production `bootstrap.py` executes the bidirectional FD 5 barrier (`0x01` `BOOT_PRE_SEAL_READY` $\to$ supervisor `/proc/<Pw>/exe` verification $\to$ `0x02` `BOOT_RELEASE_SEAL` $\to$ `PR_SET_DUMPABLE(0)` + Stage 2 sealing $\to$ `0x03` `BOOT_ACK_SEALED` + `close(5)`) while retaining FD 2 until worker termination.
     8. **Dual `execve()` Outcomes on FD 3**: On **successful `execve()`**, the kernel atomically closes FD 3 via `FD_CLOEXEC`, delivering immediate `0`-byte `EOF` after `SANDBOX_READY` (successful exec handoff; Milestone 2). On **failed `execve()`**, `FD_CLOEXEC` does not execute, so the child captures `errno`, atomically writes one terminal `SANDBOX_FAILED` frame (`failure_stage = 0x02` `EXEC_HANDOFF`, `err_code = ERR_EXEC_FAILED` (`78`), `os_errno = errno`, bounded diagnostic), and calls `_exit(78)` (closing FD 3); supervisor must classify this as a startup failure and never as successful handoff. Separately, worker exit closes the sole FD 2 write end, delivering immediate EOF to the stderr reader thread even before/regardless of `Pl` reaping.
     9. The Python worker receives IPC exclusively through **FD 0** (`socket.fromfd(0, ...)`); documentation and code must not assume `socket.fromfd(0, ...)` produces FD 3 or describe IPC as initializing over FD 3.

   - **FD 2 (`stderr_pipe`) Ownership & EOF Lifecycle**:
     - Supervisor owns `log_r` solely inside its dedicated reader `std::thread` and drops parent `log_w` immediately after spawn.
     - Launcher parent closes inherited FD 2 (`log_w`) immediately post-fork (redirecting FD 2 to `/dev/null` via `dup2`/`dup3`) so **no launcher-parent descriptor keeps `stderr_pipe` artificially alive** during worker execution or `waitpid(Pw)`.
     - Worker child and confined Python retain FD 2 (`log_w`) as the sole worker-side write end. Worker termination (clean exit, crash, `SIGTERM`, `SIGKILL`, or `PR_SET_PDEATHSIG` kill) closes all worker-side write ends, delivering immediate EOF to the reader thread so it exits and joins deterministically on every lifecycle exit path (`start()` error cleanup, `handle_worker_death()`, `shutdown()`, and `Drop`).

   - **Host-Side Sandbox Mountpoint Lifecycle (`--sandbox-root`)**:
     - Before spawning the launcher, `WorkerSupervisor` creates a unique `0700` mountpoint directory (`aurora_root_<supervisor_pid>_<generation>_<nanos>`) inside a supervisor-owned `0700` runtime directory under `$XDG_RUNTIME_DIR/aurora-ai` when available (falling back to `std::env::temp_dir()`), verifies via `symlink_metadata()` that it is an owned non-symlink directory, and passes `--sandbox-root <path>`.
     - The launcher validates `--sandbox-root` (`is_absolute()`, `symlink_metadata()` confirms real directory, owned by `getuid()`, no group/world write bits, empty) instead of independently calling `mkdtemp` (retaining `mkdtemp` only when `--sandbox-root` is omitted in standalone Phase 1/2 tests).
     - Launcher removes the directory via `rmdir` on normal exits/handled errors; `WorkerSupervisor` retains the path and, after `waitpid(Pl)` on every teardown path (including `SIGKILL`), verifies via `symlink_metadata()` that it is still a real directory (not a symlink) and removes it with `fs::remove_dir` (treating `NotFound` as already cleaned by launcher).

   - **Supplementary Worker-Child POSIX Resource Limits**:
     - The worker child applies `RLIMIT_CORE = 0`, `RLIMIT_NOFILE = 64`, and `RLIMIT_FSIZE = 100 MiB` (`104_857_600` bytes) **solely to the confined worker child**, **after** all setup/handoff FDs are closed and selective FD pruning is complete, immediately before `execve()`. `RLIMIT_NOFILE = 64` must never be applied before launcher setup and FD cleanup finish. These limits are supplementary safeguards and never substitute for cgroup v2 `memory.max`, `cpu.max`, or `pids.max`.

2. **Implement Cgroup v2 Resource Containment (`crates/aurora-ai/src/cgroup.rs`) & Configuration (`crates/aurora-ai/src/config.rs`)**:
   - **`SupervisorConfig` Additions**:
     - `sandbox_mode: SandboxMode` (`Strict` default; `Permissive` explicit opt-in).
     - `app_dir: Option<PathBuf>` (parent containing `worker/`, passed via `--app-dir`).
     - `launcher_path: Option<PathBuf>` (explicit override before `current_exe()` sibling and `/usr/libexec/aurora-worker-launcher`).
     - `cgroup_limits: CgroupLimits` (`memory_max = 512 MiB`, `memory_swap_max = 0`, `cpu_quota_us = 100_000`, `cpu_period_us = 100_000`, `pids_max = 32`, `tmpfs_scratch_bytes = 128 MiB`).
     - `delegated_cgroup_root: Option<PathBuf>`.
   - **Systemd Transient Scope Backend (Preferred; `systemd >= 253`)**:
     - Connects to the user session D-Bus (`org.freedesktop.systemd1`) using `zbus = "5"` (default features `async-io` + `blocking-api`, without `tokio`).
     - **`zbus = "5"` Thread, Blocking API & FD Accounting (Not Thread-Free)**:
       - **Per-connection executor thread**: Creating `zbus::blocking::Connection::session()` starts **1 internal background executor thread** (`internal_executor(true)`) per connection to drive `socket-reader`, signal routing, and keepalive tasks until that `Connection` (and its clones) is closed/dropped.
       - **Process-global `async-io` reactor & helper runtime**: Default `async-io` initializes **1 process-global `"async-io"` reactor background thread** backed by singleton reactor FDs (`epoll`, `eventfd`, `timerfd`, plus bounded one-time `blocking` helper thread(s) if used), remaining constant across restarts and never multiplying per worker lifecycle.
       - **Blocking API execution**: `zbus::blocking` calls (`StartTransientUnit`, `JobRemoved` signal iteration, `StopUnit`, `ResetFailedUnit`) execute synchronously via `block_on` on the **calling thread** (`WorkerSupervisor`'s `owner_thread_id`) while the background executor/reactor threads drive socket I/O.
       - **Connection FD lifetime, pinning & shutdown**: Each connection maintains **1 persistent `O_CLOEXEC` D-Bus Unix domain socket FD** (never inherited across `Command::spawn()`). `WorkerSupervisor` (pinned via `owner_thread_id`, `!Send + !Sync`) owns `SystemdCgroupBackend` and lazily initializes **at most one `Connection`** on `owner_thread_id`, reuses it across all worker restarts (zero per-restart D-Bus connection/thread churn), invokes all `WorkerSupervisor` operations and `Command::spawn()` calls strictly on `owner_thread_id`, and deterministically drops active proxies/signal iterators and closes/drops the `Connection` on `shutdown()`/`Drop` after unit teardown finishes—leaving steady-state post-initialization overhead constant.
     - **D-Bus Start Synchronization & Properties**:
       1. Subscribe to `org.freedesktop.systemd1.Manager.JobRemoved` signals **before** calling `StartTransientUnit`.
       2. Call `StartTransientUnit(name, "fail", properties, [])` with unique generation-scoped name `aurora-worker-<supervisor_pid>-<generation>-<Pl>.scope` and properties:
          - `PIDs`: `au` (`[Pl as u32]`) — places paused $P_{launch}$ into the scope at unit creation.
          - `MemoryMax`: `t` (`536_870_912u64`).
          - `MemorySwapMax`: `t` (`0u64`).
          - `CPUQuotaPerSecUSec`: `t` (`(cpu_quota_us * 1_000_000) / cpu_period_us`, default `1_000_000u64` for 100% of 1 CPU). **Do NOT send `CPUQuota` as a D-Bus property.**
          - `CPUQuotaPeriodUSec`: `t` (`cpu_period_us` when explicitly configured).
          - `TasksMax`: `t` (`32u64`).
          - `OOMPolicy`: `s` (`"kill"`, terminates complete worker cgroup on OOM; supported on scopes starting in **systemd 253**, which is the required minimum version for the strict systemd backend—never silently omit group-OOM on older systemd).
          - `CollectMode`: `s` (`"inactive-or-failed"`).
          - `Delegate`: `b` (`false`).
       3. Capture the returned job object path, match the corresponding `JobRemoved` signal, and require `result == "done"`.
       4. Verify `/proc/<Pl>/cgroup` matches the scope's `ControlGroup` and verify `cgroup.controllers` (`cpu`, `memory`, `pids`) and active limits before releasing FD 4.
     - **Scope Lifecycle & Cleanup**: Capture exit/OOM telemetry (`memory.events` / unit state) before unit collection; on teardown after `waitpid(Pl)`, issue `StopUnit` (awaiting `JobRemoved`) if still active, call `ResetFailedUnit` if failed, handle `NoSuchUnit` cleanly when already unloaded, and verify scope termination.
   - **Delegated Cgroup v2 Subtree Backend (Direct Aurora-Managed)**:
     - Discovers and validates its delegated subtree via explicit `delegated_cgroup_root` or `/proc/self/cgroup` (`0::<rel_path>`), confirming `cgroup2fs` (`CGROUP2_SUPER_MAGIC`), delegation ownership, and `cpu`, `memory`, and `pids` availability (removing hardcoded `/sys/fs/cgroup/aurora.slice` assumptions).
     - Enforces cgroup v2's no-internal-processes rule: if the non-root delegated parent has internal processes (e.g., `aurora-ai`), moves `aurora-ai` into a sibling manager leaf (`<delegated_root>/supervisor/cgroup.procs`) before enabling `+cpu +memory +pids` in `<delegated_root>/cgroup.subtree_control`.
     - Creates one uniquely named per-generation worker cgroup (`aurora-worker-<supervisor_pid>-<generation>-<Pl>`), sets `memory.max`, `memory.swap.max`, `memory.oom.group = 1`, `cpu.max`, and `pids.max`, writes $P_{launch}$ to `cgroup.procs`, and verifies membership and limit files before releasing FD 4.
     - Never writes outside the delegated subtree and never mutates systemd-owned scopes (single-writer rule).
     - **Delegated Cleanup**: Waits for `Pl` exit (`waitpid`), uses `cgroup.kill` where supported if tasks remain, verifies `cgroup.events` `populated 0` / empty `cgroup.procs`, removes only the per-generation worker cgroup via `rmdir` (never modifying/removing the delegated parent), and surfaces cleanup failures.
   - **Strict vs. Permissive Policy & Refusal Handling**:
     - **Strict Mode (Default)**: Requires functioning cgroup v2 containment (systemd $\ge 253$ or valid delegated subtree). Never automatically falls back to permissive. Missing controllers, permission errors, or unusable backends refuse startup with `SupervisorError::SandboxUnavailable` (`SANDBOX_CGROUP_UNAVAILABLE`).
     - **Permissive Mode (Explicit Opt-In)**: Cgroup containment is unavailable or deliberately disabled, while **all accepted Phase 1 and Phase 2 confinement remains active**. Sets `WorkerStatus::RunningDegradedIsolation` and logs explicit warnings.
     - **Non-Consumption of Restart Budget**: Deterministic cgroup/environmental refusals (`SandboxUnavailable` or launcher fatal setup codes `70..=78`) during `start()` or `perform_lazy_restart()` must **not** consume the 3-attempt worker-crash restart budget or enter retry loops; they immediately transition to a visibly refused/degraded state until explicit operator `reset()` or configuration/environment remediation.

3. **Implement Race-Free Cgroup Startup Gate, Bounded FD 3 Sync Protocol & Startup Milestones**:
   - **8-Step Race-Free Startup Gate**:
     1. Supervisor creates pipes and `0700` `--sandbox-root`.
     2. Supervisor spawns `aurora-worker-launcher` with FD 4 closed-gate.
     3. Launcher installs `PR_SET_PDEATHSIG(SIGKILL)`, initializes `signalfd`, and pauses on FD 4 `read()`.
     4. Supervisor establishes the systemd scope or delegated cgroup backend.
     5. Supervisor places paused $P_{launch}$ into the cgroup.
     6. Supervisor verifies `/proc/<Pl>/cgroup`, required controllers, and configured limits.
     7. Only after verification succeeds does supervisor write `GATE_CONTINUE` (`0x01`) to FD 4. (Any failure, timeout, or strict refusal never writes `0x01`; supervisor closes `gate_write` / terminates $P_{launch}$, reaps, and cleans up cgroup + `--sandbox-root`.)
     8. Launcher closes FD 4 and proceeds with namespaces, `fork()`, and worker confinement.
   - **Internal Post-Fork Parent-Child Barrier & Bounded Binary Sync Protocol on FD 3 (`sync_write` $\to$ `sync_read`)**:
     - **Explicit Internal Synchronization Barrier** (implemented strictly inside `aurora-worker-launcher` over the `pdeath` Stage 1 pipes on FDs `6..=9`, exposing **no** supervisor-controlled execution bypass):
       1. Immediately after `fork()`, worker child closes launcher pipe ends (`6, 9`), installs initial `PR_SET_PDEATHSIG(SIGKILL)`, restores signal dispositions, emits `TOKEN_EARLY_ARMED` (`7`), and **blocks in `read(8)`** awaiting `TOKEN_EARLY_CONTINUE`. Zero sandbox construction occurs and **FD 3 is never written** before barrier release.
       2. Launcher parent closes FD `0`, inherited FD `2` (`log_w`), and FD `5`, waits for `TOKEN_EARLY_ARMED` on `c2l_r` (`FD 6`), then atomically writes the complete `WORKER_FORKED(Pw)` frame on FD `3` and closes parent FD `3` **before** sending `TOKEN_EARLY_CONTINUE` (`9`) to release the child. (If writing `WORKER_FORKED` fails, parent does not release child, closes FD 3, kills/reaps `Pw`, and exits non-zero.)
       3. **Pre-Barrier Failure Sequence (Early Child Exit)**: While the child has not passed `TOKEN_EARLY_ARMED`, the launcher parent still holds its FD 3 write end open, so early child exit alone does **not** trigger supervisor-visible FD 3 EOF. Required sequence: (1) child fails before `TOKEN_EARLY_ARMED`; (2) launcher parent detects early-arm `c2l_r` (`FD 6`) EOF (`POLLHUP`), invalid data, or child `SIGCHLD`; (3) parent does **not** emit `WORKER_FORKED`; (4) parent does **not** send `TOKEN_EARLY_CONTINUE` (does not release child); (5) parent closes its FD 3 write end, terminates (if needed) and reaps the failed child, cleans `--sandbox-root`, and exits non-zero; (6) supervisor receives `0`-byte `EOF` on FD 3 without any valid frame and classifies it as a **startup failure** (strictly distinct from **successful `execve` EOF**, which is valid **only** after `SANDBOX_READY`).
       4. Released by `TOKEN_EARLY_CONTINUE`, child proceeds through rootfs/confinement: pre-readiness failure post-barrier atomically emits `SANDBOX_FAILED(failure_stage=0x01 PRE_READINESS)` on FD 3 before `_exit(err_code)`. On Phase 1/2 success, child sets `FD_CLOEXEC` on FD 3, atomically emits `SANDBOX_READY`, and calls `execve()`:
          - **Successful `execve()`**: Kernel closes FD 3 via `FD_CLOEXEC`, delivering immediate `0`-byte `EOF` after `SANDBOX_READY` (successful exec handoff; Milestone 2).
          - **Failed `execve()`**: `FD_CLOEXEC` does not run, leaving FD 3 open; child captures `errno`, atomically emits one terminal `SANDBOX_FAILED(failure_stage=0x02 EXEC_HANDOFF, err_code=78, os_errno=errno, diag)` on FD 3, and calls `_exit(ERR_EXEC_FAILED = 78)` (closing FD 3). Supervisor must classify this as a startup failure and never as successful handoff.
     - **Fixed 8-byte header + bounded payload** (max complete frame length **`526` bytes** vs. POSIX `512` B minimum and Linux `4096` B `PIPE_BUF`; compile-time asserted `<= 4096`):
       - Bytes `0..2`: `magic = [0x41, 0x53]` (`"AS"`).
       - Byte `2`: `version = 0x01`.
       - Byte `3`: `msg_type`:
         - `0x01` (`WORKER_FORKED`): `payload_len = 4`; `u32` BE host PID $P_w$ (`> 0`); complete frame = **`12` bytes**.
         - `0x02` (`SANDBOX_READY`): `payload_len = 8`; `status_code: u32 = 0x00000000` + `landlock_abi: u32`; complete frame = **`16` bytes**.
         - `0x03` (`SANDBOX_FAILED`): `payload_len = 12 + diag_len` (`12..=518`); `err_code: u32` (`70..=78` including `ERR_EXEC_FAILED = 78`, or `1`/`2`) + `failure_stage: u8` (`0x01` `PRE_READINESS`, `0x02` `EXEC_HANDOFF`) + `reserved_flags: u8` (`0x00`) + `os_errno: i32` (captured `execve` `errno` for stage `0x02`, or OS `errno`/`0` for stage `0x01`) + `diag_len: u16` (`<= 506`) + UTF-8 diagnostic bytes; complete frame = **`20..=526` bytes**.
       - Bytes `4..6`: `payload_len` (`u16` BE, max `518`).
       - Bytes `6..8`: `reserved = 0x0000`.
     - **Atomic Write, Error, Partial-Write & Permitted Reader State Machine**:
       - Each sender builds the complete frame in one stack buffer (`[u8; 526]`) and executes **one contiguous `write(2)`** syscall (no split header/payload writes). `EINTR` before any byte written retries; any partial write (`0 <= n < frame_len`), `EPIPE`, or other I/O error fails closed immediately (parent kills/reaps `Pw`; child logs to FD 2 and `_exit()`s).
       - `WorkerSupervisor` reads full frames within the bounded startup timeout (retrying `EINTR`, handling chunked `read()` boundaries) and permits **strictly three** sequences:
         1. `WORKER_FORKED(Pw)` $\to$ `SANDBOX_FAILED(stage=0x01)` ($\to$ `EOF`) $\implies$ **startup failure** (pre-readiness).
         2. `WORKER_FORKED(Pw)` $\to$ `SANDBOX_READY` $\to$ immediate `0`-byte `EOF` (when no `SANDBOX_FAILED` follows) $\implies$ **successful exec handoff (Milestone 2)**.
         3. `WORKER_FORKED(Pw)` $\to$ `SANDBOX_READY` $\to$ `SANDBOX_FAILED(stage=0x02, err_code=78, os_errno)` $\to$ `0`-byte `EOF` $\implies$ **startup failure** (exec handoff failed; never successful handoff).
       - All other transitions and inputs **fail closed** (kill & reap `Pl`, clean up `--sandbox-root` and cgroup): `EOF` before `SANDBOX_READY` (including unframed `0`-byte `EOF`), unknown `magic`/`version`/`msg_type`/`failure_stage`, stage mismatch (`stage=0x02` before `READY` or `stage=0x01` after `READY`), duplicate `WORKER_FORKED`, duplicate `SANDBOX_READY`, duplicate `SANDBOX_FAILED`, any frame after `SANDBOX_FAILED`, trailing non-EOF bytes, `payload_len > 518`, length mismatches, truncated frames, or timeouts. `SANDBOX_FAILED` must never be interpreted as successful handoff.
   - **Pidfd-Anchored External Identity & PID-Reuse Proof (`Pw` vs. `Pl`)**:
     - Numeric PID `Pw` alone is never permanent, and `pidfd_l` liveness alone does **not** prove `Pl` has not reaped `Pw`. Identity protection requires no extra descriptors or supervisor handshakes and follows this eight-step proof: (1) `Pl` is anchored by supervisor-owned `pidfd_l = pidfd_open(Pl, 0)` while `Child` stays un-reaped; (2) `WORKER_FORKED(Pw)` is emitted by trusted launcher parent `Pl`; (3) each launcher generation executes `fork()` once (`main.rs`), creating **exactly one worker child** and never creating another child during that generation; (4) supervisor opens `pidfd_w = pidfd_open(Pw, 0)` for reported host PID `Pw`; (5) supervisor verifies `/proc/<Pw>/status` reports `PPid == Pl`; (6) supervisor records `starttime_w` (field 22 of `/proc/<Pw>/stat`) and validates `/proc/self/fdinfo/<pidfd_w>` binds `Pid: <Pw>`; (7) supervisor checks `poll(pidfd_l, POLLIN, 0) == 0` and `poll(pidfd_w, POLLIN, 0) == 0` around procfs inspection; (8) subsequent verification (`NoNewPrivs: 1`, `Seccomp: 2`, `/proc/<Pw>/cgroup` after Milestone 2) remains anchored to `pidfd_w` and `starttime_w`. Because `Pl` remains live (`pidfd_l` live) and creates only one worker child per generation, no unrelated process reusing numeric PID `Pw` can ever pass `PPid == Pl`, and continuous `pidfd_w` liveness proves `Pw` was not recycled during capture. Any exited `pidfd_w` (`POLLIN`) or `starttime_w` mismatch fails closed. (`Pl` stays unconfined and never reports `NoNewPrivs: 1` / `Seccomp: 2`.)
   - **Milestones 3 & 4 (Phase 3 `LauncherProbe` Harness vs. Phase 4 Production Bootstrap)**:
     - **Explicit Protocol Selection**: `WorkerSupervisor` selects the Phase 3 unidirectional `0x02` (`BOOT_ACK_ENTERED`) protocol **strictly** when `test_spawner` is `TestSpawnerConfig::LauncherProbe` (`aurora-dummy-probe`). All production launches (`test_spawner.is_none()`) unconditionally enforce the Phase 4 bidirectional FD 5 barrier (`BOOT_PRE_SEAL_READY` $\to$ `/proc/<Pw>/exe` verification $\to$ `BOOT_RELEASE_SEAL` $\to$ `BOOT_ACK_SEALED` + EOF).
     - **Milestone 3 (Boot Barrier & Seal Confirmation on FD 5)**: FD 5 is reserved, preserved across `execve()`, and exercised in Phase 3 by the fixed in-tree `LauncherProbe` harness (`0x02` + `close(5)`). In Phase 4 production (`bootstrap.py`), FD 5 is a `UnixStream::pair()` carrying `0x01` (`BOOT_PRE_SEAL_READY`), supervisor `0x02` (`BOOT_RELEASE_SEAL`), and `0x03` (`BOOT_ACK_SEALED`) followed by `close(5)` / EOF within the single shared `handshake_timeout` deadline.
     - **Milestone 4 (Operational IPC Handshake)**: Worker initializes IPC from **FD 0** and transmits `HandshakeResponse(status="ready")`.

4. **Phase 3 Fixed Test Harness & M9 Test Compatibility**:
   - Phase 3 validates the full supervisor-launcher lifecycle (gate, FD 3 sync frames, `execve` EOF, FD 5 boot ack, bounded stderr, `SIGTERM -> 143` forwarding, and lazy recovery) using a **fixed in-tree test harness** (controlled probe mode on `aurora-dummy-probe`), without adding any arbitrary-command bypass to `aurora-worker-launcher` and without claiming Phase 4 `bootstrap.py` is already implemented.
   - Existing M9 integration tests that use inline `python3 -c` scripts or `--simulate-incompatible-version` (`supervisor_tests.rs`, `m9_socketpair_lifecycle_tests.rs`) remain testable via an explicit test-only spawner configuration (and explicit `Permissive` opt-in where testing without cgroups/M9 `WorkerStatus::Running` assertions) without altering production `Strict` defaults.

5. **Implement Bounded Synchronous Stderr Drainage (No Tokio)**:
   - `aurora-ai` uses synchronous single-threaded `WorkerSupervisor` logic with no Tokio dependency.
   - Spawn a dedicated reader `std::thread` per active worker lifecycle consuming `log_r` (FD 2) continuously until EOF so the worker never blocks on `write(2, ...)`.
   - Enforce explicit memory bounds on the diagnostic ring buffer:
     - Max retained lines: `1000` lines.
     - Max bytes per line: `4096` bytes (lines exceeding 4096 bytes are truncated in the buffer while the thread drains and discards remaining bytes up to `\n`).
     - Max total retained bytes: `262,144` bytes (`256 KiB`, evicting oldest lines when exceeded).
   - Close/drop worker handles and deterministically `join()` the stderr reader thread in `shutdown()`, `handle_worker_death()`, and `start()` failure cleanup to preserve M9 FD-leak invariance across restarts.

6. **Preserve M9 Lifecycle, Signal Forwarding, and Recovery Guarantees**:
   - Preserve 4-stage shutdown ladder (`200 ms` EOF $\to$ `300 ms` SIGTERM $\to$ SIGKILL $\to$ `waitpid`), explicit launcher `SIGTERM` forwarding (`143`), `PR_SET_PDEATHSIG(SIGKILL)`, lazy crash recovery (`3` attempts, backoff, healthy window reset), and no-replay turn failure semantics.

### 5.2 Exact Expected Deliverables
- `crates/aurora-worker-launcher/src/main.rs`, `src/lib.rs`, `src/rootfs.rs`, `src/reaper.rs`, `src/caps.rs` (surgical interface updates): `--sync-fd`, `--boot-ack-fd`, `--sandbox-root` validation, selective low-FD purge, two-hop `FD_CLOEXEC`, `WORKER_FORKED`/`SANDBOX_READY`/`SANDBOX_FAILED` sync framing, and worker-child `setrlimit`.
- `crates/aurora-ai/src/cgroup.rs`: `CgroupBackend` abstraction, `zbus` systemd ($\ge 253$) transient scope backend, and delegated cgroup v2 subtree backend.
- `crates/aurora-ai/src/config.rs`: `SandboxMode` (`Strict` default / `Permissive`), `CgroupLimits` (including `memory_swap_max`), `app_dir`, `launcher_path`, and `delegated_cgroup_root`.
- `crates/aurora-ai/src/supervisor.rs`: Launcher lifecycle integration, `--sandbox-root` management, startup gate, FD 3 sync & FD 5 ack verification, `/proc/<Pw>/status` inspection, joined bounded stderr drain thread, cleanup, and M9 preservation.
- `crates/aurora-ai/tests/supervisor_sandbox_lifecycle_tests.rs`: Phase 3 lifecycle, cgroup mock/unit, stderr flood, refusal, escalation, and recovery tests.

### 5.3 Proposed Source Files
- `crates/aurora-worker-launcher/src/{main.rs,lib.rs,rootfs.rs,reaper.rs,caps.rs,bin/dummy_probe.rs}` (surgical Phase 3 interface extensions)
- `crates/aurora-ai/src/cgroup.rs`
- `crates/aurora-ai/src/config.rs`
- `crates/aurora-ai/src/supervisor.rs`
- `crates/aurora-ai/tests/supervisor_sandbox_lifecycle_tests.rs`

### 5.4 Dependencies
- Internal: `crates/aurora-protocol`, `crates/aurora-worker-launcher`.
- External: `libc = "0.2"`, `rustix = { version = "1.1", features = ["fs", "std"] }`, `zbus = "5"` (default `async-io` + `blocking-api` features, without `tokio`).

### 5.5 Security Invariants
- Launcher never unshares namespaces or forks worker child before cgroup containment is confirmed and verified in `Strict` mode.
- `Strict` mode never auto-degrades to `Permissive` and fails closed (`SANDBOX_CGROUP_UNAVAILABLE`) when neither systemd $\ge 253$ nor a valid delegated subtree provides required controllers.
- Launcher parent closes FD 0, inherited FD 2 (`log_w`, replacing FD 2 with `/dev/null`), FD 3 (immediately after writing `WORKER_FORKED` and before releasing the child across the internal barrier), and FD 5 immediately post-fork; worker child retains FD 2 (`log_w`) as sole active stderr write end and preserves only `sync_fd` (with `FD_CLOEXEC`) and `boot_ack_fd` among FDs `>= 3`.
- Worker-child `RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=100M` apply only after FD pruning and before `execve()`.
- FD 2 is a non-terminal pipe drained continuously by a joined bounded reader thread (`1000` lines / `4096` bytes/line / `256 KiB` total); zero launcher-parent descriptors may keep `stderr_pipe` artificially alive, and the reader thread joins deterministically on every exit path.
- Worker PID identity is anchored via `pidfd_l = pidfd_open(Pl)` + `pidfd_w = pidfd_open(Pw)` + `/proc/<Pw>/stat` (`starttime_w`) + `PPid == Pl` + the single-worker-per-generation invariant (each `Pl` forks once and creates no other children), never treating numeric PIDs alone or `pidfd_l` liveness alone as proof against reaping/reuse.
- Host-side `--sandbox-root` (`0700`), delegated worker cgroups, and systemd transient scopes are deterministically cleaned up even after `SIGKILL`.
- Deterministic environmental/cgroup refusals never consume the crash-restart budget.

### 5.6 Tests and Verification

#### Current Development Environment (GitHub Codespaces / Container)
- Unit tests for cgroup config/limits serialization, `/proc/self/cgroup` & `cgroup.subtree_control` parsing, backend selection, and `StartTransientUnit` D-Bus property construction (`CPUQuotaPerSecUSec`, `MemoryMax`, `MemorySwapMax=0`, `TasksMax`, `OOMPolicy="kill"`, `CollectMode`).
- Mock D-Bus peer tests verifying `JobRemoved` subscription ordering, `"done"` matching, failed-job refusal, and `StopUnit`/`ResetFailedUnit` cleanup.
- **`zbus` Thread, Owner-Thread & FD Accounting Tests** (against mock D-Bus peer in container & live systemd on host):
  - Record daemon thread count (`/proc/self/status` `Threads` / `/proc/self/task`) and open FD count (`/proc/self/fd`) baseline **before** creating the `zbus::blocking::Connection`.
  - Record the **stable post-connection baseline** after initial connection establishment (accounting for 1 persistent `O_CLOEXEC` socket FD + 1 per-connection `internal_executor` thread + process-global `"async-io"` reactor thread/FDs).
  - Execute repeated worker start, crash, shutdown, and restart cycles and assert **zero unbounded thread or FD growth** relative to the stable post-connection baseline.
  - Assert that all `Command::spawn()` / start / restart operations execute on `WorkerSupervisor`'s `owner_thread_id` (and reject wrong-thread calls).
- Delegated subtree fixture tests (including no-internal-processes leaf handling and `rmdir` cleanup).
- Internal post-fork FD 3 ordering barrier, pre-barrier failure, exec-failure handoff & protocol tests: verify `TOKEN_EARLY_ARMED` precedes `WORKER_FORKED`, pre-`TOKEN_EARLY_ARMED` child exit causes parent to skip `WORKER_FORKED`, not release child, close FD 3, reap child, and yield unframed FD 3 EOF classified as startup failure; verify post-`SANDBOX_READY` `execve()` failure leaves FD 3 open so child emits terminal `SANDBOX_FAILED(failure_stage=0x02 EXEC_HANDOFF, err_code=78, os_errno)` followed by `EOF`, classified strictly as startup failure (distinct from `SANDBOX_READY -> EOF` handoff success); single atomic write fits within Linux `PIPE_BUF` (`526 <= 4096`); and reader fails closed on malformed headers, `payload_len > 518`, truncated frames, partial/corrupted frames, duplicate `READY`/`FAILED`, stage mismatches, unexpected frames, trailing non-EOF bytes, premature EOF, and timeouts using the fixed in-tree test harness (`aurora-dummy-probe`) + FD 5 ack.
- Worker PID identity & PID-reuse rejection tests: verify the single-worker-per-generation invariant (`Pl` forks once), `PPid == Pl` + live `pidfd_l` + `pidfd_w` + `starttime_w` + `fdinfo` binding, and failure-closed rejection of an exited/reused PID (`POLLIN` on `pidfd_w`, `PPid != Pl`, or `starttime_w` mismatch).
- Strict-mode refusal tests (`SANDBOX_CGROUP_UNAVAILABLE`) and non-consumption of restart budget.
- Permissive-mode lifecycle tests (`WorkerStatus::RunningDegradedIsolation`, Phase 1/2 confinement preserved, child `RLIMIT_*` verified).
- FD 2 stderr lifecycle & flooding tests (`> 128 KiB` and single-line `> 64 KiB` without `\n`): verify launcher parent drops/closes inherited FD 2 immediately post-fork (worker termination alone closes `stderr_pipe` with immediate reader EOF even before/without launcher reaping), zero worker stall, bounded memory, and deterministic stderr reader thread `join()` on every lifecycle exit path (`start()` failure, crash recovery, `shutdown()`, and `Drop`).
- Shutdown escalation (`SIGTERM` $\to$ `143`), `SIGKILL` `--sandbox-root` cleanup, lazy recovery, FD-invariance across restarts, and non-replay tests.

#### Host-Dependent Tests (Requires Real `systemd >= 253` or Real Delegated Non-Root Subtree)
- Live `systemd --user` transient scope creation, `JobRemoved` sequencing, `/proc/<Pw>/cgroup` membership, and `StopUnit`/`ResetFailedUnit` cleanup.
- Live kernel enforcement of `memory.max = 512M`, `memory.swap.max = 0`, `OOMPolicy=kill` / `memory.oom.group = 1`, `CPUQuotaPerSecUSec` / `cpu.max`, and `TasksMax` / `pids.max = 32`.
- Live delegated non-root cgroup subtree operation (`cgroup.subtree_control` propagation, internal-process leaf placement, and `rmdir` / `cgroup.kill` cleanup after `SIGKILL`).

*(Do not claim Codespaces tests live systemd or delegated-cgroup enforcement unless explicitly verified.)*

### 5.7 Acceptance Criteria

* **Phase 3 Status:** **Accepted / Complete** (Verified 2026-12-07 at commit `0bd9183a9a94d2f119d085ef09c3d9a8f692c8b4`)

| Acceptance Criterion | Verification Evidence | Status |
| :--- | :--- | :---: |
| All Phase 1 and Phase 2 launcher tests continue to pass after surgical launcher updates. | Covered by complete workspace test verification (`299 passed, 0 failed, 2 ignored`). | **MET** |
| Phase 3 unit, mock, and live fixed-harness lifecycle tests pass in the current environment; host-dependent systemd and delegated-cgroup suites pass on a capable Linux host (`systemd >= 253` / delegated cgroup v2). | Workspace verification (`299 passed, 0 failed, 2 ignored`) passed; both previously ignored live host tests subsequently passed individually on the real CloudLab Linux host (2026-12-07, exit code `0`). | **MET** |
| Existing supervisor and M9 lifecycle tests pass without regression. | Covered by complete workspace test verification (`299 passed, 0 failed`), with workspace Clippy zero warnings, formatting checks passed, and `git diff --check` passed. | **MET** |

### 5.8 Dependencies on Preceding Phases
- Phase 1 (Launcher executable) and Phase 2 (Kernel security filters).

### 5.9 Explicit Non-Goals
- No production Python `bootstrap.py`, `aurora_seal.c`, Stage 2 Seccomp seal, or `worker/main.py` bootstrap changes (Phase 4).

### 5.10 Phase 3 Final Acceptance Record

* **Status:** **Accepted / Complete**
* **Acceptance Date:** 2026-12-07
* **Verified Revision:** `0bd9183a9a94d2f119d085ef09c3d9a8f692c8b4`
* **Complete Workspace Verification (Prior Run):** `299 passed, 0 failed, 2 ignored` (covering Phase 1, Phase 2, Phase 3 unit/mock/fixed-harness lifecycle, and M9 regression suites; the 2 ignored tests were subsequently executed individually below).
* **Live CloudLab Host Acceptance Results (Real CloudLab Linux Host):**
  1. `test_host_live_systemd_strict_scope_and_limits_enforcement`
     - **Result:** `1 passed, 0 failed, 0 ignored` (exit code `0`)
     - **Date:** `2026-12-07`
     - **Log:** `~/aurora-m10c-logs/systemd-live-20261207-092847.log`
  2. `test_host_live_delegated_subtree_containment_and_cleanup`
     - **Result:** `1 passed, 0 failed, 0 ignored` (exit code `0`)
     - **Date:** `2026-12-07`
     - **Log:** `~/aurora-m10c-logs/delegated-live-20261207-093620.log`
  - Both live host tests exercised actual host cgroup enforcement, OOM handling, and cleanup assertions.
* **Additional Verification:**
  - Workspace Clippy: zero warnings.
  - Formatting checks: passed.
  - `git diff --check`: passed.
* **Phase 4 Entry Status:** **Entry Gate Satisfied / Eligible for Entry (Not Started; Requirements Not Complete)**. All Phase 3 acceptance criteria are satisfied, clearing the sequential prerequisite for Phase 4. Phase 4 implementation and verification have **not** started.

---

## 6. Phase 4 — Python Bootstrap Integration

* **Phase 4 Status:** **Complete & Accepted (Gates 0–3, Gate 4a, Gate 4b, & Gate 4c Complete and Accepted)** — Phases 1, 2, and 3 are Complete and Accepted (Phase 3 accepted 2026-12-07 at `0bd9183a9a94d2f119d085ef09c3d9a8f692c8b4`). Gate 0 (documentation), Gate 1 (`aurora_seal.c`, `Makefile`, `.gitignore`, isolated native tests), Gate 2 (`worker/bootstrap.py`, `worker/main.py`, `worker/test_bootstrap.py`), Gate 3 (trusted launcher mode/FD contract & scoped `/app/worker` bundle; accepted 2026-12-11), Gate 4a (`crates/aurora-ai` configuration, `resolve_app_dir()`, launcher executable validation, and `--app-dir` CLI wiring; accepted 2026-12-11), Gate 4b (production launch switch, bidirectional FD 5 barrier, Event 2c/3c verification, shared deadline, and corrective readiness hardening; accepted 2026-12-14), and Gate 4c (end-to-end sandbox integration tests and live CloudLab production-launch verification; accepted 2026-12-19, see Section 6.0c) are complete and accepted. No additional Phase 4 implementation gates are planned.

### 6.0 Gate 3 Formal Acceptance Record (11 December 2026)

* **Status:** **ACCEPTED** (**M10c Phase 4 Gate 3 — Trusted Launcher and Application Bundle**)
* **Acceptance Date:** 2026-12-11 (11 December 2026)
* **Audit Basis:** Formally accepted based on the independent, read-only Final Gate 3 Descriptor Lifecycle Audit conducted on **11 December 2026** (0 Critical, 0 High, 0 Medium defects).
* **Verified Controls & Contracts:**
  - Fixed production descriptor contract (`FD 3` sync, `FD 4` cgroup gate reserved under both `--strict` and `--permissive`, `FD 5` two-phase bootstrap handshake, `--gate-ready-fd >= 10`, pre-launch open-FD checks, and duplicate singleton CLI argument rejection).
  - Parent-death handshake protocol across `FDs 6–9` (`create_pdeath_pipes`, early post-fork peer endpoint closure, survival of `7`/`8` across rootfs teardown while `6`/`9` are already closed, and deterministic `arm_and_handshake` closure).
  - Rootfs and pre-exec descriptor purge ordering (`purge_fds_except(10, preserve_fds)` inside `construct_and_pivot_rootfs_impl()` followed by `purge_fds_except(3, preserve_fds)` and two-hop `FD_CLOEXEC` on `FD 3` + `!FD_CLOEXEC` on `FD 5`).
  - Exact 5-file descriptor-enumerated worker bundle allowlist (`__init__.py`, `bootstrap.py`, `aurora_seal.so`, `main.py`, `protocol.py`).
  - Nonblocking `O_PATH | O_NOFOLLOW` + `fstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + identity-matched special-file validation and `pread` ELF64 LE `ET_DYN` `EM_X86_64` verification.
  - Canonical root-owned `/usr/lib/aurora-ai/worker` production ownership vs. explicitly staged trusted-owner development bundle boundaries, with RO/`nosuid`/`nodev`/`!noexec` scoped `/app/worker` mounting.
  - Fail-closed error paths and pre-`SANDBOX_READY` readiness boundaries across both `Production` and backward-compatible `LauncherProbe` modes.
* **Verification Evidence:**
  - **Rust Launcher Suite (`cargo test -p aurora-worker-launcher`):** **91 passed, 0 failed, 0 ignored** (unit + integration across `lib.rs`, `main.rs`, `gate3_bundle_rootfs_tests.rs`, `landlock_seccomp_tests.rs`, `launcher_isolation_tests.rs`, `phase3_sync_protocol_tests.rs`).
  - **Python Worker & Bootstrap Suite (`make -C worker test`):** **51 passed, 0 failed, 1 skipped** (`test_apply_stage2_seal_fails_closed_without_no_new_privs` skipped because host container environment already enforces `PR_GET_NO_NEW_PRIVS == 1`).
  - **Static & Hygiene Checks:** `cargo clippy -p aurora-worker-launcher --all-targets -- -D warnings` passed (0 warnings); `rustfmt --edition 2021 --check` passed; `git diff --check` passed.
* **Non-Blocking Follow-Up Hardening (Low / Informational Audit Observations):**
  - Separate per-FD binary launch subtests isolating single closed descriptors (`0`, `2`, `3`, strict `4`, or `5` individually) alongside an E2E `--permissive --mode production` launch omitting `--cgroup-gate-fd` (all covered currently via shared `require_open_fd()` / CLI checks and grouped closed-FD binary launches).
  - Optional strict rejection if `--strict` and `--permissive` boolean flags are both passed on one invocation.
  - Note that the launcher parent reaper proxy leaves caller-leaked FDs `>= 10` open until reaper exit (expecting `O_CLOEXEC` in supervisor), while the confined worker child purges all extraneous descriptors `>= 3`.
  - Root-owned `/usr/lib/aurora-ai` `uid == 0` enforcement was verified unprivileged against non-root `/workspaces` paths, `/tmp` sticky-parent rejection, and `check_trusted_dir_stat()`/`check_trusted_file_stat()` rather than root-level host OS packaging.
* **Gate 4 Transition Status:** Gate 4a (`crates/aurora-ai` configuration, `resolve_app_dir()`, launcher preflight validation, and `--app-dir` CLI wiring) was subsequently completed and formally accepted on **2026-12-11** (see Section 6.0a below), Gate 4b on **2026-12-14** (see Section 6.0b below), and Gate 4c on **2026-12-19** (see Section 6.0c below).

### 6.0a Gate 4a Formal Acceptance Record (11 December 2026)

* **Status:** **ACCEPTED** (**M10c Phase 4 Gate 4a — Configuration, Application Bundle Resolution, and CLI Wiring**)
* **Acceptance Date:** 2026-12-11 (December 11, 2026)
* **Implementation Baseline:** `8dfb809c47d9b6fb451561ed6ebffad8bd28c6a2`, with the Gate 4a implementation changes (`crates/aurora-ai/src/config.rs`, `crates/aurora-ai/src/main.rs`, `crates/aurora-ai/src/supervisor.rs`) present in the working tree.
* **Audit Basis:** Formally accepted based on the final independent, read-only Gate 4a review conducted on **December 11, 2026** (0 Critical, 0 High, 0 Medium defects).
* **Accepted Functionality:**
  - Explicit application-bundle path (`SupervisorConfig::app_dir`) is authoritative and fails closed without falling back when invalid.
  - Deterministic automatic discovery order (`<exe_dir>/worker-bundle` $\to$ `<exe_dir parent>/worker-bundle` via `Path::parent()` $\to$ `/usr/lib/aurora-ai` $\to$ `SupervisorError::SandboxUnavailable`), failing closed on malformed higher-priority candidates.
  - No production `SupervisorConfig::working_dir` fallback for `--app-dir`.
  - Separate `LauncherProbe` path behaviour (uses explicitly configured `app_dir` only; `LegacyUnconfinedCommand` remains separate).
  - Preliminary five-file layout validation (`validate_absolute_normalized_path()`, non-symlink directories, exact 5-file non-symlink regular-file allowlist) preserving the launcher's authoritative Gate 3 ownership/permission/ELF64 checks.
  - Launcher executable preflight validation (`resolve_launcher_path()`: absolute/normalized, non-symlink regular file, execute bits + `access(X_OK)`).
  - `--app-dir <PATH>` CLI configuration in `crates/aurora-ai/src/main.rs` (missing/empty value rejection, documented in CLI help, explicit configuration distinguishable from auto-discovery via `SupervisorConfig::has_explicit_app_dir()` and `AppDirSource`).
* **Verification Evidence:**
  - **`aurora-ai` Test Suite (`cargo test -p aurora-ai -- --test-threads=1`):** **224 passed, 0 failed, 2 ignored** (both ignored tests are pre-existing host-only VM tests `test_host_live_delegated_subtree_containment_and_cleanup` and `test_host_live_systemd_strict_scope_and_limits_enforcement`).
  - **Clippy (`cargo clippy -p aurora-ai --all-targets -- -D warnings`):** passed (**0 warnings**).
  - **Modified-File Formatting (`rustfmt --edition 2021 --check` on `config.rs`, `main.rs`, `supervisor.rs`):** passed.
  - **`git diff --check`:** passed.
* **Non-Blocking Follow-Up Hardening (Low / Informational Observations):**
  - Trailing-slash symlink handling (POSIX `lstat` dereferences trailing `/`, though Gate 3's `traverse_and_pin_worker_dir()` still enforces `O_NOFOLLOW` component-wise).
  - Effective-UID executable permission semantics (`libc::access(X_OK)` vs `faccessat(..., AT_EACCESS)` if `ruid != euid`).
  - CLI diagnostic and test-coverage refinements (rejecting/diagnosing flag-like values such as `--app-dir --permissive`, plus explicit unit assertions for symlinked `worker/`, non-regular entries in `worker/`, and direct `WorkerSupervisor::resolve_app_dir()` wrapper checks).
  - Documented last-value-wins duplicate `--app-dir` convention in `crates/aurora-ai/src/main.rs` (consistent with existing `aurora-ai` CLI flags; `aurora-worker-launcher` receives at most one `--app-dir`).
* **Gate 4b Transition Status:** Gate 4b (`--mode production` invocation, bidirectional `UnixStream::pair()` FD 5 seal barrier, Event 2c/3c verification, shared `handshake_timeout` deadline, and buffered IPC handshake) was subsequently completed and formally accepted on **2026-12-14** (see Section 6.0b below).

### 6.0b Gate 4b Formal Acceptance Record (14 December 2026)

* **Status:** **ACCEPTED** (**M10c Phase 4 Gate 4b — Production Launcher Integration, FD5 Sealing Barrier, and Shared Startup Deadline**)
* **Acceptance Date:** 2026-12-14 (December 14, 2026)
* **Acceptance Baseline:** `83197c0bb2a55b1dfdb2c72b97c0f457c6784d9a`, with the Gate 4b implementation and corrective patch (`crates/aurora-ai/src/ipc.rs`, `crates/aurora-ai/src/supervisor.rs`, `crates/aurora-ai/src/sync_client.rs`) present in the working tree.
* **Audit Basis:** Formally accepted based on the final independent, read-only corrective audit conducted on **December 14, 2026** (**Verdict: PASS**, 0 Critical, 0 High, 0 Medium defects).
* **Verified Functionality:**
  - Explicit production launcher invocation (`--mode production`, fixed `--sync-fd 3`, `--cgroup-gate-fd 4`, `--boot-ack-fd 5`, no test flags, while preserving `LauncherProbe` and `LegacyUnconfinedCommand` separately).
  - Correct production application-bundle resolution via Gate 4a `resolve_app_dir()` with no `SupervisorConfig::working_dir` fallback.
  - Bidirectional FD 5 `UnixStream::pair()` transport staged above FD 9 with `O_CLOEXEC`, closing daemon endpoints cleanly in `pre_exec` and child endpoints in parent after `spawn()`.
  - Exact FD 5 `BOOT_PRE_SEAL_READY (0x01)` $\to$ `BOOT_RELEASE_SEAL (0x02)` (`MSG_NOSIGNAL`) $\to$ `BOOT_ACK_SEALED (0x03)` $\to$ clean `0`-byte EOF sealing protocol, rejecting premature EOF, wrong/pipelined/duplicated tokens, and trailing data.
  - Event 2c pre-seal verification (between `0x01` and `0x02`, while `dumpable == 1`) covering live `pidfd_l`/`pidfd_w`, `starttime_w`, `fdinfo`, `PPid == Pl`, `NoNewPrivs == 1`, `Seccomp == 2`, `/proc/<Pw>/exe` `(dev, ino)` identity, cgroup membership, and mandatory `Seccomp_filters` baseline capture.
  - Event 3c independent post-seal verification (after `0x03` and clean FD 5 EOF) confirming live identity, `NoNewPrivs == 1`, `Seccomp == 2`, and `Seccomp_filters_after >= Seccomp_filters_before + 1`, failing closed if `Seccomp_filters` is missing or inaccessible.
  - Single shared `handshake_timeout` deadline initialized after FD 4 gate release and threaded through FD 3 sync, Event 2c / FD 5 / Event 3c, and FD 0 IPC handshake.
  - Correct IPC partial-frame buffering across `WouldBlock` / `Interrupted` (`read_bounded_line_buffered()`, preserving the 512 KiB bound) and rejection of buffered or kernel-queued trailing data (`MSG_PEEK | MSG_DONTWAIT`).
  - Strict readiness invariant: exited, reaped, or unsealed workers never transition to `WorkerState::Ready`.
  - Accurate failure classification separating transient worker exits (`BootTransientFailure` / `WorkerPrematureExit`, retry budget capped at 3) from non-retryable security-invariant violations (`BootstrapSealFailed`, immediate `Degraded` during recovery without burning crash-restart attempts).
  - Zero restart-budget consumption and clean termination/cleanup on startup cancellation (`SupervisorError::Interrupted`).
  - Existing M9 no-replay rules and four-stage shutdown/cleanup guarantees preserved (`cleanup_active_worker()`, uniform `pidfd_open()` failure cleanup, bounded 100ms failure-path `wait_short_exit_code()`).
* **Verification Evidence:**
  - **`aurora-ai` Test Suite:** **236 passed, 0 failed, 2 ignored** (`210 passed` in sandboxed suites + `26 passed, 2 ignored` in namespace-dependent suites with host permissions; both ignored tests are pre-existing host-only VM tests `test_host_live_delegated_subtree_containment_and_cleanup` and `test_host_live_systemd_strict_scope_and_limits_enforcement`).
  - **Python Worker & Bootstrap Suite (`make -C worker test`):** **51 passed, 0 failed, 1 expected environment-dependent skip** (`test_apply_stage2_seal_fails_closed_without_no_new_privs` skipped because host container sandbox already enforces `PR_GET_NO_NEW_PRIVS == 1`).
  - **Final Independent Audit Focused Run:** **4 passed, 0 failed** (`test_gate4b_corrective_dead_child_and_pidfd_never_mark_ready`, `test_gate4b_corrective_interrupted_lazy_restart_preserves_budget`, `test_gate4b_corrective_separate_kernel_buffered_trailing_ipc_frame`, `test_event_2c_and_3c_process_exit_races_vs_live_identity_mismatch`).
  - **Static & Hygiene Checks:** `cargo clippy -p aurora-ai --all-targets -- -D warnings` passed (**0 warnings**); `rustfmt --edition 2021 --check` on `ipc.rs`, `supervisor.rs`, and `sync_client.rs` passed; `git diff --check` passed.
* **Non-Blocking Follow-Up Hardening (Low Observations):**
  - `pidfd` polling errors (`poll(2)` returning `Err`) should eventually propagate as inspection/I/O failures rather than being collapsed via `.unwrap_or(false)` into confirmed process death.
  - Additional full-path process-exit race coverage across Event 2c/3c public entry points and full recovery-path end-to-end signal cancellation may be worthwhile.
* **Gate 4c Scope & Transition Status:** Live end-to-end production sandbox verification (`aurora-worker-launcher --mode production` $\to$ `worker/bootstrap.py` $\to$ `aurora_seal.so` $\to$ `worker.main` under live namespaces, Landlock, Seccomp Stage 1 & 2, and cgroup v2) was subsequently completed and formally accepted on **2026-12-19** (see Section 6.0c below).

### 6.0c Gate 4c Formal Acceptance Record (19 December 2026)

* **Status:** **ACCEPTED** (**M10c Phase 4 Gate 4c — End-to-End Sandbox Integration and Live Production-Launch Verification**)
* **Acceptance Date:** 2026-12-19 (December 19, 2026)
* **Implementation Scope & Source Integrity:**
  - Single authorized new test file: `crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs`
  - **SHA-256:** `cfeecf89f2dc9f063661291dcb29a5defcec39ba17106c17081337cdc3699533`
  - **No production source changes were needed or made for Gate 4c.** No production Rust, Python, C, launcher, or security-policy files were modified.
  - Exercises the full production chain end to end: `aurora-ai` (`WorkerSupervisor`) $\to$ `aurora-worker-launcher --mode production` $\to$ isolated `worker/bootstrap.py` (`python3 -I -S -B`) $\to$ native `worker/aurora_seal.so` (`PR_SET_DUMPABLE(0)` + Seccomp Stage 2 `TSYNC`) $\to$ `worker/main.py` (NDJSON IPC over FD 0 and all four capability families).
* **CloudLab Host Environment:**
  - **Kernel:** `6.8.0-149-generic`
  - **systemd:** `255.4-1ubuntu8.19`
  - **Python:** `3.12.3`
  - **GCC:** `13.3.0`
  - **Rust / Cargo:** `1.100.1` / `1.100.1`
  - **Cgroup v2:** CPU, memory, and PID controllers enabled.
* **Test Inventory & Outcomes (`crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs`):**

  | Test | Mode | Coverage | Result |
  | :--- | :--- | :--- | :--- |
  | `test_gate4c_real_production_launch_capabilities_and_clean_shutdown` | Standard | Zero-stub production launch (`aurora-worker-launcher --mode production` $\to$ `bootstrap.py` $\to$ `aurora_seal.so` $\to$ `main.py`), live host-observable `NoNewPrivs == 1` / `Seccomp == 2` / `Seccomp_filters >= 2`, `/proc/<Pw>/exe` check, all 4 capabilities (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`), boundary-escape and ungranted-caller denials, clean shutdown, sandbox root removal, and FD/thread invariance. | **PASS** |
  | `test_gate4c_bundle_and_launcher_validation_failures` | Standard | Missing/extra/symlink/FIFO/world-writable bundle artifacts, corrupted ELF and stub `aurora_seal.so` missing required exports, missing/non-executable/symlinked launcher binary, and relative/repo-root explicit `app_dir` rejection. | **PASS** |
  | `test_gate4c_fd5_protocol_and_sealing_failures` | Standard | 10 FD 5 handshake and Event 2c/3c sealing-barrier failure scenarios (wrong initial token, premature EOF before `0x01`, pipelined `0x01`/`0x03`, duplicate `0x03`, trailing byte after `0x03`, stall timeout, native seal load failure, dumpability check failure, missing Stage 2 `Seccomp_filters` increment caught by Event 3c, and missing EOF after `0x03`). | **PASS** |
  | `test_gate4c_stage2_seccomp_execve_execveat_and_seccomp_eperm` | Standard (`x86_64`) | Live Stage 2 enforcement: `SYS_seccomp` denied with `EPERM`, direct `execve()` and `execveat()` terminated by `SIGSYS`, distinguished via Stage-1-only control. | **PASS** |
  | `test_gate4c_process_and_ipc_failures_and_startup_cancellation` | Standard | Immediate worker exit (with and without handshake consumption), Ready-then-immediate-exit never marking `Ready`, malformed/oversized/trailing/incomplete IPC frames, fragmented `HandshakeResponse` across `WouldBlock`, handshake timeout under shared deadline, and startup cancellation via `SIGTERM`. | **PASS** |
  | `test_gate4c_recovery_budget_no_replay_and_resource_invariance` | Standard | No-replay guarantee on interrupted active turn during lazy recovery, immediate `Degraded` transition on recovery security-invariant violation, 3-attempt cap for transient bootstrap failures, no stray child zombies, and FD/thread invariance across recovery cycles. | **PASS** |
  | `test_gate4c_host_live_systemd_strict_production_containment_and_stress` | `#[ignore]` (CloudLab) | Strict `systemd --user` ($\ge 253$) transient scope production launch, CPU throttling (`20%` quota), PID/thread saturation (`pids.max = 16`), bounded 96 MiB allocation OOM under `memory.max = 32 MiB` / `memory.swap.max = 0` / `OOMPolicy=kill`, OOM telemetry (`oom_kill >= 1`), clean scope removal, and unloaded transient unit verification. | **PASS** (`1 passed, 0 failed`) |
  | `test_gate4c_host_live_delegated_strict_production_containment_and_stress` | `#[ignore]` (CloudLab) | Strict delegated cgroup v2 subtree production launch, `cgroup.subtree_control` propagation (`cpu`, `memory`, `pids`), no-internal-processes parent check, CPU throttling, PID/thread saturation, bounded 96 MiB OOM under 32 MiB limit, OOM telemetry, worker leaf cgroup cleanup, delegated parent preservation, and existing sibling preservation. | **PASS** (`1 passed, 0 failed`) |

* **Verification Evidence:**
  - **Native worker suite (`make -C worker clean all verify-abi test`):** **52 passed, 0 failed**.
  - **Production launcher (`cargo build -p aurora-worker-launcher`):** succeeded.
  - **Aurora AI compilation (`cargo test -p aurora-ai --no-run`):** succeeded (all test executables, including Gate 4c, compiled).
  - **Gate 4c non-destructive integration suite (`cargo test -p aurora-ai --test m10c_end_to_end_sandbox_tests -- --test-threads=1`):** **6 passed, 0 failed, 2 ignored** (the two ignored live-host tests were executed individually below).
  - **Live systemd cgroup test (`test_gate4c_host_live_systemd_strict_production_containment_and_stress`):** **1 passed, 0 failed** (verified strict production containment, resource limits, stress scenarios, OOM telemetry, and cleanup).
  - **Live delegated cgroup v2 test (`test_gate4c_host_live_delegated_strict_production_containment_and_stress`):** **1 passed, 0 failed**. The successful final execution ran inside a dedicated transient systemd scope configured with `OOMPolicy=continue` and `Delegate=yes`, verifying strict production launcher containment, CPU throttling, PID/thread saturation limits, controlled memory OOM, OOM telemetry, worker cgroup cleanup, delegated parent preservation, and existing sibling preservation.
  - **Interrupted Initial Delegated Attempt (Factual Record):** An initial tmux-based delegated attempt terminated with status `143` during the controlled OOM phase. The kernel confirmed the intended worker-group OOM, but the test runner was also terminated. The successful final run executed inside the dedicated transient systemd scope described above. No independently proven root cause is claimed for the initial termination.
* **Final CloudLab Cleanup Evidence:**
  - No remaining `aurora-worker-*` cgroups.
  - No remaining Aurora worker/bootstrap processes.
  - No remaining delegated test systemd scope.
  - No leftover worker units.
  - Four stale temporary directories from interrupted attempts were inspected and removed.
  - The successful final delegated test log reports `1 passed, 0 failed`.
* **Phase 4 & Milestone 10c Disposition:**
  - **Phase 4 Status:** **Complete & Accepted** (Gates 0–3, 4a, 4b, and 4c accepted).
  - **Milestone 10c Status:** **Complete & Accepted** (Phases 1–4 accepted). No Gate 4d or further implementation gate is created.
  - **Boundary Qualification:** Milestone 10d (adversarial penetration testing, exploit simulation, and external security auditing) remains planned; M10c completion does not claim independent production security certification.

### 6.1 Objectives
1. **Implement Isolated Python Interpreter Invocation & Canonical Bundle Deployment**:
   - Launcher production `execve()` (`--mode production`, requiring fixed `--sync-fd 3`, `--boot-ack-fd 5`, `--app-dir`, optional `--cgroup-gate-fd 4` reserved even in `--permissive`, and optional `--gate-ready-fd >= 10` rejecting `0..=9` and duplicate singleton flags): `/usr/bin/python3 -I -S -B /app/worker/bootstrap.py` (`argv = ["/usr/bin/python3", "-I", "-S", "-B", "/app/worker/bootstrap.py"]`). Explicit `LauncherProbe` mode (`--mode launcher-probe` or legacy `--test-probe-exe`) remains isolated from production mode while preserving Phase 1–3 compatibility.
   - Sanitize environment variables: retain strictly `PYTHONUNBUFFERED=1`, `LC_ALL=C.UTF-8`, `LANG=C.UTF-8`.
   - **Canonical Application-Bundle Deployment Model & Trust Boundaries**:
     - **Production bundle**: Canonical path `/usr/lib/aurora-ai/worker` enforces strict root (`uid == 0`) ownership across all directory components (`/`, `/usr`, `/usr/lib`, `/usr/lib/aurora-ai`, `worker`) and all 5 runtime files, no `0o022` write bits (disallowing sticky world-writable parents), exact 5-file runtime allowlist `{__init__.py, bootstrap.py, aurora_seal.so, main.py, protocol.py}`, and read-only, `nosuid`, `nodev` sandbox mount without `noexec`.
     - **Development bundle**: Explicitly selected staging directory (`--app-dir != /usr/lib/aurora-ai`) containing **only** the 5 approved runtime artifacts (`__init__.py`, `bootstrap.py`, `aurora_seal.so`, `main.py`, `protocol.py` — developers must stage these 5 files cleanly rather than pointing directly at a repository directory containing `test_*.py`, `__pycache__`, `.pyc`, `Makefile`, or `aurora_seal.c`). Same parent-directory and permission (`mode & 0o022 == 0`, allowing root-owned sticky `01777` intermediate parents like `/tmp`) checks apply alongside `uid == 0 || uid == developer/supervisor EUID` ownership; the selected developer/owner is trusted to control bundle contents.
     - Supervisor bundle resolution (`resolve_app_dir()` in Gate 4): checks explicit `SupervisorConfig::app_dir` (`--app-dir`), adjacent `<exe_dir>/worker-bundle` (or `../worker-bundle`), canonical `/usr/lib/aurora-ai`, and staged bundle directories; fails closed pre-spawn (`SandboxUnavailable`, zero restart-budget burn) if absent.
     - Rootfs scoping & TOCTOU protections (`crates/aurora-worker-launcher/src/rootfs.rs`): in `--mode production`, create `/app` (`0555`) and bind-mount **only `<app_dir>/worker` read-only onto `/app/worker`** (never exposing `.git`, `crates/`, `docs/`, or `target/`). Component-wise `O_DIRECTORY | O_NOFOLLOW` traversal in the host user namespace validates true host ownership (`0` only for canonical `/usr/lib/aurora-ai`; `0` or supervisor EUID for explicitly staged dev bundles), parent-directory permissions, `!ST_NOEXEC`, and an exact descriptor-enumerated 5-file allowlist; each required artifact is inspected nonblockingly via `O_PATH | O_NOFOLLOW` + `fstat` (`S_IFREG` only — rejecting FIFOs, sockets, devices, directories, and symlinks) before reopening with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, matching inode/size/mtime identity, and validating `aurora_seal.so` (`pread` ELF64 LE `ET_DYN` `EM_X86_64`). Bind-mounting uses `/proc/self/fd/<worker_mnt_fd>` inside the private mount namespace followed by `ro, nosuid, nodev` enforcement (`!ST_NOEXEC`) and post-mount FD-pinned identity re-verification; any violation fails closed (`ERR_ROOTFS_FAILED` / `SANDBOX_FAILED(PRE_READINESS)`) before `SANDBOX_READY`.
     - **Integrity & Mutability Boundary**: A read-only bind mount prevents writes *through* the sandbox `/app/worker` mountpoint, but does **not** make the host's underlying source directory immutable, and descriptor pinning prevents path/symlink/special-file TOCTOU swaps rather than freezing host-side file contents against a malicious local owner. Production deployments rely on root-owned `/usr/lib/aurora-ai/worker` without untrusted host write access; `fs-verity` or immutable staging remain future integrity-hardening options.
2. **Construct Trusted Native Sealing Module `aurora_seal`**:
   - Implement `worker/aurora_seal.c` using Python's Stable ABI (`#define Py_LIMITED_API 0x030A0000`, `#define PY_SSIZE_T_CLEAN`) exposing **exactly** `set_nondumpable()`, `get_dumpable()`, and `apply_stage2_seal()`.
   - Build via `worker/Makefile` pinning `PYTHON ?= /usr/bin/python3` (deriving include directory via `$(PYTHON)`'s `sysconfig.get_path('include')` to prevent host `PATH` Python version skew), hardening flags (`-std=c11 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now,-z,noexecstack`), and **no** `-lpython*` linkage; add `worker/aurora_seal.so` to `.gitignore`.
   - **Dumpability Protection**: `set_nondumpable()` calls `prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL)` and verifies `prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0`; `get_dumpable()` returns `prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL)`. **Never** call `PR_SET_NO_NEW_PRIVS`, `PR_GET_NO_NEW_PRIVS`, or `PR_SET_SECCOMP` from `aurora_seal.c` (Stage 1 denies them with `EPERM`).
   - **Seccomp Stage 2 Policy**: Install via `syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)`:
     - Validate `arch == AUDIT_ARCH_X86_64` -> otherwise `SECCOMP_RET_KILL_PROCESS`.
     - Kill `__X32_SYSCALL_BIT` (`nr & 0x40000000`) -> `SECCOMP_RET_KILL_PROCESS`.
     - Kill `SYS_execve` and `SYS_execveat` -> `SECCOMP_RET_KILL_PROCESS`.
     - Deny subsequent `SYS_seccomp` calls -> `SECCOMP_RET_ERRNO(EPERM)`.
     - Return `SECCOMP_RET_ALLOW` for all other syscalls (preserving cumulative Stage 1 restrictions).
   - **Fail-Closed C API & Idempotency**: Every native error—including any `seccomp(..., TSYNC, ...)` return `!= 0`—must raise a Python exception (`NULL` return, never returning an ignorable integer error code). On success, `set_nondumpable()` and `apply_stage2_seal()` return `0`. Track process-local atomic state (`_Atomic int g_stage2_sealed`) set strictly after `seccomp()` returns `0` so repeated `apply_stage2_seal()` calls verify `get_dumpable == 0` and return `0` idempotently; **never** treat `EPERM` from `seccomp()` as proof of prior sealing.
3. **Construct Trusted Python Bootstrap Script `worker/bootstrap.py` & Two-Phase FD 5 Handshake**:
   - Eliminate the post-exec `/proc/<Pw>/exe` vs. `PR_SET_DUMPABLE(0)` race deterministically via a bidirectional `UnixStream::pair()` on **FD 5** (`boot_ack`) in production mode (`test_spawner.is_none()`), sharing one bounded `handshake_timeout` deadline across FD 3, FD 5, `/proc/<Pw>/exe`, and FD 0 IPC:
   1. Start Python via `/usr/bin/python3 -I -S -B /app/worker/bootstrap.py` with sanitized `env_clean` (`mm->dumpable` resets to `1` across `execve()`, FD 3 closes via `FD_CLOEXEC`).
   2. Verify `sys.flags.isolated`, `no_site`, and `dont_write_bytecode`, and verify `sys.path` contains only stdlib paths (never `/tmp` or `/app`). Do **not** import application modules or third-party dependencies.
   3. Write `0x01` (`BOOT_PRE_SEAL_READY`) to FD 5 and block in `os.read(5, 1)` while `mm->dumpable == 1`.
   4. Supervisor reads `0x01` on FD 5, runs `verify_post_exec_handoff()` (`pidfd_w`, `starttime_w`, `PPid == Pl`, `NoNewPrivs == 1`, `Seccomp == 2`, `/proc/<Pw>/exe` `(st_dev, st_ino)`) and `verify_worker_membership()` deterministically while `dumpable == 1`, then writes `0x02` (`BOOT_RELEASE_SEAL`) to FD 5 (or drops FD 5 on any failure so `bootstrap.py` hits EOF and aborts without sealing).
   5. On receiving `0x02`, `bootstrap.py` loads `/app/worker/aurora_seal.so` via `importlib.util` (`spec_from_file_location`, `module_from_spec`, `exec_module`, verifying `realpath` and keeping a module-level strong reference to the loaded `aurora_seal` module), calls `aurora_seal.set_nondumpable()`, asserts `aurora_seal.get_dumpable() == 0`, calls `aurora_seal.apply_stage2_seal() == 0`, and registers `SIGTERM` (`signal.signal(signal.SIGTERM, lambda s, f: sys.exit(143))`).
   6. Only after sealing and `SIGTERM` setup succeed, `bootstrap.py` writes `0x03` (`BOOT_ACK_SEALED`) to FD 5 and calls `os.close(5)`. Wrap Steps 2–6 in fail-closed exception handling (`stderr` + `sys.exit(1)` without writing `0x03`).
   7. Supervisor reads `0x03` and awaits `0`-byte EOF on FD 5 within the shared `handshake_timeout` deadline (treating missing, premature, or trailing FD 5 data as startup failure; optionally inspecting `/proc/<Pw>/status` `Seccomp_filters` / `task_dump_owner()` UID shift).
   8. Only after Steps 1–6 complete does `bootstrap.py` call `sys.path.append("/app")`, import `worker.main`, and hand over control to `worker.main.main(["--stdio-ipc"])`.
4. **Adapt `worker/main.py` and Protocol Handshake**:
   - Accept `["--stdio-ipc"]` from `bootstrap.py` (preserving legacy CLI and 25/25 unit tests), initialize the IPC socket from **FD 0** via `socket.fromfd(0, ...)` (without assuming a fixed duplicate FD number), and redirect FD 0 to `/dev/null`.
   - Transmit `HandshakeResponse(status="ready")` over the inherited IPC stream (Milestone 4).
   - Process reasoning turns and capability proposals within full confinement.
5. **Execute End-to-End Sandbox Verification**:
   - Verify complete startup and handshake under full sandboxing.
   - Confirm direct `SYS_execve` and `SYS_execveat` attempts on Landlock-permitted `/usr/bin/python3` (without `fork`/`vfork`/`clone`) terminate immediately via `SIGSYS` from Seccomp Stage 2, and subsequent `SYS_seccomp` calls return `EPERM` (using a valid `sock_fprog`).
   - Verify all 4 vertical slice capabilities (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`) function deterministically.

### 6.2 Exact Expected Deliverables
- `worker/aurora_seal.c`: Native C sealing extension source (`Py_LIMITED_API 0x030A0000`; `set_nondumpable`, `get_dumpable`, `apply_stage2_seal`).
- `worker/Makefile`: Hardened build pipeline compiling `aurora_seal.so` against pinned `/usr/bin/python3`.
- `.gitignore`: Ignore rule for generated `worker/aurora_seal.so`.
- `worker/bootstrap.py`: Trusted bootstrap script with two-phase FD 5 barrier, strong `aurora_seal` reference, post-exec `PR_SET_DUMPABLE(0)` re-lock, `PR_GET_DUMPABLE == 0` verification, and Seccomp Stage 2 sealing before `sys.path.append("/app")`.
- `worker/main.py`: Updated steady-state worker runtime compatible with `bootstrap.py` (`["--stdio-ipc"]`).
- `crates/aurora-worker-launcher/src/{main.rs,rootfs.rs,sync.rs}`: Production `-I -S -B /app/worker/bootstrap.py` invocation, scoped RO `/app/worker` mount + TOCTOU/symlink/`noexec`/ELF validation, and FD 5 barrier tokens (`BOOT_PRE_SEAL_READY`, `BOOT_RELEASE_SEAL`, `BOOT_ACK_SEALED`).
- `crates/aurora-ai/src/{supervisor.rs,sync_client.rs,main.rs}`: Bidirectional FD 5 `UnixStream::pair()` barrier, explicit production vs. `LauncherProbe` FD 5 protocol selection, shared `handshake_timeout` deadline, `resolve_app_dir()`, and `--app-dir` CLI flag.
- `crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs`: Comprehensive end-to-end integration test suite.

### 6.3 Proposed Source Files
- `worker/aurora_seal.c`
- `worker/Makefile`
- `.gitignore`
- `worker/bootstrap.py`
- `worker/main.py`
- `crates/aurora-worker-launcher/src/{main.rs,rootfs.rs,sync.rs}`
- `crates/aurora-ai/src/{supervisor.rs,sync_client.rs,main.rs}`
- `crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs`

### 6.4 Dependencies
- Python 3.10+ runtime (`/usr/bin/python3` 3.12.3 on host; Stable ABI `0x030A0000`).
- C compiler (`gcc` or `clang`) with matching Python header files (`sysconfig`).
- Linux kernel with Seccomp-BPF support (`TSYNC`).

### 6.5 Security Invariants
- Application modules, third-party libraries, and model weights are strictly prohibited during the bounded post-exec window while `mm->dumpable == 1` and are imported **only after** `verify_post_exec_handoff()`, `PR_SET_DUMPABLE(0)`, `PR_GET_DUMPABLE == 0`, Stage 2 seal, `SIGTERM` registration, and `BOOT_ACK_SEALED` (`0x03`) closure of FD 5.
- `SYS_execve` and `SYS_execveat` are permanently sealed with `SECCOMP_FILTER_FLAG_TSYNC`, and subsequent `SYS_seccomp` calls return `EPERM`.
- PID 1 `SIGTERM` handler is active before application execution.
- FD 5 is closed before importing `worker.main`; steady-state worker retains only FD 0 (`/dev/null`), FD 1 (`/dev/null`), FD 2 (stderr pipe), and the duplicated IPC stream descriptor.
- `WorkerSupervisor` uses the bidirectional FD 5 seal barrier unconditionally whenever `test_spawner.is_none()` (production); missing, premature, or unsealed FD 5 states fail closed and never reach `WorkerState::Ready`.

### 6.6 Tests and Verification
- Verify `aurora_seal.so` builds cleanly with `-Wall -Wextra -Werror`, loads under `/usr/bin/python3 -I -S -B`, sets/reads `PR_GET_DUMPABLE == 0`, installs Stage 2 in an isolated child, kills direct `SYS_execve` and `SYS_execveat` (without `fork`/`clone`), returns `EPERM` on subsequent `SYS_seccomp`, and enforces idempotency without treating `EPERM` as prior sealing.
- Verify `bootstrap.py` enforces isolated flags, executes the two-phase FD 5 barrier, seals before `sys.path.append("/app")` / `worker.main`, and prevents FD 5 ack on any sealing failure.
- Verify direct `os.execve("/usr/bin/python3", ...)` and `os.execve(fd, ...)` (`execveat`) in staged confined workers terminate with `SIGSYS` from Stage 2 (distinguished via a Stage-1-only control exiting `42`), and post-seal `SYS_seccomp` with valid `sock_fprog` returns `EPERM`.
- Verify `/proc/<Pw>/status` reflects `Seccomp_filters` increment on Linux `>= 5.9` and `task_dump_owner()` UID shift when `dumpable == 0` (noting Linux `/proc/<pid>/status` exposes `Seccomp_filters` and owner UID rather than a literal `Dumpable:` text field).
- Verify sending `SIGTERM` to worker exits cleanly with status 143.
- Verify end-to-end reasoning turn flow and all 4 capability proposals succeed over socketpair IPC.
- Verify existing 25/25 Python test suite passes unmodified.

### 6.7 Acceptance Criteria
- **Phase 4 Status:** **Complete & Accepted** (Gates 0–3, 4a, 4b, and 4c accepted 2026-12-19; see Sections 6.0–6.0c).
- Full startup milestones and reasoning turns complete under strict sandbox (`test_gate4c_real_production_launch_capabilities_and_clean_shutdown` and both live CloudLab strict cgroup tests passed).
- Seccomp Stage 2 seal is verified permanent (`test_gate4c_stage2_seccomp_execve_execveat_and_seccomp_eperm` passed).
- All unit, integration, native worker, and live-host verification suites pass (52/52 native worker, 6/6 non-destructive Gate 4c, 1/1 live systemd, 1/1 live delegated).

### 6.8 Dependencies on Preceding Phases
- Phases 1, 2, and 3 complete and verified (**Satisfied:** Phase 3 Final Acceptance recorded 2026-12-07 at `0bd9183a9a94d2f119d085ef09c3d9a8f692c8b4`; Phase 4 Complete & Accepted 2026-12-19).

### 6.9 Explicit Non-Goals
- Exhaustive penetration testing and adversarial red-teaming (reserved for Milestone 10d).

---

## 7. Implementation Order and Execution Discipline

```
[Phase 1: Launcher Crate, Namespaces, Gate Handshake, Fork PID 1, Rootfs, Caps & SIGTERM Forwarding]
       |
       v (Verification Gate: launcher_isolation_tests pass with dummy child)
[Phase 2: Landlock & Seccomp Stage 1 (Argument Inspection & Confinement Locks)]
       |
       v (Verification Gate: landlock_seccomp_tests pass with dummy child)
[Phase 3.1: Documentation & Interface Contract Finalized (Complete before Phase 3 code)]
       |
       v
[Phase 3.2: Surgical Launcher FD, Gate, --sandbox-root & Child Rlimit Updates]
       | (Verification Gate: rerun all Phase 1 & Phase 2 launcher tests)
       v
[Phase 3.3: CgroupManager (zbus Systemd >= 253 & Delegated Subtree) + Unit/Mock Tests]
       |
       v
[Phase 3.4: WorkerSupervisor Integration, Joined Stderr Thread, Cleanup & M9 Compat]
       |
       v
[Phase 3.5: Phase 3 Fixed-Harness Lifecycle Tests (Codespaces / Container)]
       |
       v
[Phase 3.6: Host-Dependent Systemd (>= 253) & Delegated-Cgroup Verification] (Accepted 2026-12-07 @ 0bd9183a9a94d2f119d085ef09c3d9a8f692c8b4)
       |
       v (Verification Gate SATISFIED: 299 passed + both live CloudLab host cgroup tests passed)
[Phase 4.0: Documentation Amendments (m10c-plan & m10b-sandbox-design)] (Gate 0)
       |
       v
[Phase 4.1: Native aurora_seal.c, worker/Makefile & .gitignore] (Gate 1)
       |
       v
[Phase 4.2: bootstrap.py, worker.main --stdio-ipc & Disposable-Harness Tests] (Gate 2: Complete)
       |
       v
[Phase 4.3: Trusted Launcher Fixed FD/Mode Contract & Scoped Bundle] (Gate 3: Accepted 2026-12-11)
       |
       v
[Phase 4.4a: Config, resolve_app_dir(), Launcher Validation & --app-dir CLI] (Gate 4a: Accepted 2026-12-11)
       |
       v
[Phase 4.4b: --mode production, Bidirectional FD 5 Barrier & Shared Deadline] (Gate 4b: Accepted 2026-12-14)
       |
       v
[Phase 4.4c: E2E Sandbox Integration & Live CloudLab Production Verification] (Gate 4c: Accepted 2026-12-19)
       |
       v (Verification Gate SATISFIED: 52/52 native worker + 6/6 Gate 4c + live systemd & delegated cgroup v2 passed)
[Milestone 10c Complete & Accepted -> Handover to M10d Adversarial Verification]
```

### 7.1 Phase Gate Rules
1. **Zero Simultaneous Phases**: Each phase must be implemented, verified, and reviewed sequentially.
2. **Strict Verification Gate**: Advancing to the next phase requires all unit and integration tests of preceding phases to pass with zero failures and zero compiler warnings.
3. **No Unreviewed ADR Deviations**: Any design discrepancy encountered during implementation must be halted and presented for architectural review against ADR-004.
4. **Controlled Test Workloads**: Phases 1, 2, and 3 verify primitives and supervisor-launcher orchestration using controlled fixed in-tree test harnesses; production AI workloads and `bootstrap.py` / `aurora_seal` execute only upon Phase 4 completion.

---

## 8. Security Requirement Traceability (SEC-REQ-01 to SEC-REQ-10)

| Requirement | Implementation Enforcement | Phase |
| :--- | :--- | :---: |
| **SEC-REQ-01: Pre-Execution Confinement** | Standalone Rust launcher establishes namespaces, Landlock, and Seccomp Stage 1 before `execve()`. | Phase 1 & 2 |
| **SEC-REQ-02: Filesystem Partitioning** | Private tmpfs root via `pivot_root` at supervisor-supplied `--sandbox-root` (`0700`); read-only bind mounts (`/usr`, `/lib`, `/lib64`, `/app`); scratch `/tmp` (`noexec`); Landlock ABI v4 (with v5/v6/v8 awareness; ABI 7 logging & ABI 11 `NO_NEW_PRIVS` unused; ABI 9/10/12 out of scope); procfs `subset=pid`. | Phase 1, 2, 3 |
| **SEC-REQ-03: Inherited Descriptor Hygiene** | `close_range(10, UINT_MAX, 0)`; selective low-FD pruning + two-hop `FD_CLOEXEC` across FDs 3, 4, 5, 6–9; FD 0, inherited FD 2 (`log_w` $\to$ `/dev/null`), FD 3 (post-`WORKER_FORKED`), and FD 5 closed in launcher post-fork; worker retains sole FD 2 `log_w` drained to EOF by deterministically joined reader thread; `SCM_RIGHTS` blocked. | Phase 1 & 3 |
| **SEC-REQ-04: Network Disconnection** | Private network namespace (`CLONE_NEWNET`) where loopback `lo` exists in the DOWN state and no non-loopback interfaces exist; Seccomp blocks `SYS_socket` and `SYS_socketpair`; Landlock restricts TCP bind/connect. | Phase 1 & 2 |
| **SEC-REQ-05: Syscall Filtering (Seccomp-BPF)** | Two-stage Seccomp + MDWE: Stage 1 blocks `clone3` (ENOSYS), enforces `CLONE_THREAD`, blocks `fork`, `vfork`, `unshare`, `setns`, `io_uring`, `memfd_create`, `shmget`, `shmat`, `shmctl`, `pkey_mprotect`, `pkey_alloc`, `ptrace`, `bpf`, `process_vm_writev`, `process_vm_readv`, and `userfaultfd`, restricts `SYS_seccomp` to `SECCOMP_SET_MODE_FILTER` + `SECCOMP_FILTER_FLAG_TSYNC` (while keeping `SYS_fcntl` allowed), and restricts `prctl` to an explicit allowlist (permits `PR_GET_DUMPABLE`, `PR_GET_MDWE`, `PR_SET_DUMPABLE(0)`, and `PR_SET_NAME`/`PR_GET_NAME`; kills nonzero `PR_SET_DUMPABLE`, `PR_SET_PDEATHSIG`, and `PR_CAP_AMBIENT`; denies unapproved options including `PR_SET_MDWE` with `EPERM`); Stage 2 permanently seals `execve`/`execveat` with `TSYNC`. | Phase 2 & 4 |
| **SEC-REQ-06: Resource Limits & Cgroup v2** | Cgroup v2 per-worker containment (`zbus` systemd $\ge 253$ transient scope with `CPUQuotaPerSecUSec` & `OOMPolicy=kill` or delegated subtree with internal-process leaf handling); configurable defaults (`memory.max=512M`, `memory.swap.max=0`, `memory.oom.group=1`, `pids.max=32`, `cpu.max=100%`); supplementary worker-child `RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=100M` applied pre-exec after FD pruning. | Phase 3 |
| **SEC-REQ-07: Process Isolation** | Private PID namespace; private procfs (`subset=pid`); capability sets zeroed; `PR_SET_DUMPABLE(0)` verified pre-exec and re-applied/verified post-exec via `PR_GET_DUMPABLE == 0` before application imports; worker is PID 1 with explicit SIGTERM handler. | Phase 1 & 4 |
| **SEC-REQ-08: External Verification** | Cgroup startup gate + internal post-fork barrier + atomic FD 3 sync frames (`WORKER_FORKED(Pw)`, `SANDBOX_READY`, `SANDBOX_FAILED`) + `execve` EOF + FD 5 ack + `pidfd_l`/`pidfd_w` & `starttime` continuity + `/proc/<Pw>/status` (`PPid == Pl`, `NoNewPrivs: 1`, `Seccomp: 2`) and cgroup verification. | Phase 3 |
| **SEC-REQ-09: IPC Protocol Compatibility** | Preserves ADR-003 socketpair IPC on FD 0 (512 KiB framing limit); preserves M9 shutdown timings (200 ms EOF $\to$ 300 ms SIGTERM $\to$ SIGKILL); launcher forwards SIGTERM to worker child and mirrors exit status. | Phase 3 |
| **SEC-REQ-10: Platform Compatibility** | Dual-mode policy: Strict mode enforces cgroup v2 (`systemd >= 253` or valid delegated subtree) and procfs `subset=pid` (never auto-degrades); Permissive mode tracks `WorkerStatus::RunningDegradedIsolation` while preserving Phase 1/2 confinement; runtime probing for Landlock ABI 4–8. | Phase 1, 2, 3 |

---

## 9. Safety Invariants and Enforcement Rules

1. **Fail-Closed Policy**: Under strict mode, any failure to initialize namespaces, apply Landlock, install Seccomp, mount procfs `subset=pid`, or establish cgroup v2 containment will immediately abort startup with an explicit error code. Never silently launch an unconfined worker.
2. **Preserve ADR-003 IPC Contract**: Worker communication remains strictly over the anonymous Unix stream socketpair passed via file descriptor, bounded by the 512 KiB per-frame framing limit.
3. **Preserve M9 Shutdown Escalation**: The 4-stage shutdown ladder (200 ms EOF $\to$ 300 ms SIGTERM $\to$ SIGKILL $\to$ `waitpid`) must be preserved without alteration, with explicit launcher SIGTERM forwarding to the worker child.
4. **Preserve M9 Lazy Recovery & Non-Replay**: Interrupted turns and capability proposals must never be replayed. Lazy recovery budget (3 consecutive attempts) and exponential backoff are preserved, and deterministic environmental/cgroup refusals do not consume the crash-restart budget.
5. **No Ambient Authority**: Python worker process retains zero ambient authority and zero host capabilities across all 5 capability sets.

---

## 10. Technical Considerations and Implementation Notes

1. **Glibc Virtual Memory Arena Tuning**: Multithreaded native libraries (OpenBLAS) allocate 64 MiB arenas per thread. In Phase 4, evaluate configuring `MALLOC_ARENA_MAX=2` in the worker environment to prevent virtual memory bloat.
2. **Bounded Synchronous Stderr Drainage**: `aurora-ai` is synchronous and single-threaded without Tokio. A dedicated worker-scoped `std::thread` drains FD 2 continuously to EOF into a ring buffer bounded by `1000` lines, `4096` bytes per line (truncating oversized lines while draining through `\n`), and `262,144` bytes (`256 KiB`) total, and is joined deterministically on every shutdown and restart path.
3. **D-Bus Client Selection & Thread/FD Accounting (`zbus = "5"`)**: Selected `zbus = "5"` (default `async-io` + `blocking-api` features, without `tokio`) over a custom raw D-Bus implementation. This is explicitly not thread-free: each active `zbus::blocking::Connection` spawns 1 `internal_executor` thread + 1 persistent `O_CLOEXEC` socket FD alongside 1 process-global `"async-io"` reactor thread and its singleton reactor FDs, while `zbus::blocking` calls execute `block_on` synchronously on `owner_thread_id`. Holding at most one lazily created `Connection` per `SystemdCgroupBackend` reused across restarts and closed/dropped on `shutdown()`/`Drop` keeps post-init overhead constant while pinning all `Command::spawn()` calls to `WorkerSupervisor`'s `owner_thread_id`.
4. **Configurable Resource Defaults & Workload Profiling**: 512 MiB memory (`memory.swap.max = 0`), 32 tasks, and 128 MiB scratch tmpfs are prototype defaults. Workload profiling during M10c/M10d will measure real-world memory pressure and refine configuration options.
5. **Launcher Executable Discovery**: `WorkerSupervisor` must locate `aurora-worker-launcher` via a configurable search path: first checking explicit `SupervisorConfig::launcher_path`, then adjacent to the `aurora-ai` binary (`std::env::current_exe()`), and finally falling back to system library paths (`/usr/libexec/aurora-worker-launcher`).

---

## 11. Rollback Considerations

1. **Phase Isolation**: Because each phase is self-contained with independent test suites, any unexpected kernel compatibility issue discovered during Phase 2 or Phase 3 can be rolled back to the preceding phase boundary without corrupting the repository.
2. **Permissive Fallback Mode**: If running in containerized development environments without systemd or delegated cgroups, permissive mode allows development and non-security test execution under documented degraded isolation, while strict mode remains the non-negotiable default for production deployments.

---

*End of Milestone 10c Plan.*
