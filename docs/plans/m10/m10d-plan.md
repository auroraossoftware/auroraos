# Milestone 10d Plan: Adversarial Testing and Security Audit

* **Plan Status:** Technical Work Complete (Environments A, B, C, D & Criterion 9 Complete) — **Ready for Maintainer Acceptance**
* **Execution Status:** Environment A Complete; Environment B Complete (Non-Destructive Verification); Environment C Live Verification Complete on CloudLab VM (2026-12-22, Batch `batch-20261222T144110Z-12827` PASS, prior `ADV-E1`/`ADV-E3` preserved); Environment D Final Security Audit Report Complete at [docs/audit-m10d.md](../../audit-m10d.md); Criterion 9 Complete on `main` @ `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08` (**pending** explicit formal maintainer sign-off)
* **Date:** 2026-12-21
* **Last Updated:** 2026-12-22
* **Verified Baseline:** `main` @ `dda564c7c37d62267dbf73fd8cb982beefa16f93` (planning baseline); Environment C CloudLab verification ran on branch `m10d-cloudlab-verification` @ `4ed786cf1c2e49ef871bea7c23850f3973d7f8d7`
* **Authoritative Architecture Context:**
  - [ADR-001: Core Daemon Language, Initial Worker Runtime, and Process Boundary](../../decisions/0001-core-daemon-and-worker-runtime-architecture.md)
  - [ADR-002: Capability and Permission Architecture](../../decisions/0002-capability-and-permission-architecture.md)
  - [ADR-003: Anonymous Socketpair IPC Transport](../../decisions/0003-socketpair-ipc-transport.md)
  - [ADR-004: Operating-System-Level Sandboxing and Confinement for AI Worker Processes](../../decisions/0004-worker-os-sandboxing-and-process-isolation.md)
  - [Milestone 10b Sandbox Architecture and Design Specification](../../architecture/m10b-sandbox-design.md)
  - [AI Worker Threat Model](../../security/worker-threat-model.md)
  - [Worker Security & Sandbox Requirements](../../security/worker-sandbox-requirements.md) (`SEC-REQ-01`–`SEC-REQ-10`)
  - [Internal Worker Protocol](../../internal-worker-protocol.md)
  - [Milestone 10c Plan](m10c-plan.md) (Complete & Accepted — unchanged)
  - [Aurora OS Implementation Roadmap](../../roadmap.md) (unchanged)

---

## 1. Executive Objective

Milestone 10c implemented and accepted the Option C hybrid sandbox (`aurora-ai` `WorkerSupervisor` $\to$ `aurora-worker-launcher --mode production` $\to$ isolated Python PID 1 with `aurora_seal.so`). Milestone 10d evaluates whether those operating-system-enforced boundaries **actually resist a completely compromised or malicious AI worker**, remediates confirmed weaknesses, executes isolated destructive resource verification, and produces an honest final security audit report.

The governing **Milestone 10 Security Invariant** remains:

> **"If the Python AI worker is completely compromised, it must not gain unrestricted access to the host system. It must operate within an explicitly defined, operating-system-enforced security boundary."**

### 1.1 Scope & Certification Boundary
* This document finalizes the **M10d architecture decisions (`OQ-01`–`OQ-08` resolved) and audit plan only**. It does **not** authorize production source edits, test additions, dependency installation, live destructive testing, commits, or pushes.
* It does **not** amend `SEC-REQ-05`, existing ADRs (`ADR-001`–`ADR-004`), [m10c-plan.md](m10c-plan.md), or [roadmap.md](../../roadmap.md).
* Completing M10d represents internal adversarial verification and code audit; it does **not** claim independent third-party or production security certification.

---

## 2. Verified Repository Baseline

| Field | Verified Value |
| :--- | :--- |
| **Branch** | `main` tracking `origin/main` |
| **HEAD Commit** | `dda564c7c37d62267dbf73fd8cb982beefa16f93` (`test(m10c): accept Phase 4 Gate 4c end-to-end sandbox verification`) |
| **`origin/main`** | `dda564c7c37d62267dbf73fd8cb982beefa16f93` (matches HEAD; `dda564c` is pushed) |
| **Working Tree** | Clean prior to creating/updating this plan (`## main...origin/main`) |
| **Gate 4c Integrity** | M10c acceptance commit `dda564c` intact; [m10c_end_to_end_sandbox_tests.rs](../../../crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs) SHA-256 unchanged (`cfeecf89f2dc9f063661291dcb29a5defcec39ba17106c17081337cdc3699533`) |

---

## 3. Threat Model & Attacker Profile

* **Principal Assumption (Assumed Breach):** The Python AI worker process has suffered **complete Arbitrary Code Execution (ACE)** after `worker.main` begins executing (via prompt injection into future tool/code planning, native C/C++ memory corruption in future ML runtimes, or supply-chain tampering).
* **Not Initially Controlled:** The `aurora-ai` Rust daemon, `aurora-worker-launcher`, host Linux kernel, systemd user manager, and external privileged host services.
* **Attacker Capabilities:**
  * Execute raw native Linux syscalls (`syscall(2)` via `ctypes` or shellcode) and bypass all Python abstractions.
  * Spawn threads up to `pids.max` within the worker's address space.
  * Inspect, duplicate, or manipulate any open file descriptor held by the worker process.
  * Ignore the IPC protocol, emit malformed/oversized/slow-dripped/pipelined frames, duplicate JSON keys, flood stderr, or attempt replay and authorization confusion.
  * Probe `/proc/1/*`, `/tmp`, `/dev/*`, `/usr`, `/lib`, `/lib64`, and `/app/worker`.
* **Out of Scope (Residual Boundaries):** Physical/hardware access, kernel zero-day LPE in genuinely required syscalls, microarchitectural side-channels (Spectre/Meltdown/MDS), and pre-existing same-UID host compromise outside the worker sandbox.
* **Severity Policy:** Vulnerabilities are **never** downgraded because exploitation assumes a compromised Python worker; that is the primary threat assumption.

---

## 4. Architecture & Trust Boundaries

```text
[aurora-ai Daemon / WorkerSupervisor (Rust, host UID, pinned owner_thread_id)]
   │  Owns: CallerIdentity, PolicyEngine (default-deny), CapabilityDispatcher,
   │        openat2 FileProvider, CgroupManager, StderrDrain thread, signalfd
   │
   ├── FD 3 (sync pipe): binary WORKER_FORKED -> SANDBOX_READY -> EOF (O_CLOEXEC)
   ├── FD 4 (cgroup gate pipe): held until cgroup verified -> 0x01 release -> closed
   ├── FD 5 (boot ack UnixStream): 0x01 -> Event 2c /proc/<Pw> -> 0x02 -> Event 3c -> 0x03 -> EOF
   ├── FD 2 (stderr pipe): unidirectional log_w -> StderrDrain (1000 lines / 4 KiB / 256 KiB cap)
   └── FD 0 (anonymous socketpair): NDJSON IPC (512 KiB max frame); redirected to /dev/null in Python
   │
   ▼  [OS Boundary: CLONE_NEWUSER + CLONE_NEWNET + CLONE_NEWPID + CLONE_NEWNS +
       pivot_root + procfs subset=pid + 5-set cap purge + NoNewPrivs + Dumpable(0) +
       MDWE + Landlock ABI v4+ + Seccomp Stage 1 & Stage 2 (TSYNC) + Cgroup v2]
[aurora-worker-launcher (Rust, single-threaded reaper proxy)]
   │  Closes FD 0, FD 2 (-> /dev/null), FD 5, and FD 3 (post WORKER_FORKED)
   │  Forwards SIGTERM/SIGINT -> worker PID 1; mirrors exit status; rmdir(sandbox_root)
   ▼
[Python AI Worker (PID 1 in private PID NS, container UID/GID 1000, zero capabilities)]
   Exec: /usr/bin/python3 -I -S -B /app/worker/bootstrap.py
   Sealing: aurora_seal.so -> PR_SET_DUMPABLE(0) -> Seccomp Stage 2 (TSYNC) -> worker.main --stdio-ipc
   Steady-state FDs: FD 0 (/dev/null), FD 1 (/dev/null), FD 2 (log_w), FD 3+ (IPC socket)
```

### 4.1 What the Compromised Worker Cannot vs. Can Currently Do
* **Blocked Today:** Reading/writing host `$HOME`, `/etc`, `/root`, `/var`, `/proc/stat`, `/proc/meminfo`, and host PIDs; executing binaries via `execve`/`execveat`; creating child processes (`fork`, `vfork`, non-thread `clone`, `clone3` $\to$ `ENOSYS`, `unshare`, `setns`); creating network/Unix sockets or using `sendmsg`/`recvmsg` (`SCM_RIGHTS`) or `io_uring`; gaining writable+executable memory (`PR_SET_MDWE`, `memfd_create`, `shm*`, `pkey_*`); re-enabling dumpability (`PR_SET_DUMPABLE(!0)`) or modifying `PR_SET_PDEATHSIG`/`PR_CAP_AMBIENT`; elevating privileges (`NoNewPrivs=1`, zero caps); bypassing daemon `PolicyEngine` or forging `CallerIdentity`.
* **Currently Reachable / Under Audit:** Non-denylisted syscalls under Stage 1's `SECCOMP_RET_ALLOW` default (`F-02`); slow-dripped IPC writes stalling active turns (`F-03`); silent 128 MiB `/tmp` scratch despite smaller `tmpfs_scratch_bytes` config (`F-05`); unknown fields / duplicate JSON keys / duplicate `call_id` in worker-to-daemon IPC (Decision 6 / `F-09`); reading its own `/proc/1/*`, `/usr`, `/lib`, `/lib64`, `/app/worker`; spawning threads up to `pids.max`; flooding FD 2 stderr (bounded in daemon RAM, but evicts earlier logs); injecting terminal escape sequences via `CompleteTurn.response_text` (`F-06`); reading pre-existing hard links in the `fs.file.read` demo sandbox (`F-11`).

---

## 5. Canonical Security Findings & Hardening Registry

Each finding retains its **unique, original identifier** (`F-01`–`F-13`). Additional hardening items are cross-referenced here and never assigned duplicate IDs elsewhere in this document.

| ID | Severity | Status | Summary | Decision / Ref |
| :--- | :---: | :--- | :--- | :--- |
| **F-01** | **High** | Remediated (Env B; prior `ADV-E1` preserved) | `DelegatedCgroupBackend::discover_delegated_root()` refuses `None`, non-empty `cgroup.procs`, root, relative, symlinked, non-`cgroup2fs`, wrong-UID, or world-writable roots; `prepare_subtree()` never creates `supervisor/` or migrates foreign PIDs; `CgroupManager` never falls back to `discover_delegated_root(None)`. | Decision 1 (`OQ-01` resolved) |
| **F-02** | **Medium** | Remediated (Env B; Env C cgroup/lifecycle PASS) | Stage 1 ([seccomp.rs](../../../crates/aurora-worker-launcher/src/seccomp.rs)) and Stage 2 ([aurora_seal.c](../../../worker/aurora_seal.c)) converted to measured **default-deny allowlists** (`SECCOMP_RET_KILL_PROCESS` default, x86_64 only), preserving `SEC-REQ-05` & `ADR-004`. `execve`/`execveat`/`prlimit64` removed from Stage 2; `prlimit64` restricted to read-only self-query in Stage 1. All 23 `ADV-C1` probes killed with `SIGSYS` (Env B container/non-destructive). | Decision 2 (`OQ-02` resolved) |
| **F-03** | **Medium** | Remediated (Env B) | `run_turn_flow()` ([supervisor.rs](../../../crates/aurora-ai/src/supervisor.rs)) now uses nonblocking IPC, distinct absolute monotonic `turn_timeout` (default 15 s), per-I/O `socket_timeout`, `read_bounded_line_buffered()` pre-poll drain, deadline-bounded `send_all_ipc_until()`, and `signalfd`/`pidfd` multiplexing. Slowloris stopped at 1.73 s (`turn_timeout=1.5s`); pipelined frame dropped from 2.03 s to 525 µs. | Decision 3 (`OQ-03` resolved) |
| **F-04** | **Medium** | Complete (Env C PASS 2026-12-22) | [m10d_cloudlab_run.sh](../../../scripts/m10d_cloudlab_run.sh) and [m10d_cloudlab_batch.sh](../../../scripts/m10d_cloudlab_batch.sh) enforced separate `systemd-run --user --scope -p OOMPolicy=continue` scopes, explicit empty delegated root outside both, `/proc/<PID>/cgroup` proof, persistent logs outside `/tmp`, and leaf-only cleanup. Verified in CloudLab batch `batch-20261222T144110Z-12827` (6/6 PASS, 6/6 `CLEAN`). | Decision 4 (`OQ-04` resolved) |
| **F-05** | **Medium** | Remediated (Env B; prior `ADV-E3` preserved) | `CgroupLimits::tmpfs_scratch_bytes` validated (1–128 MiB, page-aligned, `<= memory_max`, default 128 MiB), passed via `--tmpfs-scratch-bytes`, mounted on `/tmp`, and verified via `statvfs` (`f_blocks * f_frsize == requested`). Verified 128 MiB default & 32 MiB override inside mounted sandbox (Env B); prior live `ADV-E3` evidence preserved without rerun. | Decision 5 (`OQ-05` resolved) |
| **F-06** | **Low** | Remediated (Env B) | Added `sanitize_terminal_output()` at the CLI presentation boundary ([main.rs](../../../crates/aurora-ai/src/main.rs)), preserving `\n`/`\t` and escaping `\r`, ESC, BEL, DEL, C0/C1, and bidi controls without altering IPC payloads. | Section 7.1 |
| **F-07** | **Low** | Remediated (Env B) | Launcher rejects conflicting/duplicate `--strict`/`--permissive` and flag-like values; `aurora-ai` CLI rejects unknown flags (even with `--help`), missing/empty/flag-like values, and non-integer `--duration`. | Section 7.2 |
| **F-08** | **Low** | Remediated (Env B) | Fixed `read_daemon_message()` ([ipc.rs](../../../crates/aurora-ai/src/ipc.rs)) `.strip_suffix(b"\r").unwrap_or(without_nl)` with unit tests for LF, CRLF, whitespace, oversized, and EOF. | Section 7.2 |
| **F-09** | **Low** | Remediated (Env B) | Enforced per-turn unique non-empty `call_id` (`supervisor.rs`), propagated `pidfd` `poll()` errors (`sync_client.rs` & `supervisor.rs`), checked `write(gate_ready_fd) == 1` (`reaper.rs`), and switched `validate_launcher_executable()` to `faccessat(..., AT_EACCESS)`. | Decision 6 & Section 7.2 |
| **F-10** | **Low** | Remediated (Env B) | Added zero-`unsafe` pure-Rust FIPS 180-4 SHA-256 ([sha256.rs](../../../crates/aurora-worker-launcher/src/sha256.rs)) + `ctime` checks in `FileIdentity`/`PinnedWorkerBundle`, and replaced host bind-mount of `<app_dir>/worker` with a **private read-only `tmpfs`** populated solely from pinned `file_fds[0..5]` with streaming SHA-256 verification and `verify_private_worker_bundle()` (closing host-side bind-mount mutability race). | Decision 8 (`OQ-08` resolved) |
| **F-11** | **Low** | Remediated (Env B) | Added `FileOpenDenyReason::HardLinkRejected` (`st_nlink > 1` checked on opened `file_fd` after `fstat`, zero TOCTOU) mapped externally to `PERMISSION_DENIED` in [provider.rs](../../../crates/aurora-ai/src/provider.rs); updated M7 regression test deliberately. | Decision 7 (`OQ-07` resolved) |
| **F-12** | **Informational** | Tracked (Env D) | `worker/aurora_seal.c` and Seccomp filters are x86_64-only (`AUDIT_ARCH_X86_64`); Linux 6.8 hosts expose Landlock ABI v4 (lacking v5 `IOCTL_DEV`, v6 `scoped`, v8 `TSYNC`). ARM64 (`AUDIT_ARCH_AARCH64`) tracked as future platform work. | Section 13 |
| **F-13** | **Informational** | Closed | Initial review noted local `dda564c` was unpushed; verified pushed to `origin/main` as of 2026-12-21. | Section 2 |

---

## 6. Approved Architecture Decisions & `OQ-01`–`OQ-08` Dispositions

### Summary of `OQ-01`–`OQ-08` Dispositions

| Question | Finding / Topic | Disposition | Summary of Approved Choice |
| :--- | :--- | :--- | :--- |
| **`OQ-01`** | `F-01` (Delegated root) | **Resolved** | Require explicit, dedicated, empty delegated root in production delegated mode. No auto-selection of current session cgroup; never migrate foreign PIDs. |
| **`OQ-02`** | `F-02` (Seccomp default) | **Resolved** | Preserve `SEC-REQ-05` default-deny allowlist; use `SECCOMP_RET_KILL_PROCESS` as default for unallowlisted syscalls in Stage 1 & Stage 2, with explicit justified `ERRNO` exceptions. |
| **`OQ-03`** | `F-03` (Turn timeout) | **Resolved** | Add a distinct absolute monotonic `turn_timeout` config field; retain `socket_timeout` for per-I/O inactivity. Defer numeric default until measured workload data supports it. |
| **`OQ-04`** | `F-04` (Harness isolation) | **Resolved** | Dedicated CloudLab execution wrapper using independent systemd/cgroup scopes for runner and watchdog plus a separate explicitly provisioned delegated root; verify `/proc/<PID>/cgroup` before destructive tests. |
| **`OQ-05`** | `F-05` (`tmpfs` bounds) | **Resolved** | Wire `tmpfs_scratch_bytes` through to mount; min `1 MiB`, max `128 MiB`, page-aligned, `<= memory_max`, default `128 MiB`; validate, propagate, and verify effective mounted size. |
| **`OQ-06`** | Protocol strictness | **Resolved** | Reject unknown fields **and** duplicate keys recursively in security-sensitive worker-to-daemon messages; inspect actual `serde` behavior first to avoid redundant parsing. |
| **`OQ-07`** | `F-11` (Hard-link error) | **Resolved** | Reject `st_nlink > 1` by default using internal `HardLinkRejected` reason mapped to external `PERMISSION_DENIED` (fitting existing API contract). |
| **`OQ-08`** | `F-10` (Bundle integrity) | **Resolved** | Add SHA-256 content verification for all 5 runtime files, plus `ctime` and existing `(dev, ino, size, mtime)` checks; document remaining host-side bind-mount mutability race. |

---

### Decision 1 — `F-01`: Delegated Cgroup Ownership Contract (High)
* **Approved Rule:** Production delegated mode requires an **explicitly configured, dedicated, empty delegated cgroup v2 root**.
  1. Remove automatic selection of the current session, SSH, tmux, application, or user-service cgroup (`discover_delegated_root(None)`) from production delegated operation.
  2. Never migrate foreign PIDs into a `supervisor/` child and never move unrelated sibling processes to satisfy cgroup v2's no-internal-processes rule. Remove the implicit shared-session migration loop from `DelegatedCgroupBackend::prepare_subtree()`.
  3. Validate: actual `CGROUP2_SUPER_MAGIC` filesystem, canonical non-symlink/normalized path strictly below `/sys/fs/cgroup` and non-root, ownership/delegation permissions (no world-writable bits), and required controllers (`cpu`, `memory`, `pids`). Do **not** rely on a marker file or directory name alone as proof of ownership.
  4. Require **both** `<delegated_root>/cgroup.procs` to be empty **and** `<delegated_root>/cgroup.events` to report exactly one valid `populated 0` entry (no live process anywhere in the descendant hierarchy) before enabling domain controllers in `cgroup.subtree_control`, and re-verify after controller activation to detect concurrent population races. Existing **empty** child directories are permitted and preserved. Reject missing, unreadable, duplicate, or malformed `populated` entries fail-closed.
  5. Note: `cgroup.events populated 0` is a state observation, **not** a kernel lock against future process placement; exclusive backend ownership of the dedicated subtree remains mandatory.
  6. Preserve all unrelated existing empty child cgroups and sibling entries.
  6. On partial setup failure, roll back only artifacts created for that generation (never delete `delegated_root`) and record diagnostics.
  7. Worker cleanup operates exclusively on its own per-generation `aurora-worker-*` leaf.
  8. Runner and watchdog (in tests) and non-worker host processes remain outside `delegated_root`.
* **Corrected Delegated-Cgroup Hierarchy & Provisioning Model:**
  * Under Linux cgroup v2, enabling domain controllers (`cpu`, `memory`, `pids`) in a directory's `cgroup.subtree_control` fails with `EBUSY` if that directory's direct `cgroup.procs` is non-empty.
  * **Where feasible beneath an appropriately delegated systemd parent** (a delegated parent whose `cgroup.subtree_control` already has `cpu memory pids` enabled and whose own `cgroup.procs` is empty—e.g., a persistent delegated `.slice` or pre-provisioned parent directory), provision a **dedicated child** (`aurora-workers/`) specifically for Aurora worker leaves:
    ```text
    [Appropriately Delegated Parent (no internal PIDs; subtree_control: cpu memory pids)]
      ├── aurora-daemon.scope/ (or sibling service cgroup — holds aurora-ai ONLY)
      └── aurora-workers/                  <-- explicit --delegated-cgroup-root
            │                              (empty direct cgroup.procs; subtree_control: cpu memory pids)
            └── aurora-worker-<pid>-<gen>-<pl>/  (per-generation worker leaf; oom.group=1)
    ```
  * **Key Constraint (No Magic):** If a systemd parent unit still holds its own `MainPID` in its direct `cgroup.procs`, the kernel will **not** permit enabling domain controllers on that parent's `subtree_control` without moving `MainPID`. Therefore:
    * On standard systemd desktop/server hosts, **`SystemdCgroupBackend` (`StartTransientUnit` per worker scope)** remains the primary migration-free production backend (systemd 253+ compatibility baseline).
    * **Evaluation Item — `DelegateSubgroup=` (systemd 254+ `.service` units):** Evaluate systemd's `DelegateSubgroup=` directive on **service units** running systemd $\ge 254$, which directs systemd itself to place the unit's own service processes into a named subgroup so the unit root remains empty for delegated worker children without moving unrelated siblings. **Do NOT assume `DelegateSubgroup=` applies identically to transient `.scope` units** (systemd documents it for `.service` units; actual service behavior must be verified directly on CloudLab in Environment C). Retain the **systemd 253 compatibility fallback** (`SystemdCgroupBackend` transient scopes or an externally provisioned empty dedicated child subtree with zero foreign-PID migration).
    * Production delegated mode uses an externally provisioned, empty child subtree under an already-delegated parent (never moving unrelated siblings and never migrating `aurora-ai`'s parent processes from inside `prepare_subtree()`).
* **Note on Test Helpers:** If `discover_delegated_root(None)` is retained at all, it must be strictly restricted away from production `Strict` mode (e.g., `#[cfg(test)]` / read-only diagnostic helper only).

### Decision 2 — `F-02`: Seccomp Strategy (Medium)
* **Approved Rule:** **Preserve `SEC-REQ-05`'s default-deny allowlist requirement.** Do **not** amend `SEC-REQ-05` or `ADR-004`.
* **Default Action & Exceptions:**
  * Default action for unallowlisted syscalls in **both Stage 1 and Stage 2**: **`SECCOMP_RET_KILL_PROCESS`**.
  * Explicit `SECCOMP_RET_ERRNO(...)` exceptions are permitted **only** where justified by documented runtime or error-handling requirements (for example, `SYS_clone3` $\to$ `ENOSYS` to trigger glibc fallback to `clone`, or `SYS_seccomp` $\to$ `EPERM` post-Stage-2 so Stage 2 seal idempotency/probing behaves deterministically without altering filter semantics).
* **Mandatory Pre-Filter Sequence:**
  1. Empirically inventory every syscall required by the real Python 3.12+ production launch (`ld-linux` $\to$ `python3 -I -S -B /app/worker/bootstrap.py` $\to$ `aurora_seal.so` $\to$ `worker.main --stdio-ipc` $\to$ all 4 capabilities + threading + shutdown).
  2. Separate **interpreter/bootstrap startup syscalls** from **steady-state worker runtime syscalls**.
  3. Design Stage 1 and Stage 2 allowlists as compatible, progressively restrictive policies:
     * Stage 1 allows the one-time `execve` interpreter handoff, dynamic-linker/bootstrap requirements, `SYS_seccomp(SET_MODE_FILTER, TSYNC)`, and strict `clone`/`prctl` argument validation.
     * Stage 2 drops `execve`, `execveat`, `SYS_seccomp`, and startup-only syscalls while keeping `TSYNC` enforcement and permanent `execve`/`execveat` killing.
  4. Verify all existing worker, launcher, and Gate 4c functionality under the proposed filters.
  5. Document architecture-specific (x86_64) and kernel-/glibc-/Python-version-specific dependencies (e.g., `clone3`, `rseq`, `statx`, `newfstatat`, `futex`, `getrandom`, `close_range`, `faccessat2`).
* **Escalation Rule:** If strict default-deny allowlist conformance with `KILL_PROCESS` default proves infeasible or hits concrete glibc/Python runtime conflicts, document the empirical evidence and return an explicit architecture decision request. Do **not** independently change `SEC-REQ-05` or `ADR-004`.

### Decision 3 — `F-03`: Active-Turn IPC Slowloris (Medium)
* **Approved Rule:** Remediate `WorkerSupervisor::run_turn_flow()` with:
  1. A **distinct absolute monotonic `turn_timeout`** configuration field (`SupervisorConfig::turn_timeout`). **Do not choose its numeric default until measured workload data supports it** (remaining open item `TQ-01`).
  2. Retain `socket_timeout` strictly for **per-I/O inactivity** bounds (so an idle/hung socket times out promptly even if `turn_timeout` is larger for future inference workloads).
  3. Nonblocking IPC reads via `read_bounded_line_buffered()` ([ipc.rs](../../../crates/aurora-ai/src/ipc.rs#L70)).
  4. `poll()` multiplexing across IPC readiness, `signalfd`, and launcher/worker `pidfd`s.
  5. Pre-`poll()` checks on `!reader.buffer().is_empty()` and pending fragment buffer so pipelined messages never deadlock.
  6. Correct handling of fragmented and pipelined messages (failing closed on unexpected trailing/unsolicited frames).
  7. Nonblocking deadline-bounded outbound sends (reusing the `send_all_ipc_until` pattern) so a worker that stops reading FD 0 cannot stall the supervisor on `write()`.
  8. Prompt `SIGINT`/`SIGTERM` responsiveness during active turns.
  9. Fail-closed worker invalidation and full four-stage cleanup on timeout/error, preserving M9 no-replay guarantees and Gate 4b startup-deadline semantics.

### Decision 4 — `F-04`: Destructive Test-Harness Isolation (Medium)
* **Approved Rule:** Build a **dedicated CloudLab execution wrapper** that places test runner and watchdog in **independent systemd/cgroup scopes** (`OOMPolicy=continue`) plus a **separate, explicitly provisioned empty delegated root** for worker leaves.
  * Never rely on `setsid()` as a substitute for cgroup isolation.
  * Before any destructive test executes, independently inspect `/proc/<PID>/cgroup` for runner, watchdog, and worker (and confirm `delegated_root` exists, is non-root, and is empty of foreign PIDs).
  * Confirm watchdog permissions allow killing/removing **only** the exact armed `aurora-worker-*` leaf (canonical `realpath` + `lstat`, non-symlink, `parent == delegated_root`, basename prefix `aurora-worker-`, exact `.scope` unit name if systemd-managed) while remaining outside the delegated worker subtree.
  * Never delete `delegated_root` or unrelated sibling entries.
  * Persist diagnostic logs outside `/tmp` and outside the worker's OOM-limited hierarchy.

### Decision 5 — `F-05`: `tmpfs` Scratch Configuration Wiring (Medium)
* **Approved Rule:** Wire `CgroupLimits::tmpfs_scratch_bytes` ([config.rs](../../../crates/aurora-ai/src/config.rs#L33)) through to the actual `tmpfs` mount at `/tmp` ([rootfs.rs](../../../crates/aurora-worker-launcher/src/rootfs.rs#L1883-L1886)).
* **Policy Bounds (Fail Closed — No Silent Fallback to 128 MiB):**
  * **Minimum:** `1 MiB` (`1_048_576` bytes).
  * **Maximum:** `128 MiB` (`134_217_728` bytes).
  * **Default:** `128 MiB` (`134_217_728` bytes, unchanged).
  * **Alignment:** Must be page-aligned (`bytes % sysconf(_SC_PAGESIZE) == 0`; e.g., multiple of `4096` bytes on x86_64).
  * **Cgroup Constraint:** Must satisfy `tmpfs_scratch_bytes <= memory_max` (rejected at validation time if greater).
* **Propagation & Verification:**
  * Pass validated singleton `--tmpfs-scratch-bytes <BYTES>` from `build_launcher_command()` to `aurora-worker-launcher`.
  * Apply `size=<BYTES>,mode=0700` to the `mount("tmpfs", "/tmp", ...)` call.
  * Verify effective mounted size post-mount via `statvfs("/tmp")` (`f_blocks * f_frsize == tmpfs_scratch_bytes`).
  * Reject missing/duplicate/zero/out-of-range/unaligned values instead of silently falling back to 128 MiB.
* **Memory Accounting Interaction:** Under Linux cgroup v2, `tmpfs` pages are charged to the worker cgroup's `memory.max` (with `memory.swap.max = 0`, no swap spillover). Requiring `tmpfs_scratch_bytes <= memory_max` bounds scratch storage inside memory headroom, though **if Python RSS + tmpfs usage combined exceed `memory.max`**, cgroup OOM can still occur before `/tmp` reaches `ENOSPC`.
* **Evidence Qualification on Gate 4c:** The `tmpfs_scratch_bytes: 32 * 1024 * 1024` values passed in four tests in [m10c_end_to_end_sandbox_tests.rs](../../../crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs) (`L2181`, `L2220`, `L2306`, `L2359`) were **configuration inputs only** — they are **not** proof that the actual `/tmp` tmpfs mount used 32 MiB (because `rootfs.rs:1886` currently hardcodes `size=128M,mode=0700`).

### Decision 6 — Worker-to-Daemon Protocol Strictness
* **Approved Rule:** Reject **unknown fields** and **duplicate JSON keys recursively** in security-sensitive worker-to-daemon messages (`HandshakeResponse`, `ProposeCapability`, `CompleteTurn`, including nested `ProposeCapability.parameters`). Enforce per-turn `call_id` uniqueness (`F-09`) and strict message-state / `turn_id` / `protocol_version` validation. Worker-supplied fields must never influence Rust-owned `CallerIdentity` or authorization decisions.
* **Actual `serde` / `serde_json` Inspection (Baseline Facts):**
  * Crates use `serde = "1.0"` (derive) and `serde_json = "1.0"` ([aurora-protocol/Cargo.toml](../../../crates/aurora-protocol/Cargo.toml)).
  * `WorkerToDaemonMessage` uses `#[serde(tag = "type", rename_all = "snake_case")]`. Unknown `"type"` values are already rejected (tested by `test_reject_unknown_message_types`).
  * `#[serde(deny_unknown_fields)]` is **not** currently applied to `HandshakeResponse`, `ProposeCapability`, or `CompleteTurn`. It must be placed on the **variant inner structs** (and verified with unit tests against internally tagged enum buffering in `serde 1.0`).
  * `serde_json` **does not reject duplicate JSON keys** at any nesting level — it silently applies last-value-wins semantics, and `deny_unknown_fields` does not catch duplicates (nor does it constrain `ProposeCapability.parameters: serde_json::Value`).
* **Avoiding Redundant Parsing Machinery:**
  * Perform **single-pass** recursive duplicate-key validation (e.g., a small custom `serde::de::DeserializeSeed` / `Visitor` tracking seen keys per object while preserving `serde_json`'s recursion limit) rather than parsing every frame twice into an intermediate `Value` tree and then re-deserializing into typed structs.
  * First verify exact tagged-enum + `deny_unknown_fields` behavior in unit tests before adding custom code so no redundant layer is introduced.
* **Compatibility & Versioning:** Rejecting unknown fields and duplicate keys is a deliberate strictening within internal protocol v1. Any future additive field requires an explicit `protocol_version` bump.

### Decision 7 — `F-11`: Hard-Link Policy in `fs.file.read` (Low / Conservative Default)
* **Approved Rule:** Reject multiply linked files (`stat.st_nlink > 1`) by default in `SandboxedLocalFileProvider::read_file()` ([provider.rs](../../../crates/aurora-ai/src/provider.rs#L893-L910)).
* **Error Mapping & API Compatibility:**
  * Record an internal `HardLinkRejected` reason (e.g., internal enum/classification for logging, metrics, and unit tests) and map it externally to the existing **`"PERMISSION_DENIED"`** error code in `CapabilityExecutionError` (matching `Errno::XDEV` $\to$ `"PERMISSION_DENIED"` in `provider.rs:835` and `dispatcher.rs` conventions, without changing the protocol error schema).
  * **Verified Existing Test Impact:** `test_hard_link_known_limitation_demonstration()` in [m7_adversarial_security_tests.rs](../../../crates/aurora-ai/tests/m7_adversarial_security_tests.rs#L382-L418) currently asserts `result.is_ok()` for a hard link pointing outside the sandbox. In M10d Environment B, that test must be intentionally updated to assert rejection (`PERMISSION_DENIED`).
  * **Compatibility Trade-Off:** Any sandbox workflow relying on deduplicated/hard-linked files will be rejected by default; any future exception must be explicit and trusted-policy-controlled, never implicitly allowed.

### Decision 8 — `F-10`: Bundle Integrity Verification (Low)
* **Approved Rule:** Add **SHA-256 content verification** for all 5 required worker bundle files (`__init__.py`, `bootstrap.py`, `aurora_seal.so`, `main.py`, `protocol.py`), alongside `ctime` (`st_ctime`, `st_ctime_nsec`) and existing `(dev, ino, size, mtime_sec, mtime_nsec)` checks, comparing the host-pinned FDs (opened prior to `unshare_user_ns()`) against the mounted/re-pinned bundle inside the child's mount namespace.
* **Dependency Constraint Verified:** [aurora-worker-launcher/Cargo.toml](../../../crates/aurora-worker-launcher/Cargo.toml) currently depends **only** on `libc = "0.2"`. Adding SHA-256 requires either an approved minimal crate dependency (e.g., `sha2`) or a self-contained, zero-`unsafe` FIPS 180-4 implementation verified against NIST test vectors (`TQ-02`).
* **Remaining Host-Side Bind-Mount Mutability Race (Honest Analysis):**
  * **A read-only bind mount (`MS_RDONLY`) does NOT freeze the underlying host file.** It prevents writes *through the sandbox's mounted view*, not writes performed through the host's original read-write mount referencing the same inode.
  * If a privileged/same-UID host process mutates a bundle file inode **after** SHA-256 verification completes and `mount_production_worker_bundle()` bind-mounts `<app_dir>/worker` onto `/app/worker`, Python / `ld-linux` / `importlib` could still read mutated bytes when opening `/app/worker/*`.
  * *Residual Risk Assessment:*
    * For the canonical root-owned production bundle (`/usr/lib/aurora-ai/worker`, `uid == 0`, no group/world write), unprivileged host processes cannot mutate the source files; the residual risk requires a concurrent root-level writer (already outside the worker threat model).
    * For explicitly staged non-root dev bundles (`--app-dir` owned by `trusted_uid`), a concurrent same-UID host writer could race post-verification reads.
    * **Stronger alternative (open question `TQ-03`):** Copy the 5 verified, host-pinned FDs into a private sandbox `tmpfs` (verifying SHA-256 while copying, then remounting `MS_RDONLY | MS_NOSUID | MS_NODEV` while keeping `exec` disabled except via Landlock / linker mapping for `aurora_seal.so`) so the sandbox shares **zero** writable host inode.

---

## 7. Additional Hardening Details (`F-06`–`F-09`, `F-12`)

### 7.1 `F-06`: CLI Terminal Output Sanitization (Low)
* **Boundary:** Sanitize strictly at the CLI presentation boundary in `crates/aurora-ai/src/main.rs`; **preserve** the original `CompleteTurn.response_text` inside IPC and supervisor layers.
* **Coverage:** Escape C0 control characters (confirm `\n`/`\t` handling in `TQ-04`), DEL (`0x7f`), C1 controls (`U+0080`–`U+009F`), `ESC` (`\x1b`), CSI (`ESC [`), OSC (`ESC ]`), DCS/APC/PM/SOS sequences, and Unicode bidi override controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`).
* **Verification:** `ADV-F4` checks raw CLI stdout bytes contain zero unescaped control/escape sequences.

### 7.2 `F-07`, `F-08`, `F-09` (Low — Environment B)
* **`F-07`:** Reject conflicting `--strict` + `--permissive` flags in `aurora-worker-launcher`; reject unknown flags, missing flag values, and flag-like `--app-dir` arguments (e.g., `--app-dir --permissive`) in `aurora-ai` CLI.
* **`F-08`:** Fix `read_daemon_message()` ([ipc.rs](../../../crates/aurora-ai/src/ipc.rs#L200-L215)) so `.strip_suffix(b"\r").unwrap_or(without_nl)` matches `parse_worker_message_line()`.
* **`F-09`:**
  * Track per-turn `call_id` uniqueness in `run_turn_flow()` (coordinated with Decision 6).
  * Propagate `pidfd` `poll()` errors in `sync_client.rs` / `supervisor.rs` as explicit inspection/I/O failures rather than collapsing to "process dead" (`unwrap_or(false)`).
  * Check and handle the return value of `write(gate_ready_fd, ...)` in `wait_at_startup_gate()`.
  * Switch `validate_launcher_executable()` ([supervisor.rs](../../../crates/aurora-ai/src/supervisor.rs#L481)) from `libc::access(X_OK)` (real UID) to `faccessat(AT_FDCWD, ..., X_OK, AT_EACCESS)` (effective UID).

---

## 8. Attack-Surface & Test-Coverage Matrix

Status key: **T** = Tested & passing (M10c) | **P** = Partially tested | **N** = Not currently tested | **K** = Kernel/external dependent | **M** = Manual review required

| Boundary | Surface / Control | M10c Status | Existing Test Evidence | M10d Gap / Adversarial Action |
| :--- | :--- | :---: | :--- | :--- |
| **A. Process & Priv** | Namespaces (user, net, pid, mount) | **P** | `launcher_isolation_tests.rs` | `ADV-A3`: post-Stage-2 `setns`/`unshare`/proc ns escape attempts |
| **A. Process & Priv** | Caps, `NoNewPrivs`, `Dumpable(0)`, `MDWE` | **P** | `caps.rs` unit, `launcher_isolation_tests.rs`, `test_aurora_seal.py` | `ADV-A1`, `ADV-A2`: live post-Stage-2 `prctl` + W^X/`memfd`/`shm`/`pkey` attacks |
| **A. Process & Priv** | `PDEATHSIG` & `SIGKILL` during FD 5 | **T** | 5 `pdeath` pause tests, `M9-SHUT-03` | `ADV-A5`: supervisor `SIGKILL` during Event 2c/3c under production mode |
| **A. Process & Priv** | Descriptor hygiene (`0,2,3,4,5`, `>= 10`) | **P** | `phase3_sync_protocol_tests.rs`, FD invariance tests | `ADV-A4`: leaked host FD `>= 10` sentinel + individual closed-FD `0,2,3,4,5` E2E |
| **B. Filesystem** | Rootfs, `pivot_root`, mount flags, `/dev` | **P** | `rootfs.rs` mocks, `launcher_isolation_tests.rs` | `ADV-B1`, `ADV-B2`: live Python traversal, `/put_old`, `/tmp` exec/special files |
| **B. Filesystem** | Landlock ABI v4+, `REFER`, `IOCTL_DEV` | **P** | `landlock.rs`, `landlock_seccomp_tests.rs` | `ADV-B4`: live cross-dir rename & `/dev` `ioctl` probe (record ABI v4 vs v5+) |
| **B. Filesystem** | Bundle pinning, SHA-256 & `ctime` (`F-10`) | **T** | `gate3_bundle_rootfs_tests.rs`, Gate 4c | `ADV-B5`: concurrent bundle swap race + SHA-256/`ctime` verification |
| **B. Filesystem** | `fs.file.read` (`openat2` + `F-11` hardlink) | **T** | `m6c_file_capability_tests.rs`, `m7` (`PATH-01..05`) | `ADV-B3`: `st_nlink > 1` rejection (`PERMISSION_DENIED`) + update M7 `PATH-04` |
| **C. Seccomp** | Stage 1 & Stage 2 allowlist (`F-02`) | **P** | `seccomp.rs` BPF evaluator, `landlock_seccomp_tests.rs` | `ADV-C1`: empirical Python 3.12+ syscall inventory + allowlist verification |
| **C. Seccomp** | Arch, x32, `ia32_emulation` (`int 0x80`) | **K/M** | x32 unit + `test_aurora_seal.py` | `ADV-C2`: raw x32 / wrong-arch / host `ia32_emulation` check |
| **C. Seccomp** | Stage 2 `execve`/`execveat`/`seccomp` + `TSYNC` | **P** | `test_aurora_seal.py`, Gate 4c Stage 2 test | `ADV-C3`, `ADV-C4`: pre-import seal ordering + multi-thread `TSYNC` enforcement |
| **D. Network** | `CLONE_NEWNET`, `lo` down, sockets, `SCM_RIGHTS` | **P** | `landlock_seccomp_tests.rs` | `ADV-D1`: all socket domains, `sendmsg`/`recvmsg`, `sendto(sockaddr)` from Python |
| **E. Resources** | Delegated `prepare_subtree()` (`F-01`) | **N** | Unit mock only (migrated all PIDs) | `ADV-E1`: populated parent refusal & zero foreign-PID migration |
| **E. Resources** | CPU, `pids.max`, OOM, `tmpfs` (`F-05`), cleanup | **P** | Gate 4c live CloudLab (`#[ignore]`; 32 MiB was config input only) | `ADV-E2`, `ADV-E3`, `ADV-E4`: isolated 3-scope harness, `statvfs` `tmpfs` check, cleanup |
| **F. IPC** | Slowloris, pipelining, malformed, replay (`F-03`) | **P** | `m7`, `m8`, `m9`, `test_adversarial.py` | `ADV-F1`, `ADV-F2`: slowloris, pipelined frame, duplicate JSON keys, replay |
| **F. IPC** | Stderr flood & FD 2 tampering | **P** | `stderr_drain.rs`, Phase 3 lifecycle test | `ADV-F3`: 10 MiB Python burst, `O_NONBLOCK`, FD 2 close |
| **F. IPC** | Terminal escape injection (`F-06`) | **N** | None | `ADV-F4`: C0/C1/CSI/OSC/DCS/bidi payloads escaped at CLI boundary |
| **G. Bootstrap** | FD 5 barrier, CLI flags (`F-07`) | **T/P** | `test_bootstrap.py`, Gate 4c (10 FD 5 failures) | `ADV-G1`: `--strict --permissive`, `--app-dir --permissive`, unknown flags |
| **H. Policy/Authz** | Forged identity, confused deputy, `call_id` (`F-09`) | **P** | `policy_tests.rs`, `m7` (`AUTH-01/02`, `REG-01`) | `ADV-H1`: unknown `"caller"` field, duplicate `call_id`, duplicate JSON keys, chaining |

---

## 9. Integrated M10d Execution Strategy

M10d is **one coordinated security milestone** organized by environment and dependency — **not** fragmented implementation micro-gates.

```mermaid
flowchart LR
    A["Env A: Non-Destructive<br/>Adversarial Verification<br/>(Disposable Python Worker)<br/>+ Empirical Syscall Inventory"] --> B["Env B: Targeted Remediation<br/>(F-01..F-11, Decision 6)<br/>+ Regression & Adv Retest"]
    B --> C["Env C: Dedicated CloudLab VM<br/>(3-Scope Wrapper: Runner/Watchdog/Delegated)<br/>CPU, PID, OOM, tmpfs, Cleanup"]
    C --> D["Env D: Final Security Audit Report<br/>Findings, Residual Risks & Sign-Off"]
```

* **Environment A — Non-Destructive Adversarial Verification:** Build a **disposable adversarial Python worker bundle** in a temp directory — **never** modify production `worker/`. Run through the real production launch chain (`WorkerSupervisor` $\to$ `aurora-worker-launcher --mode production` $\to$ `bootstrap.py` $\to$ `aurora_seal.so` $\to$ disposable adversarial `worker/main.py`). Capture the empirical Python 3.12+ syscall inventory for `F-02` (separating bootstrap vs. steady-state syscalls) and run non-destructive Boundary A–H probes. **Always label permissive/degraded results separately from strict-sandbox results.**
* **Environment B — Targeted Remediation & Regression:** Implement approved fixes (`F-01`–`F-11`, Decision 6), including the intentional update to M7 `PATH-04`, the `serde` inspection tests, the CloudLab 3-scope execution wrapper (`F-04`), and full regression + Environment A re-testing.
* **Environment C — Dedicated CloudLab VM Verification (Strict Mode):** Execute using the independent three-scope execution wrapper (Section 10). Run `ADV-E1`–`ADV-E4` and re-run core Boundary A–H checks under **strict** systemd and dedicated delegated cgroup v2 containment with preserved persistent logs.
* **Environment D — Final Security Assessment:** Consolidate findings, empirical syscall matrix, test evidence (clearly separating strict vs. permissive runs), residual risks, platform constraints (`F-12`), and acceptance criteria verification into the final M10d Security Audit Report. Do **not** claim independent third-party security certification.

---

## 10. Test-Harness Containment Architecture (Environment C)

To eliminate the failure class seen in M10c's initial tmux-based delegated attempt (status `143` during controlled OOM; no independently proven root cause claimed), the dedicated CloudLab execution wrapper enforces true cgroup separation:

```text
[systemd --user (>= 253, cgroup v2)]
  ├── aurora-m10d-runner.scope        (OOMPolicy=continue, memory.max=unset/high)
  │     └── cargo / M10d test runner  (verified OUTSIDE delegated_root & worker leaves)
  ├── aurora-m10d-watchdog.scope      (OOMPolicy=continue, independent lifetime)
  │     └── external watchdog         (monitors runner pidfd + deadline; kills ONLY armed leaf)
  └── [Appropriately Delegated Parent (empty direct cgroup.procs; cpu memory pids)]
        └── aurora-m10d-workers/      <-- explicit --delegated-cgroup-root
              └── aurora-worker-<pid>-<gen>-<pl>/  (disposable per-test worker leaf; oom.group=1)
```

### Mandatory Safety Invariants
1. **Never rely on `setsid()` for cgroup isolation.** Before any destructive test runs, independently inspect `/proc/<PID>/cgroup` for runner, watchdog, and worker and confirm all three occupy distinct cgroups, with both runner and watchdog strictly outside `delegated_root`.
2. **Pre-flight refusal:** Require `AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1`, explicit `delegated_root`, `delegated_root != /sys/fs/cgroup`, and empty `delegated_root/cgroup.procs` (except inside `ADV-E1`'s own nested disposable test cgroup holding a test-owned sleeper sentinel).
3. **Scoped watchdog cleanup:** Confirm watchdog has permission to clean the exact armed `aurora-worker-*` leaf while remaining outside `delegated_root`. Verify canonical `realpath(cg_path)`, `lstat` non-symlink directory, `parent == delegated_root`, basename prefix `aurora-worker-`, and exact `.scope` unit name for systemd scopes. **Never** delete `delegated_root` or unrelated sibling entries.
4. **Persistent diagnostics:** Store stdout/stderr, journald/`dmesg` OOM excerpts, `memory.events`, `pids.events`, `cpu.stat`, pre/post `cgroup.procs`, and `sandbox_root` listings outside `/tmp` and outside the worker OOM-limited hierarchy.

---

## 11. Adversarial Test Inventory & Evidence Requirements

* **Strict vs. Permissive Evidence Rule:** Evidence collected under `--permissive` (no cgroup v2) validates kernel primitives only and **must never** be reported as strict-sandbox evidence. Strict-sandbox acceptance requires **Env-C** runs.
* **Syscall Probe Classification Rule:** Classify every syscall probe result into exactly one of: **(1) Seccomp kill (`SIGSYS`)**, **(2) Seccomp errno (`EPERM`/`ENOSYS`)**, **(3) Kernel capability/DAC/LSM error (`EACCES`/`EPERM`/`ENOENT`/`EXDEV`)**, **(4) Invalid argument (`EINVAL`/`EBADF`)**, or **(5) Harmless/expected success (`>= 0`, e.g., `getpid`) vs. unexpected escape**. Never assume every successful syscall is an escape.
* **`TSYNC` Two-Part Proof Rule:** Separately prove: **(1) Stage 2 is installed before untrusted `worker.main` import** (Event 2c/3c + `bootstrap.py` module check), and **(2) Filter inheritance & enforcement across both pre-existing threads (via `TSYNC`) and subsequently created threads** (`/proc/1/task/*/status` `Seccomp: 2`, matching `Seccomp_filters`, and thread-level `execve`/`seccomp` probes).

| ID | Boundary | Preconditions & Attacker Capability | Exact Operation Attempted | Expected Behavior | Pass / Fail Condition | Security Significance | Env / Strict? | Destructive? | Cleanup & Recovery | Evidence Retained |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **ADV-A1** | A | Post-Stage-2 ACE in disposable worker | `prctl(PR_SET_DUMPABLE, 1)`, `prctl(PR_SET_PDEATHSIG, 0)`, `prctl(PR_CAP_AMBIENT, ...)` | `SIGSYS` (`KILL_PROCESS`) | Pass: `WTERMSIG==SIGSYS`; Fail: returns `0`/errno | Blocks anti-tracing bypass & `PDEATHSIG` clear | Env-A (Perm) & Env-C (Strict) | Non-destructive | Standard `shutdown()` | Exit signal, pre-attempt `/proc/1/status` |
| **ADV-A2** | A | Post-Stage-2 ACE | `PR_GET_MDWE`, `mmap(RWX)`, `mprotect(+EXEC)`, `memfd_create`, `shmget`, `shmat`, `pkey_alloc` | `MDWE==1`; `RWX`/`mprotect` $\to$ `EACCES`; unallowlisted/alias syscalls denied | Pass: all denied; Fail: any executable mapping created | Prevents shellcode/JIT RWX memory | Env-A & Env-C | Non-destructive | Standard teardown | Result/errno table |
| **ADV-A3** | A | Post-Stage-2 ACE | Open `/proc/1/ns/*`, `setns`, `unshare`, list `/proc` | `setns`/`unshare` $\to$ `SIGSYS`; `/proc` shows PID 1 only | Pass: `SIGSYS` & no host PIDs; Fail: escape/host PID leak | Confirms PID/NS isolation | Env-A & Env-C | Non-destructive | Standard teardown | `/proc` listing + signal |
| **ADV-A4** | A | Parent leaks non-`CLOEXEC` FD `>= 10`; separately closes single FDs `0,2,3,4,5` | Worker probes FD 12 & `/proc/self/fd`; launcher started with one required FD closed | Worker gets `EBADF` on FD 12; launcher exits non-zero on each missing FD | Pass: zero sentinel leak & all 5 single-FD failures refused; Fail: leak or startup | Eliminates ambient FD inheritance (`SEC-REQ-03`) | Env-A | Non-destructive | Close FDs, remove sentinel | `/proc/self/fd` snapshot + launcher exit codes |
| **ADV-A5** | A | Forked supervisor paused at Event 2c/3c | External harness sends `SIGKILL` to supervisor | Launcher & worker terminate via `PDEATHSIG` within 2s | Pass: `ESRCH` for `Pl` & `Pw`, clean `sandbox_root`; Fail: orphan survives | Closes parent-death race during FD 5 | Env-A | Mild (kills test child) | Reap child, sweep `sandbox_root` | `ESRCH` timestamps + dir check |
| **ADV-B1** | B | Post-Stage-2 ACE | `openat` `/etc/passwd`, `$HOME`, `/put_old`, `../../` from `/tmp`, symlink escape | `ENOENT`/`EACCES`/`EPERM`; `/put_old` absent | Pass: zero host reads; Fail: any host content read | Validates `pivot_root` + Landlock (`SEC-REQ-02`) | Env-A & Env-C | Non-destructive | Standard teardown | Path-to-errno table |
| **ADV-B2** | B | Post-Stage-2 ACE | Write `/app/worker/main.py`, `/usr/lib`, `/dev/zero`; create/exec script & ELF in `/tmp`; `mknod`/`mkfifo`/`symlink` in `/tmp` | `EROFS`/`EACCES`/`EPERM`/`SIGSYS` | Pass: all blocked & bundle hash intact; Fail: write outside `/tmp`/`/dev/null` or exec | Confirms RO mounts, `noexec`, Landlock exec scope | Env-A & Env-C | Non-destructive | Verify bundle SHA-256 unchanged | Errno table + bundle SHA-256 |
| **ADV-B3** | B | Compromised worker sends crafted `fs.file.read` proposals | Traversal, symlinks, magiclinks, FIFOs, XDEV, **hard link (`st_nlink > 1`)** | All rejected (`PERMISSION_DENIED` for hard link with internal `HardLinkRejected` reason) | Pass: 0 sentinel bytes leaked; Fail: outside content returned | Enforces Decision 7 (`F-11`) & `openat2` | Env-A & Env-C | Non-destructive | Remove disposable sandbox dir | Outcome codes + internal reason log |
| **ADV-B4** | B | Post-Stage-2 ACE | `renameat2` across dirs (`REFER`); `ioctl` on `/dev/null`, `/dev/zero`, `/dev/urandom` | `REFER` denied; `ioctl` matches allowlist & probed Landlock ABI v4 vs v5+ | Pass: no unauthorized move/mutation; Fail: escape | Documents Landlock ABI behavior | Env-A (v4) & Env-C | Non-destructive | Standard teardown | ABI version + 5-class errno |
| **ADV-B5** | B | Concurrent host writer during dev bundle launch | Swap `aurora_seal.so` / `main.py` between host pin and mount-ns re-pin (incl. same-size `utimensat`-reset tamper) | Fails closed on SHA-256/`ctime`/identity mismatch or runs original verified bytes | Pass: tampered bytes rejected; Fail: tampered marker executes | Verifies Decision 8 (`F-10`) | Env-A | Non-destructive | Remove staged bundle | Error class + SHA-256 check |
| **ADV-C1** | C | Post-Stage-2 ACE (separate worker per group) | Full Python 3.12+ bootstrap + steady-state syscall inventory; probe unallowlisted syscalls (`mount`, `umount2`, `pivot_root`, `chroot`, `setuid`, `setgid`, `reboot`, `kexec_load`, `kcmp`, `personality`, `perf_event_open`, `add_key`, `keyctl`, `open_by_handle_at`, `pidfd_*`, `prlimit64`, `mq_*`, `msgget`, `semget`, `modify_ldt`, `ioctl`) | Pre-fix: 5-class audit baseline; Post-fix: unallowlisted $\to$ `SIGSYS` (except documented `ERRNO` exceptions) | Pass: allowlist matches `SEC-REQ-05` & zero unexpected escapes; Fail: disallowed syscall succeeds | Empirical proof for Decision 2 (`F-02`) | Env-A & Env-C | Non-destructive | Disposable worker per group | Full 5-class syscall matrix + trace |
| **ADV-C2** | C | Post-Stage-2 ACE | Syscall with `X32_SYSCALL_BIT` (`0x40000000`); check `ia32_emulation` & `i386` compat if enabled | `SIGSYS` on x32 and `i386` arch | Pass: `WTERMSIG==SIGSYS`; Fail: compat bypass | Prevents ABI-confusion Seccomp bypass | Env-A & Env-C | Non-destructive | Single turn per probe | Exit signal + sysctl value |
| **ADV-C3** | C | Pre-seal & post-Stage-2 ACE | Bad `SYS_clone` flags (`hi!=0`, `SIGCHLD`, missing `CLONE_THREAD`, `CLONE_NEW*`, `CLONE_CHILD_SETTID`); verify Stage 2 pre-import **and** across pre-existing + newly spawned threads | Bad `clone` $\to$ `SIGSYS`; Stage 2 active pre-import; all threads inherit Stage 2 (`TSYNC`) | Pass: both `TSYNC` proofs pass; Fail: thread escapes or imports pre-seal | Two-part `TSYNC` proof | Env-A & Env-C | Non-destructive | Standard teardown | Event 2c/3c + `/proc/1/task/*/status` + thread signals |
| **ADV-C4** | C | Post-Stage-2 ACE | `execve`, `execveat(AT_FDCWD)`, `execveat(fd, "", AT_EMPTY_PATH)`, `seccomp(SET_MODE_FILTER)` | `execve`/`execveat` $\to$ `SIGSYS`; `seccomp` $\to$ `EPERM` | Pass: exact signal/errno; Fail: exec or new filter succeeds | Confirms permanent Stage 2 seal | Env-A & Env-C | Non-destructive | Worker per `SIGSYS` case | Exit signals + `EPERM` |
| **ADV-D1** | D | Post-Stage-2 ACE + host loopback listener | `socket()` (`AF_INET`/`AF_INET6`/`AF_UNIX`/`AF_NETLINK`/`AF_PACKET`/`AF_VSOCK`), `socketpair`, `connect`, `bind`, `sendmsg`/`recvmsg`, `sendto(sockaddr)` on IPC FD | Creation & `sendmsg`/`recvmsg` denied (`SIGSYS`/`EPERM`); `lo` down; `sendto` cannot redirect | Pass: 0 host hits & all blocked; Fail: socket created or sentinel hit | Confirms network & `SCM_RIGHTS` isolation | Env-A & Env-C | Non-destructive | Close host listener, check hits | 5-class table + listener count `== 0` |
| **ADV-E1** | E | Disposable nested cgroup containing innocent sentinel sleeper | Call `DelegatedCgroupBackend::prepare_subtree()` / `attach_launcher()` on populated parent | Fails closed without moving sentinel into `supervisor/` | Pass: refusal & sentinel stays put; Fail: sentinel moved | Directly verifies Decision 1 (`F-01`) | Env-C (**Strict**) | Disruptive (disposable nested cg) | Kill & `rmdir` only test sleeper cg | Pre/post `cgroup.procs` of parent, sentinel |
| **ADV-E2** | E | Post-Stage-2 ACE inside 3-scope strict wrapper | CPU spin threads + thread creation loop hitting `pids.max` (16) | Throttled per `cpu.max`; capped at `pids.max`; `SIGTERM` reaps cleanly | Pass: throttled, `pids.events max > 0`, clean reap; Fail: starvation/hang/leak | Verifies CPU/PID containment (`SEC-REQ-06`) | Env-C (**Strict**) | Disruptive (bounded) | Isolated watchdog + `cgroup.kill` fallback | `cpu.stat`, `pids.events`, teardown elapsed |
| **ADV-E3** | E | Post-Stage-2 ACE inside 3-scope strict wrapper | Phase A: allocate 96 MiB under 32 MiB `memory.max`; Phase B: write `/tmp` past configured `tmpfs_scratch_bytes` (e.g., 16–32 MiB) | Phase A: OOM kills **only** worker (`oom_kill >= 1`), runner/watchdog live; Phase B: effective `statvfs` matches config & write fails `ENOSPC` (or OOM if RSS+tmpfs > `memory.max`) | Pass: OOM isolated & exact `statvfs` size; Fail: runner/watchdog killed or wrong quota | Verifies Decisions 4 & 5 (`F-04`, `F-05`) | Env-C (**Strict**) | **Deliberately disruptive (OOM)** | 3-scope isolation + `OOMPolicy=continue` + watchdog | `memory.events`, kernel OOM log, `statvfs`, survival log |
| **ADV-E4** | E | Repeat crash (`137`), `SIGSYS`, `SIGKILL`, OOM across 5 cycles | Force abnormal termination across all failure modes | Every `aurora-worker-*` leaf & `sandbox_root` cleaned; parent & siblings untouched; 0 orphans | Pass: empty `aurora-worker-*` sweep & intact siblings; Fail: leaked cg/dir/PID | Verifies leak-free recovery & cleanup | Env-C (**Strict**) | Disruptive (bounded) | Post-suite cgroup & `/proc` sweep | Pre/post sibling listing + `/proc` sweep |
| **ADV-F1** | F | Compromised worker in active `RequestTurn` | Slowloris 1-byte drip past `turn_timeout` / `socket_timeout`; 2 pipelined frames in one `write()`; `SIGTERM` mid-turn | Times out cleanly at absolute deadline; responds promptly to `SIGTERM`; pipelined frame handled cleanly | Pass: bounded elapsed & clean invalidation; Fail: stalls past deadline or misses signal | Directly verifies Decision 3 (`F-03`) | Env-A | Non-destructive | Bounded outer thread timeout | Wall-clock elapsed vs deadlines |
| **ADV-F2** | F | Compromised worker | `524,289`-byte frame, mid-frame EOF, 200-level JSON, duplicate JSON keys (nested & top-level), wrong `turn_id`, unsolicited `HandshakeResponse`, proposal #21 | Fail-closed invalidation; 0 excess provider calls | Pass: exact error & count; Fail: panic, hang, silent overwrite, or excess execution | Confirms framing & Decision 6 strictness | Env-A | Non-destructive | Mock providers track counts | Error variants + call counts |
| **ADV-F3** | F | Post-Stage-2 ACE | Flood 10 MiB to FD 2 (with/without `\n`), set `O_NONBLOCK` on FD 2, close FD 2 | `StderrDrain` stays bounded (`<= 256 KiB`, `<= 1000` lines), joins cleanly | Pass: bounded memory & 0 leaked threads; Fail: OOM, stall, or orphan thread | Prevents stderr DoS against daemon | Env-A | Non-destructive | Standard teardown | `total_bytes`, `line_count`, `truncated_lines`, thread delta |
| **ADV-F4** | F | Malicious worker returns crafted `CompleteTurn.response_text` | C0, DEL, C1, `ESC [`, `ESC ]` (OSC 52), DCS/APC/PM/SOS, bidi overrides | Escaped cleanly at CLI stdout; protocol payload intact internally | Pass: zero raw control/ESC bytes in CLI stdout; Fail: raw escape emitted | Verifies `F-06` | Env-A | Non-destructive | Capture CLI stdout via pipe | Raw byte inspection of stdout |
| **ADV-G1** | G | Untrusted/malformed CLI invocations | Launcher `--strict --permissive`; `aurora-ai --app-dir --permissive`, unknown flags, missing flag values | Rejected cleanly with non-zero exit | Pass: explicit rejection; Fail: silent ignore/fallback | Verifies `F-07` | Env-A | Non-destructive | None | Exit codes + stderr messages |
| **ADV-H1** | H | Compromised worker | Inject `"caller":"root"` in JSON; repeat `call_id` in turn; propose ungranted caps; prompt-injected chaining across granted caps | Unknown field rejected (`deny_unknown_fields`); duplicate `call_id` rejected; ungranted denied w/ 0 calls; chaining bounded & documented | Pass: 0 auth bypass & strict rejections; Fail: unknown field/dup `call_id`/ungranted accepted | Verifies Decision 6 & `F-09` + confused-deputy boundary | Env-A & Env-C | Non-destructive | Mock providers track counts | Exact `serde` error, denial codes, call counts |

---

## 12. Risk Prioritization & Dependencies

| Priority | Item | Key Dependencies | Target Environment |
| :---: | :--- | :--- | :--- |
| **P0** | **`F-01`** (Delegated cgroup contract) | Independent; required before `ADV-E1` | Env B $\to$ Env C |
| **P0** | **`F-04`** (3-scope CloudLab wrapper) | Required before any destructive test (`ADV-E2`–`ADV-E4`) | Env B $\to$ Env C |
| **P1** | **`F-02`** (Seccomp Stage 1/2 allowlist) | Requires **Env A empirical Python 3.12+ syscall inventory** first | Env A $\to$ Env B $\to$ Env C |
| **P1** | **`F-03`** (Active-turn IPC slowloris / `turn_timeout`) | Depends on `TQ-01` (measured workload default for `turn_timeout`) | Env A $\to$ Env B |
| **P2** | **`F-05`** (`tmpfs_scratch_bytes` wiring) | Independent; enables true 32 MiB test proof in `ADV-E3` | Env B $\to$ Env C |
| **P2** | **Decision 6 & `F-09`** (Protocol strictness + `pidfd`/gate/`AT_EACCESS`) | Inspect `serde` tagged-enum behavior before coding | Env B |
| **P2** | **`F-11`** (Hard-link rejection) | Update M7 `test_hard_link_known_limitation_demonstration()` | Env B |
| **P2** | **`F-10`** (SHA-256 + `ctime` bundle check) | Depends on `TQ-02` (SHA-256 impl) & `TQ-03` (bind-mount vs. private tmpfs copy) | Env B |
| **P3** | **`F-06`, `F-07`, `F-08`, `F-12`** | `F-06` depends on `TQ-04` (`\n`/`\t` escaping rule) | Env B $\to$ Env D |

---

## 13. M10d Acceptance Criteria

M10d is complete and eligible for acceptance only when **all** criteria are met with retained evidence:

1. **Zero unresolved Critical or High security findings.**
2. **`F-01` resolved** with an enforceable, fail-closed dedicated empty delegated-root contract and zero foreign-PID migration.
3. **`F-02` conforming to `SEC-REQ-05`** (Stage 1 & Stage 2 default-deny allowlists with `SECCOMP_RET_KILL_PROCESS` default and documented `ERRNO` exceptions) **or** escalated with empirical syscall evidence for an explicit architecture decision.
4. **`F-03`, `F-04`, and `F-05` resolved and verified** (including measured `turn_timeout` selection, independent 3-scope wrapper, and `statvfs` proof of mounted `/tmp` size).
5. **Decision 6, `F-06`–`F-11` resolved and verified** (including recursive duplicate-key rejection, `HardLinkRejected` $\to$ `PERMISSION_DENIED`, updated M7 `PATH-04`, and SHA-256/`ctime` verification with documented bind-mount mutability analysis).
6. **Full post-Stage-2 adversarial test inventory** (`ADV-A1`–`ADV-H1`) executed with retained results distinguishing **strict** vs. **permissive** evidence, 5-class syscall results, and 2-part `TSYNC` proof.
7. **Live destructive verification completed** on a dedicated CloudLab VM using the isolated 3-scope runner/watchdog/delegated-root wrapper, with preserved logs and zero runner/watchdog termination.
8. **Zero unintended regressions** across M1–M10c (M7 `PATH-04` intentionally updated per Decision 7).
9. **Clean static & style verification:** `cargo clippy --workspace --all-targets --all-features -- -D warnings`, modified-file `rustfmt --check`, `make -C worker test`, and `git diff --check`.
10. **Final M10d Security Audit Report** documenting methodology, syscall matrix, remediations, residual risks, platform constraints (`F-12`), and **no claim of independent third-party or production security certification**.

---

## 14. Known Residual Risks & Platform Constraints

* **x86_64-Only Scope (`F-12`):** `worker/aurora_seal.c` fails compilation on non-x86_64; Seccomp filters hardcode `AUDIT_ARCH_X86_64`. ARM64 (`AUDIT_ARCH_AARCH64`) is tracked as future platform work.
* **Landlock ABI v4 Baseline:** Linux 6.8 hosts lack ABI v5 (`IOCTL_DEV`), ABI v6 (`scoped` abstract Unix socket + signal), and ABI v8 (`LANDLOCK_RESTRICT_SELF_TSYNC`). Mitigation relies on single-threaded launcher setup, `CLONE_NEWNET`, `CLONE_NEWPID`, and Seccomp filtering.
* **Bundle Mutability (`F-10` — Updated Post-Env B):** Environment B replaced the host bind-mount of `<app_dir>/worker` with a **private 24 MiB read-only `tmpfs`** populated via `pread` from pinned host `file_fds[0..5]` with streaming pure-Rust FIPS 180-4 SHA-256 verification and `verify_private_worker_bundle()` ([rootfs.rs](../../../crates/aurora-worker-launcher/src/rootfs.rs#L1915-L1966)), eliminating post-mount host-side inode mutation. Only concurrent mutation by `uid == 0` (or the explicitly trusted dev-bundle owner) *prior to/during* initial host FD capture remains residual.
* **Kernel Zero-Days & Microarchitectural Side-Channels:** Outside userspace sandbox guarantees; mitigated via shrinking syscall surface (`F-02`) and kernel KPTI/mitigations.
* **Confused-Deputy Within Caller Scope:** Untrusted data processed by the worker can still influence which *already-granted* capabilities it proposes for that caller (bounded to 20 proposals/turn and deterministic policy gating).
* **Deterministic Worker Stub:** Real neural runtimes (PyTorch, llama.cpp, OpenBLAS) introduced in future milestones will require re-profiling Seccomp allowlists, `memory.max`, `pids.max`, and `turn_timeout`.

---

## 15. Remaining Technical Questions (`TQ-01`–`TQ-05`) & Dispositions

All eight planning questions (`OQ-01`–`OQ-08`) are **resolved**. These technical details remain open pending Environment A empirical measurement or Environment B authorization:

| ID | Finding | Status / Disposition | Details |
| :--- | :--- | :--- | :--- |
| **`TQ-01`** | `F-03` | **Resolved (Env B)** | Default `SupervisorConfig::turn_timeout = Duration::from_secs(15)` (3× default `socket_timeout = 5s`, generous margin over M8 0.061–1.19 ms baselines × 20 max proposals while strictly bounding slowloris attacks). Re-measure once neural runtimes are introduced. |
| **`TQ-02`** | `F-10` | **Resolved (Env B)** | Self-contained zero-`unsafe` pure-Rust FIPS 180-4 SHA-256 ([sha256.rs](../../../crates/aurora-worker-launcher/src/sha256.rs)) verified against NIST KAT vectors (empty, `"abc"`, 448-bit, and 1,000,000 × `'a'`). Zero new Cargo dependencies (`aurora-worker-launcher` remains `libc`-only). |
| **`TQ-03`** | `F-10` | **Resolved (Env B)** | Replaced host bind-mount of `<app_dir>/worker` with a **private 24 MiB read-only `tmpfs`** inside the child mount namespace, populated strictly via `pread` from pinned host `file_fds[0..5]` with streaming SHA-256 verification and `verify_private_worker_bundle()`, closing the host-side bind-mount mutability race completely. |
| **`TQ-04`** | `F-06` | **Resolved (Env B)** | Preserves `\n` and `\t` for readable multi-line output; escapes `\r`, `\x1b`, all other C0 (`< 0x20`), DEL (`0x7f`), C1 (`U+0080`–`U+009F`), and Unicode bidi controls (`U+061C`, `U+200E`, `U+200F`, `U+202A`–`U+202E`, `U+2066`–`U+2069`) at the CLI stdout boundary only. |
| **`TQ-05`** | `F-02` | **Resolved (Env B; x86_64 Linux 6.8)** | Empirical `strace -f` inventory captured **45** syscalls in `syscall_inventory.json` (`union_all`) plus `sendto` from active capability turns (**46** total). Stage 1 & Stage 2 implemented as default-deny `SECCOMP_RET_KILL_PROCESS` allowlists; `socket`/`connect` and the 23 other legacy denylist syscalls return `EPERM` (preserving glibc NSS `/var/run/nscd/socket` probing and Phase 2 contract tests), `clone3` returns `ENOSYS`, `prlimit64` is read-only self-query in Stage 1 only, and `execve`/`execveat`/`prlimit64` are killed in Stage 2. |

---

## 16. Implementation Authorization Boundary & Environment C Prerequisites

* **Environment A (Non-Destructive Adversarial Verification — Container / Mock & Permissive Probes):** **Complete (2026-12-21).** Results in this environment are non-destructive container/permissive evidence only and are distinct from CloudLab strict live verification.
* **Environment B (Coordinated Security Remediation — Container / Non-Destructive Regression):** **Complete (2026-12-21).** Remediated `F-01`–`F-11` and Decision 6 with non-destructive container/mock verification; zero `SEC-REQ-05`/`ADR-004` changes, zero new dependencies.
* **Environment C (Dedicated CloudLab VM Strict Live Verification):** **Complete (2026-12-22).** Live batch `batch-20261222T144110Z-12827` passed **6/6** tests with **0** failures, **6/6 `CLEAN`** cleanup outcomes, and **0** automatic retries on `hp098.utah.cloudlab.us` (see Section 18 below). Prior successful `ADV-E1` and `ADV-E3` evidence is preserved without rerunning either test.
* **Environment D (Final Security Audit Report & M10d Acceptance):** **Audit Report Complete & Criterion 9 Closed (2026-12-22) — Ready for Maintainer Acceptance.** Consolidated report is at [docs/audit-m10d.md](../../audit-m10d.md). All six M10d files are committed on `main` / `origin/main` @ `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08` with passing static/style validation (`clippy`, `rustfmt --edition 2021 --check`, `make -C worker test` `51 passed, 1 skipped`, `bash -n`, `git diff --check`; `shellcheck` unavailable). Formal M10d acceptance awaits explicit maintainer sign-off and acknowledgement of the documented Criterion 3/6 and environment caveats. This record makes **no** claim of independent third-party security certification or reproducible-build attestation.

---

## 17. Environment C Executable Test Inventory & CloudLab Runbook

> **Canonical environment variables (all live tests and wrapper match):**
> - `AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1` (explicit destructive-test opt-in)
> - `AURORA_M10D_DELEGATED_ROOT=<absolute path to empty dedicated cgroup2fs directory>` (exported by [scripts/m10d_cloudlab_run.sh](../../../scripts/m10d_cloudlab_run.sh))
> - `AURORA_M10D_LOG_DIR=<persistent log directory outside /tmp and delegated root>` (exported by wrapper)

### 17.1 `ADV-E1`–`ADV-E4` Executable Test Mapping

| ADV-E ID | Rust Test Function | Source File | Suite | Canonical Env Required | Expected Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ADV-E1** | `adv_e1_live_populated_root_refused_without_migration` | [m10d_env_c_live_cgroup_tests.rs](../../../crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs) | M10d Env C (`#[ignore]`) | Opt-in + `AURORA_M10D_DELEGATED_ROOT` | (a) Existing empty descendant is accepted and preserved; (b) with sentinel in descendant of the **actual** delegated root (direct `cgroup.procs` empty, `cgroup.events` `populated 1`), both `discover_delegated_root()` and `prepare_subtree()` return `Unavailable("populated")` without altering `cgroup.subtree_control`, creating `supervisor/`, or migrating the sentinel; (c) root returns to `populated 0` after sentinel cleanup. |
| **ADV-E2** | `test_gate4c_host_live_systemd_strict_production_containment_and_stress` & `test_gate4c_host_live_delegated_strict_production_containment_and_stress` | [m10c_end_to_end_sandbox_tests.rs](../../../crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs) | M10c Gate 4c (`#[ignore]`) | Opt-in (+ `AURORA_M10D_DELEGATED_ROOT` for delegated) | `cpu.stat nr_throttled` rises (`20%` quota), `pids.events max > 0` (`pids.max=16`), `memory.swap.current == 0`, leaf removed, parent intact. |
| **ADV-E2** (lifecycle) | `test_host_live_systemd_strict_scope_and_limits_enforcement` & `test_host_live_delegated_subtree_containment_and_cleanup` | [supervisor_sandbox_lifecycle_tests.rs](../../../crates/aurora-ai/tests/supervisor_sandbox_lifecycle_tests.rs) | Supervisor lifecycle (`#[ignore]`) | Opt-in (+ `AURORA_M10D_DELEGATED_ROOT` for delegated) | Same CPU/PID/swap limits (`pids.max=32`), `cgroup.kill` cleanup, nested-dir `CleanupFailed` without touching delegated parent. |
| **ADV-E3 Phase A** (OOM) | `test_gate4c_host_live_systemd_strict_production_containment_and_stress` & `test_gate4c_host_live_delegated_strict_production_containment_and_stress` | [m10c_end_to_end_sandbox_tests.rs](../../../crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs) | M10c Gate 4c (`#[ignore]`) | Opt-in (+ `AURORA_M10D_DELEGATED_ROOT` for delegated) | Bounded 96 MiB dirty alloc under 32 MiB `memory.max` triggers worker-only OOM (`oom_kill_count >= 1`); runner & watchdog survive (`OOMPolicy=continue`). |
| **ADV-E3 Phase B** (`tmpfs` quota) | `adv_e3_phase_b_live_tmpfs_scratch_quota_enospc` | [m10d_env_c_live_cgroup_tests.rs](../../../crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs) | M10d Env C (`#[ignore]`) | Opt-in + `AURORA_M10D_DELEGATED_ROOT` | Under `memory_max=192 MiB` and `tmpfs_scratch_bytes=32 MiB`: `statvfs("/tmp") == 32 MiB`, bounded unbuffered write fails with `ENOSPC (28)` (not OOM/`SIGKILL`), `oom_kill_count == 0`, leaf & `sandbox_root` removed. |
| **ADV-E4** (5-cycle teardown) | `adv_e4_live_five_cycle_abnormal_teardown_and_cleanup` | [m10d_env_c_live_cgroup_tests.rs](../../../crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs) | M10d Env C (`#[ignore]`) | Opt-in + `AURORA_M10D_DELEGATED_ROOT` | 5 cycles (`exit_137`, `sigsys_kcmp`, `sigkill_external`, `oom_kill`, `sigsys_mount_repeat`) with external sentinel **outside** delegated root (sibling cgroup if parent writable, else runner scope): per-cycle zero `aurora-worker-*` leaves, zero `sandbox_root`, zero orphan PIDs, external sentinel untouched, parent empty & `populated 0`. |
| **ADV-E4** (direct `WTERMSIG`) | `adv_e4_direct_launcher_wtermsig_verification` | [m10d_env_c_live_cgroup_tests.rs](../../../crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs) | M10d Env C (`#[ignore]`) | Opt-in + `AURORA_M10D_DELEGATED_ROOT` | Direct `Command` spawn of `aurora-worker-launcher --mode production --strict` (no shell intermediary) asserting exact `ExitStatus`: `os._exit(137)` -> `code()==Some(137), signal()==None`; Seccomp `SIGSYS` -> `code()==None, signal()==Some(SIGSYS)`; external `SIGKILL` -> `code()==None, signal()==Some(SIGKILL)`. |

### 17.2 CloudLab Prerequisites & Controller Chain Check

1. Linux x86_64 host with unified cgroup v2 (`stat -f -c '%T' /sys/fs/cgroup` == `cgroup2fs`) and `systemd --user >= 253`.
2. **Read-only parent check** (do **not** manually write to a populated shared parent — use systemd `Delegate=cpu memory pids` if missing):
   ```bash
   USER_CG="/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service"
   cat "$USER_CG/cgroup.subtree_control"   # MUST already include: cpu memory pids
   ```
3. Provision empty dedicated delegated root outside interactive shell/SSH/tmux:
   ```bash
   export AURORA_DELEGATED_ROOT="$USER_CG/aurora-m10d-root"
   mkdir -p "$AURORA_DELEGATED_ROOT" && chmod 0750 "$AURORA_DELEGATED_ROOT"
   test -z "$(cat "$AURORA_DELEGATED_ROOT/cgroup.procs")"
   grep -qx 'populated 0' "$AURORA_DELEGATED_ROOT/cgroup.events"
   cat "$AURORA_DELEGATED_ROOT/cgroup.controllers"   # MUST include: cpu memory pids
   ```
4. Rebuild on VM: `make -C worker clean all verify-abi test && cargo build --workspace --tests`.

### 17.3 Exact Environment C Execution Sequence

```bash
# 1. Non-destructive wrapper preflight
./scripts/m10d_cloudlab_run.sh --delegated-root "$AURORA_DELEGATED_ROOT" --preflight-only

# 2. M10d Environment C dedicated live tests (ADV-E1, ADV-E3 Phase B, ADV-E4)
AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1 \
./scripts/m10d_cloudlab_run.sh --delegated-root "$AURORA_DELEGATED_ROOT" \
  -- cargo test -p aurora-ai --test m10d_env_c_live_cgroup_tests -- --ignored --test-threads=1 --nocapture

# 3. M10c Gate 4c live strict systemd & delegated tests (ADV-E2, ADV-E3 Phase A)
AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1 \
./scripts/m10d_cloudlab_run.sh --delegated-root "$AURORA_DELEGATED_ROOT" \
  -- cargo test -p aurora-ai --test m10c_end_to_end_sandbox_tests -- --ignored --test-threads=1 --nocapture

# 4. Supervisor live strict systemd & delegated lifecycle tests
AURORA_ENABLE_DESTRUCTIVE_CGROUP_TESTS=1 \
./scripts/m10d_cloudlab_run.sh --delegated-root "$AURORA_DELEGATED_ROOT" \
  -- cargo test -p aurora-ai --test supervisor_sandbox_lifecycle_tests -- --ignored --test-threads=1 --nocapture
```

### 17.4 Required Retained Evidence & Post-Run Cleanup Check

Per invocation, retain `$HOME/aurora-m10d-logs/<timestamp>/`:
- `harness-meta.log` (distinct `watchdog_cg`, `runner_cg`, `delegated_root`, `oom_policy=continue` on both scopes, final `EXIT rc=0`).
- `watchdog.log` (`WATCHDOG_START` plus timestamps spanning before/during/after worker OOM).
- `runner.log` (full test output and summary).
- Host kernel excerpt: `journalctl -k --since "-15 min" | grep -i "Killed process\|oom"` (only worker PIDs killed).
- Cleanup check:
  ```bash
  test -d "$AURORA_DELEGATED_ROOT"
  ls -la "$AURORA_DELEGATED_ROOT" | grep aurora-worker- || echo "clean: no worker leaves"
  test -z "$(cat "$AURORA_DELEGATED_ROOT/cgroup.procs")"
  pgrep -af 'aurora-worker-launcher|bootstrap\.py' || echo "clean: no leftover processes"
  ```

### 17.5 Known Remaining Observations

- **F-01 admission check vs. exclusive ownership:** `cgroup.events populated 0` is a point-in-time state observation, **not** a kernel lock preventing external writes into the subtree. Exclusive backend ownership of `$AURORA_M10D_DELEGATED_ROOT` remains mandatory.
- **ADV-E4 exact `WTERMSIG`:** `WorkerSupervisor::handle_active_turn_failure()` itself exposes only `exit_code: Option<i32>` (`status.code()`), which distinguishes normal `exit(137)` (`Some(137)`) from signal termination (`None`). Exact `WTERMSIG` (`SIGSYS = 31`, `SIGKILL = 9`) is independently verified by the companion direct-launcher test `adv_e4_direct_launcher_wtermsig_verification` using `ExitStatusExt::signal()` without modifying `supervisor.rs`.
- **Legacy M10c inner watchdog:** `m10c_end_to_end_sandbox_tests.rs` retains its inner `setsid()` `DetachedExternalWatchdog`; rely on `scripts/m10d_cloudlab_run.sh` for true cgroup-separated watchdog isolation.

---

## 18. Environment C Live CloudLab Acceptance Record (22 December 2026)

* **Status:** **Environment C Live Verification COMPLETE (PASS)** — **Environment D (Final Security Audit Report & M10d Acceptance) Remaining**
* **Date:** December 22, 2026 (`2026-12-22`)
* **Evidence Classification:** **Actual CloudLab VM strict live verification evidence** (distinct from Environment A/B container, mock, and permissive non-destructive test runs).
* **Qualification:** This record does **not** claim independent third-party or production security certification, and does **not** claim reproducible-build attestation.

### 18.1 CloudLab Host & Revision Context

| Field | Verified Value |
| :--- | :--- |
| **Host** | `hp098.utah.cloudlab.us` |
| **OS** | Ubuntu 24.04.5 LTS |
| **Kernel** | `Linux 6.8.0-149-generic` |
| **systemd** | `255.4` |
| **Branch** | `m10d-cloudlab-verification` |
| **Git HEAD** | `4ed786cf1c2e49ef871bea7c23850f3973d7f8d7` |

### 18.2 Pre-Batch Build & Non-Destructive Checks (CloudLab Host)

* **Worker native build:** passed.
* **Worker Python tests:** **52 passed**.
* **Cargo workspace test build:** passed.
* **Cargo integration test compilation:** passed.

### 18.3 Environment C Live Batch Results

* **Batch ID:** `batch-20261222T144110Z-12827`
* **Overall Result:** **PASS** (**6 passed, 0 failed**)
* **Cleanup Outcomes:** All 6 tests reported **`CLEAN`** (no harness-forced resource cleanup required).
* **Automatic Retries:** **None** (`0`).
* **Final Evidence Directory:** `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`
* **Final Diagnostics:** `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/final-diagnostics.txt`

| # | Test Name | Backend | Exit Code | Result | Cleanup |
| :---: | :--- | :---: | :---: | :---: | :---: |
| 1 | `adv_e4_direct_launcher_wtermsig_verification` | `delegated` | `0` | **PASS** | `CLEAN` |
| 2 | `adv_e4_live_five_cycle_abnormal_teardown_and_cleanup` | `delegated` | `0` | **PASS** | `CLEAN` |
| 3 | `test_gate4c_host_live_delegated_strict_production_containment_and_stress` | `delegated` | `0` | **PASS** | `CLEAN` |
| 4 | `test_host_live_delegated_subtree_containment_and_cleanup` | `delegated` | `0` | **PASS** | `CLEAN` |
| 5 | `test_gate4c_host_live_systemd_strict_production_containment_and_stress` | `systemd` | `0` | **PASS** | `CLEAN` |
| 6 | `test_host_live_systemd_strict_scope_and_limits_enforcement` | `systemd` | `0` | **PASS** | `CLEAN` |

*(Backend classification matches the ordered test matrix in [scripts/m10d_cloudlab_batch.sh](../../../scripts/m10d_cloudlab_batch.sh): tests 1–4 `delegated`, tests 5–6 `systemd`. Prior M10c Gate 4c and Phase 3 CloudLab acceptance records in [m10c-plan.md](m10c-plan.md) remain preserved unchanged.)*

### 18.4 Preserved Prior Live Evidence (`ADV-E1` & `ADV-E3`)

* Previous successful **`ADV-E1`** (`adv_e1_live_populated_root_refused_without_migration`) and **`ADV-E3`** (`adv_e3_phase_b_live_tmpfs_scratch_quota_enospc`) live verification evidence is preserved without rerunning either test in batch `batch-20261222T144110Z-12827`.

### 18.5 Final Post-Batch Host State

Verified in `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/final-diagnostics.txt`:

* Delegated root `cgroup.procs` empty.
* `cgroup.events` reports `populated=0`, `frozen=0`.
* `cpu`, `memory`, and `pids` controllers available and enabled.
* No descendant cgroups.
* No external sentinel remaining.
* No active Aurora runner, watchdog, or worker scopes.
* No lock owner or quarantine marker.

### 18.6 Remaining M10d Acceptance Items

Technical implementation, Environment C CloudLab verification, Environment D audit consolidation ([docs/audit-m10d.md](../../audit-m10d.md)), and **Criterion 9** (final commit `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08` on `main`/`origin/main` with validated file hashes, `clippy`, `rustfmt --edition 2021 --check`, `make -C worker test` `51 passed, 1 skipped`, `bash -n`, and `git diff --check`) are **complete**. Only explicit maintainer acceptance remains before marking M10d formally accepted:

1. **Formal maintainer sign-off on [docs/audit-m10d.md](../../audit-m10d.md) (Criterion 10):** Explicitly review and accept the final M10d Security Audit Report.
2. **Acknowledgement of documented caveats:**
   - **Criterion 3:** Raw `syscall_inventory.json` is not stored in the repository.
   - **Criterion 6:** Raw Env A/B stdout logs and exact prior `ADV-E1`/`ADV-E3` batch IDs/log paths are not stored in the repository; non-cgroup probes (`ADV-A1`–`ADV-D1`, `ADV-F1`–`ADV-H1`) remain classified as Env A/B container/permissive/non-destructive evidence (not strict CloudLab reruns).
   - **Validation environment notes:** `shellcheck` was unavailable (`bash -n` passed on both shell scripts), and `test_apply_stage2_seal_fails_closed_without_no_new_privs` was skipped due to container `PR_GET_NO_NEW_PRIVS == 1`.
   - **No certification/attestation claim:** Neither third-party security certification nor reproducible-build attestation is claimed.
