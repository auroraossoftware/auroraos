# Aurora OS Milestone 10d — Final Security Audit Report

* **Status:** Complete (Criterion 9 Closed) — **Ready for Maintainer Acceptance** (M10d **pending** explicit formal maintainer sign-off; see Section 11 & Section 13)
* **Date:** 2026-12-22
* **Planning Baseline:** `main` @ `dda564c7c37d62267dbf73fd8cb982beefa16f93` (M10c complete and accepted)
* **Final Committed Revision:** `main` / `origin/main` @ `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08` *(fast-forwarded from `m10d-cloudlab-verification` `4ed786cf1c2e49ef871bea7c23850f3973d7f8d7` + `13a0eaf`; see Section 12)*
* **Authoritative Architecture & Requirement Context:**
  - [ADR-001: Core Daemon Language, Initial Worker Runtime, and Process Boundary](decisions/0001-core-daemon-and-worker-runtime-architecture.md)
  - [ADR-002: Capability and Permission Architecture](decisions/0002-capability-and-permission-architecture.md)
  - [ADR-003: Anonymous Socketpair IPC Transport](decisions/0003-socketpair-ipc-transport.md)
  - [ADR-004: Operating-System-Level Sandboxing and Confinement for AI Worker Processes](decisions/0004-worker-os-sandboxing-and-process-isolation.md)
  - [AI Worker Threat Model](security/worker-threat-model.md)
  - [Worker Security & Sandbox Requirements](security/worker-sandbox-requirements.md) (`SEC-REQ-01`–`SEC-REQ-10`)
  - [Milestone 10b Sandbox Architecture and Design Specification](architecture/m10b-sandbox-design.md)
  - [Milestone 10c Plan](plans/m10/m10c-plan.md) (Complete & Accepted — preserved unchanged)
  - [Milestone 10d Plan](plans/m10/m10d-plan.md)
  - [Aurora OS Implementation Roadmap](roadmap.md)

> **Certification & Attestation Qualification:** This document is an **internal engineering security audit and evidence consolidation report**. It does **not** claim independent third-party security certification, production security certification, formal verification, or reproducible-build attestation.

---

## 1. M10d Architecture and Security Objectives

Milestone 10c delivered the Option C hybrid sandbox (`aurora-ai` `WorkerSupervisor` $\to$ `aurora-worker-launcher --mode production` $\to$ isolated Python PID 1 sealed by `aurora_seal.so`). Milestone 10d audits whether those operating-system-enforced boundaries resist a **fully compromised Python AI worker** (assumed Arbitrary Code Execution after `worker.main` starts), remediates confirmed weaknesses (`F-01`–`F-11` and Decision 6), validates strict resource containment on an actual CloudLab VM (Environment C), and documents residual risks and limits.

Governing **Milestone 10 Security Invariant**:

> **"If the Python AI worker is completely compromised, it must not gain unrestricted access to the host system. It must operate within an explicitly defined, operating-system-enforced security boundary."**

### 1.1 Effective Trust Boundary (Post-Remediation)

```text
[aurora-ai / WorkerSupervisor (Rust, host UID, pinned owner_thread_id)]
   │  Owns: CallerIdentity, PolicyEngine (default-deny), CapabilityDispatcher,
   │        openat2 FileProvider (+ st_nlink > 1 rejection), CgroupManager,
   │        StderrDrain (1000 lines / 4 KiB line / 256 KiB total), signalfd
   │
   ├── FD 3 (sync pipe): WORKER_FORKED -> SANDBOX_READY -> EOF (O_CLOEXEC)
   ├── FD 4 (cgroup gate pipe): held until cgroup verified -> 0x01 -> closed
   ├── FD 5 (boot ack UnixStream): 0x01 -> Event 2c /proc/<Pw> -> 0x02 -> Event 3c -> 0x03 -> EOF
   ├── FD 2 (stderr pipe): unidirectional log_w -> StderrDrain thread
   └── FD 0 (anonymous socketpair): NDJSON IPC (512 KiB max, turn_timeout=15s,
                                    socket_timeout=5s); duped off FD 0 in Python
   │
   ▼  [OS Boundary: CLONE_NEWUSER + CLONE_NEWNET (lo down) + CLONE_NEWPID + CLONE_NEWNS +
       pivot_root + private RO 24 MiB tmpfs /app/worker (SHA-256 + ctime) +
       configurable RO/noexec /tmp (1–128 MiB, statvfs-verified) + procfs subset=pid +
       5-set cap purge + NoNewPrivs + Dumpable(0) + MDWE + Landlock ABI v4+ +
       Seccomp Stage 1 (default-deny allowlist) + Stage 2 (TSYNC allowlist) + Cgroup v2]
[aurora-worker-launcher (Rust, single-threaded reaper proxy, libc-only)]
   │  Closes FD 0, FD 2 (-> /dev/null), FD 5, and FD 3 (post WORKER_FORKED)
   │  Forwards SIGTERM/SIGINT -> worker PID 1; mirrors exit status; rmdir(sandbox_root)
   ▼
[Python AI Worker (PID 1 in private PID NS, container UID/GID 1000, zero capabilities)]
   Exec: /usr/bin/python3 -I -S -B /app/worker/bootstrap.py
   Sealing: aurora_seal.so -> PR_SET_DUMPABLE(0) -> Seccomp Stage 2 (TSYNC) -> worker.main --stdio-ipc
```

### 1.2 Verified vs. Inferred vs. Unverified Summary

| Category | Status | Scope |
| :--- | :---: | :--- |
| **Directly verified in source (this audit)** | **Verified** | Remediation implementations in `seccomp.rs`, `aurora_seal.c`, `sha256.rs`, `rootfs.rs`, `cgroup.rs`, `provider.rs`, `config.rs`, `main.rs`, `supervisor.rs`, `aurora-protocol/src/lib.rs`, and test definitions across `m10d_env_a_adversarial_tests.rs`, `m10d_env_c_live_cgroup_tests.rs`, `m10c_end_to_end_sandbox_tests.rs`, and `supervisor_sandbox_lifecycle_tests.rs`. |
| **Actual CloudLab strict live verification (Environment C)** | **Verified (reported record)** | Batch `batch-20261222T144110Z-12827` on `hp098.utah.cloudlab.us` (2026-12-22): 6/6 tests `PASS`, exit `0`, 6/6 `CLEAN`, plus preserved prior `ADV-E1` & `ADV-E3` evidence and CloudLab build checks (`worker` native build + 52 Python tests + Cargo workspace/integration builds). |
| **Container / mock / permissive verification (Environments A & B)** | **Reported in plan (raw logs absent)** | `m10d-plan.md` records Environments A & B complete (2026-12-21), including `ADV-C1` 23 probes killed with `SIGSYS`, `F-03` slowloris/pipelining timings, `F-05` 32 MiB/128 MiB checks, and `ADV-A1`–`ADV-D1`, `ADV-F1`–`ADV-H1`. Raw Env A/B stdout logs and `syscall_inventory.json` are **not** checked into the repository. |
| **Inferred / reasoned from kernel & source** | **Inferred** | Linux cumulative Seccomp filter semantics (`SECCOMP_RET_KILL_PROCESS` dominating `SECCOMP_RET_ERRNO` for `symlink`/`symlinkat` post-Stage-2); host `uid == 0` canonical bundle immutability against unprivileged writers; `cgroup.events populated 0` being point-in-time rather than a lock. |
| **Not verified / missing from repository** | **Unverified** | (a) Raw `syscall_inventory.json` file; (b) raw Env A/B stdout logs and prior `ADV-E1`/`ADV-E3` exact batch IDs/log paths; (c) strict CloudLab reruns of non-cgroup probes `ADV-A1`–`ADV-D1` and `ADV-F1`–`ADV-H1`; (d) `shellcheck` static shell linting (`shellcheck` not installed in the validation environment; `bash -n` passed); (e) non-x86_64 (`aarch64`) and Landlock ABI v5/v6/v8+ runtime testing; (f) real neural/LLM runtime profiling. |

---

## 2. Methodology and Verification Environments

M10d followed a four-environment execution model without introducing fragmented implementation micro-gates:

1. **Environment A — Non-Destructive Adversarial Verification (Container / Permissive):** Disposable staged adversarial `worker/main.py` bundles launched through the real production chain (`WorkerSupervisor` $\to$ `aurora-worker-launcher --mode production` $\to$ `bootstrap.py` $\to$ `aurora_seal.so` $\to$ disposable `main.py`). Production `worker/` was never modified. Because the container environment lacked systemd user scopes and delegated cgroups, launches ran in `SandboxMode::Permissive` (Phase 1/2 kernel confinement active; no cgroup v2 limits).
2. **Environment B — Targeted Remediation & Non-Destructive Regression (Container / Mock):** Implemented remediations `F-01`–`F-11` and Decision 6 (committed in `4ed786cf1c2e49ef871bea7c23850f3973d7f8d7` on `m10d-cloudlab-verification`) and verified against container/mock suites and `m10d_env_a_adversarial_tests.rs`.
3. **Environment C — Dedicated CloudLab VM Strict Live Verification:** Executed on `hp098.utah.cloudlab.us` (Ubuntu 24.04.5 LTS, `Linux 6.8.0-149-generic`, systemd `255.4`) using [scripts/m10d_cloudlab_run.sh](../scripts/m10d_cloudlab_run.sh) and [scripts/m10d_cloudlab_batch.sh](../scripts/m10d_cloudlab_batch.sh) with independent `systemd-run --user --scope -p OOMPolicy=continue` scopes for runner and watchdog and an explicitly provisioned empty delegated worker root outside both. Logs are stored on the CloudLab host under `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`.
4. **Environment D — Final Security Audit & Evidence Consolidation (This Document):** Read-only source inspection, reconciliation of plan/roadmap/evidence records, explicit separation of container/permissive vs. CloudLab strict live evidence, and Section 13 acceptance review. **No tests were rerun and no implementation files were modified during Environment D.**

---

## 3. Empirical Syscall Inventory and Seccomp Matrix (`F-02` / `TQ-05`)

### 3.1 Inventory Provenance & Limitations

* [m10d-plan.md](plans/m10/m10d-plan.md) Section 15 (`TQ-05`) records an empirical `strace -f` capture on x86_64 Linux 6.8 / Python 3.12.3 totaling **45** syscalls in `syscall_inventory.json` (`union_all`) plus `sendto` observed during active capability turns (**46** total).
* **Evidence limitation:** The raw `syscall_inventory.json` file is **not** checked into this repository. Consequently, Environment D verifies the **implemented BPF filter definitions** directly in [seccomp.rs](../crates/aurora-worker-launcher/src/seccomp.rs) and [aurora_seal.c](../worker/aurora_seal.c), and does **not** independently re-audit the raw `strace` capture.
* **Why allowlists exceed 46 syscalls:** Stage 1 (`93` allowlist entries + `4` argument-filtered) and Stage 2 (`80` allowlist entries) also retain glibc/Python/runtime compatibility syscalls (e.g., `stat`/`lstat`/`statx`/`newfstatat`, `poll`/`ppoll`/`epoll_*`, `dup`/`dup2`/`dup3`, `rename*`, `unlink*`, `mkdir*`, `rmdir`, `access`/`faccessat`/`faccessat2`, `readlink`/`readlinkat`, `futex`, `clock_*`, `nanosleep`, and `aurora-dummy-probe` needs in Stage 1).

### 3.2 Implemented Stage 1 vs. Stage 2 Comparison (Verified in Source)

Both filters enforce **`AUDIT_ARCH_X86_64`**, kill **`__X32_SYSCALL_BIT` (`0x4000_0000`)**, and default to **`SECCOMP_RET_KILL_PROCESS`**. Linux evaluates stacked Seccomp filters cumulatively and applies the most restrictive action (`KILL_PROCESS` < `ERRNO` < `ALLOW`).

| Action / Category | Stage 1 ([seccomp.rs](../crates/aurora-worker-launcher/src/seccomp.rs)) | Stage 2 ([aurora_seal.c](../worker/aurora_seal.c)) | Effective Post-Stage-2 Behavior |
| :--- | :--- | :--- | :--- |
| **Default action** | `SECCOMP_RET_KILL_PROCESS` | `SECCOMP_RET_KILL_PROCESS` | `KILL_PROCESS` (`SIGSYS`) for all unallowlisted syscalls |
| **Wrong arch / x32 bit** | `KILL_PROCESS` | `KILL_PROCESS` | `KILL_PROCESS` |
| **Explicit `KILL_PROCESS`** | `fork`, `vfork`, `unshare`, `setns` | (via default-deny) | `KILL_PROCESS` |
| **`ENOSYS` exception** | `clone3` (1) | `clone3` (1) | `ENOSYS` (triggers glibc fallback to `clone`) |
| **`EPERM` exception set** | **27 syscalls**: `socket`, `socketpair`, `connect`, `bind`, `listen`, `accept`, `accept4`, `sendmsg`, `sendmmsg`, `recvmsg`, `recvmmsg`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `memfd_create`, `shmget`, `shmat`, `shmctl`, `pkey_mprotect`, `pkey_alloc`, `ptrace`, `bpf`, `process_vm_writev`, `process_vm_readv`, `userfaultfd`, `symlink`, `symlinkat` | **26 syscalls**: `seccomp` + the 25 socket/`SCM_RIGHTS`/`io_uring`/memory-alias/PKU/introspection syscalls | 26 syscalls $\to$ `EPERM`; **`symlink` & `symlinkat` are dropped from Stage 2 and become `KILL_PROCESS`** (inferred from cumulative filter semantics) |
| **Argument-filtered in Stage 1** | `clone` (4-part 64-bit thread-only check; `CLONE_CHILD_SETTID` excluded), `prctl` (64-bit allowlist: `PR_SET_DUMPABLE(0)`, `PR_GET_DUMPABLE`, `PR_GET_MDWE`, `PR_SET_NAME`, `PR_GET_NAME`; `PR_SET_PDEATHSIG` & `PR_CAP_AMBIENT` & nonzero `PR_SET_DUMPABLE` killed; others `EPERM`), `seccomp` (`SET_MODE_FILTER | TSYNC` only), `prlimit64` (read-only self-query `arg0==0 && arg2==0` only) | `clone` & `prctl` in `STAGE2_ALLOW_SYSCALLS`; `seccomp` in `STAGE2_EPERM_SYSCALLS`; `prlimit64` omitted | `clone` & `prctl` stay argument-filtered by Stage 1; `seccomp` $\to$ `EPERM`; **`prlimit64` $\to$ `KILL_PROCESS`** |
| **Allowlist count** | **93** (`STAGE1_ALLOW_SYSCALLS`) | **80** (`STAGE2_ALLOW_SYSCALLS`: 78 shared + `clone`, `prctl`) | **15 Stage-1-only syscalls dropped in Stage 2 (`KILL_PROCESS`):** `capget`, `chmod`, `close_range`, `execve`, `execveat`, `fchmod`, `fdatasync`, `fsync`, `ftruncate`, `pipe`, `pipe2`, `truncate`, `umask`, `utimensat`, `wait4` |

### 3.3 Remaining Syscall-Inventory Caveats

* The allowlist was profiled against **Linux 6.8 / glibc / Python 3.12.3** deterministic stub workloads only; upgrades to Python, glibc, or introduction of native ML libraries (OpenBLAS, PyTorch, llama.cpp) will likely require re-profiling.
* `ioctl` remains allowlisted (needed for runtime/stdio checks). On Linux 6.8 (Landlock ABI v4), `LANDLOCK_ACCESS_FS_IOCTL_DEV` (ABI v5) is unavailable; device-node exposure is bounded by the minimal `/dev` tmpfs (`/dev/null`, `/dev/zero`, `/dev/urandom`, `random -> urandom`) and `MS_NODEV` elsewhere.
* `SEC-REQ-05` compliance is met structurally via default-deny allowlists with `SECCOMP_RET_KILL_PROCESS` default and documented `ERRNO` exceptions (`clone3 -> ENOSYS`, `socket`/`connect`/etc. `-> EPERM` including glibc NSS `/var/run/nscd/socket` probing under `env_clean`). No amendment to `SEC-REQ-05` or `ADR-004` was made.

---

## 4. Remediations Summary (`F-01` through `F-11`) & Closed/Tracked Items (`F-12`, `F-13`)

| ID | Severity | Source-Verified Implementation | Verification Basis |
| :--- | :---: | :--- | :--- |
| **`F-01`** | High | `DelegatedCgroupBackend::discover_delegated_root()` and `prepare_subtree()` ([cgroup.rs](../crates/aurora-ai/src/cgroup.rs)) require explicit canonical non-root `cgroup2fs` delegated root, empty `cgroup.procs`, and **exactly one valid `populated 0`** entry in `cgroup.events` (`parse_cgroup_events_populated()`); re-verify post-activation; no `supervisor/` creation or foreign-PID migration. | Unit tests + prior CloudLab `ADV-E1` preserved (not rerun in batch `batch-20261222T144110Z-12827`). |
| **`F-02`** | Medium | Stage 1 ([seccomp.rs](../crates/aurora-worker-launcher/src/seccomp.rs)) and Stage 2 ([aurora_seal.c](../worker/aurora_seal.c)) converted to default-deny `SECCOMP_RET_KILL_PROCESS` allowlists (Section 3.2). | Env B container probes (`ADV-C1` 23 probes killed `SIGSYS` per `m10d-plan.md`); Stage 2 `SIGSYS`/`EPERM` exercised under live CloudLab strict tests in Env C (`adv_e4_*`, `gate4c-*`). |
| **`F-03`** | Medium | Nonblocking active-turn IPC in [supervisor.rs](../crates/aurora-ai/src/supervisor.rs) with distinct absolute monotonic `turn_timeout` (default **15 s**, [config.rs](../crates/aurora-ai/src/config.rs#L96-L145)), per-I/O `socket_timeout`, `read_bounded_line_buffered()` pre-poll drain, `send_all_ipc_until()`, and `signalfd`/`pidfd` multiplexing. | Env B container (`ADV-F1`, reported 1.73 s slowloris / 525 µs pipelined in `m10d-plan.md`; raw log not in repo). |
| **`F-04`** | Medium | Isolated CloudLab wrapper [scripts/m10d_cloudlab_run.sh](../scripts/m10d_cloudlab_run.sh) (1,569 lines) and sequential batch runner [scripts/m10d_cloudlab_batch.sh](../scripts/m10d_cloudlab_batch.sh) (2,127 lines), both committed in `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08`, enforcing separate `OOMPolicy=continue` runner/watchdog scopes, explicit empty delegated root, `/proc/<PID>/cgroup` checks, provenance manifest check, exclusive lock, and leaf-only cleanup. | **CloudLab Env C live batch `batch-20261222T144110Z-12827` (6/6 PASS, 6/6 `CLEAN`)** + Env B preflight refusal (`f04_cloudlab_harness_preflight_refuses_unsafe_roots`). |
| **`F-05`** | Medium | `CgroupLimits::tmpfs_scratch_bytes` (default 128 MiB, 1–128 MiB, page-aligned, `<= memory_max`), validated in `validate_tmpfs_scratch_bytes()` ([rootfs.rs](../crates/aurora-worker-launcher/src/rootfs.rs#L74)), mounted on `/tmp` (`size=<bytes>,mode=0700`, `L2255`), and verified via `statvfs` (`L2274–L2285`). | Env B container (`f05_tmpfs_scratch_bytes_wired_and_validated`) + prior CloudLab `ADV-E3` Phase B preserved (not rerun). |
| **`F-06`** | Low | `sanitize_terminal_output()` ([main.rs](../crates/aurora-ai/src/main.rs#L62-L300)) applied strictly at CLI stdout presentation boundary; preserves `\n`/`\t`, escapes `\r`, ESC, C0, DEL, C1, and Unicode bidi controls while leaving IPC payloads untouched. | Unit test in `main.rs` + Env B `ADV-F4` (raw log not in repo). |
| **`F-07`** | Low | Conflicting/duplicate `--strict`/`--permissive` and flag-like argument rejection in launcher and `aurora-ai` CLI (`main.rs`). | Env B `ADV-G1` (raw log not in repo). |
| **`F-08`** | Low | `read_daemon_message()` ([ipc.rs](../crates/aurora-ai/src/ipc.rs)) CRLF strip fix (`.strip_suffix(b"\r").unwrap_or(without_nl)`). | Unit tests in `ipc.rs`. |
| **`F-09`** | Low | Per-turn unique non-empty `call_id` (`supervisor.rs`), propagated `pidfd` `poll()` errors (`sync_client.rs`, `supervisor.rs`), checked `write(gate_ready_fd) == 1` (`reaper.rs`), and `faccessat(..., AT_EACCESS)` (`supervisor.rs:520`). | Env B `ADV-H1` & unit tests (raw logs not in repo). |
| **`F-10`** | Low | Pure-Rust zero-`unsafe` FIPS 180-4 SHA-256 ([sha256.rs](../crates/aurora-worker-launcher/src/sha256.rs), zero new Cargo dependencies in [aurora-worker-launcher/Cargo.toml](../crates/aurora-worker-launcher/Cargo.toml)) + `ctime` checks + **private 24 MiB read-only `tmpfs`** mounted on `/app/worker` populated via `pread` from pinned `file_fds[0..5]` with streaming SHA-256 verification and `verify_private_worker_bundle()` ([rootfs.rs](../crates/aurora-worker-launcher/src/rootfs.rs#L1915-L1966)). | NIST KAT unit tests + Env B `ADV-B5` (raw log not in repo). |
| **`F-11`** | Low | `FileOpenDenyReason::HardLinkRejected` (`st_nlink > 1` on opened `file_fd` post-`fstat`, zero TOCTOU) mapped externally to `"PERMISSION_DENIED"` ([provider.rs](../crates/aurora-ai/src/provider.rs#L775-L931)). M7 `PATH-04` intentionally updated to assert rejection. | Env B `ADV-B3` + updated M7 `PATH-04`. |
| **`F-12`** | Info | x86_64-only compile/BPF scope (`AUDIT_ARCH_X86_64`) and Landlock ABI v4 baseline on Linux 6.8. | Tracked platform constraint (Section 6). |
| **`F-13`** | Info | Earlier note that `dda564c` was unpushed — closed (pushed to `origin/main`). | Closed in [m10d-plan.md](plans/m10/m10d-plan.md) §2. |

---

## 5. Decision 6 — Worker-to-Daemon Protocol Strictness

### 5.1 Architectural Implementation (Verified in [crates/aurora-protocol/src/lib.rs](../crates/aurora-protocol/src/lib.rs))

* **Unknown field rejection:** `#[serde(deny_unknown_fields)]` is applied to the three worker-to-daemon inner structs (`L64`, `L103`, `L167`: `HandshakeResponse`, `ProposeCapability`, `CompleteTurn`). Combined with `#[serde(tag = "type", rename_all = "snake_case")]`, unknown message types and injected fields (e.g., `"caller": "root"`) fail deserialization.
* **Recursive duplicate-key rejection:** `validate_no_duplicate_json_keys(bytes: &[u8])` (`L310`) walks JSON tokens without allocating a `serde_json::Value` tree and rejects duplicate object keys at every nesting depth (including inside `ProposeCapability.parameters` and nested arrays), preventing last-value-wins parameter confusion.
* **Note on parsing passes (source accuracy):** [lib.rs](../crates/aurora-protocol/src/lib.rs#L389) runs `validate_no_duplicate_json_keys(bytes)?` as a lightweight validation pass followed by `serde_json::from_slice(bytes)` (two passes over the byte slice, avoiding intermediate `Value` tree allocation — slightly more precise than the planning wording in `m10d-plan.md` Decision 6).
* **Authorization boundary:** Worker-supplied fields never influence Rust-owned `CallerIdentity` or `PolicyEngine` grants. Per-turn `call_id` uniqueness (`F-09`), `turn_id` matching, `protocol_version` validation, and the 20-proposal-per-turn flood cap remain enforced upstream of provider dispatch.

### 5.2 Security & Compatibility Implications

* Strict rejection closes JSON smuggling / silent key-overwrite attacks within `internal-worker-protocol` v1.
* Any future additive field in worker-to-daemon IPC requires a deliberate `protocol_version` bump.
* Confused-deputy risk within a caller's *already-granted* capability set remains bounded by `max_proposals_per_turn = 20` and deterministic policy gating, not eliminated.

---

## 6. Platform Constraints and Limitations (`F-12`)

| Area | Constraint / Requirement | Security / Operational Implication |
| :--- | :--- | :--- |
| **Architecture** | `x86_64` Linux only (`#error` in `aurora_seal.c`, `AUDIT_ARCH_X86_64` in Stage 1 & 2). | ARM64 (`AUDIT_ARCH_AARCH64`) is unsupported and requires separate architecture work. |
| **Kernel & Landlock** | Linux `6.8.0-149-generic` tested; Landlock ABI **v4** baseline. | ABI v5 (`IOCTL_DEV`), ABI v6 (`scoped` abstract Unix socket & signal), and ABI v8 (`LANDLOCK_RESTRICT_SELF_TSYNC`) are unavailable on Linux 6.8; mitigations rely on minimal `/dev` tmpfs, `MS_NODEV`, `CLONE_NEWNET`, `CLONE_NEWPID`, single-threaded launcher assertion (`Threads: 1`), and Seccomp. ABI 7/11 flags unused; ABI 9/10/12 out of scope. |
| **Cgroup v2 & Controllers** | Unified cgroup v2 (`cgroup2fs`) with **`cpu`, `memory`, and `pids`** controllers enabled and delegated. | `Strict` mode refuses startup (`SANDBOX_CGROUP_UNAVAILABLE`) if missing; never auto-degrades to `Permissive`. |
| **Delegated Subtree** | Explicit, canonical, non-root, empty `cgroup.procs` and `cgroup.events` `populated 0` required. | `populated 0` is a point-in-time observation, not a kernel lock; exclusive ownership of the dedicated subtree is mandatory. |
| **systemd** | `systemd --user >= 253` required for `SystemdCgroupBackend` (`OOMPolicy=kill` on scopes); CloudLab verified on **`systemd 255.4`**. | `DelegateSubgroup=` (systemd 254+) applies to `.service` units, not transient `.scope` units; transient scopes remain the baseline. |
| **Worker Runtime** | Deterministic Python `3.12.3` stub (`-I -S -B`). | No real LLM/PyTorch/llama.cpp/OpenBLAS runtime has been profiled; real ML runtimes will require re-measuring Seccomp allowlists, `memory.max`, `pids.max`, `tmpfs_scratch_bytes`, and `turn_timeout`. |
| **Resource Limits** | `memory.max` charges **both** process RSS and `/tmp` `tmpfs` pages (`memory.swap.max = 0`). | If RSS + `/tmp` usage exceeds `memory.max`, cgroup OOM can trigger before `/tmp` hits `ENOSPC`. `RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=100M` are supplementary only. |
| **Bundle Ownership** | Canonical `/usr/lib/aurora-ai/worker` requires `uid == 0` on all ancestors; dev `--app-dir` trusts owner UID. | `F-10` eliminated the post-mount host bind-mount mutability race via the private 24 MiB RO `tmpfs` copy, **but** a concurrent owner/root writer racing *before* the initial host `openat`/`pread` + SHA-256 read remains outside the sandbox guarantee. |
| **Tests vs. Proof** | Finite automated & live tests on one host class (`Linux 6.8.0-149-generic`). | Passing tests demonstrate expected behavior for tested vectors and kernel/runtime versions; they are **not** a mathematical proof of absence of vulnerabilities or a guarantee against kernel zero-days. |

---

## 7. Residual Risks and Explicitly Accepted Limitations

1. **Kernel Zero-Days & Microarchitectural Side-Channels:** Exploits in allowlisted Linux syscalls (`openat`, `mmap`, `futex`, `ioctl`, etc.) and Spectre/Meltdown/MDS-class CPU attacks are outside userspace sandbox guarantees.
2. **Pre-Copy Source Mutability (Narrowed `F-10`):** Read-only private `tmpfs` copying eliminated post-mount host inode mutation for `/app/worker/*`. Only concurrent mutation by root or the explicitly trusted dev-bundle owner *during initial host FD capture* remains residual.
3. **Confused-Deputy Within Caller Grants:** Prompt-injected data processed by a worker can still steer which *already-granted* capabilities are proposed for that caller (capped at 20 proposals/turn, default-deny for ungranted capabilities).
4. **Hard-Link Denial Compatibility (`F-11`):** Rejecting `st_nlink > 1` protects against cross-sandbox hard-link disclosure at the cost of rejecting deduplicated/hard-linked files by default.
5. **Non-Atomic `populated 0` Admission Check (`F-01`):** Exclusive ownership of `--delegated-cgroup-root` remains an operational invariant.
6. **Legacy `m10c_end_to_end_sandbox_tests.rs` Inner Watchdog:** Retains its inner `setsid()` `DetachedExternalWatchdog`; true cgroup-separated runner/watchdog isolation is provided by `scripts/m10d_cloudlab_run.sh`.
7. **`WorkerSupervisor` Exit Signal Granularity:** `handle_active_turn_failure()` surfaces `exit_code: Option<i32>` (`None` on signal kill); exact `WTERMSIG` (`SIGSYS`/`SIGKILL`) is verified independently by `adv_e4_direct_launcher_wtermsig_verification`.
8. **Repository Hygiene / Unchecked Raw Artifacts:** Raw Env A/B logs, `syscall_inventory.json`, and prior `ADV-E1`/`ADV-E3` batch IDs/log paths are not stored in the repository (only summary statements and source/test code). Note also that `docs/plans/m10/m10d-plan.md` Section 14 previously retained an outdated `Host-Side Bind-Mount Mutability` line (reconciled in this Environment D update).

---

## 8. Failure Behavior and Fail-Closed Guarantees

| Failure Condition | Enforced Behavior | Recovery / State Impact |
| :--- | :--- | :--- |
| Missing/invalid cgroup v2 or controllers (`Strict` mode) | Refuses startup with `SupervisorError::SandboxUnavailable`; never falls back to `Permissive`. | Zero restart-budget burn; `Degraded` until remediated. |
| Populated delegated root (`cgroup.procs` non-empty or `populated 1`) | Refuses without enabling `subtree_control`, creating `supervisor/`, or migrating PIDs (`F-01`). | External processes & siblings untouched. |
| Missing/extra/symlink/FIFO/writable bundle artifact or SHA-256/`ctime` mismatch | Fails closed prior to `SANDBOX_READY`; private `/app/worker` tmpfs never mounted as valid (`F-10`). | `sandbox_root` cleaned; zero restart-budget burn. |
| FD 5 token error, Event 2c/3c identity or `Seccomp_filters` failure | Terminates worker, never marks `WorkerState::Ready`. | Classified `BootstrapSealFailed`; immediate `Degraded` during recovery. |
| Unallowlisted syscall / bad `clone` / `execve` / `execveat` / `prlimit64` (Stage 2) | `SECCOMP_RET_KILL_PROCESS` (`SIGSYS`, signal `31`). | Launcher mirrors termination; leaf cgroup & `sandbox_root` cleaned. |
| Slowloris IPC drip / worker stops reading FD 0 | Bounded by monotonic `turn_timeout` (15 s) / per-I/O `socket_timeout` (5 s) (`F-03`). | Channels invalidated; four-stage shutdown ladder; no turn replay. |
| Unknown JSON field / duplicate JSON key / duplicate `call_id` / proposal #21 | Immediate fail-closed invalidation (Decision 6, `F-09`, M8 flood gate). | Zero excess provider calls; session invalidated. |
| Hard link (`st_nlink > 1`) in `fs.file.read` | `HardLinkRejected` $\to$ external `"PERMISSION_DENIED"` (`F-11`). | Zero file bytes returned; session stays healthy. |
| Worker OOM under `memory.max` (`memory.oom.group=1` / `OOMPolicy=kill`) | Entire worker cgroup killed (`oom_kill >= 1`); runner & watchdog survive (`OOMPolicy=continue`). | Leaf cleaned; delegated parent & siblings preserved. |
| `/tmp` write exceeding `tmpfs_scratch_bytes` (with RSS headroom) | Kernel returns `ENOSPC (28)` (`F-05`). | Worker stays alive or handles error; no OOM when within `memory.max`. |

---

## 9. Complete Probe Evidence Classification Matrix

> **Environment key:**
> - **Env A/B (Container / Permissive / Non-Destructive):** Run in container without systemd/delegated cgroups (`SandboxMode::Permissive`, Phase 1/2 confinement active, no cgroup v2 limits). Raw stdout logs are **not** stored in-repo; entries reflect `m10d-plan.md` recorded status and verified test definitions in [m10d_env_a_adversarial_tests.rs](../crates/aurora-ai/tests/m10d_env_a_adversarial_tests.rs).
> - **Env C (Actual CloudLab Strict Live):** Executed on `hp098.utah.cloudlab.us` (`Linux 6.8.0-149-generic`, systemd `255.4`, `SandboxMode::Strict`) inside independent `OOMPolicy=continue` scopes via `scripts/m10d_cloudlab_run.sh` / `scripts/m10d_cloudlab_batch.sh`.

| Probe ID | Exact Test Name | Purpose | Env / Type | Strict CloudLab? | Result & Evidence Location | Rerun / Retained |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **ADV-A1** | `adv_a1_prctl_kill_policies_post_stage2` | Post-Stage-2 `prctl(PR_SET_DUMPABLE,1)`, `PR_SET_PDEATHSIG`, `PR_CAP_AMBIENT` killed (`SIGSYS`). | Env A/B — Container, permissive, non-destructive | **No** | Source in `m10d_env_a_adversarial_tests.rs:796`; Env A/B complete per `m10d-plan.md` (raw log not in repo). | Retained (Env A/B) |
| **ADV-A2** | `adv_a2_mdwe_and_wx_alias_blocks_post_stage2` | `MDWE==1`, RWX `mmap`/`mprotect(+EXEC)` & W^X alias syscalls blocked post-Stage-2. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:811`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-A3** | `adv_a3_namespaces_and_pid_isolation_post_stage2` | `setns`/`unshare` killed; `/proc` shows PID 1 only. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:837`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-A4** | `adv_a4_fd_leak_and_single_closed_fd_e2e` | Leaked host FD `>= 10` sentinel (`EBADF`) & single closed FDs `0,2,3,4,5` rejected. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:872`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-A5** | `adv_a5_sigkill_supervisor_during_fd5_barrier` | Supervisor `SIGKILL` during FD 5 barrier kills `Pl`/`Pw` via `PDEATHSIG`, cleans `sandbox_root`. | Env A/B — Container, permissive, mild destructive (test child) | **No** | `m10d_env_a_adversarial_tests.rs:982`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-B1** | `adv_b1_host_vfs_traversal_and_old_root_blocked` | Host VFS traversal, `/put_old`, symlink escape blocked. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1058`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-B2** | `adv_b2_ro_mounts_tmp_noexec_and_special_files_blocked` | RO mounts, `/tmp` `noexec`, special files blocked; bundle hash intact. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1075`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-B3** | `adv_b3_fs_file_read_hardlink_and_escape_matrix` | `openat2` escapes + `st_nlink > 1` rejected (`PERMISSION_DENIED`, `HardLinkRejected`). | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1129`; Env B complete (+ M7 `PATH-04` updated). | Retained (Env A/B) |
| **ADV-B4** | `adv_b4_landlock_refer_and_dev_ioctl` | Cross-dir `renameat2` (`REFER`) & `/dev` `ioctl` under Landlock ABI v4. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1178`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-B5** | `adv_b5_bundle_swap_same_size_utimensat_race` | Same-size `utimensat`-reset bundle swap rejected by SHA-256/`ctime`/private `tmpfs`. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1192`; Env B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-C1** | `adv_c1_uncovered_syscall_probe_matrix` | Probes 23 unallowlisted syscalls post-Stage-2 (`SIGSYS`). | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1287`; `m10d-plan.md` reports 23/23 `SIGSYS` (raw log/`syscall_inventory.json` not in repo). | Retained (Env A/B) |
| **ADV-C2** | `adv_c2_x32_abi_killed` | Syscall with `X32_SYSCALL_BIT` killed (`SIGSYS`). | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1341`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-C3** | `adv_c3_clone_flags_and_two_part_tsync_proof` | Bad `clone` flags killed + 2-part `TSYNC` pre-import & thread-inheritance proof. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1358`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-C4** | `adv_c4_stage2_execve_execveat_seccomp_post_stage2` | `execve`/`execveat` killed (`SIGSYS`), `seccomp` $\to$ `EPERM`. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1404`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-D1** | `adv_d1_network_domains_and_scm_rights_blocked` | Socket domains, `sendmsg`/`recvmsg`, `sendto(sockaddr)` blocked; 0 listener hits. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1428`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-E1** | `adv_e1_live_populated_root_refused_without_migration` | Populated delegated root (`populated 1`) refused without moving sentinel; empty child preserved. | **Env C — CloudLab strict live (`delegated`)** | **Yes (prior)** | `m10d_env_c_live_cgroup_tests.rs:518`; prior successful CloudLab run preserved (exact prior batch ID/log path not stored in repo). | **Retained (not rerun)** |
| **ADV-E2 / E3-A** | `test_gate4c_host_live_delegated_strict_production_containment_and_stress` | Strict delegated production launch: CPU throttle, `pids.max=16`, 96 MiB OOM under 32 MiB, cleanup, sibling preservation. | **Env C — CloudLab strict live (`delegated`)** | **Yes** | **PASS, exit `0`, `CLEAN`** — Batch `batch-20261222T144110Z-12827`, `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`. | Executed 2026-12-22 |
| **ADV-E2 / E3-A** | `test_host_live_delegated_subtree_containment_and_cleanup` | Supervisor lifecycle delegated subtree limits (`pids.max=32`), `cgroup.kill`, cleanup. | **Env C — CloudLab strict live (`delegated`)** | **Yes** | **PASS, exit `0`, `CLEAN`** — Batch `batch-20261222T144110Z-12827`, `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`. | Executed 2026-12-22 |
| **ADV-E2 / E3-A** | `test_gate4c_host_live_systemd_strict_production_containment_and_stress` | Strict systemd transient scope production launch: CPU throttle, `pids.max=16`, 96 MiB OOM under 32 MiB, `OOMPolicy=kill`, cleanup. | **Env C — CloudLab strict live (`systemd`)** | **Yes** | **PASS, exit `0`, `CLEAN`** — Batch `batch-20261222T144110Z-12827`, `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`. | Executed 2026-12-22 |
| **ADV-E2 / E3-A** | `test_host_live_systemd_strict_scope_and_limits_enforcement` | Supervisor lifecycle systemd strict scope limits, cleanup, unloaded unit check. | **Env C — CloudLab strict live (`systemd`)** | **Yes** | **PASS, exit `0`, `CLEAN`** — Batch `batch-20261222T144110Z-12827`, `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`. | Executed 2026-12-22 |
| **ADV-E3-B** | `adv_e3_phase_b_live_tmpfs_scratch_quota_enospc` | 32 MiB `tmpfs_scratch_bytes` under 192 MiB `memory_max`: `statvfs == 32 MiB`, `ENOSPC (28)`, `oom_kill_count == 0`, cleanup. | **Env C — CloudLab strict live (`delegated`)** | **Yes (prior)** | `m10d_env_c_live_cgroup_tests.rs:639`; prior successful CloudLab run preserved (exact prior batch ID/log path not stored in repo). | **Retained (not rerun)** |
| **ADV-E4** | `adv_e4_direct_launcher_wtermsig_verification` | Direct launcher `ExitStatus`: `os._exit(137)` (`code=Some(137)`), Seccomp `SIGSYS`, external `SIGKILL`. | **Env C — CloudLab strict live (`delegated`)** | **Yes** | **PASS, exit `0`, `CLEAN`** — Batch `batch-20261222T144110Z-12827`, `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`. | Executed 2026-12-22 |
| **ADV-E4** | `adv_e4_live_five_cycle_abnormal_teardown_and_cleanup` | 5 abnormal teardown cycles (`exit_137`, `sigsys_kcmp`, `sigkill_external`, `oom_kill`, `sigsys_mount_repeat`), external sentinel untouched. | **Env C — CloudLab strict live (`delegated`)** | **Yes** | **PASS, exit `0`, `CLEAN`** — Batch `batch-20261222T144110Z-12827`, `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`. | Executed 2026-12-22 |
| **ADV-F1** | `adv_f1_slowloris_and_pipelined_turn_and_signal_latency` | Slowloris bounded by `turn_timeout`, pipelined frame drain, prompt `SIGTERM`. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1466`; Env B complete per `m10d-plan.md` (1.73 s / 525 µs; raw log not in repo). | Retained (Env A/B) |
| **ADV-F2** | `adv_f2_duplicate_keys_unknown_fields_and_oversized` | Oversized frame, duplicate JSON keys (nested), unknown fields, invalid sequencing. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1528`; Env B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-F3** | `adv_f3_stderr_flood_and_nonblocking_fd2` | 10 MiB stderr burst, `O_NONBLOCK` FD 2, bounded `StderrDrain`, clean join. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1568`; Env A/B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-F4** | `adv_f4_cli_ansi_terminal_escape_sanitization` | C0/DEL/C1/CSI/OSC/DCS/bidi escaped at CLI stdout boundary; IPC payload intact. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1599`; Env B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-G1** | `adv_g1_cli_conflicting_and_unknown_flags` | `--strict --permissive`, `--app-dir --permissive`, unknown/missing flags rejected. | Env A/B — Container, non-destructive CLI | **No** | `m10d_env_a_adversarial_tests.rs:1636`; Env B complete (raw log not in repo). | Retained (Env A/B) |
| **F-05 (aux)** | `f05_tmpfs_scratch_bytes_wired_and_validated` | `tmpfs_scratch_bytes` bounds, propagation, and mounted `statvfs` check (128 MiB / 32 MiB). | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1708`; Env B complete (raw log not in repo). | Retained (Env A/B) |
| **F-04 (aux)** | `f04_cloudlab_harness_preflight_refuses_unsafe_roots` | Wrapper preflight refuses unsafe/invalid delegated roots. | Env A/B — Container, non-destructive script | **No** | `m10d_env_a_adversarial_tests.rs:1749`; Env B complete (raw log not in repo). | Retained (Env A/B) |
| **ADV-H1** | `adv_h1_forged_caller_and_ungranted_capability_isolation` | Forged `"caller"`, duplicate `call_id`, ungranted capability isolation. | Env A/B — Container, permissive, non-destructive | **No** | `m10d_env_a_adversarial_tests.rs:1780`; Env B complete (raw log not in repo). | Retained (Env A/B) |

*(Note: `ADV-A1`–`ADV-D1` and `ADV-F1`–`ADV-H1` are **not** claimed as strict CloudLab runs. Only the 6 tests in batch `batch-20261222T144110Z-12827` and the preserved prior `ADV-E1` & `ADV-E3` runs carry CloudLab strict live verification status.)*

---

## 10. Accepted Environment C CloudLab Evidence Summary

* **Date:** December 22, 2026 (`2026-12-22`)
* **Host / OS / Kernel / systemd:** `hp098.utah.cloudlab.us` | Ubuntu 24.04.5 LTS | `Linux 6.8.0-149-generic` | systemd `255.4`
* **Revision:** `main` / `origin/main` @ `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08` *(CloudLab run executed on `m10d-cloudlab-verification` @ `4ed786cf1c2e49ef871bea7c23850f3973d7f8d7` with the three test/harness files whose SHA-256 hashes match the committed contents in `13a0eaf`; see Section 12)*
* **Pre-Batch Build Results:** Worker native build passed; worker Python tests 52 passed; Cargo workspace test build passed; Cargo integration test compilation passed.
* **Batch:** `batch-20261222T144110Z-12827` — **6/6 PASS**, **0 failures**, **0 automatic retries**, **6/6 `CLEAN`**.
* **Evidence Directory:** `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`
* **Diagnostics File:** `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/final-diagnostics.txt`
* **Final Post-Batch Host State:** Delegated root `cgroup.procs` empty; `cgroup.events` `populated=0`, `frozen=0`; `cpu`, `memory`, `pids` available and enabled; no descendant cgroups; no external sentinel remaining; no active Aurora runner/watchdog/worker scopes; no lock owner or quarantine marker.
* **Preserved Prior Live Evidence:** `ADV-E1` and `ADV-E3` preserved without rerun.
* **Preserved M10c Records:** All M10c Phase 3 and Phase 4 Gate 4c CloudLab records in [m10c-plan.md](plans/m10/m10c-plan.md) remain unchanged.

---

## 11. Section 13 Acceptance Criteria Review (`m10d-plan.md`)

| # | Criterion (`m10d-plan.md` §13) | Required Evidence | Current Status | Evidence Reference | Remaining Work |
| :-: | :--- | :--- | :---: | :--- | :--- |
| **1** | Zero unresolved Critical or High security findings. | `F-01` (sole High) remediated + verified; no open Critical. | **MET** | `cgroup.rs`; `m10d-plan.md` §5 (`F-01`) & preserved `ADV-E1`. | None (record prior `ADV-E1` log path if desired). |
| **2** | `F-01` resolved with fail-closed empty delegated-root contract and zero foreign-PID migration. | Code + unit tests + live `ADV-E1`. | **MET** | `cgroup.rs` (`discover_delegated_root`, `prepare_subtree`, `parse_cgroup_events_populated`); preserved `ADV-E1`. | None. |
| **3** | `F-02` conforming to `SEC-REQ-05` (default-deny `KILL_PROCESS` allowlists) or escalated. | Stage 1 & 2 allowlists + empirical inventory + `ADV-C1`–`C4`. | **MET (with artifact caveat)** | `seccomp.rs` (93 allow + 4 arg-filtered + 1 `ENOSYS` + 27 `EPERM`); `aurora_seal.c` (80 allow + 1 `ENOSYS` + 26 `EPERM`); `m10d-plan.md` §15 `TQ-05`. | Raw `syscall_inventory.json` is not checked into repo (document as retained externally or waive). |
| **4** | `F-03`, `F-04`, and `F-05` resolved and verified (`turn_timeout`, 3-scope wrapper, `statvfs` `/tmp` proof). | Code + `ADV-F1` + CloudLab wrapper + live `ADV-E3`. | **MET** | `config.rs:145` (`15s`), `supervisor.rs`, `rootfs.rs:2255–2285`, `scripts/m10d_cloudlab_*.sh` (committed in `13a0eaf`), batch `batch-20261222T144110Z-12827`, preserved `ADV-E3`. | None. |
| **5** | Decision 6 and `F-06`–`F-11` resolved and verified. | Code + unit/Env B tests (`M7 PATH-04` updated). | **MET** | `aurora-protocol/src/lib.rs`, `main.rs`, `ipc.rs`, `reaper.rs`, `sync_client.rs`, `sha256.rs`, `rootfs.rs:1915–1966`, `provider.rs:775–931`. | Raw Env A/B test logs not stored in-repo. |
| **6** | Full post-Stage-2 adversarial inventory (`ADV-A1`–`ADV-H1`) executed with strict vs. permissive separation, 5-class syscall results, and 2-part `TSYNC` proof. | Evidence matrix clearly separating Env A/B vs. Env C. | **PARTIAL / CAVEAT** | Section 9 matrix separates Env A/B (container/permissive) vs. Env C (CloudLab strict live). | Maintainer must explicitly acknowledge Env A/B summary records without checked-in raw logs or strict CloudLab reruns of non-cgroup probes. |
| **7** | Live destructive verification completed on CloudLab with isolated 3-scope wrapper, preserved logs, zero runner/watchdog termination. | Batch PASS + `CLEAN` + final host state. | **MET** | Batch `batch-20261222T144110Z-12827` (`6/6 PASS`, `6/6 CLEAN`) + preserved `ADV-E1`/`ADV-E3`; `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/`. | None. |
| **8** | Zero unintended regressions across M1–M10c (M7 `PATH-04` intentionally updated per Decision 7). | Regression suites passing. | **MET** | CloudLab build + 52/52 Python tests passed; pre-commit `make -C worker test` (`51 passed, 1 skipped` out of `52` — see Section 12.2); Env B regression complete in `m10d-plan.md`. | None (one expected container `PR_GET_NO_NEW_PRIVS == 1` skip noted). |
| **9** | Clean static & style verification (`cargo clippy --workspace --all-targets --all-features -- -D warnings`, modified-file `rustfmt --check`, `make -C worker test`, `git diff --check`) **on the final revision**. | Output recorded for final committed revision. | **MET** | Committed in `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08` (clean working tree); validated file hashes match committed contents verbatim. `clippy` (`0` warnings), `rustfmt --edition 2021 --check` (`0`), `make -C worker test` (`51 passed, 1 skipped` / `52`), `bash -n` both (`0`), `git diff --check` (`0`), doc links (`0` broken). | `shellcheck` unavailable in validation environment (`bash -n` passed). |
| **10** | Final M10d Security Audit Report documenting methodology, syscall matrix, remediations, residual risks, `F-12`, and no third-party certification claim. | Standalone audit report in `docs/`. | **MET (pending maintainer sign-off)** | This document (`docs/audit-m10d.md`), linked from `m10d-plan.md` and `roadmap.md`. | Explicit maintainer acknowledgement of documented caveats and formal sign-off. |

---

## 12. Final Committed Revision (`13a0eaf`) & Criterion 9 Validation Record

### 12.1 Final Commit Contents

* **Commit:** `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08` on `main` (pushed to `origin/main` and `origin/m10d-cloudlab-verification`; clean working tree verified prior to this doc-only reconciliation).
* **Parent:** `4ed786cf1c2e49ef871bea7c23850f3973d7f8d7` (fast-forwarded linearly from `dda564c7c37d62267dbf73fd8cb982beefa16f93`).

| # | Committed File in `13a0eaf` | Verified SHA-256 (Matches Pre-Commit & Committed Contents) | Summary |
| :-: | :--- | :--- | :--- |
| 1 | [crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs](../crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs) | `dcb6236e77e1d4d2c1cdab4aa8ab4c45fa9d0b5abb4b8b414d30660071873b41` | Aligns test worker stub FD 0 setup (`socket.fromfd`, `/dev/null` stdin redirection, exception cleanup) with production `worker/main.py`. |
| 2 | [scripts/m10d_cloudlab_run.sh](../scripts/m10d_cloudlab_run.sh) | `c1398848f209120d37c3136a2b448f0b0f178e23cd22b0cda65a2d01faead424` | Hardened isolated CloudLab 3-scope execution wrapper (`OOMPolicy=continue`, UID/GID/empty-groups checks, pre-launch capture, locking, safe cleanup). |
| 3 | [scripts/m10d_cloudlab_batch.sh](../scripts/m10d_cloudlab_batch.sh) | `f99f2007adac8be46aa4337018ecfcea503fdced13de0c0fb0e646a78332ea3d` | Sequential 6-test CloudLab batch runner with artifact integrity manifest (not reproducible-build attestation), locking, `CLEAN`/`CLEANED_BY_HARNESS`/`DIRTY` classification, no automatic retries. |
| 4 | [docs/audit-m10d.md](../docs/audit-m10d.md) | *(updated by this reconciliation)* | Final M10d Security Audit Report. |
| 5 | [docs/plans/m10/m10d-plan.md](../docs/plans/m10/m10d-plan.md) | *(updated by this reconciliation)* | M10d plan and CloudLab Environment C acceptance record. |
| 6 | [docs/roadmap.md](../docs/roadmap.md) | *(updated by this reconciliation)* | Project roadmap M10d status. |

### 12.2 Criterion 9 Validation Results

All checks below ran against the exact three hashed implementation/test files above prior to committing `13a0eaf`; post-commit SHA-256 verification confirmed those committed file contents match identically:

| Check | Result |
| :--- | :--- |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | **PASS** (exit `0`, 0 warnings) |
| `rustfmt --edition 2021 --check crates/aurora-ai/tests/m10d_env_c_live_cgroup_tests.rs` | **PASS** (exit `0`) |
| `make -C worker test` | **PASS** (`Ran 52 tests in 14.621s — OK (skipped=1)`; `test_apply_stage2_seal_fails_closed_without_no_new_privs` skipped because host container already enforces `PR_GET_NO_NEW_PRIVS == 1`) |
| `bash -n scripts/m10d_cloudlab_run.sh` & `scripts/m10d_cloudlab_batch.sh` | **PASS** (exit `0` on both) |
| `shellcheck` | **UNAVAILABLE** (`NOT_INSTALLED` in the validation environment; `bash -n` syntax checks passed only) |
| `git diff --check` | **PASS** (exit `0`) |
| Markdown links, code fences, and table consistency (`audit-m10d.md`, `m10d-plan.md`, `roadmap.md`) | **PASS** (`0` broken links, balanced fences, `0` table mismatches) |

---

## 13. Final Security Conclusions and Sign-Off Recommendation

1. **Security Posture Conclusion:** Based on source inspection and reported Environment A/B/C evidence, Aurora OS's Option C sandbox enforces multi-layer defense-in-depth (private User/Net/PID/Mount namespaces, `pivot_root`, private RO 24 MiB `tmpfs` `/app/worker` with FIPS 180-4 SHA-256 + `ctime` pinning, `statvfs`-verified scratch `/tmp`, zero capabilities, `NoNewPrivs`, `Dumpable(0)`, `MDWE`, Landlock ABI v4+, cumulative default-deny Seccomp Stage 1 & 2 allowlists with `TSYNC`, cgroup v2 `Strict` mode with `OOMPolicy=kill`/`oom.group=1`, strict JSON/protocol parsing, `HardLinkRejected`, nonblocking `turn_timeout`, and CLI output sanitization). The single High finding (`F-01`) and all Medium/Low findings (`F-02`–`F-11`) have source-verified remediations.
2. **Evidence Integrity Conclusion:** CloudLab Environment C live batch `batch-20261222T144110Z-12827` (6/6 `PASS`, 6/6 `CLEAN`, clean post-batch host state) and preserved prior `ADV-E1`/`ADV-E3` evidence establish strict live cgroup v2 containment on `hp098.utah.cloudlab.us`. Non-cgroup adversarial probes (`ADV-A1`–`ADV-D1`, `ADV-F1`–`ADV-H1`) remain classified strictly as Environment A/B container/permissive/non-destructive evidence. No third-party certification or reproducible-build attestation is claimed.
3. **Formal Acceptance Recommendation:** **READY FOR MAINTAINER ACCEPTANCE**, subject to explicit maintainer acknowledgement of the documented caveats:
   - Criterion 3 artifact caveat: raw `syscall_inventory.json` is not stored in this repository.
   - Criterion 6 evidence caveat: raw Env A/B stdout logs and exact prior `ADV-E1`/`ADV-E3` batch IDs/log paths are not stored in this repository, and non-cgroup probes (`ADV-A1`–`ADV-D1`, `ADV-F1`–`ADV-H1`) remain Env A/B container/permissive evidence (not strict CloudLab reruns).
   - `shellcheck` was unavailable in the validation environment (`bash -n` passed on both shell scripts).
   - One expected environment-dependent Python test skip (`test_apply_stage2_seal_fails_closed_without_no_new_privs` under container `PR_GET_NO_NEW_PRIVS == 1`).
   - No independent third-party security certification or reproducible-build attestation is claimed.

   Technical completion (implementation, Environment C, Environment D audit report, and Criterion 9) is achieved on `main` @ `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08`; **formal M10d acceptance awaits explicit maintainer sign-off.**
