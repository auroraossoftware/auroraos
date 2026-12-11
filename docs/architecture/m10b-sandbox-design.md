# Aurora OS Milestone 10b: Sandbox Architecture and Design Specification

* **Document Status:** Formally Approved (Option C)
* **Milestone:** Milestone 10b (Sandbox Architecture and Design)
* **Date:** 2026-11-23
* **Primary Author:** Aurora OS Architecture & Security Engineering
* **Approved Architecture:** Option C (Native Rust Trusted Launcher + Systemd-Assisted Cgroup v2 Resource Management)
* **Supervision Model:** Three-Tier Hierarchy (`aurora-ai` $\to$ `aurora-worker-launcher` $\to$ Python AI Worker PID 1)
* **Traceability Baseline:**
  - [ADR-001: Core Daemon Language, Initial Worker Runtime, and Process Boundary](../decisions/0001-core-daemon-and-worker-runtime-architecture.md)
  - [ADR-002: Capability and Permission Architecture](../decisions/0002-capability-and-permission-architecture.md)
  - [ADR-003: Anonymous Socketpair IPC Transport](../decisions/0003-socketpair-ipc-transport.md)
  - [ADR-004: Operating-System-Level Sandboxing and Confinement for AI Worker Processes](../decisions/0004-worker-os-sandboxing-and-process-isolation.md)
  - [AI Worker Threat Model](../security/worker-threat-model.md)
  - [Worker Security & Sandbox Requirements](../security/worker-sandbox-requirements.md)
  - [Milestone 10a Plan](../plans/m10/m10a-plan.md)
  - [Milestone 10b Plan](../plans/m10/m10b-plan.md)

---

## 1. Executive Summary & Security Invariant

Aurora OS incorporates artificial intelligence as an untrusted, unprivileged guest service. While ADR-001, ADR-002, and ADR-003 established logical separation, capability dispatching, and anonymous socketpair IPC, the underlying Python worker process historically ran as an unconfined operating system process sharing the host user's UID and GID.

Milestone 10 establishes a defense-in-depth, operating-system-enforced security boundary around the Python AI worker. 

The authoritative **Milestone 10 Security Invariant** is:

> **"If the Python AI worker is completely compromised, it must not gain unrestricted access to the host system. It must operate within an explicitly defined, operating-system-enforced security boundary."**

Milestone 10b defines the comprehensive architectural design to satisfy this invariant under full Arbitrary Code Execution (ACE) without relying on Python-level cooperative guardrails.

---

## 2. Architectural Decision and Rationale

### 2.1 The Approved Architecture: Option C (Hybrid Architecture)
Aurora OS formally adopts **Option C: Hybrid Native Rust Trusted Launcher + Systemd-Assisted Cgroup v2 Resource Management**.

```
+---------------------------------------------------------------------------------------+
|                                      HOST SYSTEM                                      |
|                                                                                       |
|  +-------------------------+                 +-------------------------------------+  |
|  |        aurora-ai        |                 |               systemd               |  |
|  |   (WorkerSupervisor)    |-- D-Bus IPC --->|      (Transient Scope Manager)      |  |
|  +-------------------------+                 +-------------------------------------+  |
|               |                                                 |                     |
|         fork() & execve()                                       | Attach Pl           |
|               v                                                 v                     |
|  +-------------------------+                 +-------------------------------------+  |
|  |  aurora-worker-launcher |<================|       aurora-worker-<Pl>.scope      |  |
|  | (Host PID Pl, Single-Th)|                 | (memory.max, pids.max, cpu.max)     |  |
|  +-------------------------+                 +-------------------------------------+  |
|               |                                                 | Inherited           |
|     unshare() & fork()                                          | Containment         |
|               v                                                 v                     |
|  +---------------------------------------------------------------------------------+  |
|  |                         CONFINED SANDBOX DOMAIN                                 |  |
|  |                                                                                 |  |
|  |   Namespaces: CLONE_NEWUSER, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID            |  |
|  |   Rootfs:     Minimal tmpfs root via pivot_root (Host detached)                 |  |
|  |   Procfs:     Private /proc mounted with subset=pid                             |  |
|  |   Landlock:   ABI v4 ruleset (ReadOnly libs, Execution restricted to python3)   |  |
|  |   Seccomp:    Stage 1 (clone3 ENOSYS, clone thread mask, io_uring denied)       |  |
|  |               Stage 2 (execve/execveat permanently sealed via aurora_seal)      |  |
|  |                                                                                 |  |
|  |   +-------------------------------------------------------------------------+   |  |
|  |   |                        Python AI Worker (PID 1)                         |   |  |
|  |   |   Invocation: python3 -I -S -B /app/worker/bootstrap.py                 |   |  |
|  |   |   IPC: Pre-connected Unix socketpair stream (FD 0)                      |   |  |
|  |   +-------------------------------------------------------------------------+   |  |
|  +---------------------------------------------------------------------------------+  |
+---------------------------------------------------------------------------------------+
```

### 2.2 Rejection of Pure In-Daemon Launcher (Option A)
Spawning sandboxes directly from the multi-threaded Rust daemon (`aurora-ai`) using `fork()` in `pre_exec` is unsafe:
- **POSIX Async-Signal-Safety**: In a multi-threaded process running Tokio and D-Bus threads, calling non-async-signal-safe functions (memory allocators, complex string formatting, mount syscalls) between `fork()` and `execve()` causes deadlocks and undefined behavior.
- **Landlock Multithreading Invariant**: Landlock rulesets cannot be applied to a multi-threaded process on kernels lacking ABI 8 (`LANDLOCK_RESTRICT_SELF_TSYNC`). The daemon is inherently multi-threaded.

### 2.3 Rejection of Pure External Container Manager (Option B)
Relying entirely on external container engines (Podman, Docker, bubblewrap, or `systemd-run --scope` wrappers) creates unacceptable deployment friction:
- Incurs heavy container startup overhead and introduces brittle external CLI dependencies.
- `systemd-run --scope` wraps the binary in an intermediate process, disrupting the direct parent-child relationship needed by `std::process::Child` for PID reaping and signal escalation.

### 2.4 Why Option C Succeeds
- **Dedicated Single-Threaded Context**: The launcher is a standalone, statically linked or minimal native Rust executable (`aurora-worker-launcher`). It executes strictly on a single operating system thread, guaranteeing 100% async-signal-safe sandbox setup and native Landlock ABI v4 compatibility.
- **Native D-Bus Cgroup Integration**: `WorkerSupervisor` attaches the launcher PID to a systemd transient scope via D-Bus prior to worker creation, enforcing kernel resource boundaries without wrapper processes.
- **Rootless & Unprivileged**: Uses Linux unprivileged user namespaces (`CLONE_NEWUSER`), requiring zero root privileges or `sudo`.

---

## 3. Process Hierarchy and Responsibilities

The sandbox operates under a strict **three-tier process hierarchy**:

```mermaid
flowchart TD
    subgraph Host PID Namespace
        S["aurora-ai (WorkerSupervisor)<br>Host PID: Ps<br>Role: Lifecycle orchestration, client IPC dispatch"]
        L["aurora-worker-launcher<br>Host PID: Pl (Single-Threaded)<br>Role: Sandbox setup, reaper proxy, exit mirroring"]
    end

    subgraph Sandboxed PID Namespace
        W["Python AI Worker Runtime<br>Host PID: Pw | Namespace PID: 1<br>Role: Inference reasoning, protocol handler"]
        T["Worker Thread Pool<br>(CLONE_THREAD | OpenMP / BLAS)"]
    end

    S -->|fork + execve| L
    L -->|unshare & fork| W
    W -->|pthread_create| T
```

### 3.1 Responsibilities Matrix

| Entity | Binary / Implementation | Namespace Context | Primary Responsibilities |
| :--- | :--- | :--- | :--- |
| **WorkerSupervisor** | `crates/aurora-ai` (Rust) | Host namespace | Manages IPC socketpair, establishes cgroup scopes, executes shutdown escalation ladder, manages lazy recovery and backoff. |
| **Trusted Launcher** | `crates/aurora-worker-launcher` (Rust) | Host PID ns; Unprivileged User ns | Establishes namespaces, configures rootfs, applies Landlock & Seccomp Stage 1, forks worker, acts as reaper proxy, mirrors exit codes. |
| **Worker Process** | `/usr/bin/python3` (Python/C) | Confined PID ns (PID 1) | Runs trusted bootstrap, applies Seccomp Stage 2 (`aurora_seal`), registers SIGTERM handler, processes IPC requests over FD 0. |

### 3.2 Proxy Reaping and Exit Code Mirroring
The launcher process remains alive for the entire duration of the worker session as a lightweight, unprivileged reaper proxy:
1. The launcher blocks in `waitpid(Pw, &status, 0)` (or a signal-aware wait loop).
2. When the Python worker terminates:
   - If exited normally (`WIFEXITED(status)`): Launcher calls `exit(WEXITSTATUS(status))`.
   - If terminated by signal (`WIFSIGNALED(status)`): Launcher resets the handler for signal $S = \text{WTERMSIG}(status)$ to `SIG_DFL` and calls `raise(S)`.
3. Consequently, `WorkerSupervisor`'s `child.try_wait()` observes the **exact exit code or terminating signal** as if it were directly parenting the Python process.
4. If Python crashes (e.g. `SIGSEGV` or `SIGKILL`), the launcher exits immediately with the corresponding status, triggering the supervisor's lazy restart logic.

---

## 4. Launcher Architecture and Lifecycle

`aurora-worker-launcher` is implemented as a minimal standalone Rust crate (`crates/aurora-worker-launcher`):
- Compiled as a minimal binary without Tokio, async executors, or background thread pools.
- Executes sequentially on a single thread from entry point to exit.
- Drops all heap memory before entering its wait loop.

```mermaid
sequenceDiagram
    autonumber
    participant S as WorkerSupervisor
    participant L as aurora-worker-launcher
    participant C as Worker Child (PID 1)
    participant P as Python Worker

    Note over S: Create pipes (sync FD 3, gate FD 4, stderr FD 2), boot_ack FD 5 (UnixStream::pair), & 0700 host sandbox_root
    S->>L: fork() & execve("aurora-worker-launcher", --sandbox-root, --sync-fd 3, --cgroup-gate-fd 4, --boot-ack-fd 5)
    Note over S: Capture pidfd_l = pidfd_open(Pl); start dedicated stderr reader thread on log_r
    Note over L: Phase 1: Parent-Death Init & Stderr Redirect
    L->>L: prctl(PR_SET_PDEATHSIG, SIGKILL) targeting Supervisor
    L->>L: Assert getppid() == supervisor_pid
    L->>L: Redirect FD 1 to /dev/null (prod); FD 2 is bounded stderr pipe write end (log_w)
    
    Note over L: Phase 2: Cgroup Attachment Gate
    L->>L: Read 1 byte from FD 4 (gate_read)
    Note over S: Supervisor places Pl in systemd scope (StartTransientUnit + JobRemoved) or delegated cgroup & verifies limits
    S->>L: Write 0x01 (GATE_CONTINUE) to gate_write
    L->>L: Close FD 4 (gate_read)

    Note over L: Phase 3: Intermediate Setup & PID NS Creation
    L->>L: unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS)
    L->>L: Write uid_map, "deny" to setgroups, gid_map (UID/GID 1000)
    L->>L: Validate supervisor-supplied --sandbox-root
    L->>L: unshare(CLONE_NEWPID)
    L->>L: Create pdeath pipe pairs (c2l and l2c on FDs 6..=9)
    L->>C: fork() -> Worker Child born as PID 1 (host PID Pw)

    Note over L,C: Phase 4: Internal Post-Fork Barrier & FD 3 Parent Handoff
    C->>C: Close launcher ends (6, 9); arm PDEATHSIG, restore signals, emit TOKEN_EARLY_ARMED (7), block on read(8)
    L->>L: Close child pdeath ends (7, 8), close FD 0, close FD 2 log_w (redirect to /dev/null), close FD 5
    L->>L: Wait for TOKEN_EARLY_ARMED (6) (on EOF/invalid: no WORKER_FORKED, no release, close FD 3, reap & exit)
    L->>S: Single atomic write WORKER_FORKED(Pw) (12B) on FD 3 (sync_write)
    L->>L: Close FD 3 (sync_write) strictly before releasing child
    L->>L: Send TOKEN_EARLY_CONTINUE (9) -> releases blocked child
    S->>S: Open pidfd_w = pidfd_open(Pw), verify PPid==Pl, record starttime_w & fdinfo (pidfd_l/pidfd_w live)
    L->>L: Complete Stage 2 pdeath handshake, then enter waitpid(Pw) proxy loop

    Note over C: Phase 5: Confinement, Pivot & Execve
    C->>C: unshare(CLONE_NEWNS) -> independent mount namespace
    C->>C: Assemble rootfs, RO bind mounts, private /proc (subset=pid), pivot_root & MNT_DETACH
    C->>C: close_range(10, UINT_MAX, 0) -> Purge setup dirfds (>= 10)
    C->>C: Strip caps, NoNewPrivs(1), Dumpable(0), MDWE, re-arm PDEATHSIG & Stage 2 handshake
    C->>C: Selectively close unexpected FDs >= 3 (retain FD 3 sync_write & FD 5 boot_ack_write; FD 2 log_w stays open)
    C->>C: Apply child RLIMITs (CORE=0, NOFILE=64, FSIZE=100M); set FD_CLOEXEC on FD 3
    C->>C: Apply Landlock & Seccomp Stage 1 (on error: atomic SANDBOX_FAILED[stage=0x01] + _exit)
    C->>S: Single atomic write SANDBOX_READY (16B) on FD 3 (sync_write)
    C->>P: execve("/usr/bin/python3", ["python3", "-I", "-S", "-B", "/app/worker/bootstrap.py"])
    alt Successful execve()
        Note over S: Kernel closes FD 3 via FD_CLOEXEC -> sync_read gets 0-byte EOF immediately after SANDBOX_READY; verify pidfd_w + /proc/<Pw>/status
    else Failed execve() (FD_CLOEXEC did not run)
        C->>C: Capture errno; retain open FD 3
        C->>S: Single atomic write terminal SANDBOX_FAILED[stage=0x02 EXEC_HANDOFF, err_code=78, os_errno] on FD 3
        C->>C: _exit(ERR_EXEC_FAILED = 78) -> kernel closes FD 3 -> EOF; Supervisor classifies as startup failure
    end
```

---

## 5. Namespaces Architecture

The sandbox combines four Linux namespaces to isolate the worker from host resources:

```
+-------------------------------------------------------------------------------------+
|                                 SANDBOX NAMESPACES                                  |
|                                                                                     |
|   +-----------------------+   +-----------------------+   +---------------------+   |
|   |    User Namespace     |   |   Network Namespace   |   |    PID Namespace    |   |
|   |    (CLONE_NEWUSER)    |   |    (CLONE_NEWNET)     |   |   (CLONE_NEWPID)    |   |
|   |                       |   |                       |   |                     |   |
|   |  - Rootless operation |   |  - Zero network ifaces|   |  - Worker is PID 1  |   |
|   |  - UID 1000 inside    |   |  - Loopback is DOWN   |   |  - Host PIDs hidden |   |
|   |  - All caps dropped   |   |  - No TCP/UDP/sockets |   |  - Subtree cleanup  |   |
|   +-----------------------+   +-----------------------+   +---------------------+   |
|                                                                                     |
|   +-----------------------------------------------------------------------------+   |
|   |                              Mount Namespace                                |   |
|   |                               (CLONE_NEWNS)                                 |   |
|   |                                                                             |   |
|   |  - Fully independent mount table decoupled from Launcher                    |   |
|   |  - MS_REC | MS_PRIVATE propagation                                          |   |
|   |  - Atomic pivot_root to private tmpfs                                       |   |
|   +-----------------------------------------------------------------------------+   |
+-------------------------------------------------------------------------------------+
```

1. **User Namespace (`CLONE_NEWUSER`)**:
   Provides rootless privilege separation. Allows unprivileged sandbox configuration while stripping all host ambient authority.
2. **Network Namespace (`CLONE_NEWNET`)**:
   Provides absolute network disconnection. The network namespace is created with zero physical or virtual network interfaces, and the `lo` loopback interface is deliberately left **DOWN**. Any attempt to bind, listen, or connect returns immediate network errors.
3. **PID Namespace (`CLONE_NEWPID`)**:
   Hides all host and sibling processes. The worker child is forked as PID 1. Signals cannot be sent to host processes. When PID 1 terminates, the kernel destroys all remaining tasks in the namespace.
4. **Mount Namespace (`CLONE_NEWNS`)**:
   Worker executes `unshare(CLONE_NEWNS)` immediately after `fork()`. This gives the worker an independent mount namespace, strictly isolating its VFS table from the launcher.

---

## 6. UID/GID Mapping and Capability Removal

### 6.1 `setgroups` Denial and Single Mapping
Linux kernel security hardening mandates that unprivileged user namespaces must disable group manipulation before mapping GIDs. The launcher executes:
1. `unshare(CLONE_NEWUSER)`.
2. Open `/proc/self/setgroups` and write `"deny"`.
3. Open `/proc/self/uid_map` and write `"1000 <host_uid> 1\n"`.
4. Open `/proc/self/gid_map` and write `"1000 <host_gid> 1\n"`.

This maps the invoking host user to UID/GID 1000 inside the sandbox.

### 6.2 Capability Stripping and Non-Acquisition
Although the process acquires user-namespace-scoped capabilities upon `CLONE_NEWUSER`, all capabilities are permanently purged before executing Python:
1. **Bounding Set Purge**: Loop from 0 to `CAP_LAST_CAP` calling `prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)`.
2. **Ambient Set Clear**: Call `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)`.
3. **Effective & Permitted Clear**: Call `capset()` with zeroed capability descriptors.
4. **Permanent Privilege Lock (`NoNewPrivs`)**: Call `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`. This guarantees that neither the worker nor any child can acquire elevated privileges via SUID binaries or file capabilities.
5. **Anti-Tracing (`PR_SET_DUMPABLE`)**: Call `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` and verify `PR_GET_DUMPABLE == 0` to prevent same-UID external processes from attaching via `ptrace` or dumping process memory pre-exec.
6. **Memory-Deny-Write-Execute (`PR_SET_MDWE`)**: Call `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0)` (without `PR_MDWE_NO_INHERIT`) and immediately verify `PR_GET_MDWE == PR_MDWE_REFUSE_EXEC_GAIN` (`1`), failing closed if unsupported. MDWE persists across `execve()` to enforce `W^X` for anonymous mappings and `mprotect()` transitions.

---

## 7. Minimal Root Filesystem and `pivot_root`

### 7.1 Why `chroot` is Inadequate
`chroot(2)` alone does not alter the underlying mount namespace. An unprivileged process inside a user namespace can escape a chroot via open file descriptors outside the tree or by manipulating mounts. `pivot_root(2)` moves the root mount of the entire mount namespace, detaching the host VFS completely.

### 7.2 Mount Sequence and Construction
Inside the worker child's private mount namespace:
1. **Private Mount Propagation**:
   `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`.
2. **Root Tmpfs Creation**:
   Mount a fresh, private tmpfs at the supervisor-supplied `--sandbox-root` host directory (created by `WorkerSupervisor` with `0700` permissions under `$XDG_RUNTIME_DIR/aurora-ai` or `std::env::temp_dir()`, validated by the launcher via `symlink_metadata()` as an owned, empty, non-symlink directory; standalone launcher test invocations fall back to `mkdtemp("/tmp/aurora_root_XXXXXX")` if `--sandbox-root` is omitted):
   `mount("tmpfs", sandbox_root, "tmpfs", MS_NODEV | MS_NOSUID, "size=64M,mode=0755")`.
3. **Directory Skeleton**:
   Create mount points: `/usr`, `/lib`, `/lib64`, `/bin`, `/dev`, `/proc`, `/tmp`, `/app`, `/put_old`.
4. **Read-Only System & Worker-Bundle Bind Mounts**:
   Bind-mount `/usr`, `/lib`, `/lib64` read-only, and in `--mode production` (requiring fixed `--app-dir`, `--sync-fd 3`, `--boot-ack-fd 5`, reserved `--cgroup-gate-fd 4` even in `--permissive`, and optional `--gate-ready-fd >= 10`) create `/app` (`0555`) and bind-mount strictly `<app_dir>/worker` read-only onto `/app/worker`:
   - **Allowlist & Nonblocking FD-Pinned Validation**: Traverse from `/` with `O_DIRECTORY | O_NOFOLLOW` in the host user namespace (checking parent ownership and permissions: strict `uid == 0` for canonical `/usr/lib/aurora-ai`, `0` or trusted EUID for dev bundles), enumerate `<app_dir>/worker` via pinned FD to allow **only** `{__init__.py, bootstrap.py, aurora_seal.so, main.py, protocol.py}` (rejecting `test_*.py`, `__pycache__`, `.pyc`, `Makefile`, `aurora_seal.c`, and arbitrary files), inspect each entry safely via `O_PATH | O_NOFOLLOW` + `fstat` (rejecting FIFOs, sockets, devices, directories, and symlinks without blocking) before reopening with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and verifying identity + ELF64 LE `ET_DYN` `EM_X86_64` header on `aurora_seal.so`, bind-mount via `/proc/self/fd/<fd>`, and re-verify `ro, nosuid, nodev, !ST_NOEXEC` post-mount.
   - **Bundle Trust Boundary (Production vs. Development)**: Canonical production bundles at `/usr/lib/aurora-ai/worker` enforce root (`uid == 0`) ownership on every path component and bundle file with no untrusted host write access; development bundles (`--app-dir != /usr/lib/aurora-ai`) use an explicitly staged directory of only the 5 approved files where `uid == 0` or the selected developer/supervisor EUID is trusted to control bundle contents. A read-only bind mount blocks writes *through* the sandbox mountpoint without making the host's underlying source immutable, and descriptor pinning prevents path/symlink/special-file TOCTOU swaps rather than freezing host file bytes; `fs-verity` or immutable staging may be added as future integrity hardening.
   - Modern Linux ($\ge 5.12$): Use `mount_setattr(dirfd, "", AT_EMPTY_PATH | AT_RECURSIVE, &attr, sizeof(attr))` with `MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV`.
   - Fallback: Traditional per-mount enumeration and individual remount (`MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NODEV | MS_NOSUID` preserving `noexec`/`nosymfollow`, without `MS_REC`).
5. **Minimal `/dev` Tmpfs**:
   Mount tmpfs at `/dev` (`size=64k,mode=0755,nosuid,noexec`).
   Bind-mount character devices from host:
   - `/dev/null` (Read/Write)
   - `/dev/zero` (Read-only)
   - `/dev/urandom` (Read-only)
   - Symlink `random -> urandom`.
   No pseudo-terminals (`/dev/pts`) or physical devices exist in the sandbox.
6. **Scratch Storage `/tmp`**:
   Mount dedicated tmpfs at `/tmp` (`size=128M,mode=0700,nosuid,nodev,noexec`).
7. **Atomic `pivot_root` Execution**:
   ```c
   syscall(SYS_pivot_root, sandbox_root, sandbox_root_put_old);
   chdir("/");
   umount2("/put_old", MNT_DETACH);
   rmdir("/put_old");
   ```
The host root filesystem is completely unmounted and detached from the VFS namespace.

---

## 8. Private Procfs and Telemetry Protection

### 8.1 The Telemetry Leak Hazard
Standard `/proc` mounts expose global host telemetry (`/proc/stat`, `/proc/meminfo`, `/proc/cpuinfo`, `/proc/sys/*`) even in private PID namespaces. Reading these files directly allows a compromised worker to bypass the daemon's capability mediation (`sys.cpu.read`, `sys.memory.read`).

### 8.2 Procfs `subset=pid` Configuration
The worker mounts procfs inside its private mount namespace as:
```c
mount("proc", "/proc", "proc", MS_NODEV | MS_NOSUID | MS_NOEXEC, "subset=pid");
```
When mounted with `subset=pid` (Linux $\ge 5.8$):
- Procfs exposes **only** PID directories and `/proc/self`, `/proc/thread-self`.
- Top-level telemetry files (`/proc/stat`, `/proc/meminfo`, `/proc/cpuinfo`) **do not exist and return `ENOENT`**.

### 8.3 Strict Mode Safe Refusal
If `mount("proc", ... "subset=pid")` returns `EINVAL` (e.g. kernel lacking `subset=pid` support):
- **In Strict Production Mode**: The launcher **refuses to start the worker** and aborts immediately with `ERR_PROCFS_SUBSET_PID_UNSUPPORTED`. Strict mode **never falls back to ordinary procfs**.
- **In Permissive Development Mode**: The launcher falls back to masking: it mounts standard procfs and immediately bind-mounts `/dev/null` over `/proc/stat`, `/proc/meminfo`, and `/proc/cpuinfo`, followed by read-only remounting.

---

## 9. Landlock ABI Compatibility and Handled-Rights Policy

### 9.1 Probed Runtime Baseline
Runtime probing on `Linux 6.8.0-1070-azure` confirmed **Landlock ABI v4**. Upstream Linux 6.10 introduced ABI v5 (`LANDLOCK_ACCESS_FS_IOCTL_DEV`), and Linux 7.0 introduced ABI 8 (`LANDLOCK_RESTRICT_SELF_TSYNC`).
- **Baseline Invariant**: The single-threaded trusted launcher is mandatory to enforce Landlock on ABI v4 without multithreaded synchronization.
- **Dynamic ABI Probing**: The launcher invokes `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`. If ABI $\ge 8$ is reported, `LANDLOCK_RESTRICT_SELF_TSYNC` is enabled as an optional feature.

### 9.2 Complete Handled Rights Mask (ABI v4)
Any access right not included in `handled_access_fs` is unrestricted by Landlock. The sandbox explicitly defines the complete ABI v4 handled bitmask:

```c
#define AURORA_HANDLED_ACCESS_FS_V4 ( \
    LANDLOCK_ACCESS_FS_EXECUTE | \
    LANDLOCK_ACCESS_FS_WRITE_FILE | \
    LANDLOCK_ACCESS_FS_READ_FILE | \
    LANDLOCK_ACCESS_FS_READ_DIR | \
    LANDLOCK_ACCESS_FS_REMOVE_DIR | \
    LANDLOCK_ACCESS_FS_REMOVE_FILE | \
    LANDLOCK_ACCESS_FS_MAKE_CHAR | \
    LANDLOCK_ACCESS_FS_MAKE_DIR | \
    LANDLOCK_ACCESS_FS_MAKE_REG | \
    LANDLOCK_ACCESS_FS_MAKE_SOCK | \
    LANDLOCK_ACCESS_FS_MAKE_FIFO | \
    LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
    LANDLOCK_ACCESS_FS_MAKE_SYM | \
    LANDLOCK_ACCESS_FS_REFER | \
    LANDLOCK_ACCESS_FS_TRUNCATE \
)

#define AURORA_HANDLED_ACCESS_NET_V4 ( \
    LANDLOCK_ACCESS_NET_BIND_TCP | \
    LANDLOCK_ACCESS_NET_CONNECT_TCP \
)
```

### 9.3 Scoped Execution & Path Access Matrix

| Path | Allowed Rights | Explicitly Prohibited Rights | Purpose |
| :--- | :--- | :--- | :--- |
| **`/usr/bin/python3`** | `EXECUTE`, `READ_FILE` | All write, make, remove, refer, truncate | Canonical Python interpreter. |
| **`/lib64/ld-linux*`** | `EXECUTE`, `READ_FILE` | All write, make, remove, refer, truncate | Exact ELF `PT_INTERP` dynamic linker. |
| **`/usr`, `/lib`, `/lib64`** | `READ_FILE`, `READ_DIR` | `EXECUTE`, all write, make, remove, refer | Read-only system runtime, shared libraries & Python stdlib. Execution of standalone binaries from `/usr`, `/lib`, or `/lib64` (except the interpreter and dynamic linker above) is denied. |
| **`/app` (Worker Code)** | `READ_FILE`, `READ_DIR` | `EXECUTE`, all write, make, remove, refer | Application source tree. Strictly immutable. |
| **`/proc` (Private Procfs)** | `READ_FILE`, `READ_DIR` | `EXECUTE`, all write, make, remove, refer | Process self-inspection (`subset=pid`, `MS_NODEV \| MS_NOSUID \| MS_NOEXEC`). Landlock does not restrict all special objects reachable through `/proc`; PID namespace isolation, descriptor hygiene, capability purging, and `PR_SET_DUMPABLE(0)` remain primary protections. |
| **`/tmp` (Scratch)** | `READ_FILE`, `WRITE_FILE`, `READ_DIR`, `MAKE_REG`, `MAKE_DIR`, `REMOVE_FILE`, `REMOVE_DIR`, `TRUNCATE` | `EXECUTE`, `MAKE_CHAR`, `MAKE_BLOCK`, `MAKE_FIFO`, `MAKE_SOCK`, `MAKE_SYM`, `REFER` | Scratch storage. Execution of files created in `/tmp` is prohibited. |
| **`/dev/null`** | `READ_FILE`, `WRITE_FILE`, `TRUNCATE` *(+ `IOCTL_DEV` on ABI $\ge 5$)* | `EXECUTE`, all make, remove, refer | Standard I/O null sink. |
| **`/dev/zero`, `/dev/urandom`, `/dev/random`** | `READ_FILE` *(+ `IOCTL_DEV` on ABI $\ge 5$ on `/dev/zero`, `/dev/urandom`)* | `EXECUTE`, `WRITE_FILE`, all make, remove, refer | Read-only standard zero/entropy devices. |
| **Network (TCP)** | *None (Empty ruleset)* | `BIND_TCP`, `CONNECT_TCP` | Worker is completely barred from TCP operations. |

*Note on Controlled Test-Probe Mode*: Only when `aurora-worker-launcher` is invoked with `--test-probe-exe` (strictly restricted by CLI validation to the approved `aurora-dummy-probe` test binary) is `EXECUTE | READ_FILE` granted to `/probe_bin/probe_target`; this rule is never active in production mode.

*Crucial Distinction*: `LANDLOCK_ACCESS_FS_EXECUTE` governs only file-based binary execution via `execve`/`execveat`. It does not restrict in-memory machine code execution (e.g. JIT buffers). In-memory execution is controlled via Seccomp Stage 2, pre-exec `PR_SET_MDWE(PR_MDWE_REFUSE_EXEC_GAIN)` `W^X` memory protections, mount `MS_NOEXEC`/read-only restrictions, and Seccomp Stage 1 prohibitions against alternative memory-alias, protection-key, and process-memory/tracing syscalls (`memfd_create`, `shmget`, `shmat`, `shmctl`, `pkey_mprotect`, `pkey_alloc`, `ptrace`, `process_vm_writev`, `process_vm_readv`, `userfaultfd`, `bpf`), because MDWE does not independently prevent creating separate writable and executable aliases on shared memory objects.

Observed W^X boundary characteristics on the tested Linux 6.8 kernel (`x86_64`, Landlock ABI v4, PKU unsupported):
- Landlock (`/proc` limited to `READ_FILE | READ_DIR`) denies writable opens (`O_RDWR`, `O_WRONLY`) of `/proc/self/mem` and `/proc/thread-self/mem` (`EACCES`), including during the post-exec `dumpable=1` window before Phase 4 re-locks `PR_SET_DUMPABLE(0)`.
- `/dev/zero` was successfully mapped `PROT_READ | PROT_EXEC` on the tested Linux 6.8 host despite `/dev` carrying `MS_NOEXEC`; no mechanism to modify that mapping was demonstrated (`UFFDIO_COPY` and `UFFDIO_ZEROPAGE` failed with `EFAULT`, `MAP_SHARED` `UFFDIO_REGISTER` failed with `EPERM`), and Stage 1 explicitly denies `userfaultfd`, `process_vm_writev`, and `ptrace`.
- Hardware/kernel PKU (`pkey_alloc`/`pkey_mprotect`) is unavailable on the tested host kernel; in sandbox confinement both syscalls are blocked with `EPERM` at Seccomp Stage 1.

---

## 10. Seccomp Architecture (Two-Stage Progressive Filtering)

To satisfy least-privilege execution, Seccomp filtering is divided into two distinct, progressive stages:

```mermaid
flowchart LR
    subgraph Stage 1: Launcher Filter
        A["Installed in Worker Child<br>prior to execve()"] --> B["Allows: Essential bootstrap,<br>Single execve, clone (threads),<br>mmap, brk, fcntl, FD 0..3 I/O,<br>seccomp(SET_MODE_FILTER, TSYNC).<br>Blocks: clone3 (ENOSYS), socket,<br>io_uring, memfd_create, shm*,<br>pkey_*, ptrace, process_vm_*,<br>userfaultfd, bpf."]
    end

    subgraph Stage 2: Python Bootstrap Seal
        C["Installed by aurora_seal<br>in bootstrap.py"] --> D["Validates AUDIT_ARCH_X86_64 & kills x32;<br>Permanently drops:<br>SYS_execve -> KILL_PROCESS<br>SYS_execveat -> KILL_PROCESS<br>SYS_seccomp -> EPERM<br>Applied with TSYNC across all threads."]
    end

    B --> C
```

- **Stage 1 (Pre-Exec Launcher Filter)**: Installed in the worker child after dropping capabilities and applying `NoNewPrivs`, `PR_SET_DUMPABLE(0)`, `PR_SET_MDWE(PR_MDWE_REFUSE_EXEC_GAIN)`, and Landlock, immediately before `execve()`. Allows memory management, `fcntl`, threading, a single `execve` to start Python, read-only `PR_GET_MDWE` (while denying `PR_SET_MDWE` with `EPERM`), and `SYS_seccomp` restricted strictly to `SECCOMP_SET_MODE_FILTER` with exact `SECCOMP_FILTER_FLAG_TSYNC` (rejecting `SPEC_ALLOW`, `NEW_LISTENER`, `LOG`, `TSYNC_ESRCH`, `WAIT_KILLABLE_RECV`, `0`, and unknown flags). Explicitly denies `SYS_ptrace`, `SYS_bpf`, `SYS_process_vm_writev`, `SYS_process_vm_readv`, and `SYS_userfaultfd` with `EPERM` without relying on host sysctls.
- **Stage 2 (Post-Bootstrap Interpreter Seal)**: Applied by `aurora_seal` in `bootstrap.py` after `verify_post_exec_handoff()` and `PR_SET_DUMPABLE(0)` and before any application or third-party code is imported. Validates `AUDIT_ARCH_X86_64`, kills `__X32_SYSCALL_BIT`, permanently kills `SYS_execve` and `SYS_execveat` (`SECCOMP_RET_KILL_PROCESS`), and returns `EPERM` on subsequent `SYS_seccomp` calls.

---

## 11. `clone3` Fallback and `clone(2)` Flag Filtering

### 11.1 Glibc `clone3` Fallback Mechanism
In classic BPF, argument inspection is limited to register arguments (`args[0]` to `args[5]`). For `clone3(struct clone_args *cl_args, size_t size)`, `args[0]` is a user-space pointer. Classic BPF cannot dereference pointers in user memory.

**Enforced Contract**:
The Seccomp filter intercepts `SYS_clone3` and immediately returns:
`SECCOMP_RET_ERRNO(ENOSYS)`

- **Validated Glibc Behavior**: In glibc (`sysdeps/unix/sysv/linux/clone-internal.c`), `__clone3` explicitly tests for `errno == ENOSYS`. Upon receiving `ENOSYS`, glibc falls back immediately to traditional `clone(2)`. Any other return value (e.g. `EPERM`) causes thread creation to abort. Returning `ENOSYS` is the documented, tested contract for triggering glibc's internal fallback.

### 11.2 `clone(2)` 64-Bit Inspection and Flag Masks
On x86_64, system call arguments are 64 bits wide. The filter verifies that the **upper 32 bits of `args[0]` are zero**, and inspects the lower 32 bits against strict flag bitmasks:

```c
#define CLONE_MANDATORY_THREAD_FLAGS ( \
    CLONE_THREAD | CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_SYSVSEM \
)

#define CLONE_ALLOWED_THREAD_MASK ( \
    CLONE_THREAD | CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_SYSVSEM | \
    CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_DETACHED \
)
```

**Filter Rules**:
1. Upper 32 bits of `flags` must be 0 $\to$ otherwise `SECCOMP_RET_KILL_PROCESS`.
2. Lower 32 bits must include all mandatory flags: `(flags & MANDATORY) == MANDATORY` $\to$ otherwise `SECCOMP_RET_KILL_PROCESS`.
3. Lower 32 bits must contain no disallowed flags: `(flags & ~ALLOWED_MASK) == 0` $\to$ otherwise `SECCOMP_RET_KILL_PROCESS` (prohibits `CLONE_NEW*`, `CLONE_PARENT`, `CLONE_VFORK`).
4. Exit signal (`flags & 0xFF`) must be 0 (no signal on thread termination) $\to$ otherwise `SECCOMP_RET_KILL_PROCESS`.

---

## 12. x32 Syscall ABI Rejection & Syscall Denials

### 12.1 x32 ABI Rejection
The x32 ABI (ILP32 on x86_64) shares the audit architecture identifier `AUDIT_ARCH_X86_64`. To prevent attackers from bypassing filters by issuing x32 system calls, every filter checks:
1. `arch == AUDIT_ARCH_X86_64` $\to$ otherwise `SECCOMP_RET_KILL_PROCESS`.
2. `(nr & 0x40000000) == 0` (`__X32_SYSCALL_BIT`) $\to$ otherwise `SECCOMP_RET_KILL_PROCESS`.

### 12.2 Explicit Prohibitions: `io_uring`, `socketpair`, `SCM_RIGHTS`, `SYS_seccomp` Abuse, and W^X Alias Syscalls
1. **`io_uring` Denial**:
   `SYS_io_uring_setup`, `SYS_io_uring_enter`, and `SYS_io_uring_register` are explicitly intercepted and return `SECCOMP_RET_ERRNO(EPERM)`.
2. **`SYS_socketpair` Denial**:
   `SYS_socketpair` is **explicitly denied** in both Seccomp stages (returning `SECCOMP_RET_ERRNO(EPERM)` or `SECCOMP_RET_KILL_PROCESS`). The worker must use only the pre-existing socketpair established by `WorkerSupervisor`.
3. **`SCM_RIGHTS` Prevention**:
   Ancillary file descriptor passing requires sending a `struct cmsghdr` via `sendmsg`, `sendmmsg`, `recvmsg`, or `recvmmsg`. These system calls are **completely denied**. Scalar stream syscalls (`read`, `write`, `sendto`, `recvfrom`) have no kernel mechanism to transmit control messages, making descriptor transfer structurally impossible.
4. **Argument-Restricted `SYS_seccomp`**:
   `SYS_seccomp` is restricted to `SECCOMP_SET_MODE_FILTER` (`args[0]`) with exact `SECCOMP_FILTER_FLAG_TSYNC` (`args[1]`). Nonzero upper 32 bits in either argument trigger `SECCOMP_RET_KILL_PROCESS`; all other operations or flag combinations (including `SECCOMP_FILTER_FLAG_SPEC_ALLOW`, `SECCOMP_FILTER_FLAG_NEW_LISTENER`, `SECCOMP_FILTER_FLAG_LOG`, `SECCOMP_FILTER_FLAG_TSYNC_ESRCH`, `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`, and `0`) return `SECCOMP_RET_ERRNO(EPERM)`.
5. **Memory Alias, Protection-Key, and Introspection/Attack-Surface Denial (Supplementing MDWE)**:
   Because `PR_SET_MDWE(PR_MDWE_REFUSE_EXEC_GAIN)` blocks executable anonymous mappings and non-exec-to-exec `mprotect()` transitions but does not independently prevent separate writable and executable aliases on shared memory objects, `SYS_memfd_create`, `SYS_shmget`, `SYS_shmat`, `SYS_shmctl`, `SYS_pkey_mprotect`, and `SYS_pkey_alloc` return `SECCOMP_RET_ERRNO(EPERM)`. To avoid relying on host sysctls (such as Yama `ptrace_scope`, `vm.unprivileged_userfaultfd`, or `kernel.unprivileged_bpf_disabled`) and eliminate unnecessary kernel attack surface (noting `userfaultfd(UFFD_USER_MODE_ONLY)` succeeded on the tested host before this restriction), Stage 1 also denies `SYS_ptrace`, `SYS_bpf`, `SYS_process_vm_writev`, `SYS_process_vm_readv`, and `SYS_userfaultfd` with `SECCOMP_RET_ERRNO(EPERM)`. `SYS_fcntl` remains allowed.

---

## 13. Python Trusted Bootstrap and Native Sealing Module

### 13.1 Interpreter Invocation Invariant
The launcher invokes Python with isolated flags:
```bash
/usr/bin/python3 -I -S -B /app/worker/bootstrap.py
```
- `-I` (Isolated Mode): Ignores all `PYTHON*` environment variables and ignores current working directory in `sys.path`.
- `-S`: Disables `import site`. Global `.pth` files, `sitecustomize.py`, and `usercustomize.py` are **never executed**.
- `-B`: Disables writing compiled `.pyc` files.
- `envp`: Explicitly sanitized environment containing only `["PYTHONUNBUFFERED=1", "LC_ALL=C.UTF-8", "LANG=C.UTF-8", NULL]`. All host variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`) are eliminated.

### 13.2 Modern Native Extension Loading & Two-Phase Sealing Barrier
Because `-I -S` prevents ambient directory additions to `sys.path` and Linux resets `mm->dumpable` to `1` across `execve()`, `bootstrap.py` coordinates a deterministic two-phase barrier on FD 5 (`UnixStream::pair()`) so `WorkerSupervisor` verifies `/proc/<Pw>/exe` while `dumpable == 1`, then `bootstrap.py` loads `aurora_seal` directly via `importlib.util` (registering `sys.modules["aurora_seal"]` with cleanup on failure and retaining a module-level strong reference for process lifetime), seals `PR_SET_DUMPABLE(0)` and Seccomp Stage 2, and only then imports `worker.main`:

```python
"""Aurora OS Worker Bootstrap - Phase 4: Isolated Two-Phase Security Sealing."""
import importlib.util
import os
import signal
import sys

BOOT_ACK_FD = 5
BOOT_PRE_SEAL_READY = b"\x01"
BOOT_RELEASE_SEAL = b"\x02"
BOOT_ACK_SEALED = b"\x03"
SEAL_SO_PATH = "/app/worker/aurora_seal.so"

_SEAL_MODULE = None  # Strong reference kept for lifetime of process


def _fail(msg: str) -> None:
    print(f"[bootstrap] fatal: {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


try:
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        _fail("python interpreter missing mandatory -I -S -B isolation flags")
    if any(p in ("", "/app", "/app/worker", "/tmp") for p in sys.path):
        _fail(f"unexpected sys.path prior to sealing: {sys.path}")

    # 1. Signal pre-seal entry (dumpable == 1) and await supervisor /proc/<Pw>/exe release
    if os.write(BOOT_ACK_FD, BOOT_PRE_SEAL_READY) != 1:
        _fail("failed writing BOOT_PRE_SEAL_READY on FD 5")
    release = os.read(BOOT_ACK_FD, 1)
    if release != BOOT_RELEASE_SEAL:
        _fail(f"expected BOOT_RELEASE_SEAL on FD 5, got {release!r}")

    # 2. Directly load trusted aurora_seal native extension by canonical path
    if os.path.islink(SEAL_SO_PATH) or os.path.realpath(SEAL_SO_PATH) != SEAL_SO_PATH:
        _fail("aurora_seal.so must be a regular non-symlink file")
    spec = importlib.util.spec_from_file_location("aurora_seal", SEAL_SO_PATH)
    if spec is None or spec.loader is None:
        _fail("failed creating ModuleSpec for aurora_seal")
    aurora_seal = importlib.util.module_from_spec(spec)
    sys.modules["aurora_seal"] = aurora_seal
    try:
        spec.loader.exec_module(aurora_seal)
    except BaseException:
        sys.modules.pop("aurora_seal", None)
        raise
    _SEAL_MODULE = aurora_seal

    # 3. Re-lock non-dumpability post-exec and verify PR_GET_DUMPABLE == 0
    if aurora_seal.set_nondumpable() != 0:
        _fail("set_nondumpable returned nonzero")
    if aurora_seal.get_dumpable() != 0:
        _fail("PR_GET_DUMPABLE verification failed (expected 0)")

    # 4. Apply permanent Seccomp Stage 2 Filter (kills execve/execveat, EPERM on seccomp, TSYNC)
    if aurora_seal.apply_stage2_seal() != 0:
        _fail("apply_stage2_seal returned nonzero")

    # --- SECURITY SEAL ACTIVE: No external binary can be executed from this point forward ---

    # 5. Register PID 1 SIGTERM signal handler before application imports
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(143))

    # 6. Positively acknowledge completed seal and close FD 5 prior to worker.main import
    if os.write(BOOT_ACK_FD, BOOT_ACK_SEALED) != 1:
        _fail("failed writing BOOT_ACK_SEALED on FD 5")
    os.close(BOOT_ACK_FD)
except BaseException as exc:
    _SEAL_MODULE = None
    sys.modules.pop("aurora_seal", None)
    if isinstance(exc, SystemExit):
        raise
    _fail(repr(exc))

# 7. Safely initialize application environment and hand over to worker.main
sys.path.append("/app")
import worker.main
sys.exit(worker.main.main(["--stdio-ipc"]))
```

*Security Invariant*: Third-party modules, tokenizer native code, and model runtimes are only imported **after** `PR_SET_DUMPABLE(0)`, Seccomp Stage 2, `SIGTERM`, and FD 5 closure are complete.

---

## 14. Complete Descriptor Ownership and Lifecycle Manifest

The table below tracks every file descriptor across all seven lifecycle stages:

| FD # | Underlying Resource | Owning Process | `FD_CLOEXEC` | Purpose | Exact Closure Stage |
| :---: | :--- | :--- | :---: | :--- | :--- |
| **0** | `sp_worker` (IPC Socket) | Supervisor $\to$ Launcher $\to$ Child | No | Worker-side bidirectional IPC socket | **Launcher**: Closed immediately post-fork.<br>**Python**: Duplicated via `socket.fromfd(0, ...)`, then FD 0 redirected to `/dev/null`. |
| **0** | `/dev/null` (Read-only) | Python Steady State | No | Safe stdin replacement sink | Retained for lifetime of worker. |
| **1** | `/dev/null` (Write-only) | Launcher $\to$ Child $\to$ Python | No | Standard output sink (stdout preserved only in controlled Phase 1/2 `--test-probe-exe` runs) | Retained for lifetime of worker. |
| **2** | Stderr Log Pipe (`log_w`) | Launcher $\to$ Child $\to$ Python | No | Bounded non-terminal stderr pipe | **Supervisor**: Drops parent copy of `log_w` immediately after spawn; owns sole `log_r` read end in dedicated reader thread.<br>**Launcher**: Closes inherited `log_w` immediately post-fork (replaces FD 2 with `/dev/null` via `dup3`/`dup2`) so no launcher descriptor keeps the pipe alive.<br>**Child / Python**: Retains FD 2 `log_w` as sole active write end; worker death closes all write ends, delivering immediate EOF so reader thread joins deterministically. |
| **3** | `sync_write` (Sync Pipe) | Launcher $\to$ Child | **Two-hop** (`No` $\to$ `Yes`) | Bounded binary sync frames (`WORKER_FORKED`, `SANDBOX_READY`, `SANDBOX_FAILED`) | **Launcher**: Atomically writes `WORKER_FORKED(Pw)` then closes immediately post-fork **before** releasing the child.<br>**Child**: Blocked pre-barrier; sets `FD_CLOEXEC` pre-`SANDBOX_READY`; on successful `execve()`, kernel closes FD 3 via `FD_CLOEXEC`. On failed `execve()`, FD 3 remains open, child writes one terminal `SANDBOX_FAILED` (exec stage + `errno`), and `_exit(78)` closes FD 3. |
| **4** | `gate_read` (Cgroup Gate) | Launcher | Cleared for launcher; closed pre-fork | Awaits cgroup attachment confirmation | **Launcher**: Closed immediately after reading `GATE_CONTINUE` (`0x01`) (prior to namespace unsharing). |
| **5** | `boot_ack` (`UnixStream::pair()` prod / pipe `LauncherProbe`) | Supervisor $\leftrightarrow$ Python Bootstrap (prod)<br>`LauncherProbe` $\to$ Supervisor (Phase 3) | No | Production: two-phase seal barrier (`0x01` $\to$ `0x02` $\to$ `0x03`); Phase 3 `LauncherProbe`: unidirectional `0x02` (`BOOT_ACK_ENTERED`) | **Launcher**: Closed immediately post-fork.<br>**Python**: Closed by `bootstrap.py` after `0x03` (`BOOT_ACK_SEALED`) prior to `worker.main` import (or by `LauncherProbe` after `0x02`). |
| **6** | `c2l_r` (`pdeath_c2l` Read) | Launcher | **Yes** | Awaits `TOKEN_EARLY_ARMED` / `TOKEN_ARMED` from child | **Launcher**: Closed immediately after Stage 2 handshake. |
| **7** | `c2l_w` (`pdeath_c2l` Write)| Child | **Yes** | Sends `TOKEN_EARLY_ARMED` / `TOKEN_ARMED` to launcher | **Launcher**: Closed immediately post-fork.<br>**Child**: Closed immediately after Stage 2 handshake. |
| **8** | `l2c_r` (`pdeath_l2c` Read) | Child | **Yes** | Awaits `TOKEN_EARLY_CONTINUE` / `TOKEN_CONTINUE` from launcher| **Launcher**: Closed immediately post-fork.<br>**Child**: Closed immediately after Stage 2 handshake. |
| **9** | `l2c_w` (`pdeath_l2c` Write)| Launcher | **Yes** | Sends `TOKEN_EARLY_CONTINUE` / `TOKEN_CONTINUE` to child | **Launcher**: Closed immediately after Stage 2 handshake.<br>**Child**: Closed immediately post-fork. |
| **$\ge$ 10** | Setup dirfds / `signalfd` | Launcher / Child | **Yes** | Mount scaffolding / launcher signal loop | Closed in child (`restore_for_child` / `close_range(10, UINT_MAX, 0)`) prior to confinement. |

*Note on Steady-State IPC FD Number*: `worker/main.py` receives the IPC socket on **FD 0**, duplicates it via `socket.fromfd(0, ...)` (which receives the lowest free FD—typically FD 3 once `sync_write` closed on `execve`, or another FD `>= 3` if earlier descriptors were opened), and redirects FD 0 to `/dev/null`. Protocol logic must never assume `socket.fromfd(0, ...)` necessarily yields FD 3.

### 14.1 Inherited Host-FD Elimination Protocol, FD 2 Lifecycle & Two-Hop `FD_CLOEXEC`
Landlock does not retroactively revoke access to open descriptors. To eliminate host descriptor leakage and prevent pipe-lifetime hangs across both `execve()` boundaries:
1. **Supervisor `pre_exec` Inheritance**: `WorkerSupervisor` creates `sync_pipe`, `gate_pipe`, `stderr_pipe` with `O_CLOEXEC` and `boot_ack` (`UnixStream::pair()` in production; `pipe2` or `UnixStream::pair()` for `LauncherProbe`), drops parent-side child copies immediately after `Command::spawn()`, moves `stderr_pipe` read end (`log_r`) into a dedicated worker-scoped `std::thread` reader, and in `pre_exec` duplicates child ends onto FDs `2, 3, 4, 5` (alongside `sp_worker` on FD 0) while clearing `FD_CLOEXEC` on FDs `3, 4, 5` for `execve(aurora-worker-launcher)`.
2. **Pre-Fork Gate & Immediate Post-Fork Launcher Closure (FD 0, FD 2, FD 3, FD 5)**: The launcher consumes and closes FD 4 (`gate_read`) before unsharing namespaces or forking. Immediately after `fork()`, the launcher parent closes FD 0 (`sp_worker`), closes its inherited FD 2 (`log_w` pipe write end, atomically replacing FD 2 with `/dev/null` via `dup2`/`dup3` so no launcher descriptor keeps `stderr_pipe` artificially alive), and closes FD 5 (`boot_ack_write`). Upon receiving `TOKEN_EARLY_ARMED` from the child on `c2l_r` (`FD 6`), the launcher parent atomically writes `WORKER_FORKED(Pw)` on FD 3 and closes FD 3 (`sync_write`) **before releasing the child** via `TOKEN_EARLY_CONTINUE` (`FD 9`) (if early-arm fails, it closes FD 3 without emitting `WORKER_FORKED` and reaps the child).
3. **Child Setup Purge (`>= 10`) & Selective Low-FD Purge**: After `pivot_root`, `chdir("/")`, and `umount2("/put_old", MNT_DETACH)`, the child runs `purge_fds_except(10, preserve_fds)` so any explicitly preserved `LauncherProbe` FDs `>= 10` survive rootfs teardown while intermediate dirfds are closed. After `pdeath` Stage 2 closes FDs `6..=9`, the child selectively closes every remaining descriptor `>= 3` except explicitly configured `--sync-fd` (fixed `3` in production) and `--boot-ack-fd` (fixed `5` in production) while retaining FD 2 (`log_w`) as the sole worker-side stderr write end (when neither sync/ack flag is passed, e.g., Phase 1/2 `--test-probe-exe`, it purges all FDs `>= 3`).
4. **Two-Hop `FD_CLOEXEC` on FD 3 & FD 2 EOF Guarantee**: Before emitting `SANDBOX_READY` and calling `execve()`, the child sets `FD_CLOEXEC` on FD 3 (`fcntl(sync_fd, F_SETFD, FD_CLOEXEC)`) while leaving FD 2 and FD 5 without `FD_CLOEXEC`. On **successful `execve()`**, the kernel atomically closes FD 3 (delivering `0`-byte EOF directly after `SANDBOX_READY`), while FD 5 passes to Phase 4 `bootstrap.py` (which exchanges `0x01` / `0x02` / `0x03` and calls `os.close(5)` prior to `worker.main` import). On **failed `execve()`**, `FD_CLOEXEC` does not execute, so the child captures `errno`, emits one terminal `SANDBOX_FAILED` (`stage = EXEC_HANDOFF`), and calls `_exit(ERR_EXEC_FAILED)` (which closes FD 3). Steady-state Python retains strictly FD `0` (`/dev/null`), FD `1` (`/dev/null`), FD `2` (sole `log_w` copy), and the duplicated IPC socket descriptor; any worker termination closes all worker-side write ends so the stderr reader observes EOF and joins deterministically.

### 14.2 Internal FD 3 Post-Fork Barrier & Atomic Framing Semantics
Because FD 3 has two sequential writers (launcher parent `WORKER_FORKED(Pw)`, then worker child `SANDBOX_READY` / `SANDBOX_FAILED`), an **internal-only** launcher parent-child barrier over the Stage 1 `pdeath` pipes (`FDs 6..=9`, never exposed to or bypassable by the supervisor) strictly serializes access:
1. **Immediate Post-Fork Child Block**: Immediately after `fork()`, the child closes launcher pipe ends (`FD 6`, `FD 9`), arms `PR_SET_PDEATHSIG(SIGKILL)`, restores signal dispositions, writes `TOKEN_EARLY_ARMED` (`FD 7`, `c2l_w`), and blocks in `read(FD 8, l2c_r)` awaiting `TOKEN_EARLY_CONTINUE`. The child performs **zero** sandbox construction and **never writes to FD 3** prior to barrier release.
2. **Pre-Barrier Failure Sequence (Why Child Exit Alone Does Not Yield FD 3 EOF)**: While the child has not passed `TOKEN_EARLY_ARMED`, the **launcher parent still holds its FD 3 write end open**, so an early child exit alone does **not** deliver supervisor-visible EOF on FD 3. Instead, the required pre-barrier failure sequence is:
   1. Child fails before emitting `TOKEN_EARLY_ARMED` (logging diagnostic context to FD 2 and exiting/dying).
   2. Launcher parent detects `c2l_r` (`FD 6`) early-arm EOF (`POLLHUP`), invalid data, or `SIGCHLD` for the child.
   3. Launcher parent does **not** emit `WORKER_FORKED(Pw)` on FD 3.
   4. Launcher parent does **not** release the child (`TOKEN_EARLY_CONTINUE` is never sent).
   5. Launcher parent explicitly closes its FD 3 (`sync_write`) write end, terminates (if still alive) and reaps the failed child (`waitpid(Pw)`), cleans up `--sandbox-root`, and exits non-zero.
   6. Only after both child and parent ends of FD 3 are closed does the supervisor receive `0`-byte `EOF` on FD 3 without any valid frame (`WORKER_FORKED` / `SANDBOX_READY`) and classify it as a **startup failure** — strictly distinct from **successful `execve` EOF**, which is accepted **only** immediately following `SANDBOX_READY` when no `SANDBOX_FAILED` frame follows.
3. **Parent Atomic Emit & FD 3 Closure Prior to Release**: On receiving valid `TOKEN_EARLY_ARMED`, the launcher parent writes `WORKER_FORKED(Pw)` on FD 3 in one atomic write and closes parent FD 3 **before** sending `TOKEN_EARLY_CONTINUE` on `l2c_w` (`FD 9`) to release the child. If writing `WORKER_FORKED` fails, the parent does not send `TOKEN_EARLY_CONTINUE`, closes FD 3, kills/reaps `Pw`, cleans up `--sandbox-root`, and exits non-zero.
4. **Child Confinement, Readiness & Dual `execve()` Outcomes**:
   Unblocked by `TOKEN_EARLY_CONTINUE`, the child completes rootfs construction, capability purge, security locks, Stage 2 `pdeath`, selective FD pruning, child `RLIMIT_*`, Landlock ABI v4, and Seccomp Stage 1. If any post-barrier pre-exec confinement step fails, it emits `SANDBOX_FAILED` (`failure_stage = 0x01` `PRE_READINESS`) and calls `_exit(err_code)`. Otherwise, it sets `FD_CLOEXEC` on FD 3, atomically emits `SANDBOX_READY`, and calls `execve()`:
   - **Successful `execve()`**: The kernel closes FD 3 atomically through `FD_CLOEXEC`. `WorkerSupervisor` observes immediate `0`-byte `EOF` after `SANDBOX_READY` with no intervening frames — this is the successful exec handoff (Milestone 2).
   - **Failed `execve()`**: Because `execve()` returned with an error, `FD_CLOEXEC` did **not** close FD 3. The child captures `errno`, writes one terminal `SANDBOX_FAILED` frame identifying the failure as `exec`-stage (`failure_stage = 0x02` `EXEC_HANDOFF`, `err_code = ERR_EXEC_FAILED` (`78`), `os_errno = errno`, diagnostic string), and calls `_exit(ERR_EXEC_FAILED)` (closing FD 3 and returning `78` to `Pl` for exit-code mirroring). The supervisor **must** classify this as a startup failure and never as a successful handoff.
5. **Structured `SANDBOX_FAILED` Payload, Atomic Writes & Reader State Machine**:
   - **Maximum Frame Size vs. `PIPE_BUF`**: Fixed `8`-byte frame header + `<= 518`-byte payload yields a maximum complete frame length of **`526` bytes** (`12` B `WORKER_FORKED`, `16` B `SANDBOX_READY`, `20..=526` B `SANDBOX_FAILED`). Specifically, `SANDBOX_FAILED` packs within `<= 518` bytes: `err_code: u32` (`4` B BE) + `failure_stage: u8` (`1` B: `0x01` `PRE_READINESS`, `0x02` `EXEC_HANDOFF`) + `reserved_flags: u8` (`1` B = `0x00`) + `os_errno: i32` (`4` B BE; captured `execve` `errno` for stage `0x02`, or OS `errno`/`0` for stage `0x01`) + `diag_len: u16` (`2` B BE, max `506`) + UTF-8 diagnostic bytes (`<= 506` B). Complete frames (`<= 526` B) fit within a single atomic Linux kernel pipe write (`PIPE_BUF = 4096` bytes; compile-time asserted `MAX_SYNC_FRAME_BYTES <= 4096`).
   - **Single Contiguous Write, `EINTR` & Partial Writes**: Each sender formats the entire frame into a stack `[u8; 526]` buffer and issues one blocking `write(2)` syscall. `EINTR` before any byte is written is retried; any partial write (`0 <= n < frame_len`), `EPIPE`, or other I/O error **fails closed immediately** without emitting fragmented follow-up writes (parent kills/reaps `Pw` and exits non-zero; child logs to FD 2 and `_exit()`s).
   - **Permitted Reader State-Machine Transitions**:
     `WorkerSupervisor` reads complete frames within the bounded startup deadline (tolerating `EINTR` and chunked `read()` boundaries) and permits **strictly three** terminal sequences:
     1. `WORKER_FORKED(Pw)` $\to$ `SANDBOX_FAILED(stage=0x01)` ($\to$ `EOF`): pre-readiness confinement failure $\to$ **startup failure**.
     2. `WORKER_FORKED(Pw)` $\to$ `SANDBOX_READY` $\to$ immediate `0`-byte `EOF`: kernel closed FD 3 via `FD_CLOEXEC` with no `SANDBOX_FAILED` frame $\to$ **successful exec handoff (Milestone 2)**.
     3. `WORKER_FORKED(Pw)` $\to$ `SANDBOX_READY` $\to$ `SANDBOX_FAILED(stage=0x02, err_code=78, os_errno)` $\to$ `0`-byte `EOF`: post-`READY` `execve()` failure $\to$ **startup failure** (never successful handoff).
     All other inputs and transitions **fail closed**: `EOF` before `SANDBOX_READY` (including unframed `0`-byte `EOF`), unknown `magic`/`version`/`msg_type`/`failure_stage`, stage mismatch (`stage=0x02` before `READY` or `stage=0x01` after `READY`), duplicate `WORKER_FORKED`, duplicate `SANDBOX_READY`, duplicate `SANDBOX_FAILED`, any frame after `SANDBOX_FAILED`, trailing non-EOF bytes, `payload_len > 518`, length mismatches, truncated frames, or timeouts. `SANDBOX_FAILED` is never interpreted as a successful handoff.

---

## 15. Cgroup v2 and Systemd Integration

### 15.1 Production Desktop Integration: Systemd D-Bus (`systemd >= 253`)
In systemd-managed Linux environments (`systemd >= 253` required for `OOMPolicy=kill` on transient scopes), `WorkerSupervisor` attaches the paused launcher process ($P_{launch}$) into a systemd transient scope via the user session D-Bus (`org.freedesktop.systemd1`) using `zbus`:
1. Subscribe to `org.freedesktop.systemd1.Manager.JobRemoved` signals **before** creating the scope.
2. Invoke `StartTransientUnit`:
   - `Name`: `"aurora-worker-" + supervisor_pid + "-" + generation + "-" + Pl + ".scope"` (generation-scoped to prevent unit collisions on PID reuse)
   - `Mode`: `"fail"`
   - `Properties` (`a(sv)`):
     - `("PIDs", [Pl])` (`au` — places $P_{launch}$ into the scope at unit creation)
     - `("MemoryMax", 536_870_912u64)` (`t` — 512 MiB default)
     - `("MemorySwapMax", 0u64)` (`t` — disable swap spillover)
     - `("CPUQuotaPerSecUSec", 1_000_000u64)` (`t` — 100% of 1 CPU core; computed as `(quota_us * 1_000_000) / period_us`. **`CPUQuota` must NOT be sent as a D-Bus property.**)
     - `("CPUQuotaPeriodUSec", 100_000u64)` (`t` — included when explicitly configured)
     - `("TasksMax", 32u64)` (`t` — all kernel tasks/TIDs)
     - `("OOMPolicy", "kill")` (`s` — terminates the complete worker cgroup on OOM; systemd $\ge 253$)
     - `("CollectMode", "inactive-or-failed")` (`s`)
     - `("Delegate", false)` (`b`)
3. Capture the returned job object path, wait for the matching `JobRemoved` signal, and require `result == "done"`.
4. Verify `/proc/<Pl>/cgroup` matches the scope's `ControlGroup` and verify `cgroup.controllers` (`cpu`, `memory`, `pids`) and configured kernel limits before releasing FD 4.
5. On teardown, capture exit/OOM state (`memory.events` / unit state) before unit collection, call `StopUnit` (awaiting `JobRemoved`) if still active, call `ResetFailedUnit` if failed, and handle `NoSuchUnit` cleanly when already unloaded.

**`zbus = "5"` Thread, Blocking API & FD Accounting**:
- **Not Thread-Free**: Using `zbus = "5"` with default `async-io` and `blocking-api` features (without `tokio`) creates:
  1. **1 per-connection `internal_executor` background thread** spawned when `zbus::blocking::Connection` connects (`socket-reader` & signal/keepalive task driver; terminated when that `Connection` and its internal clones drop).
  2. **1 process-global `"async-io"` reactor background thread** and its constant singleton reactor FDs (`epoll`, wake `eventfd`, `timerfd`, plus bounded one-time `blocking` pool helper if invoked), initialized once process-wide and never multiplied per restart.
  3. **1 persistent `O_CLOEXEC` D-Bus Unix domain socket FD** held open for the lifetime of the `Connection` (never inherited across `Command::spawn()` into `aurora-worker-launcher`).
- **Ownership, Pinning & Shutdown**: `WorkerSupervisor` (pinned via `owner_thread_id`, `!Send + !Sync`) creates and owns the single lazily initialized `SystemdCgroupBackend` `Connection` and invokes every supervisor operation and `Command::spawn()` strictly on `owner_thread_id`. Calling `zbus::blocking` methods executes `block_on` synchronously on `owner_thread_id` while the background executor/reactor threads drive socket I/O. The single `Connection` is reused across all worker restarts (zero per-restart connection churn) and deterministically closed/dropped (after draining unit cleanup and dropping active proxies/signal iterators) during `WorkerSupervisor::shutdown()` and `Drop`. Post-initialization daemon overhead therefore stabilizes at a constant bounded baseline across arbitrary restart cycles.

### 15.2 Delegated Subtree Management
When systemd D-Bus is unavailable (or `systemd < 253`), if Aurora OS runs within a writable delegated cgroup v2 subtree, `WorkerSupervisor` discovers and validates its delegation boundary via explicit `SupervisorConfig::delegated_cgroup_root` or `/proc/self/cgroup` (confirming `cgroup2fs`, `cpu`/`memory`/`pids` availability, and write permissions). Respecting cgroup v2's no-internal-processes rule, if the non-root delegated parent contains internal processes, `aurora-ai` moves itself into a dedicated `supervisor` leaf before enabling `+cpu +memory +pids` in the parent's `cgroup.subtree_control`. Per-generation worker cgroups (`aurora-worker-<supervisor_pid>-<generation>-<Pl>`) configure `memory.max`, `memory.swap.max`, `memory.oom.group=1`, `cpu.max`, and `pids.max`, receive $P_{launch}$ via `cgroup.procs`, and are verified before releasing FD 4. Respecting systemd's single-writer rule, direct cgroup writes are strictly prohibited on systemd-owned scopes and never escape the delegated subtree. On teardown after `waitpid(Pl)`, the supervisor verifies `cgroup.events` (`populated 0`, invoking `cgroup.kill` if supported and tasks remain) and removes only the per-generation worker cgroup via `rmdir`, surfacing cleanup failures.

### 15.3 The Startup Gate Handshake
The launcher **must not unshare namespaces or fork the Python worker** until cgroup attachment is confirmed:
1. Supervisor creates pipes and `0700` `--sandbox-root`, spawns $P_{launch}$ with FD 4 open (gate closed).
2. Launcher arms `PR_SET_PDEATHSIG(SIGKILL)`, initializes `signalfd`, and pauses on `read(gate_read_fd, &token, 1)`.
3. Supervisor creates/configures the systemd scope or delegated cgroup, places $P_{launch}$ inside it, and verifies `/proc/<Pl>/cgroup`, active controllers, and limit files.
4. Only after verification succeeds does supervisor write `0x01` (`GATE_CONTINUE`) to `gate_write`. Any error, missing controller, or timeout aborts without writing `0x01` (closing `gate_write` triggers `POLLHUP` $\to$ `ERR_CGROUP_GATE_MISSING`, or supervisor sends `SIGTERM`/`SIGKILL` and cleans up).
5. Launcher receives `0x01`, closes `gate_read_fd`, and proceeds to namespaces and `fork()`. The worker child inherits the verified cgroup constraints from birth.

---

## 16. Strict and Permissive Security Modes

Aurora OS supports two operational sandbox modes:

| Security Mode | Trigger Condition | Cgroup v2 | Procfs `subset=pid` | Fallback Controls | Failure Action |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **`strict`** (Production) | Production default (`systemd >= 253` or valid delegated subtree) | **Mandatory** | **Mandatory** | Supplementary worker-child POSIX `RLIMIT_*` | Refuses startup (`SANDBOX_CGROUP_UNAVAILABLE` or `ERR_PROCFS_SUBSET_PID_UNSUPPORTED`); never auto-degrades to permissive. |
| **`permissive`** (Development) | Explicit opt-in for container / non-cgroup environments | Optional | Masking Fallback | Phase 1/2 kernel confinement remains active + child POSIX `RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=100M`, tmpfs 128M | Logs warning; tracks `WorkerStatus::RunningDegradedIsolation`. |

*Explicit Limitation*: Permissive mode lacks per-worker aggregate memory containment, CPU scheduling shares, and task-count limits, while retaining all Phase 1 and Phase 2 namespace, rootfs, capability, MDWE, Landlock, and Seccomp confinement. It does not provide equivalent resource-exhaustion protection to strict mode.

---

## 17. Resource Defaults and Assumptions

- **`memory.max = 512M` & `memory.swap.max = 0`**: Enforces a hard physical/kernel memory ceiling with zero swap spillover; `memory.oom.group = 1` (`OOMPolicy=kill`) terminates the complete worker cgroup on OOM without impacting `aurora-ai`.
- **`pids.max = 32`**: In cgroup v2, `pids.max` limits **all kernel tasks (TIDs)**, including threads. This accommodates 1 launcher thread, 1 Python main thread, and up to 30 worker/math threads (e.g. OpenBLAS).
- **`cpu.max = 100000 100000`**: Caps CPU bandwidth to 100% of 1 CPU core (`CPUQuotaPerSecUSec = 1_000_000` over D-Bus).
- **`RLIMIT_CORE = 0`, `RLIMIT_NOFILE = 64`, `RLIMIT_FSIZE = 100M`**: Applied solely to the confined worker child after FD pruning and immediately before `execve()` as supplementary safeguards (never before launcher setup/FD cleanup, and never as substitutes for cgroup containment).
- **Tmpfs Quota (`size=128M`)**: Bounds aggregate disk consumption across scratch storage.

---

## 18. Parent-Death Synchronization Protocol

To close the race window between `fork()` and `prctl(PR_SET_PDEATHSIG)`, a two-way synchronization handshake is executed over dedicated pipe pairs (`pdeath_c2l` and `pdeath_l2c`):

```mermaid
sequenceDiagram
    autonumber
    participant L as aurora-worker-launcher
    participant C as Worker Child (PID 1)

    Note over L,C: Launcher creates pipe pairs: pdeath_c2l, pdeath_l2c
    L->>C: fork()
    L->>L: Close c2l_w and l2c_r
    C->>C: Close c2l_r and l2c_w

    Note over C: Worker completes all credential drops
    C->>C: Drop caps=0, NoNewPrivs(1), Dumpable(0)
    
    rect rgb(240, 220, 220)
    Note over C: Arming Parent-Death Protection
    C->>C: prctl(PR_SET_PDEATHSIG, SIGKILL)
    C->>L: Write 0x01 (TOKEN_ARMED) to c2l_w
    C->>C: Close c2l_w
    end

    rect rgb(220, 240, 220)
    Note over L: Launcher Verification & Release
    L->>L: Read 1 byte from c2l_r -> receives 0x01 (TOKEN_ARMED)
    L->>L: Close c2l_r
    L->>C: Write 0x02 (TOKEN_CONTINUE) to l2c_w
    L->>L: Close l2c_w
    end

    rect rgb(220, 230, 250)
    Note over C: Worker Continuation
    C->>C: Read 1 byte from l2c_r -> receives 0x02 (TOKEN_CONTINUE)
    C->>C: Close l2c_r
    Note over C: Parent confirmed alive, PDEATHSIG active, all sync pipes closed!
    end
```

The worker **never relies on `getppid()`**, which returns `0` inside child PID namespaces.

---

## 19. Startup and Shutdown Sequences

### 19.1 Four-Event Startup Synchronization Progression

```mermaid
sequenceDiagram
    autonumber
    participant S as WorkerSupervisor
    participant L as aurora-worker-launcher
    participant C as Worker Child
    participant P as Python Worker

    S->>L: spawn(launcher) with --sandbox-root, gate_pipe, sync_pipe, boot_ack (FD 5)
    Note over S: Open pidfd_l = pidfd_open(Pl); start joined FD 2 stderr reader thread
    Note over S,L: Event 0: Cgroup Gate passed (Launcher Pl attached & verified)
    L->>C: fork() worker child Pw (PID 1 in ns); C emits TOKEN_EARLY_ARMED (7) & blocks on read(8)
    Note over L: Close FD 0, FD 2 log_w (/dev/null), FD 5; await TOKEN_EARLY_ARMED (6) (fail -> close FD 3, reap)
    L->>S: Atomic WORKER_FORKED(Pw) on FD 3 & close FD 3 strictly before releasing C
    L->>C: Send TOKEN_EARLY_CONTINUE (9) to release internal post-fork barrier
    S->>S: Bind pidfd_w = pidfd_open(Pw), verify PPid==Pl, record starttime_w & fdinfo (pidfd_l/pidfd_w live)
    Note over C: C completes namespaces, pivot_root, caps, locks, FD pruning, rlimits, Landlock, Seccomp Stage 1
    C->>S: Event 1: Set FD_CLOEXEC on FD 3 & atomic SANDBOX_READY frame on FD 3
    C->>P: execve("/usr/bin/python3", ["-I", "-S", "-B", "/app/worker/bootstrap.py"])
    alt Successful execve()
        Note over S: Event 2a: sync_read receives immediate 0-byte EOF (FD 3 closed via FD_CLOEXEC)
        P->>S: Event 2b: Write 0x01 (BOOT_PRE_SEAL_READY) on FD 5 & block in read(5, 1) (dumpable == 1)
        S->>S: Event 2c: verify_post_exec_handoff() (/proc/<Pw>/exe, pidfd_w, starttime_w, NoNewPrivs=1, Seccomp=2)
        S->>P: Event 3a: Write 0x02 (BOOT_RELEASE_SEAL) on FD 5
        P->>P: Load aurora_seal.so, PR_SET_DUMPABLE(0), PR_GET_DUMPABLE==0, Stage 2 Seccomp, SIGTERM
        P->>S: Event 3b: Write 0x03 (BOOT_ACK_SEALED) on FD 5 & os.close(5) (before worker.main)
        Note over S: Read 0x03 + EOF on FD 5 within shared handshake_timeout deadline
        P->>S: Event 4: HandshakeResponse over FD 0-inherited IPC stream
        Note over S: Worker is fully operational and Ready for turns
    else Failed execve() (FD 3 remains open)
        C->>S: Terminal SANDBOX_FAILED(stage=0x02 EXEC_HANDOFF, err_code=78, os_errno, diag) on FD 3
        C->>C: _exit(78) -> kernel closes FD 3 -> EOF
        Note over S: Supervisor rejects startup cleanly (ExecFailed); Pl mirrors exit 78 & cleans up
    end
```

### 19.2 Preserved M9 Shutdown Escalation Ladder

| Escalation Stage | Trigger Condition | Mechanism | Timeout | Outcome |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 1: Graceful EOF** | Normal shutdown or client exit | Supervisor closes `sp_daemon` | **200 ms** | Python read loop receives EOF, cleans up, exits with code 0. Launcher reaps child, exits with code 0. |
| **Stage 2: SIGTERM** | Worker unresponsiveness | Supervisor sends `SIGTERM` to launcher ($P_{launch}$) | **300 ms** | Launcher forwards `SIGTERM` to child. Python SIGTERM handler exits with code 143. Launcher reaps child, exits. |
| **Stage 3: SIGKILL** | Worker deadlock or unhandled signal | Supervisor sends `SIGKILL` to launcher ($P_{launch}$) | **Immediate** | Kernel kills launcher. Child receives `SIGKILL` via `PR_SET_PDEATHSIG` or ancestor kill. Entire PID namespace is destroyed. |
| **Stage 4: Mandatory Reap** | Any termination path | Supervisor calls `child.wait()` | Blocking | Reaps launcher handle, verifies clean exit or signal, resets state. |

---

## 20. IPC Compatibility with ADR-003

The sandbox strictly preserves the [ADR-003](../decisions/0003-socketpair-ipc-transport.md) transport:
1. **Anonymous Socketpair**: Established via `socketpair(AF_UNIX, SOCK_STREAM, 0)`.
2. **Immediate Launcher Closure**: The launcher closes its copy of FD 0 post-fork, ensuring the Python worker is the sole possessor of the worker-side endpoint.
3. **Descriptor Duplication & Redirection**: In `worker/main.py`, the IPC socket inherited on FD 0 is duplicated via `socket.fromfd(0, ...)` (without assuming a fixed target FD number) and FD 0 is redirected to `/dev/null`.
4. **Framing Limit**: Strict 512 KiB framing is preserved. Excess data triggers immediate connection closure.

---

## 21. Verification and Failure-Handling Architecture

1. **Pidfd-Anchored Procfs Verification & PID-Reuse Proof (`Pw` vs. `Pl`)**:
   The launcher proxy (`Pl`) stays in the host namespace and does **not** apply `NoNewPrivs` or Seccomp to itself; only the confined worker child (`Pw`) enforces Phase 1/2 confinement. Numeric PIDs alone are **never** treated as permanent identities, and `pidfd_l` liveness alone does **not** prove `Pl` has not already reaped `Pw` (for example in the brief window before `Pl` calls `_exit`). Instead, identity protection against PID reuse rests on the following eight-step invariant proof (requiring zero additional descriptors or supervisor handshakes):
   1. `Pl` is anchored by supervisor-owned `pidfd_l = pidfd_open(Pl, 0)` opened immediately after `Command::spawn()` while `WorkerSupervisor` holds `Child` un-reaped (preventing PID reuse of `Pl`).
   2. `WORKER_FORKED(Pw)` is emitted strictly by the trusted launcher parent `Pl` on FD 3.
   3. **Single-Worker-Per-Generation Invariant**: Each `aurora-worker-launcher` process generation executes `fork()` exactly once (`main.rs`), creating **at most one** worker child (`Pw`), and never spawns another child process during that generation.
   4. Upon reading `WORKER_FORKED(Pw)`, `WorkerSupervisor` opens `pidfd_w = pidfd_open(Pw, 0)` for the reported host PID.
   5. `WorkerSupervisor` reads `/proc/<Pw>/status` and verifies **`PPid == Pl`** (alongside `Pid == Pw` and `Tgid == Pw`).
   6. `WorkerSupervisor` records `starttime_w` from `/proc/<Pw>/stat` (field 22) and validates `/proc/self/fdinfo/<pidfd_w>` binds `Pid: <Pw>`.
   7. `WorkerSupervisor` checks `poll(pidfd_l, POLLIN, 0) == 0` and `poll(pidfd_w, POLLIN, 0) == 0` both around and immediately after the procfs inspection in Steps 4–6.
   8. All subsequent verification (`NoNewPrivs: 1`, `Seccomp: 2`, `/proc/<Pw>/cgroup` after Event 2) remains anchored to `pidfd_w` and `starttime_w`, re-checking `poll(pidfd_w, POLLIN, 0) == 0`, matching `starttime_w`, and matching `fdinfo` before and after procfs reads.
   - **Why PID Reuse Cannot Defeat This Check**: Suppose original `Pw` exited, was reaped (by `Pl` prior to exiting, or by an ancestor after `Pl` died), and an unrelated process `X` reused numeric PID `Pw`. Because `WorkerSupervisor` owns un-reaped `Child` and Step 7 verifies `pidfd_l` is still live, `Pl` is the live original launcher; and by invariant (3), original `Pl` never created any child other than `Pw`. Any unrelated process `X` reusing PID `Pw` was spawned by a different parent and therefore has `PPid != Pl`, failing Step 5. Furthermore, Step 7 confirms `pidfd_w` stayed continuously live across Steps 4–6, proving numeric `Pw` was not recycled between `pidfd_open(Pw, 0)` and capturing `PPid`/`starttime_w`. Afterward, `pidfd_w` and `starttime_w` distinguish the original child from any later process reclaiming PID `Pw` (`POLLIN` on `pidfd_w` or `starttime_w` mismatch always fails closed).
2. **Exit Code Propagation**:
   The launcher mirrors the worker's exit code, preserving supervisor crash detection and lazy restart.
3. **Bounded Binary Sync Protocol & Atomic Frame Semantics**:
   FD 3 carries single-write atomic fixed-header binary frames (`magic = 0x4153`, `version = 0x01`, `msg_type` in `{WORKER_FORKED, SANDBOX_READY, SANDBOX_FAILED}`, `payload_len <= 518`, max complete frame `526 <= 4096` Linux `PIPE_BUF`) strictly ordered by the internal parent-child barrier (Section 14.2). `SANDBOX_FAILED` carries `err_code`, `failure_stage` (`0x01` `PRE_READINESS`, `0x02` `EXEC_HANDOFF`), `os_errno`, and bounded diagnostics (`<= 506` B). If `execve()` fails after `SANDBOX_READY`, `FD_CLOEXEC` does not close FD 3, so the child emits one terminal `SANDBOX_FAILED(stage=0x02, err_code=78, os_errno)` and exits `78`. Only `WORKER_FORKED -> SANDBOX_FAILED`, `WORKER_FORKED -> SANDBOX_READY -> EOF`, and `WORKER_FORKED -> SANDBOX_READY -> SANDBOX_FAILED(EXEC_HANDOFF) -> EOF` are permitted; all other frames/EOF sequences fail closed, and `SANDBOX_FAILED` never counts as a successful handoff.

---

## 22. Security Requirement Traceability (SEC-REQ-01 to SEC-REQ-10)

This matrix maps the approved design to the ten formal requirements established in [Worker Security & Sandbox Requirements](../security/worker-sandbox-requirements.md):

| Requirement Identifier & Title | Architectural Enforcement Mechanism | Verification Evidence |
| :--- | :--- | :--- |
| **SEC-REQ-01: Pre-Execution Confinement & Trusted Launcher** | Standalone native Rust launcher applies user/net/mount/PID namespaces, Landlock, and Seccomp Stage 1 before `execve()`. | Sync pipe Event 1 (`SANDBOX_READY`) written before `execve()`. |
| **SEC-REQ-02: Filesystem Whitelisting & Partitioning** | `pivot_root` into private tmpfs root; read-only bind mounts (`/usr`, `/lib`, `/lib64`, `/app`); 128M scratch tmpfs (`noexec`); Landlock ABI v4 ruleset (with v5/v6/v8 awareness); procfs `subset=pid`. | Writes outside `/tmp` fail with `EROFS`/`EACCES`; execution from `/tmp` fails with `EACCES`. Direct reads of `/proc/stat` return `ENOENT`. |
| **SEC-REQ-03: Inherited Descriptor Hygiene & Leak Prevention** | `close_range(10, UINT_MAX, 0)` eliminates setup descriptors; selective low-FD pruning + two-hop `FD_CLOEXEC` across FDs 3, 4, 5, 6–9; FD 0, FD 2 (`log_w`), FD 3 (post-`WORKER_FORKED`), and FD 5 closed in launcher post-fork; FD 1 redirected to `/dev/null`; worker retains sole FD 2 `log_w` drained to EOF by joined reader thread; `SCM_RIGHTS` blocked. | FD table verified across all lifecycle phases; terminal `TIOCSTI` injection eliminated; FD 2 closes immediately on worker death. |
| **SEC-REQ-04: Network Disconnection by Default** | Private network namespace (`CLONE_NEWNET`) with loopback DOWN; Seccomp blocks `SYS_socket` and `SYS_socketpair`; Landlock restricts TCP bind/connect. | `socket(AF_INET, ...)` returns `EPERM`; network unreachable. |
| **SEC-REQ-05: System Call Filtering (Seccomp-BPF)** | Two-stage Seccomp + MDWE: Stage 1 blocks `clone3` (ENOSYS), enforces `CLONE_THREAD`, blocks `io_uring`, `memfd_create`, `shmget`, `shmat`, `shmctl`, `pkey_mprotect`, `pkey_alloc`, `ptrace`, `bpf`, `process_vm_writev`, `process_vm_readv`, and `userfaultfd`, restricts `SYS_seccomp` to `SECCOMP_SET_MODE_FILTER` + `SECCOMP_FILTER_FLAG_TSYNC` (while keeping `SYS_fcntl` allowed), and allows `PR_GET_MDWE` (`PR_SET_MDWE` denied); Stage 2 permanently seals `execve`/`execveat` with `TSYNC` post-bootstrap. | Audit architecture verified (`AUDIT_ARCH_X86_64`); x32 ABI rejected; `execve` triggers `SECCOMP_RET_KILL_PROCESS`; MDWE (`PR_GET_MDWE == 1`), `memfd_create`/`shm*`/`pkey_*`/`ptrace`/`bpf`/`process_vm_*`/`userfaultfd` `EPERM`, and `SYS_seccomp` flag restrictions verified. |
| **SEC-REQ-06: Resource Limits & Cgroup v2 Control** | Systemd D-Bus transient scope (`systemd >= 253`) or delegated cgroup v2 subtree attaches launcher before worker fork (`memory.max=512M`, `memory.swap.max=0`, `memory.oom.group=1`/`OOMPolicy=kill`, `pids.max=32`, `cpu.max=100%` / `CPUQuotaPerSecUSec=1_000_000`); supplementary child rlimits (`RLIMIT_CORE=0`, `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=100M`). | Memory exhaustion triggers clean cgroup OOM termination without affecting daemon. |
| **SEC-REQ-07: Process Isolation & Non-Interference** | Private PID namespace (`CLONE_NEWPID`); private procfs (`subset=pid`); capability sets zeroed; `PR_SET_DUMPABLE(0)` prevents ptrace inspection; worker is PID 1 with explicit SIGTERM handler. | Worker sees only PID 1; host processes invisible; `PR_SET_DUMPABLE(0)` prevents memory dumping. |
| **SEC-REQ-08: External Deterministic Sandbox Verification** | Internal post-fork barrier + bounded sync progression (Gate $\to$ `WORKER_FORKED(Pw)` $\to$ `SANDBOX_READY` $\to$ Execve EOF $\to$ Boot Ack $\to$ Handshake); supervisor anchors `pidfd_l`/`pidfd_w` + `starttime` and checks `/proc/<Pw>/status` (`PPid == Pl`, `NoNewPrivs: 1`, `Seccomp: 2`), exit codes, and cgroups. | Supervisor logs deterministic confirmation of each lifecycle event with PID-reuse rejection. |
| **SEC-REQ-09: IPC Protocol & Lifecycle Compatibility** | Preserves ADR-003 socketpair IPC (512 KiB bound); preserves exact M9 shutdown timings (200 ms EOF $\to$ 300 ms SIGTERM $\to$ SIGKILL); launcher mirrors worker exit status. | M9 integration test suite passes unmodified; termination ladders function deterministically. |
| **SEC-REQ-10: Platform Compatibility & Safe Refusal Policy** | Dual-mode policy: Strict mode enforces cgroup v2 (`systemd >= 253` or delegated subtree) and procfs `subset=pid` (safe refusal if missing); Permissive mode tracks `WorkerStatus::RunningDegradedIsolation`; runtime probing for Landlock ABI 4–8. | Operates safely in containerized development environments and production Linux desktops. |

---

## 23. Compatibility Matrix

| Environment | Kernel | Init System | User Namespaces | Landlock Version | Expected Sandbox Mode | Verification Strategy |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GitHub Codespaces / Docker** | 6.8.0-azure | docker-init (Non-systemd) | Supported (`unprivileged_userns_clone=1`) | **ABI v4** | Permissive Fallback (User NS + Pivot Root + Landlock v4 + Seccomp + Child POSIX rlimits) | Validates unprivileged namespace isolation, Landlock ABI 4 single-threaded launcher, and non-systemd rlimit fallback (unit/mock tests for cgroup backends). |
| **Ubuntu 24.04 LTS (Desktop/Server)** | 6.8+ Generic | systemd v255 ($\ge 253$) | Supported | **ABI v4** | Strict Mode (Full Cgroup v2 Scope + Landlock v4 + Seccomp + Pivot Root) | Host-dependent validation of systemd D-Bus transient scope creation (`JobRemoved`, `OOMPolicy=kill`) and cgroup memory/PID/CPU enforcement. |
| **Ubuntu 24.10 / Fedora 40** | 6.10+ Generic | systemd v256 ($\ge 253$) | Supported | **ABI v5** | Strict Mode (Full Cgroup v2 + Landlock v5 + Seccomp) | Validates compatibility with `LANDLOCK_ACCESS_FS_IOCTL_DEV` and strict cgroup v2 scope. |
| **Linux 7.0+ (Future)** | 7.0+ Generic | systemd v258+ ($\ge 253$) | Supported | **ABI v8** | Strict Mode (Cgroup v2 + Landlock v8 with `TSYNC` + Seccomp) | Validates optional `LANDLOCK_RESTRICT_SELF_TSYNC` activation. |
| **Hardened Kernel / Rootless Disabled** | Any | Any | Disabled (`unprivileged_userns_clone=0`) | Any | Launch Refusal (`SANDBOX_USERNS_DISABLED`) | Verifies that strict mode cleanly aborts with an actionable configuration error. |

---

## 24. Residual Risks

1. **Host Kernel Vulnerabilities**:
   Unprivileged user namespaces expose host kernel attack surfaces (e.g. historical VFS or netfilter CVEs).
   *Mitigation*: Aurora OS combines user namespaces with `NoNewPrivs`, Landlock, and Seccomp, eliminating the vast majority of local privilege escalation paths.
2. **Hardware Side-Channels**:
   Microarchitectural attacks (Spectre, Meltdown) across CPU cores cannot be mitigated purely by OS-level namespaces.
   *Mitigation*: Model weights and internal secrets are not co-located in the same memory address space as untrusted code execution.

---

## 25. Implementation Sequence for Milestone 10c

To ensure disciplined execution, M10c will proceed across four sequential phases:

```mermaid
flowchart TD
    P1["Phase 1: Minimal Rust Launcher Crate<br>- crates/aurora-worker-launcher<br>- Linux namespaces, UID/GID mapping<br>- Minimal rootfs assembly & pivot_root"]
    
    P2["Phase 2: Security Filter Application<br>- Single-threaded Landlock ABI v4 ruleset<br>- Seccomp Stage 1 filter & MDWE<br>- Pre-exec confinement verification"]
    
    P3["Phase 3: Supervisor & Resource Integration<br>- Surgical launcher FD/sync/sandbox-root/rlimit contract<br>- Cgroup v2 (systemd >= 253 scope or delegated subtree)<br>- Bounded sync reader, joined stderr thread, fixed test harness"]
    
    P4["Phase 4: Python Bootstrap & Sealing<br>- Update interpreter invocation (-I -S -B)<br>- Implement aurora_seal C extension (Stage 2 Seccomp seal)<br>- Register Python PID 1 SIGTERM handler"]

    P1 --> P2 --> P3 --> P4
```

---

## 26. Adversarial Verification Strategy for Milestone 10d

Milestone 10d will implement an automated adversarial verification harness executing from inside the confined worker to rigorously validate each boundary:
1. **Host VFS Escape Suite**: Attempts to read `/etc/shadow`, `$HOME/.ssh`, and writes to `/usr` or `/app`. Asserts `EACCES` or `EROFS`.
2. **Execution Escape Suite**: Attempts to execute `/bin/sh` or `/tmp/malicious.sh` via `os.system()`, `subprocess.Popen()`, or raw `execve`. Asserts process termination via `SECCOMP_RET_KILL_PROCESS`.
3. **Network Exfiltration Suite**: Attempts to create `AF_INET`, `AF_INET6`, or raw sockets, and attempts to connect to localhost. Asserts `EPERM`.
4. **Telemetry Leak Suite**: Attempts to read `/proc/stat` and `/proc/meminfo`. Asserts `ENOENT`.
5. **Descriptor Leak Suite**: Attempts to read/write FDs $\ge 4$. Asserts `EBADF`.
6. **Cgroup DoS Suite**: Spawns 35 threads or allocates 600 MiB RAM. Asserts clean cgroup task kill without affecting `aurora-ai`.
7. **Regression Suite**: Validates that all 4 existing vertical slice capabilities (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`) function deterministically over socketpair IPC.

---

*End of Milestone 10b Architecture Specification.*
