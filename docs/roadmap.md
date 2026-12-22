# Aurora OS Implementation Roadmap

* **Status:** Living Document
* **Authoritative Architecture Context:** [ADR-001](decisions/0001-core-daemon-and-worker-runtime-architecture.md), [ADR-002](decisions/0002-capability-and-permission-architecture.md), and [Vertical Slice Prototype Design](vertical-slice-prototype-design.md)
* **Current Progress:** Milestones 1–9 Complete; Milestone 10 in Progress (M10a, M10b, and M10c Complete & Accepted — Phase 4 Gates 0–3, 4a, 4b, & 4c Accepted 2026-12-19; M10d Technical Work Complete — Env A/B/C, Env D Audit Report [`docs/audit-m10d.md`](audit-m10d.md), & Criterion 9 Complete on `main` @ `13a0eaf`, Pending Explicit Maintainer Sign-Off)

---

## 1. Important Scope Qualifications & Boundary Notes

The milestones documented below track prototype implementation progress against the Aurora OS vertical slice architecture. The following qualifications apply to the current state:

1. **Deterministic Worker Stub (No Neural Models):** The AI worker process is a deterministic Python stub simulating reasoning and intent formulation; no real LLM, model runtime (PyTorch/llama.cpp), embeddings, or inference engine has been introduced.
2. **IPC & Caller Authentication:** Public D-Bus IPC, system bus interfaces, and production caller authentication (e.g., Polkit integration, bus credentials) are deliberately deferred. In M1–M5, callers are represented via internal principal abstractions and direct CLI flags.
3. **Worker Sandboxing & Ambient Authority:** Operating-system-level confinement (e.g., custom seccomp-bpf filters, Landlock, cgroups, user/mount namespaces) was not present in Milestones 1–9; the worker executed as a standard unprivileged child process sharing the daemon's UID and retaining ambient OS authority. Milestone 10 establishes operating-system-enforced confinement across four structured sub-milestones (M10a Threat Model & Requirements, M10b Sandbox Architecture & Design, M10c Implementation, M10d Adversarial Testing & Audit) to eliminate ambient authority and enforce zero-trust isolation on the worker process.
4. **Test Reporting:** All reported passing tests are implementation-reported automated test suite results verifying internal structural contracts, fail-closed boundaries, and execution paths; they do not represent independent third-party security certification.
5. **IPC Transport Migration & Accepted ADR-003:** In Milestone 9, the internal daemon ↔ worker communication transport was transitioned to anonymous connected Unix stream socket pairs (`socketpair(AF_UNIX, SOCK_STREAM, 0)`), pursuant to Accepted ADR-003. This eliminated all filesystem pathname races, stale socket entries, directory permission dependencies, and pathname-based connection discovery for this private channel. Low-descriptor safety ($\ge 3$), standard descriptor mapping (`Stdio::from(OwnedFd)`), child process group isolation (`process_group(0)`), orderly shutdown escalation (EOF $\to$ SIGTERM $\to$ SIGKILL $\to$ `wait()`), and emergency parent-death containment via `PR_SET_PDEATHSIG(SIGKILL)` are active. Operating-system process isolation, kernel sandboxing, and ambient file authority remain distinct security boundaries to be addressed in subsequent milestones.

---

## 2. Milestone Overview & Status

| Milestone | Title | Status | Primary Focus |
| :--- | :--- | :--- | :--- |
| **M1** | Repository Skeleton & IPC Protocol Contracts | **Complete** | Workspace crates, Python worker skeleton, language-agnostic protocol schemas. |
| **M2** | Core Daemon Lifecycle & Worker Supervision | **Complete** | Child process supervision, private Unix socket handshake, health monitoring. |
| **M3** | Minimal Policy Engine & Capability Registry | **Complete** | Deterministic in-memory policy engine, default-deny evaluator, component-aware path checks. |
| **M4** | First Capability (`sys.cpu.read`) Integrated | **Complete** | Provider abstraction, CapabilityDispatcher mediation, policy pre-authorization enforcement. |
| **M5** | Complete End-to-End Request Flow | **Complete** | Full vertical slice: caller -> daemon -> worker -> proposal -> policy -> provider -> outcome -> worker synthesis -> caller response. |
| **M6** | Remaining MVP Capabilities | **Complete** | Implemented `sys.memory.read` (M6a), `proc.list` (M6b), and kernel-contained `fs.file.read` (M6c). |
| **M7** | Security, Rejection & Fault Containment Tests | **Complete** (Reconciled Prototype Scope) | Adversarial test harness, non-destructive socket pre-checking, fail-closed invalidation, and documented threat-model boundaries. |
| **M8** | System Audit & Performance Baselines | **Complete** | End-to-end audit, performance baselines, proposal flood protection, and proposed ADR-003. |
| **M9** | Reliable IPC & Worker Lifecycle Management | **Complete** | Anonymous socketpair IPC, low-descriptor safety, lazy recovery with bounded restarts, PR_SET_PDEATHSIG child containment, orderly shutdown ladder. |
| **M10** | Operating-System-Enforced Worker Sandboxing | **In Progress** (M10a, M10b, & M10c Complete & Accepted; M10d Technical Work Complete — Pending Maintainer Sign-Off) | Process confinement: pre-exec isolation, Landlock filesystem controls, Seccomp-BPF, cgroups v2, network disconnection. |

---

## 3. Completed Milestones

### Milestone 1: Repository Skeleton & Shared IPC Protocol Contracts
* **Status:** Complete
* **Purpose:** Establish the workspace layout, decoupled crate structure, isolated Python worker package, and the shared, language-agnostic private IPC protocol contract governing communication between the core daemon and the isolated worker process.
* **Main Deliverables:**
  * Cargo workspace structure with `crates/aurora-protocol` (protocol contract crate) and `crates/aurora-ai` (core daemon crate).
  * Python worker package `worker/` with typed protocol models in `worker/protocol.py`.
  * Typed protocol messages: `DaemonToWorkerMessage` (`Handshake`, `RequestTurn`, `CapabilityResult`), `WorkerToDaemonMessage` (`HandshakeResponse`, `ProposeCapability`, `CompleteTurn`), and `CapabilityOutcome`.
  * Protocol contract specification: [docs/internal-worker-protocol.md](internal-worker-protocol.md).
* **Verification Performed:**
  * Rust unit tests in `crates/aurora-protocol/src/lib.rs` (11 tests): JSON serialization round-trips, unsupported version rejection, invalid capability name rejection, rejection of unknown messages, and enforcement of directional message framing (worker cannot forge daemon messages).
  * Python unit tests in `worker/test_protocol.py` (7 tests): serialization round-trips, capability name validation, version validation, and JSON decoding matching Rust definitions.
* **Relevant Documents & Code:**
  * Specification: [docs/internal-worker-protocol.md](internal-worker-protocol.md)
  * Rust Contracts: `crates/aurora-protocol/src/lib.rs`
  * Python Contracts: `worker/protocol.py`
  * Tests: `crates/aurora-protocol/src/lib.rs`, `worker/test_protocol.py`

---

### Milestone 2: Core Daemon Lifecycle & Worker Supervision
* **Status:** Complete
* **Purpose:** Implement child process lifecycle supervision, private point-to-point IPC hosting, and protocol version handshake negotiation in the core daemon (`aurora-ai`), along with the connection skeleton in the Python worker stub.
* **Main Deliverables:**
  * `WorkerSupervisor` in `crates/aurora-ai/src/supervisor.rs`: manages isolated child process spawn, private Unix domain socket listener binding, connection timeout handling, handshake exchange, process health polling, and clean socket unlinking on shutdown.
  * Worker runtime in `worker/main.py`: connects to private socket, performs handshake verification, returns `HandshakeResponse`, and maintains connection loop.
  * Transport utilities in `crates/aurora-ai/src/ipc.rs`: newline-delimited JSON (NDJSON) streaming and framing.
  * Configuration in `crates/aurora-ai/src/config.rs`: configurable socket paths, worker commands, and handshake timeouts.
* **Verification Performed:**
  * Supervisor lifecycle tests in `crates/aurora-ai/tests/supervisor_tests.rs` (5 tests): successful process spawn, connection and handshake; rejection of incompatible protocol versions; detection of premature worker exit without daemon crash; and clean resource cleanup on termination.
  * Worker lifecycle tests in `worker/test_worker.py`: socket connection, handshake acknowledge, version mismatch handling.
* **Relevant Documents & Code:**
  * Decision Record: [ADR-001](decisions/0001-core-daemon-and-worker-runtime-architecture.md)
  * Design: [Vertical Slice Prototype Design (Section 3 & 8)](vertical-slice-prototype-design.md)
  * Code: `crates/aurora-ai/src/supervisor.rs`, `crates/aurora-ai/src/ipc.rs`, `worker/main.py`
  * Tests: `crates/aurora-ai/tests/supervisor_tests.rs`, `worker/test_worker.py`

---

### Milestone 3: Minimal Deterministic Policy Engine & Capability Registry
* **Status:** Complete
* **Purpose:** Implement an in-memory, deterministic policy engine enforcing default-deny access control, caller identity checking, capability whitelisting, and parameter validation, decoupled from the untrusted worker.
* **Main Deliverables:**
  * `CallerIdentity` in `crates/aurora-ai/src/identity.rs`: distinguishes authenticated principals from unauthenticated/anonymous callers.
  * `CapabilityRegistry` in `crates/aurora-ai/src/capability.rs`: declarative definitions for the 4 MVP capabilities (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`) with parameter schema validation.
  * Component-aware path confinement (`is_component_contained`, `normalize_path`): strictly verifies file paths within sandbox hierarchies using path components rather than naive string prefixes (preventing sibling bypasses like `/demo` vs `/demo-secret`).
  * `PolicyEngine` in `crates/aurora-ai/src/policy.rs`: deterministic evaluation pipeline enforcing: (1) caller authentication, (2) capability name syntax, (3) registry whitelist, (4) parameter scope constraints, (5) explicit caller permission grants.
* **Verification Performed:**
  * Policy integration tests in `crates/aurora-ai/tests/policy_tests.rs` (15 tests): default-deny when ungranted, allow on explicit grant, anonymous caller denial, unknown capability rejection, malformed name rejection, determinism validation (100 identical iterations yielding identical decisions), parameter scope checks, and component-aware path containment vs sibling directory traversal.
  * Registry unit tests in `crates/aurora-ai/src/capability.rs`: component-aware containment and parameter validation.
* **Relevant Documents & Code:**
  * Decision Record: [ADR-002](decisions/0002-capability-and-permission-architecture.md)
  * Design: [Vertical Slice Prototype Design (Section 5 & 6)](vertical-slice-prototype-design.md)
  * Code: `crates/aurora-ai/src/policy.rs`, `crates/aurora-ai/src/capability.rs`, `crates/aurora-ai/src/identity.rs`
  * Tests: `crates/aurora-ai/tests/policy_tests.rs`

---

### Milestone 4: First Capability (`sys.cpu.read`) Integrated Through Policy Boundary
* **Status:** Complete
* **Purpose:** Implement and integrate the first concrete capability provider (`sys.cpu.read`) through the policy engine and capability dispatcher, proving that capability execution strictly occurs after authorization and never on denial.
* **Main Deliverables:**
  * `CpuProvider` trait and implementations in `crates/aurora-ai/src/provider.rs`: `LinuxProcStatCpuProvider` (parses real Linux `/proc/stat`) and `MockCpuProvider` (invocation tracking and simulated errors).
  * `CapabilityDispatcher` in `crates/aurora-ai/src/dispatcher.rs`: mediates between untrusted capability proposals, the policy gate, and concrete providers.
  * Clean error categorization: differentiates execution failures (`IO_ERROR`) from authorization denials (`PERMISSION_DENIED`).
* **Verification Performed:**
  * Integration tests in `crates/aurora-ai/tests/m4_cpu_capability_tests.rs` (9 tests) & dispatcher unit tests: authorized caller succeeds with structured telemetry, unauthorized caller denied with `PERMISSION_DENIED` and provider invocation count remains 0, anonymous caller denied with count 0, invalid parameters rejected with count 0, provider execution error cleanly distinguished from authorization denial, and real Linux `/proc/stat` parsing against the host system.
* **Relevant Documents & Code:**
  * Design: [Vertical Slice Prototype Design (Section 5 & 11)](vertical-slice-prototype-design.md)
  * Code: `crates/aurora-ai/src/dispatcher.rs`, `crates/aurora-ai/src/provider.rs`
  * Tests: `crates/aurora-ai/tests/m4_cpu_capability_tests.rs`

---

### Milestone 5: Complete End-to-End Request Flow (Vertical Slice)
* **Status:** Complete
* **Purpose:** Prove the first full vertical slice: client/CLI -> daemon -> worker -> proposal -> policy engine -> capability provider -> outcome -> worker synthesis -> client response.
* **Main Deliverables:**
  * End-to-end turn coordination in `WorkerSupervisor`: implemented `execute_turn` and `execute_turn_with_id` coordinating `RequestTurn`, receiving `ProposeCapability`, delegating to `CapabilityDispatcher`, returning `CapabilityResult`, and receiving `CompleteTurn`.
  * Turn execution loop in Python worker `worker/main.py`: implemented `handle_request_turn` to deterministically propose `sys.cpu.read`, receive observation outcome, format synthesis text, and return `CompleteTurn`.
  * Deterministic test seams in worker: handles `simulate_crash`, `invalid_proposal_name`, `invalid_params`, `unknown_capability`, and `noop`.
  * Minimal CLI integration in `crates/aurora-ai/src/main.rs`: `--request`, `--caller`, `--unauthorized`, and `--anonymous` flags to exercise the full vertical slice from the command line.
* **Verification Performed:**
  * Integration tests in `crates/aurora-ai/tests/m5_end_to_end_flow_tests.rs` (12 tests):
    1. Authorized request nominal flow + multi-turn execution.
    2. **Critical Security Property Proven:** Untrusted worker proposal -> policy DENY -> provider invocation count == 0.
    3. Anonymous caller proposal denied with provider invocation count 0.
    4. Invalid capability name syntax rejected before provider execution.
    5. Invalid parameter scope rejected before provider execution.
    6. Unknown capability proposal rejected before provider execution.
    7. Worker crash during turn (code 137) handled safely without daemon crash.
    8. Provider execution failure (`IO_ERROR`) propagates as execution error, not masked as permission error.
    9. Malformed wire message fails deserialization with provider invocation count 0.
    10. Forged message direction rejected with provider invocation count 0.
    11. Prevention of authorization bypass.
    12. Real Linux host telemetry execution end-to-end.
  * CLI execution verification: successfully tested `--request "check cpu"` and `--request "check cpu" --unauthorized`.
  * Python integration tests in `worker/test_worker.py`: turn flow, denial handling, and multi-turn execution.
  * Workspace test suite: 72 Rust tests + 12 Python tests passing cleanly.
* **Relevant Documents & Code:**
  * Protocol: [docs/internal-worker-protocol.md](internal-worker-protocol.md)
  * Design: [Vertical Slice Prototype Design (Section 2 & 11)](vertical-slice-prototype-design.md)
  * Code: `crates/aurora-ai/src/supervisor.rs`, `crates/aurora-ai/src/main.rs`, `worker/main.py`
  * Tests: `crates/aurora-ai/tests/m5_end_to_end_flow_tests.rs`, `worker/test_worker.py`

---

## 4. Milestone 6: Remaining MVP Capabilities
* **Status:** Complete (Sub-milestones M6a, M6b, and M6c complete)
* **Target:** Remaining MVP Capabilities (`sys.memory.read`, `proc.list`, `fs.file.read`)
* **Execution Strategy:** Divided into three strictly isolated sequential sub-milestones (M6a, M6b, M6c).

---

### Sub-milestone M6a: Host Memory Metrics (`sys.memory.read`)
* **Status:** Complete
* **Purpose:** Implement and integrate the second concrete capability provider (`sys.memory.read`) through the existing policy engine, capability dispatcher, and untrusted worker request flow.
* **Main Deliverables:**
  * `MemoryProvider` trait in `crates/aurora-ai/src/provider.rs`: abstraction for memory metric queries with mock implementation (`MockMemoryProvider`) for deterministic test assertions.
  * `LinuxProcMeminfoMemoryProvider`: prototype provider parsing `/proc/meminfo` lines (`MemTotal`, `MemFree`, `MemAvailable`), computing metrics in binary MiB (`total_mb`, `used_mb`, `free_mb`, `available_mb`, retaining `_mb` field names for protocol compatibility). Explicitly validates against duplicate fields, unexpected units, malformed values, and zero totals. Documented fallback logic when `MemAvailable` is absent (kernels < 3.14) as a lower-bound approximation, and `used_mb` as an estimate (`total - available`).
  * Dispatcher integration in `crates/aurora-ai/src/dispatcher.rs`: wired `sys.memory.read` through `PolicyEngine` pre-authorization check; denied proposals never execute the provider.
  * Worker stub integration in `worker/main.py`: handles prompts requesting memory metrics ("memory", "ram"), formats structured response upon success.
  * CLI flag support in `crates/aurora-ai/src/main.rs`: permits `--request "check memory"` for authorized runs.
  * Architectural & Isolation Boundary Qualification: Operating-system-level confinement of the worker (e.g. seccomp, namespaces, Landlock) is not yet active; the worker process is an ordinary unprivileged child process and can read world-readable `/proc` files at the OS level. Isolation and policy enforcement for capability execution are strictly mediated at the application/protocol level by the daemon.
* **Verification Performed:**
  * Unit tests in `crates/aurora-ai/src/provider.rs`: proc meminfo parsing, unit conversion (kB to MiB), duplicate field rejection, malformed value rejection, unexpected unit rejection, missing field validation, and mock invocation counting.
  * Integration tests in `crates/aurora-ai/tests/m6a_memory_capability_tests.rs` (10 tests):
    1. Authorized proposal succeeds with structured telemetry.
    2. Unauthorized proposal denied with `PERMISSION_DENIED` and provider count 0.
    3. Anonymous caller proposal denied with provider count 0.
    4. Invalid parameters rejected before provider execution.
    5. Provider failure (`IO_ERROR`) cleanly distinguished from authorization denial.
    6. Real Linux `/proc/meminfo` provider integration test on host.
    7. Supervisor turn integration enforces authorization before execution.
    8. Authorized end-to-end flow with worker synthesis.
    9. Unauthorized end-to-end flow denied with provider invocation count 0.
    10. Real host telemetry end-to-end execution.
  * Python unit & integration tests in `worker/test_worker.py`: memory prompt synthesis and response validation.
  * Full regression run: 94 Rust tests + 13 Python tests passing.
* **Relevant Code:**
  * Provider: `crates/aurora-ai/src/provider.rs`
  * Dispatcher: `crates/aurora-ai/src/dispatcher.rs`
  * Tests: `crates/aurora-ai/tests/m6a_memory_capability_tests.rs`, `worker/test_worker.py`

---

### Sub-milestone M6b: Process Listing (`proc.list`)
* **Status:** Complete
* **Purpose:** Implement and integrate the third concrete capability provider (`proc.list`) through the existing policy engine, capability dispatcher, and untrusted worker request flow.
* **Main Deliverables:**
  * `ProcessProvider` trait in `crates/aurora-ai/src/provider.rs`: abstraction for process enumeration with mock implementation (`MockProcessProvider`) tracking invocation count and limit bounds.
  * `LinuxProcFsProcessProvider`: prototype provider inspecting `/proc` directly via Rust standard library filesystem APIs without spawning subshells or executing external utilities (`ps`, `pgrep`, `top`).
  * Minimal & Confined Metadata: Discovers numeric PIDs, extracts executable basename from `/proc/<pid>/comm`, and resident memory from `/proc/<pid>/status` (`VmRSS:` in binary MiB). Prohibits reading command-line arguments (`cmdline`), environment variables (`environ`), or file descriptors.
  * Resilient Enumeration: Ephemeral processes that exit or have permission restrictions during directory traversal are skipped gracefully without failing the request; systemic `/proc` unmount/permission failures return an explicit `IO_ERROR`.
  * Deterministic Sorting & Bounding: Results are sorted deterministically in ascending order by PID and truncated to the validated limit ($1 \le \text{limit} \le 50$, default 10).
  * Omission of `cpu_percent`: Documented technical rationale that a single snapshot provides cumulative clock ticks rather than an instantaneous percentage, omitting it to prevent misleading telemetry in a stateless observation capability.
  * Parameter Enforcement: Registry strictly validates `limit` ($1 \le \text{limit} \le 50$), rejecting non-integers, out-of-range values, unexpected fields, and unsupported types before provider invocation.
  * Dispatcher integration in `crates/aurora-ai/src/dispatcher.rs`: extracts validated limit (or default 10) without silent clamping; gated behind `PolicyDecision::Allow`.
  * Worker stub integration in `worker/main.py`: handles process queries ("process", "ps", "task"), proposes `proc.list`, and synthesizes summary upon success.
  * CLI flag support in `crates/aurora-ai/src/main.rs`: permits `--request "list processes"` on authorized runs.
* **Verification Performed:**
  * Unit tests in `crates/aurora-ai/src/provider.rs`: synthetic `/proc` tree parsing, comm extraction, VmRSS conversion, PID ascending sort, limit truncation, inaccessible directory `IO_ERROR`, and mock counting.
  * Parameter tests in `crates/aurora-ai/src/capability.rs`: rejection of `limit = 0`, `limit = -5`, `limit = 51`, `"ten"`, floats, unexpected fields, and non-object inputs.
  * Integration tests in `crates/aurora-ai/tests/m6b_process_capability_tests.rs` (13 tests):
    1. Authorized proposal succeeds with bounded results and PID ascending sort.
    2. Default limit of 10 applied when parameter is omitted or empty.
    3. Unauthorized proposal denied with `PERMISSION_DENIED` and provider count 0.
    4. Anonymous caller proposal denied with provider count 0.
    5. Invalid limit rejected before provider execution with count 0.
    6. Unexpected parameter rejected before provider execution with count 0.
    7. Unsupported parameter types rejected before provider execution with count 0.
    8. Provider failure (`IO_ERROR`) cleanly distinguished from authorization denial.
    9. Supervisor turn integration enforces authorization before execution.
    10. Real Linux `/proc` provider integration test on host.
    11. Authorized end-to-end flow with worker synthesis.
    12. Unauthorized end-to-end flow denied with provider invocation count 0.
    13. Real host telemetry end-to-end execution.
  * Python unit & integration tests in `worker/test_worker.py`: process prompt synthesis, regex word boundary intent matching, and response validation.
  * Full regression run: 111 Rust tests + 16 Python tests passing.
* **Relevant Code:**
  * Provider: `crates/aurora-ai/src/provider.rs`
  * Registry: `crates/aurora-ai/src/capability.rs`
  * Dispatcher: `crates/aurora-ai/src/dispatcher.rs`
  * Tests: `crates/aurora-ai/tests/m6b_process_capability_tests.rs`, `worker/test_worker.py`

---

### Sub-milestone M6c: Sandboxed File Reading (`fs.file.read`)
* **Status:** Complete
* **Purpose:** Implement and integrate the fourth concrete capability provider (`fs.file.read`) with kernel-enforced path containment, strict pre-normalization path validation, bounded 64 KiB reads, and safe 512 KiB byte-bounded IPC framing across Rust and Python.
* **Main Deliverables:**
  * **Byte-Bounded 512 KiB IPC Framing:**
    * Shared `MAX_IPC_FRAME_SIZE = 524_288` bytes (512 KiB inclusive of trailing `\n`) enforced in raw bytes across Rust (`read_bounded_line` in `crates/aurora-ai/src/ipc.rs`) and Python (`BoundedSocketFile` in `worker/main.py`).
    * Worst-case control-character expansion analysis: 64 KiB of control characters expands to ~393 KiB in JSON string escaping, fitting safely within the 512 KiB per-frame buffering limit with ~128 KiB headroom.
    * Immediate fail-closed socket closure on oversized frames or unterminated frames at EOF to prevent message desynchronization or fragment misparsing.
    * Protocol specification updated in `docs/internal-worker-protocol.md` (Section 5.1).
  * **Kernel-Enforced Path Containment (`openat2`):**
    * `FileProvider` trait and `SandboxedLocalFileProvider` in `crates/aurora-ai/src/provider.rs` backed by `rustix::fs::openat2`.
    * Retained trusted sandbox root directory descriptor (`dirfd`) opened with `O_PATH | O_DIRECTORY | O_CLOEXEC`.
    * Enforces `ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV`.
    * Rejects leaf and intermediate symlinks (`SYMLINK_REJECTED`), mount crossings, and directory escapes.
    * Concurrently safe against TOCTOU path-replacement races (verified via parallel stress test).
  * **Strict Pre-Normalization Syntactic Validation:**
    * `validate_fs_path` in `crates/aurora-ai/src/capability.rs` inspects raw path segments before any path parser or normalization runs.
    * Strictly rejects relative traversal (`..`), explicit dot components (`.`, e.g. `dir/./file.txt`), empty segments / consecutive slashes (`//`), absolute paths (`/`), tildes (`~`), null bytes (`\0`), control characters, and lengths exceeding 255 bytes.
    * Any syntactic or policy denial guarantees provider invocation count remains exactly 0.
  * **Bounded & Regular File Safety:**
    * Bounded read via `take(MAX_FILE_SIZE_BYTES + 1)` (65,537 bytes) enforcing the 64 KiB (65,536 bytes) limit. Files exceeding this are rejected (`FILE_TOO_LARGE`).
    * Metadata inspection via `rustix::fs::fstat` verifying regular file status; directories (`IS_A_DIRECTORY`) and FIFOs/devices/sockets (`NOT_REGULAR_FILE`) are rejected immediately without blocking.
    * Strict UTF-8 verification; binary files fail cleanly (`INVALID_ENCODING`) without returning partial contents.
    * Explicit syscall error mapping (`NOT_FOUND`, `TEMPORARILY_UNAVAILABLE` on `EAGAIN`, `UNSUPPORTED_PLATFORM` on `ENOSYS`). Never falls back to userspace canonicalize-then-open.
  * **Honest Security Boundary & Documentation:**
    * Explicit documentation of hard-link threats (hard links can point outside sandbox if created in advance by a writer) and same-UID access caveats.
    * Architectural boundary qualification: Python worker is not yet OS-sandboxed (e.g. seccomp, Landlock); containment is enforced at the daemon's capability provider level.
  * **Worker & Supervisor Integration:**
    * Worker stub in `worker/main.py` parses file requests ("read <path>"), proposes `fs.file.read`, and formats responses (`File content (<size> bytes): <preview>`).
    * `WorkerSupervisor` advertises `fs.file.read` in handshake schema; `CapabilityDispatcher` dispatches authorized requests to `FileProvider`.
* **Verification Performed:**
  * IPC Framing Unit Tests in `crates/aurora-ai/src/ipc.rs` (10 tests): clean EOF, valid frame, exact boundary (524,288 bytes), oversized frame (+1 byte), unterminated frame at EOF, worst-case control character payload (~393 KiB), byte vs character counting for multibyte UTF-8, and connection teardown on framing error.
  * Python Framing & Worker Tests in `worker/test_worker.py` (8 framing/file tests, 21 total suite tests): `BoundedSocketFile` exact limit, oversized rejection, unterminated EOF rejection, multibyte UTF-8 byte counting, worst-case control-character expansion roundtrip, socket closure on framing error, file read proposal, and turn synthesis.
  * Capability & Path Validation Tests in `crates/aurora-ai/src/capability.rs`: rejection of `.`, `..`, empty segments, absolute paths, null bytes, control characters, oversized paths, and unexpected parameter fields.
  * Direct Provider Unit Tests in `crates/aurora-ai/src/provider.rs`: nominal file reads, subpaths, 64 KiB exact, 64 KiB + 1 byte rejection, non-UTF8 rejection, directory rejection, and simulated syscall errors.
  * Integration Tests in `crates/aurora-ai/tests/m6c_file_capability_tests.rs` (29 tests):
    1. Unauthorized caller denied with provider count 0.
    2. Anonymous caller denied with provider count 0.
    3. Missing path parameter denied with provider count 0.
    4. Non-string path parameter denied with provider count 0.
    5. Unexpected parameter fields denied with provider count 0.
    6. Control characters denied with provider count 0.
    7. Empty and whitespace path denied with provider count 0.
    8. Null byte path denied with provider count 0.
    9. Path length exceeded (>255) denied with provider count 0.
    10. Explicit dot component (`dir/./file.txt`, `./file.txt`, `.`) denied with provider count 0.
    11. Traversal dot-dot (`../secret.txt`, `sub/../../etc/passwd`) denied with provider count 0.
    12. Absolute path (`/etc/passwd`, `/sandbox/file.txt`) denied with provider count 0.
    13. Direct provider sibling directory containment rejection.
    14. Authorized nominal file read.
    15. Nested subpath file read.
    16. Leaf symlink rejected without leaking outside content.
    17. Intermediate directory symlink rejected without leaking outside content.
    18. FIFO rejected without blocking indefinitely.
    19. Directory path rejected (`IS_A_DIRECTORY`).
    20. File size exactly 64 KiB succeeds.
    21. File size 64 KiB + 1 byte rejected (`FILE_TOO_LARGE`).
    22. Non-UTF8 binary rejected (`INVALID_ENCODING`) without partial content.
    23. Missing file returns `NOT_FOUND`.
    24. Simulated `EAGAIN` returns `TEMPORARILY_UNAVAILABLE` safely.
    25. Unsupported `ENOSYS` fails closed (`UNSUPPORTED_PLATFORM`).
    26. Concurrent path-replacement race stress test (verifying outside sentinel data never leaks under parallel swap/read contention).
    27. Authorized end-to-end file read turn with live Python worker.
    28. Unauthorized end-to-end file read turn denied with `PERMISSION_DENIED`.
    29. Escape end-to-end turn denied with `PERMISSION_DENIED`.
  * Verification Summary:
    - Functional & Integration Tests: PASSED (153 Rust tests across 10 test suites + 21 Python worker tests, 100% pass rate).
    - Linter / Clippy: PASSED (`cargo clippy --workspace --all-targets --all-features -- -D warnings` clean with 0 warnings, 0 errors).
    - Whitespace & Diff Check: PASSED (`git diff --check` clean with 0 errors).
    - Targeted M6c Code Formatting: PASSED (M6c newly added and modified code verified compliant with `rustfmt`).
    - Workspace-Wide Formatting Check: FAILED (`cargo fmt --all -- --check` fails with exit code 1 due to pre-existing legacy formatting variances in files from Milestones 1–6b; repository-wide reformatting was deliberately not applied to prevent unrelated diff churn across prior milestones).
* **Relevant Code:**
  * IPC: `crates/aurora-ai/src/ipc.rs`, `worker/main.py`
  * Provider: `crates/aurora-ai/src/provider.rs`
  * Path Validation: `crates/aurora-ai/src/capability.rs`
  * Dispatcher: `crates/aurora-ai/src/dispatcher.rs`
  * Specification: `docs/internal-worker-protocol.md`
  * Tests: `crates/aurora-ai/tests/m6c_file_capability_tests.rs`, `worker/test_worker.py`

---

## 5. Milestone 7: Security, Rejection & Fault Containment Tests

* **Status:** Complete (Reconciled Prototype Scope)
* **Purpose:** Construct a comprehensive adversarial test harness and harden core supervisor lifecycle and protocol handling against hostile worker inputs, connection state desynchronization, socket path collisions, malformed frames, and path boundary attacks.
* **Acceptance Criteria Reconciliation & Scope Boundary:**
  * **Criteria Genuinely Met:**
    * Comprehensive adversarial test suite covering all planned categories (29 Rust tests + 2 Python tests, 100% pass rate).
    * Non-destructive startup refusal: all pre-existing filesystem entries (active listeners, dead sockets, regular files, dangling symlinks) are detected and refused without modification or deletion.
    * Drop safety: dropping a failed supervisor instance never deletes pre-existing entries (`owns_socket` initialized to `false`).
    * Post-bind internal failure cleanup: freshly bound sockets are cleaned up on spawn or handshake failure.
    * Passive path replacement detection on shutdown: replacement regular files, directories, symlinks, or non-matching sockets are preserved.
    * Fail-closed protocol invalidation on both inbound violations and outbound write transmission failures.
    * Policy-before-provider execution invariant enforced across all 4 capabilities with 0 provider invocations on denial.
  * **Reconciled Threat-Model Boundary:**
    * If the milestone requirement for socket ownership is interpreted as *guaranteeing immunity against a hostile, concurrent same-UID process racing filesystem path entries in a shared directory*, this requirement cannot be met by path-based IPC under Linux POSIX semantics (due to `sockfs` inode divergence and the lack of atomic `unlink_if_matches`).
    * Under the approved prototype scope (protecting against stale entries, uncoordinated instances, accidental conflicts, worker crashes, and cross-UID boundaries), Milestone 7 meets all acceptance criteria. Protection against malicious same-UID path manipulation is formally deferred to the proposed Socket-Pair IPC architecture.
* **Main Deliverables & Hardening:**
  * **Strict Socket Ownership & Non-Destructive Lifecycle Cleanup:**
    * Hardened `WorkerSupervisor` in `crates/aurora-ai/src/supervisor.rs` with explicit socket ownership tracking (`owns_socket: bool`) and bound inode recording (`bound_socket_dev_ino: Option<(u64, u64)>`).
    * Startup Pre-Check: checks `symlink_metadata(&self.socket_path)` without following symlinks. Refuses startup (`SupervisorError::SocketAlreadyExists(path)`) if any entry exists (active listener, dead socket, regular file, or dangling symlink) without modifying or deleting it.
    * Drop & Shutdown Safety: `shutdown()` and `Drop::drop()` only unlink the socket path if `self.owns_socket` is true. If `start()` was refused or failed before bind (or if created via `from_stream`), `owns_socket` remains false, guaranteeing pre-existing entries are never deleted on drop or shutdown.
    * Socket-Path Replacement Safeguard: `shutdown()` verifies that the entry at `self.socket_path` is still a socket (`FileTypeExt::is_socket()`) and matches the originally bound `(dev, ino)` before unlinking. Replacement entries (regular files, symlinks, or foreign sockets) are preserved untouched.
    * Post-Bind Failure Cleanup: failures occurring after successful bind (spawn failure, accept timeout, handshake failure) cleanly invoke `shutdown()`, removing the bound socket and preventing avoidable stale entries.
    * Configurable socket timeout builder `SupervisorConfig::with_socket_timeout(timeout)` in `crates/aurora-ai/src/config.rs`.
  * **Detailed Documentation of Socket Lifecycle Races & Linux Semantics:**
    * *Linux Kernel Semantics (`sockfs` vs. Host VFS):* In Linux, `fstat()` on a `UnixListener` descriptor returns the inode inside the kernel's internal `sockfs` pseudo-filesystem (`st_dev` of `sockfs`), whereas `lstat()` on the filesystem pathname returns the inode allocated by the host filesystem (e.g., `ext4`, `tmpfs`). Because these identifiers reside in distinct filesystems and never match, descriptor metadata cannot establish ownership of the pathname's filesystem entry.
    * *Post-Bind Ownership-Capture Race:* Between `UnixListener::bind(&path)` returning and `symlink_metadata(&path)` reading the host inode, a concurrent same-UID process with write access to the directory could unlink the socket and substitute another entry. The subsequent `symlink_metadata` call would read and record the replacement entry's `(dev, ino)`, causing the supervisor to adopt ownership of an entry it did not create.
    * *Shutdown Check-Then-Unlink Race:* Between `symlink_metadata(&path)` checking the entry on shutdown and `std::fs::remove_file(&path)` executing `unlink()`, a concurrent same-UID process could swap the socket with another file. Because Linux provides no atomic `unlink_if_matches` syscall, the daemon would unlink the replacement entry.
    * *Guarantees Provided by Current Implementation:*
      * Guaranteed protection against accidental startup collisions with dead/stale sockets, active listeners, and regular files.
      * Guaranteed preservation of pre-existing entries when a failed supervisor instance is dropped.
      * Guaranteed cleanup of freshly bound sockets if spawn or handshake fails internally.
      * Guaranteed preservation of non-socket replacement files on shutdown.
    * *Deployment Assumptions & Guarantees NOT Provided:*
      * Aurora does **not** create or validate parent directory permissions or ownership; cross-UID protection is an environmental assumption requiring deployment in an externally managed `0700` directory.
      * Even when deployed in an external `0700` directory, directory permissions do **not** isolate the daemon from a malicious or compromised process sharing the daemon's own UID.
      * Path-based Unix sockets cannot provide atomic race immunity against concurrent same-UID filesystem manipulation in a shared directory.
  * **Future Architecture Proposal: Socket-Pair IPC (Proposed ADR-0003):**
    * *Proposal:* Transition the supervisor-worker IPC transport from a filesystem path rendezvous (`--socket-path`) to a connected anonymous Unix stream socket pair (`socketpair(AF_UNIX, SOCK_STREAM, 0)`) passed via file-descriptor inheritance.
    * *Worker Startup:* Spawns the worker child with an inherited file descriptor (e.g. `--fd <N>` or inherited standard input), instantiated in Python via `socket.fromfd()`.
    * *Descriptor Inheritance & Security:* Explicitly marks all other daemon descriptors `O_CLOEXEC` to prevent descriptor leakage to child processes.
    * *Lifecycle Management:* Completely eliminates filesystem path creation, directory permissions, bind collisions, stale socket files, unlink races, and TOCTOU vulnerabilities; kernel automatically reaps descriptors and `sockfs` inodes upon process termination.
    * *Protocol Compatibility:* 100% compliant with Internal Worker Protocol v1 (NDJSON framing up to 512 KiB and identical message schemas).
    * *Testing:* Simplifies unit and integration testing by using `UnixStream::pair()` directly without temporary directory management.
    * *Scope Clarification:* Socket-pair IPC removes filesystem-path races for that specific IPC channel, but process-level isolation, memory safety, and descriptor security remain separate concerns requiring dedicated OS sandboxing.
  * **Fail-Closed Protocol Invalidation & Write-Failure Protection:**
    * Cleanly distinguishes ordinary capability authorization denials (which return `CapabilityOutcome::Failure`, preserve the connection, and maintain provider invocation count == 0) from protocol-state violations.
    * In `WorkerSupervisor::execute_turn_with_id()`: drops reader and writer channels (`self.reader = None; self.writer = None`) upon detecting:
      * Inbound turn ID mismatches in `ProposeCapability` or `CompleteTurn`.
      * Incompatible protocol versions (`IncompatibleProtocolVersion`).
      * Protocol sequence violations (e.g., `HandshakeResponse` received during an active turn).
      * `CompleteTurn` validation errors.
      * Framing or deserialization errors.
      * **Write-side transmission failures:** write failures during `RequestTurn` or `CapabilityResult` immediately invalidate channels before returning `SupervisorError::Ipc(e)`.
    * Subsequent turns on a compromised, failed, or desynchronized connection fail closed immediately with `SupervisorError::ConnectionClosed`.
  * **Adversarial Security Test Suite (`m7_adversarial_security_tests.rs`):**
    * 29 comprehensive Rust integration tests across 7 distinct categories:
      * **Authorization & Scoping (AUTH):**
        * `AUTH-01`: Cross-caller context isolation in shared sessions (`test_cross_caller_turn_context_isolation`).
        * `AUTH-02`: Parameter type confusion across all 4 MVP capabilities (`test_parameter_type_confusion_across_all_capabilities`).
      * **Path & Filesystem Containment (PATH):**
        * `PATH-01`: Exact 255-byte path boundary (`test_path_length_exact_255_byte_boundary`).
        * `PATH-02`: Deeply nested directories (`test_deeply_nested_directory_containment`).
        * `PATH-03`: Cyclic symlink loop containment (`test_cyclic_symlink_loop_safe_rejection`).
        * `PATH-04`: Hard link outside sandbox known limitation assertion (`test_hard_link_known_limitation_demonstration`).
        * `PATH-05`: Non-regular special files fail-closed (`test_special_non_regular_file_fail_closed_rejection`).
      * **IPC Transport & Malformed Input (IPC):**
        * `IPC-01`: Truncated frame mid-stream EOF (`test_truncated_frame_mid_stream_eof`).
        * `IPC-02`: Fragment misparsing prevention after JSON syntax error (`test_fragment_misparsing_prevention_after_json_syntax_error`).
        * `IPC-03`: Deeply nested JSON recursion bomb (`test_deeply_nested_json_recursion_bomb`).
        * `IPC-04`: Whitespace and newline flooding (`test_whitespace_and_empty_newline_flooding`).
        * `IPC-05`: Protocol version type invariance across message types (`test_numeric_protocol_version_invariance_across_messages`).
      * **Message Integrity & Sequencing (MSG):**
        * `MSG-01`: Turn ID mismatch in `ProposeCapability` invalidates connection (`test_turn_id_mismatch_in_proposal_terminates_connection`).
        * `MSG-02`: Turn ID mismatch in `CompleteTurn` invalidates connection (`test_turn_id_mismatch_in_complete_turn_terminates_connection`).
        * `MSG-03`: Unexpected `HandshakeResponse` during active turn terminates connection (`test_unexpected_handshake_response_during_turn_terminates_connection`).
        * `MSG-04`: Unsolicited `ProposeCapability` before turn rejected (`test_unsolicited_capability_proposal_before_request_turn`).
        * `MSG-05`: Empty and whitespace correlation IDs rejected (`test_empty_or_whitespace_correlation_ids_rejected`).
      * **Worker Fault Containment (FLT):**
        * `FLT-01`: Worker crash during result delivery handled safely and invalidates connection (`test_worker_crash_during_result_delivery_handled_safely`).
        * `FLT-01b`: Worker disconnect during RequestTurn transmission invalidates connection (`test_write_failure_during_request_turn_invalidates_connection`).
        * `FLT-02`: Turn socket read timeout handled safely (`test_turn_socket_read_timeout_and_cleanup`).
        * `FLT-03`: Handshake connection timeout and child reap (`test_handshake_connection_timeout_and_child_reap`).
        * `FLT-04a`: Stale dead socket collision refuses startup without deletion, verified post-drop (`test_stale_socket_entry_refuses_startup_without_deletion`).
        * `FLT-04b`: Active listener socket collision refuses startup without deletion, verified post-drop and undisrupted (`test_active_listener_socket_refuses_startup_without_deletion`).
        * `FLT-04c`: Conflicting regular file refuses startup without deletion, verified post-drop (`test_conflicting_regular_file_refuses_startup_without_deletion`).
        * `FLT-04d`: Dangling symlink socket path refuses startup without deletion, verified post-drop (`test_dangling_symlink_refuses_startup_without_deletion`).
        * `FLT-04e`: Socket path replacement safeguard preserves replacement file on shutdown (`test_socket_path_replacement_safeguard`).
      * **Provider Failure Handling (PROV):**
        * `PROV-01`: Corrupted telemetry fixtures parsed without panics (`test_corrupted_telemetry_source_handling_via_fixtures`).
        * `PROV-02`: Unreadable file EACCES cleanly distinguished from policy denial (`test_unreadable_file_eacces_vs_policy_denial`).
      * **Regression Protection (REG):**
        * `REG-01`: Unified policy-before-provider execution matrix across all 4 MVP capabilities (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`) under anonymous, ungranted, invalid parameters, and unknown capabilities (`test_unified_policy_before_provider_matrix`).
  * **Python Worker Adversarial Tests (`worker/test_adversarial.py`):**
    * `PY-01`: Daemon framing error (> 512 KiB) causes worker to exit cleanly and close socket (`test_worker_terminates_and_closes_socket_on_daemon_framing_error`).
    * `PY-02`: Malformed JSON from daemon rejected gracefully during turn handling (`test_worker_rejects_malformed_daemon_json_during_turn`).
  * **Architectural Boundaries & Security Invariants Explicitly Maintained:**
    * *No OS-Level Worker Sandboxing Yet:* Acknowledged that Python worker remains an unprivileged child process without seccomp or Landlock filters; capability containment is enforced at the daemon's dispatcher and provider boundaries. The worker retains ambient OS authority of its UID.
    * *Hard-Link Invariant:* Re-verified that `openat2` prevents directory traversal but cannot prevent opening pre-existing hard links targeting external files; documented as an approved filesystem boundary constraint.
    * *Socket Ownership Trade-Offs & TOCTOU:* Safe non-destructive refusal preserves external listeners and prevents drop-deletion; residual TOCTOU replacement window and post-bind capture race acknowledged.
* **Verification Performed:**
  * Rust Test Suite: 182 tests passing (48 unit tests, 9 M4, 12 M5, 10 M6a, 13 M6b, 29 M6c, 29 M7, 15 policy, 6 supervisor, 11 protocol).
  * Python Test Suite: 23 tests passing (2 test_adversarial, 7 test_protocol, 14 test_worker).
  * Total Automated Tests: 205 passed across the workspace (100% pass rate).
  * Linter / Clippy: Clean run with `cargo clippy --workspace --all-targets --all-features -- -D warnings` (0 warnings, 0 errors).
  * Formatting & Style: Clean run with `rustfmt --check crates/aurora-ai/tests/m7_adversarial_security_tests.rs crates/aurora-ai/src/config.rs crates/aurora-ai/src/supervisor.rs` and `git diff --check`.
  * Workspace-Wide Formatting State: Fails on pre-existing legacy files from M1–M6b (`cargo fmt --all -- --check`), while all M7 files pass targeted checks.
* **Relevant Code:**
  * Supervisor: `crates/aurora-ai/src/supervisor.rs`
  * Configuration: `crates/aurora-ai/src/config.rs`
  * Rust Tests: `crates/aurora-ai/tests/m7_adversarial_security_tests.rs`
  * Python Tests: `worker/test_adversarial.py`

---

### Milestone 8: System Audit & Performance Baselines
* **Status:** Complete
* **Purpose:** Execute comprehensive end-to-end audit, establish reproducible empirical performance and memory baselines, introduce turn-level proposal flood protection, formalize file-descriptor invariant testing under sustained streaming, evaluate parameter validation semantics against ADR-002, record explicit M9 deferrals (worker auto-restart and fixed-path signal handling), and draft proposed ADR-003 for anonymous socketpair IPC.
* **Main Deliverables:**
  * **Turn Proposal Flood Containment:**
    * Introduced `max_proposals_per_turn: usize` in `SupervisorConfig` (defaulting to 20).
    * Pre-dispatch counting immediately on receipt in `WorkerSupervisor::execute_turn_with_id`: rejects turn at proposal 21 with `TurnProposalLimitExceeded`, closes socket reader and writer, invalidates IPC session, and guarantees zero excess provider executions.
  * **System Audit Report ([`docs/audit-m8.md`](audit-m8.md)):**
    * Comprehensive audit of the end-to-end request pipeline, authorization invariants across all 4 capabilities, parameter validation error semantics (`PERMISSION_DENIED` compliance with ADR-002 §3.4/§3.10 and redundant dispatcher dead code), kernel filesystem boundaries (`openat2` flags vs. hard-link and ambient UID limits), file-descriptor leak verification, and stale-socket handling.
    * Explicit documentation of worker restart discrepancy (ADR-001 §4 rationale) and deliberate deferral to M9 alongside socketpair IPC.
    * Explicit documentation of fixed-path signal handling limitation under abrupt termination and deliberate deferral to M9.
    * Authoritative reconciliation of the repository risk inventory, establishing an exact catalog of 16 tracked risk, boundary, caveat, and deferral items across security, lifecycle, capability semantics, and verification.
  * **Performance Baselines Report ([`docs/performance-baselines-m8.md`](performance-baselines-m8.md)) & Dataset ([`docs/benchmarks/m8_baseline.json`](benchmarks/m8_baseline.json)):**
    * Automated benchmark harness (`crates/aurora-ai/benches/m8_baselines.rs`) exercising 8 scenarios (`noop`, `sys.cpu.read`, `sys.memory.read`, `proc.list(10)`, `proc.list(50)`, `fs.file.read(128B)`, `fs.file.read(64KiB)`, `policy_denial`).
    * Evaluated across 3 independent cold-start runs with 50 warm-up turns and 1,000 timed samples per scenario (24,000 total recorded turns).
    * Aggregate median turn latency: 0.061 ms (`noop`), 0.141 ms (`policy_denial`), 0.171 ms (`fs.file.read` 128B), 0.185 ms (`sys.memory.read`), 0.209 ms (`sys.cpu.read`), 0.458 ms (`fs.file.read` 64KiB), 1.164 ms (`proc.list` 10), 1.190 ms (`proc.list` 50).
    * Live memory sampling via Linux procfs (`VmRSS`, `VmHWM`, `VmSize`) at checkpoints $M_0, M_{50}, M_{100}, M_{500}, M_{1000}$: daemon resident set stable at 2.7–2.9 MiB; worker stable at 16.2–16.3 MiB.
  * **Proposed Architecture Decision Record ([ADR-003](decisions/0003-socketpair-ipc-transport.md)):**
    * Drafted proposed ADR-003: *Anonymous Socketpair IPC Transport for Internal Worker Communication*, detailing transition to `socketpair(AF_UNIX, SOCK_STREAM, 0)`, descriptor inheritance, `O_CLOEXEC` hygiene, complete elimination of VFS pathname races and stale-socket leftovers, and protocol compatibility.
    * Registered ADR-003 in [`docs/decisions/README.md`](decisions/README.md).
  * **Audit Verification Test Suite (`crates/aurora-ai/tests/m8_audit_verification_tests.rs`):**
    * 6 comprehensive integration tests verifying:
      1. Multi-step capability chaining in a single turn (`sys.cpu.read` followed by `sys.memory.read`).
      2. Turn proposal flood rejection at limit (proposal 21 rejected, session invalidated, provider called exactly 20 times).
      3. Pre-dispatch accounting (unauthorized proposals count toward limit, 0 provider calls).
      4. In-process descriptor leak invariance ($\Delta \mathcal{S}_{\text{daemon\_fd}} = \emptyset$ across 500 sustained stream turns).
      5. Live external Python worker descriptor leak invariance ($\Delta \mathcal{S}_{\text{worker\_fd}} = \emptyset$ and $\Delta \mathcal{S}_{\text{daemon\_fd}} = \emptyset$ across 500 multi-capability turns cycling through `sys.cpu.read`, `sys.memory.read`, `proc.list`, and sandboxed `fs.file.read`, exercising the supervisor within the test process and worker as a separate child process).
      6. Sustained memory observations across 1,000 turns at checkpoints $M_0, M_{50}, M_{100}, M_{500}, M_{1000}$.
* **Verification Performed:**
  * Rust Test Suite: 188 tests passing (182 existing + 6 M8 verification tests).
  * Python Test Suite: 23 tests passing.
  * Total Automated Tests: 211 passed across the workspace (100% pass rate).
  * Benchmark Suite: 3 runs completed with 0 errors, outputting `docs/benchmarks/m8_baseline.json`.
  * Linter / Clippy: Clean run with `cargo clippy --workspace --all-targets --all-features -- -D warnings` (0 warnings, 0 errors).
  * Formatting & Style: Clean run with `rustfmt --check crates/aurora-ai/src/config.rs crates/aurora-ai/src/supervisor.rs crates/aurora-ai/tests/m8_audit_verification_tests.rs crates/aurora-ai/benches/m8_baselines.rs` and `git diff --check`.
  * Workspace-Wide Formatting State: Preserved legacy formatting backlog from M1–M6b, with targeted checks passing for all new and modified M8 files.
* **Relevant Documents & Code:**
  * System Audit: [`docs/audit-m8.md`](audit-m8.md)
  * Performance Baselines: [`docs/performance-baselines-m8.md`](performance-baselines-m8.md)
  * Baseline Data: [`docs/benchmarks/m8_baseline.json`](benchmarks/m8_baseline.json)
  * Decision Record: [`docs/decisions/0003-socketpair-ipc-transport.md`](decisions/0003-socketpair-ipc-transport.md)
  * Configuration: `crates/aurora-ai/src/config.rs`
  * Supervisor: `crates/aurora-ai/src/supervisor.rs`
  * Audit Tests: `crates/aurora-ai/tests/m8_audit_verification_tests.rs`
  * Benchmark Harness: `crates/aurora-ai/benches/m8_baselines.rs`

---

### Milestone 9: Reliable IPC & Worker Lifecycle Management
* **Status:** Complete
* **Purpose:** Migrate internal core daemon ↔ worker private IPC from filesystem pathname Unix domain sockets to kernel-allocated anonymous `socketpair(AF_UNIX, SOCK_STREAM, 0)` pursuant to Accepted ADR-003; establish robust child descriptor inheritance via standard input (`Stdio::from(OwnedFd)`) with low-descriptor safety ($\ge 3$); pin the supervisor to a designated long-lived thread; enforce async-signal-safe child pre-exec configuration (daemon descriptor closure, signal mask reset, parent-death containment via `PR_SET_PDEATHSIG(SIGKILL)`); implement deterministic worker lifecycle state management with lazy replacement recovery bounded by a 3-consecutive-failure limit; strictly enforce zero replay of interrupted turns or capability side effects; and provide orderly signal escalation shutdown.
* **Main Deliverables:**
  * **Accepted ADR-003 Implementation:**
    * Formally accepted [`docs/decisions/0003-socketpair-ipc-transport.md`](decisions/0003-socketpair-ipc-transport.md) (Status: Accepted, Date: 2026-11-13).
    * Replaced `UnixListener::bind` with anonymous `UnixStream::pair()`.
    * Complete elimination of filesystem socket path races, stale socket files, directory permission vulnerabilities, and pathname-based connection discovery.
    * Retained 100% wire-protocol compatibility with Internal Worker Protocol v1, newline-delimited JSON (NDJSON) framing, and 512 KiB framing bounds.
  * **Low-Descriptor Safety & Native Standard Input Handoff:**
    * `ensure_fd_above_stdio`: validates and duplicates descriptors $< 3$ using `libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3)` to guard against closed stdio edge cases in parent daemon.
    * Standard library descriptor mapping: child endpoint passed via `cmd.stdin(Stdio::from(OwnedFd))`, eliminating custom post-fork descriptor shuffling and race conditions.
    * Python worker descriptor hygiene (`worker/main.py:init_socket_from_fd`): instantiates `socket.socket` from FD 0, immediately redirects raw FD 0 and `sys.stdin` to `/dev/null`.
  * **Thread Ownership Pinning & Safe `pre_exec` Configuration:**
    * Designated thread pinning: `WorkerSupervisor` records `owner_thread_id` and includes `PhantomData<*const ()>` to prevent cross-thread sharing/sending, ensuring `PR_SET_PDEATHSIG` remains reliably tied to the long-lived supervisor thread.
    * Child process group isolation: `cmd.process_group(0)` isolates worker child from terminal `SIGINT` (Ctrl+C).
    * Async-signal-safe `pre_exec`: closes daemon supervisor endpoint, resets blocked signals via `sigprocmask(SIG_SETMASK, &empty_set, NULL)`, registers `libc::prctl(PR_SET_PDEATHSIG, SIGKILL)`, verifies parent existence via `getppid() == parent_pid`, with zero memory allocations.
  * **Lifecycle State Machine & Lazy Replacement Recovery:**
    * Explicit state machine (`WorkerState`: `Uninitialized`, `Starting`, `Ready`, `Busy`, `Recovering`, `Degraded`, `Terminated`).
    * Explicit error propagation in `poll_status()` (never assumes healthy on `waitpid` failure).
    * Lazy recovery: idle crashes or active turn failures transition to `Recovering`; replacement worker is spawned lazily upon the next request turn.
    * Bounded restart limit: exactly 3 consecutive failed replacement attempts latch supervisor into `Degraded` (`WorkerRestartLimitExceeded`). Flapping recovery: workers surviving $\ge 10$ seconds (`healthy_reset_window`) reset the failure counter.
    * Programmatic operator recovery: `supervisor.reset()` clears degraded state and relaunches worker.
    * Interrupted turn safety: interrupted active turns return `SupervisorError::WorkerTerminatedDuringTurn` reporting completed proposal names and exit status; zero capability proposals or prompts are ever replayed.
  * **Orderly Shutdown Escalation Ladder:**
    * Stage 1: Graceful EOF (reader/writer dropped, up to 200ms wait).
    * Stage 2: `SIGTERM` signal escalation (up to 300ms wait).
    * Stage 3: `SIGKILL` emergency termination fallback.
    * Stage 4: Mandatory child reaping (`child.wait()`) preventing zombie leaks.
  * **Milestone 9 Test Suite (`crates/aurora-ai/tests/m9_socketpair_lifecycle_tests.rs`):**
    * 14 comprehensive tests verifying all M9 requirements:
      1. `M9-IPC-01`: Nominal socketpair handshake over FD 0; diskless operation (`!dummy_path.exists()`).
      2. `M9-IPC-02`: 512 KiB framing limit over socketpair (+1 byte drops connection with `IpcError::FrameTooLarge`).
      3. `M9-RECOV-01`: Idle worker crash detection via `poll_status()`, child reaped, transitions to `Recovering`.
      4. `M9-RECOV-02`: Active turn crash returns `WorkerTerminatedDuringTurn`, completed proposals recorded, 0 proposals replayed.
      5. `M9-RECOV-03`: Lazy recovery on next request succeeds with fresh socketpair and distinct PID.
      6. `M9-RECOV-04`: Idle crash followed immediately by `execute_turn()` detects dead child and transparently recovers.
      7. `M9-LIMIT-01`: Exactly 3 consecutive failed replacement attempts latch supervisor into `Degraded`; operator `reset()` restores.
      8. `M9-LIMIT-02`: Flapping worker counter resets strictly after healthy window.
      9. `M9-SHUT-01`: Orderly signal shutdown (EOF -> clean worker exit -> child reaped, `ESRCH` verified).
      10. `M9-SHUT-02`: Escalation to SIGTERM and SIGKILL for unresponsive worker.
      11. `M9-SHUT-03`: Abrupt daemon SIGKILL terminates worker via `PR_SET_PDEATHSIG(SIGKILL)` within bounded deadline ($\le 1.0$s).
      12. `M9-SIGINT-01`: Active turn interruption via SIGINT cancels turn, reaps worker without hanging.
      13. `M9-DESC-01`: Low-descriptor safety edge case (`ensure_fd_above_stdio` allocates FD $\ge 3$).
      14. `M9-LEAK-01`: Descriptor leak invariance across 10 crash and lazy restart cycles ($\Delta \mathcal{S}_{\text{FD}} = \emptyset$).
      15. `M9-REG-01`: All 4 MVP capabilities regression over socketpair (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`).
* **Verification Performed:**
  * Rust Test Suite: 203 tests passing (48 unit, 9 M4, 12 M5, 10 M6a, 13 M6b, 29 M6c, 29 M7, 6 M8, 15 M9, 15 policy, 6 supervisor, 11 protocol).
  * Python Test Suite: 25 tests passing (added `test_init_socket_from_fd_and_run_worker_socket` and `test_init_socket_from_fd_descriptor_ownership_and_stdin_behavior`).
  * Total Automated Tests: 228 tests passed across the workspace (100% pass rate).
  * Linter / Clippy: Clean run with `cargo clippy --workspace --all-targets --all-features -- -D warnings` (0 warnings, 0 errors).
  * Formatting & Style: Clean run with `rustfmt crates/aurora-ai/tests/m9_socketpair_lifecycle_tests.rs` and targeted checks.
  * Git Working Tree: Clean and uncommitted for review.
* **Relevant Documents & Code:**
  * Decision Record: [`docs/decisions/0003-socketpair-ipc-transport.md`](decisions/0003-socketpair-ipc-transport.md)
  * Supervisor: `crates/aurora-ai/src/supervisor.rs`
  * Configuration: `crates/aurora-ai/src/config.rs`
  * Worker Runtime: `worker/main.py`
  * Rust Tests: `crates/aurora-ai/tests/m9_socketpair_lifecycle_tests.rs`
  * Python Tests: `worker/test_worker.py`

---

## 5. Milestone 10: Operating-System-Enforced Worker Sandboxing & Security Boundaries

* **Status:** In Progress (Sub-milestones M10a, M10b, and M10c Complete & Accepted — M10c Phase 4 Gates 0–3, 4a, 4b, & 4c Accepted 2026-12-19; M10d Technical Work Complete — Environments A, B, C, D & Criterion 9 Complete on `main` @ `13a0eaf`, Pending Explicit Maintainer Sign-Off)
* **Objective:** "If the Python AI worker is completely compromised, it must not gain unrestricted access to the host system. It must operate within an explicitly defined, operating-system-enforced security boundary."
* **Execution Strategy:** Divided into four strictly sequential sub-milestones:

---

### Sub-milestone M10a: Threat Model and Security Requirements
* **Status:** Complete
* **Purpose:** Establish the formal threat model for a fully compromised AI worker process, catalog all attack surfaces and ambient authority risks, establish explicit inherited descriptor allowlists, and define the complete set of operating-system-enforced security requirements.
* **Main Deliverables:**
  * **AI Worker Threat Model ([`docs/security/worker-threat-model.md`](security/worker-threat-model.md)):**
    - Threat actor profile under full Arbitrary Code Execution (ACE) without Python cooperative constraints.
    - Attack surface catalog across host filesystem access, network exfiltration, process tampering/signaling, resource exhaustion (fork-bombs, memory pressure), and direct capability bypass.
    - Explicit inherited file descriptor allowlist: FD 0 (IPC socket stream, strictly prohibiting `SCM_RIGHTS` descriptor smuggling), FD 1 (`/dev/null`), FD 2 (`/dev/null` or non-terminal pipe; prohibited from inheriting interactive terminal `Stdio::inherit()` to eliminate `TIOCSTI` terminal injection); mandatory `close_range(3, ~0U, 0)`.
    - Honest accounting of current host security controls (DAC permissions, POSIX ACLs, AppArmor, Yama ptrace restrictions).
    - Clarification that `PR_SET_DUMPABLE(0)` prevents external processes from tracing the worker, while Seccomp, Yama, and PID namespaces prevent the worker from tracing external processes.
    - Clear distinction between temporary development paths and deployment-independent runtime paths.
  * **Worker Security & Sandbox Requirements ([`docs/security/worker-sandbox-requirements.md`](security/worker-sandbox-requirements.md)):**
    - 10 formal security requirements (SEC-REQ-01 through SEC-REQ-10).
    - Confinement-Before-Execution Invariant: Essential confinement must be established externally before untrusted Python code, imports, or native extensions execute.
    - Prohibition of worker self-reporting trust: External deterministic verification via procfs (`/proc/<pid>/status`) complemented by trusted launcher sync-pipe confirmation.
    - Filesystem partitioning: Default-deny host VFS, read-only whitelist on runtime & Python stdlib, restricted writable scratch directory with aggregate storage quotas (`RLIMIT_FSIZE` bounds individual files only).
    - Network disconnection by default (`CLONE_NEWNET` or Seccomp socket blocks).
    - Seccomp-BPF policy: Syscall allowlist, thread creation (`CLONE_THREAD`), signal delivery syscalls, and multi-thread synchronization (`SECCOMP_FILTER_FLAG_TSYNC`).
    - Resource controls: Evaluation of Cgroup v2 (`pids.max`, `memory.max`, `cpu.max`) with explanation of the POSIX `RLIMIT_NPROC` per-UID trap; strict mode refuses startup if mandatory controls are unavailable.
    - Evaluation of Landlock LSM ABI compatibility: Runtime probed as ABI v4 (Linux 6.8 baseline; ABI v5 from 6.10; ABI 8 TSYNC available from Linux 7.0); single-threaded launcher remains baseline to ensure compatibility with kernels lacking ABI 8, with TSYNC as an optional capability when probed.
    - PID namespace creation and `/proc` semantics: child-entry invariant via fork into unshared PID namespace and private procfs instance mounting.
    - Evaluation of a dedicated native trusted launcher (`aurora-worker-launcher`).
* **Relevant Documents:**
  * Threat Model: [`docs/security/worker-threat-model.md`](security/worker-threat-model.md)
  * Sandbox Requirements: [`docs/security/worker-sandbox-requirements.md`](security/worker-sandbox-requirements.md)
  * Milestone 10a Plan: [`docs/plans/m10/m10a-plan.md`](plans/m10/m10a-plan.md)

---

### Sub-milestone M10b: Sandbox Architecture and Design
* **Status:** Complete
* **Purpose:** Specify the concrete architecture and design of the sandbox subsystem, formalize ADR-004, and design the trusted launcher binary, rootfs construction, Landlock ruleset, Seccomp-BPF filters, cgroup v2 integration, and supervisor lifecycle coordination.
* **Approved Architecture & Deliverables:**
  * **Approved Option C (Hybrid Architecture):** Native Rust Trusted Launcher (`aurora-worker-launcher`) combined with systemd D-Bus transient scope cgroup v2 containment (`memory.max=512M`, `pids.max=32`, `cpu.max=100%`).
  * **Accepted ADR-004 ([`docs/decisions/0004-worker-os-sandboxing-and-process-isolation.md`](decisions/0004-worker-os-sandboxing-and-process-isolation.md)):** Formal decision record establishing Option C, three-tier supervision (`aurora-ai` $\to$ `aurora-worker-launcher` $\to$ Python PID 1), namespace isolation, Landlock ABI v4, progressive Seccomp, and strict safe refusal.
  * **M10b Architecture Specification ([`docs/architecture/m10b-sandbox-design.md`](architecture/m10b-sandbox-design.md)):** Comprehensive 26-section standalone engineering specification consolidating the complete approved sandbox architecture.
  * **M10b Plan Record ([`docs/plans/m10/m10b-plan.md`](plans/m10/m10b-plan.md)):** Permanent record of the approved M10b planning process, workstreams A–H, trade-off evaluations, and acceptance criteria.
  * **Core Architectural Invariants Formalized:**
    - Three-tier supervision hierarchy: Launcher acts as single-threaded reaper proxy, mirroring worker exit codes and terminating signals to `WorkerSupervisor`.
    - Four namespaces: Unprivileged User NS (`CLONE_NEWUSER`), Network NS (`CLONE_NEWNET`, loopback DOWN), PID NS (`CLONE_NEWPID`, worker is PID 1), and independent Mount NS (`CLONE_NEWNS`, private propagation).
    - Minimal rootfs via atomic `pivot_root`: Read-only `/usr`, `/lib`, `/lib64`, `/app`; minimal `/dev` (`/dev/null`, `/dev/zero`, `/dev/urandom`); 128M scratch tmpfs (`noexec`); host detached with `MNT_DETACH`.
    - Procfs `subset=pid`: Hides host telemetry (`/proc/stat`, `/proc/meminfo`); strict mode enforces safe refusal if unsupported.
    - Scoped Landlock ABI v4: Execution restricted strictly and exclusively to `/usr/bin/python3` and dynamic linker.
    - Two-stage Seccomp-BPF: Stage 1 blocks `clone3` (forcing glibc fallback to `clone` with mandatory `CLONE_THREAD`), blocks `io_uring`, blocks `SYS_socket`/`SYS_socketpair`/`SCM_RIGHTS`; Stage 2 permanently seals `execve`/`execveat` with `TSYNC` post-bootstrap via `aurora_seal`.
    - Python trusted bootstrap: Invoked as `python3 -I -S -B /app/worker/bootstrap.py`; loads `aurora_seal` via modern `importlib.util` APIs; registers PID 1 SIGTERM handler before sending `HandshakeResponse`.
    - Authoritative 7-stage FD ownership manifest: Immediate launcher closure of FD 0 post-fork; `close_range(10, UINT_MAX, 0)` post-pivot purge; staged closure of FDs 3, 4, 5, 6–9; zero host descriptor leakage.
    - Two-way parent-death protection: Worker arms `PR_SET_PDEATHSIG(SIGKILL)` after credential drops, exchanges `TOKEN_ARMED`/`TOKEN_CONTINUE` with launcher, closing the fork-to-prctl race.
    - Preservation of M9 IPC and lifecycle contracts: 512 KiB framing, 200 ms EOF $\to$ 300 ms SIGTERM $\to$ SIGKILL escalation ladder.
* **Relevant Documents:**
  * ADR-004: [`docs/decisions/0004-worker-os-sandboxing-and-process-isolation.md`](decisions/0004-worker-os-sandboxing-and-process-isolation.md)
  * Architecture Specification: [`docs/architecture/m10b-sandbox-design.md`](architecture/m10b-sandbox-design.md)
  * Milestone 10b Plan: [`docs/plans/m10/m10b-plan.md`](plans/m10/m10b-plan.md)
  * Threat Model: [`docs/security/worker-threat-model.md`](security/worker-threat-model.md)
  * Sandbox Requirements: [`docs/security/worker-sandbox-requirements.md`](security/worker-sandbox-requirements.md)


---

### Sub-milestone M10c: Sandbox Implementation
* **Status:** Complete & Accepted (Phases 1–4 Complete & Accepted — Phase 4 Gates 0–3, 4a, 4b, & 4c Formally Accepted; Gate 4c Accepted 2026-12-19)
* **Purpose:** Implement the sandbox launcher, supervisor integration, procfs verification, and runtime isolation controls without regressing existing M1–M9 vertical slice capabilities or IPC contracts.
* **Completed Deliverables (Phases 1–3 & Phase 4 Gates 0–3, 4a, 4b, 4c):**
  * **Phase 1:** Native Rust launcher (`crates/aurora-worker-launcher`) implementing rootless namespaces (`CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWNS`, `CLONE_NEWPID`), UID/GID mapping, `pivot_root` minimal rootfs with `procfs` `subset=pid`, 5-set capability purge, `NoNewPrivs`, pre-exec `PR_SET_DUMPABLE(0)`, two-way `pdeath` sync, and `SIGTERM`-forwarding proxy reaper (`tests/launcher_isolation_tests.rs`).
  * **Phase 2:** Version-aware Landlock (ABI v4 baseline with v5/v6/v8 probing), MDWE (`PR_SET_MDWE`), and Seccomp-BPF Stage 1 syscall filtering (`tests/landlock_seccomp_tests.rs`).
  * **Phase 3 (Accepted / Complete — 2026-12-07 @ `0bd9183a9a94d2f119d085ef09c3d9a8f692c8b4`):** `WorkerSupervisor` launcher integration, `--sandbox-root` lifecycle, cgroup startup gate (FD 4), atomic binary FD 3 sync frames + `pidfd`/procfs identity verification, bounded stderr drain thread, and `CgroupManager` (`zbus` `systemd >= 253` transient scopes + delegated cgroup v2 subtrees) with `Strict` default and `--permissive` fallback (`tests/phase3_sync_protocol_tests.rs`, `tests/supervisor_sandbox_lifecycle_tests.rs`). Verified by workspace suite (`299 passed, 0 failed, 2 ignored`), Clippy (zero warnings), formatting checks, `git diff --check`, and individual CloudLab live host acceptance runs of `test_host_live_systemd_strict_scope_and_limits_enforcement` (`1 passed, 0 failed, 0 ignored`, exit `0`, `~/aurora-m10c-logs/systemd-live-20261207-092847.log`) and `test_host_live_delegated_subtree_containment_and_cleanup` (`1 passed, 0 failed, 0 ignored`, exit `0`, `~/aurora-m10c-logs/delegated-live-20261207-093620.log`).
  * **Phase 4 Gates 0–2:** Gate 0 architecture/plan documentation updates (`m10c-plan.md`, `m10b-sandbox-design.md`), Gate 1 native sealing extension (`worker/aurora_seal.c`, `worker/Makefile`, `.gitignore`), and Gate 2 isolated Python bootstrap (`worker/bootstrap.py`, `worker/main.py` `--stdio-ipc`, `worker/test_bootstrap.py`).
  * **Phase 4 Gate 3 — Trusted Launcher and Application Bundle (Formally ACCEPTED — 2026-12-11):** Accepted based on the final independent, read-only descriptor lifecycle audit dated 11 December 2026 (`0` Critical/High/Medium defects). Verified: fixed FD 3, FD 4, and FD 5 contracts (including reserved FD 4 in `--permissive`, `--gate-ready-fd >= 10`, pre-launch open-FD checks, and duplicate singleton rejection); parent-death protocol across FDs 6–9; rootfs and pre-exec descriptor purge ordering (`purge_fds_except(10, preserve_fds)` -> `arm_and_handshake()` -> `purge_fds_except(3, preserve_fds)`); exact 5-file worker bundle allowlist (`__init__.py`, `bootstrap.py`, `aurora_seal.so`, `main.py`, `protocol.py`); nonblocking `O_PATH | O_NOFOLLOW` + `fstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` special-file and identity validation + `pread` ELF64 verification; canonical `/usr/lib/aurora-ai/worker` root ownership vs. explicitly staged dev bundle trust boundaries; and fail-closed failure/readiness boundaries (`tests/gate3_bundle_rootfs_tests.rs`).
    - *Verification Evidence:* `cargo test -p aurora-worker-launcher` (`91 passed, 0 failed, 0 ignored`), `make -C worker test` (`51 passed, 0 failed, 1 skipped` due to container already enforcing `PR_GET_NO_NEW_PRIVS == 1`), `cargo clippy -p aurora-worker-launcher --all-targets -- -D warnings` (0 warnings), `rustfmt --check`, and `git diff --check` passed.
    - *Non-Blocking Follow-Up Hardening (Low / Informational):* isolated single-FD closed-descriptor E2E subtests (`0`, `2`, `3`, strict `4`, `5` individually) plus an E2E `--permissive` binary launch omitting `--cgroup-gate-fd`; optional strict rejection of combined `--strict`/`--permissive` toggles; note that the launcher reaper parent preserves caller-leaked FDs `>= 10` until exit while the worker child purges them; and unprivileged canonical `uid == 0` checks verified via non-root paths, `/tmp` refusal, and direct stat helper checks.
  * **Phase 4 Gate 4a — Configuration, Application Bundle Resolution, and CLI Wiring (Formally ACCEPTED — 2026-12-11):** Accepted based on the final independent, read-only review dated December 11, 2026 (`0` Critical/High/Medium defects) against implementation baseline `8dfb809c47d9b6fb451561ed6ebffad8bd28c6a2` with Gate 4a working-tree changes (`crates/aurora-ai/src/{config.rs,main.rs,supervisor.rs}`). Verified: authoritative explicit `SupervisorConfig::app_dir` (never falls back), deterministic auto-discovery order (`<exe_dir>/worker-bundle` $\to$ `<exe_dir parent>/worker-bundle` via `Path::parent()` $\to$ `/usr/lib/aurora-ai`, failing closed on malformed higher-priority candidates), no production `working_dir` fallback, separate `LauncherProbe` explicit `app_dir` behaviour, preliminary 5-file layout validation, `resolve_launcher_path()` executable preflight validation, and `--app-dir <PATH>` CLI wiring.
    - *Verification Evidence:* `cargo test -p aurora-ai -- --test-threads=1` (**224 passed, 0 failed, 2 ignored** pre-existing host-only tests), `cargo clippy -p aurora-ai --all-targets -- -D warnings` (0 warnings), modified-file `rustfmt --edition 2021 --check` passed, and `git diff --check` passed.
    - *Non-Blocking Follow-Up Hardening (Low / Informational):* trailing-slash symlink handling under POSIX `lstat` (mitigated in production by Gate 3's component-wise `O_NOFOLLOW`), effective-UID executable permission semantics (`access(X_OK)` vs `faccessat(..., AT_EACCESS)` when `ruid != euid`), CLI diagnostic/test-coverage refinements (rejecting/diagnosing flag-like `--app-dir` values and explicit assertions for symlinked/non-regular `worker/` entries and direct `resolve_app_dir()` wrapper checks), and documented last-value-wins duplicate `--app-dir` CLI convention.
  * **Phase 4 Gate 4b — Production Launcher Integration, FD5 Sealing Barrier, and Shared Startup Deadline (Formally ACCEPTED — 2026-12-14):** Accepted based on the final independent, read-only corrective audit dated December 14, 2026 (**Verdict: PASS**, 0 Critical/High/Medium defects) against acceptance baseline `83197c0bb2a55b1dfdb2c72b97c0f457c6784d9a` with Gate 4b implementation and corrective patch changes in the working tree (`crates/aurora-ai/src/{ipc.rs,supervisor.rs,sync_client.rs}`). Verified: explicit `--mode production` launcher invocation (keeping `LauncherProbe` and `LegacyUnconfinedCommand` separate); production `resolve_app_dir()` bundle resolution with no `working_dir` fallback; bidirectional FD 5 `UnixStream::pair()` transport; exact `0x01` $\to$ `0x02` $\to$ `0x03` $\to$ clean EOF sealing protocol; Event 2c pre-seal identity, exe, status, cgroup, and `Seccomp_filters` baseline capture; Event 3c independent post-seal `NoNewPrivs == 1`, `Seccomp == 2`, and `Seccomp_filters` increment check; shared `handshake_timeout` deadline across FD 3, FD 5, and FD 0 IPC; partial-frame IPC buffering (`read_bounded_line_buffered`) and trailing kernel-buffered data rejection (`MSG_PEEK | MSG_DONTWAIT`); strict no-`Ready` invariant for exited/unsealed workers; distinct transient-exit vs. `BootstrapSealFailed` recovery classification; zero restart-budget burn on startup `Interrupted` cancellation; and preserved M9 no-replay and four-stage shutdown/cleanup guarantees.
    - *Verification Evidence:* `aurora-ai` suite (**236 passed, 0 failed, 2 ignored** pre-existing host-only VM tests), `make -C worker test` (**51 passed, 0 failed, 1 expected environment-dependent skip** under host `PR_GET_NO_NEW_PRIVS == 1`), **4 passed** focused corrective tests in the final audit, `cargo clippy -p aurora-ai --all-targets -- -D warnings` (0 warnings), `rustfmt --edition 2021 --check`, and `git diff --check` passed.
    - *Non-Blocking Follow-Up Hardening (Low):* `pidfd` polling errors should eventually propagate as inspection/I/O failures rather than being treated as confirmed process death, and additional full-path process-exit race coverage may be worthwhile.
  * **Phase 4 Gate 4c — End-to-End Sandbox Integration and Live Production-Launch Verification (Formally ACCEPTED — 2026-12-19):** Completed via the single authorized integration test file `crates/aurora-ai/tests/m10c_end_to_end_sandbox_tests.rs` (SHA-256 `cfeecf89f2dc9f063661291dcb29a5defcec39ba17106c17081337cdc3699533`). **No production Rust, Python, C, launcher, or security-policy changes were made for Gate 4c.** Exercised the full production chain (`aurora-ai` `WorkerSupervisor` $\to$ `aurora-worker-launcher --mode production` $\to$ isolated `worker/bootstrap.py` `-I -S -B` $\to$ native `worker/aurora_seal.so` `PR_SET_DUMPABLE(0)` + Seccomp Stage 2 `TSYNC` $\to$ `worker/main.py` FD 0 IPC and all 4 capabilities), bundle/launcher validation failures, 10 FD 5 / Event 2c/3c sealing-barrier failures, Stage 2 `execve`/`execveat` `SIGSYS` and `SYS_seccomp` `EPERM`, process/IPC failures and `SIGTERM` startup cancellation, and recovery budget / no-replay / FD & thread invariance.
    - *CloudLab Host Environment:* kernel `6.8.0-149-generic`, systemd `255.4-1ubuntu8.19`, Python `3.12.3`, GCC `13.3.0`, Rust/Cargo `1.100.1`, cgroup v2 with CPU, memory, and PID controllers.
    - *Verification Evidence:* `make -C worker clean all verify-abi test` (**52 passed, 0 failed**); `cargo build -p aurora-worker-launcher` (succeeded); `cargo test -p aurora-ai --no-run` (succeeded, including Gate 4c executable); `cargo test -p aurora-ai --test m10c_end_to_end_sandbox_tests -- --test-threads=1` (**6 passed, 0 failed, 2 ignored**); live systemd test `test_gate4c_host_live_systemd_strict_production_containment_and_stress` (**1 passed, 0 failed**, verifying strict production containment, resource limits, stress scenarios, and cleanup); live delegated cgroup v2 test `test_gate4c_host_live_delegated_strict_production_containment_and_stress` (**1 passed, 0 failed**, final successful run inside a dedicated transient systemd scope with `OOMPolicy=continue` and `Delegate=yes`, verifying strict launcher containment, CPU throttling, PID/thread saturation limits, controlled memory OOM, OOM telemetry, worker cgroup cleanup, delegated parent preservation, and existing sibling preservation).
    - *Interrupted Initial Delegated Attempt (Factual Note):* An initial tmux-based delegated attempt terminated with status `143` during the controlled OOM phase. The kernel confirmed the intended worker-group OOM, but the test runner was also terminated. The successful final run used the dedicated transient systemd scope; no independently proven root cause is claimed for the initial termination.
    - *Final Cleanup Evidence:* No remaining `aurora-worker-*` cgroups, no remaining Aurora worker/bootstrap processes, no remaining delegated test systemd scope, no leftover worker units; four stale temporary directories from interrupted attempts were inspected and removed; the final delegated test log reports `1 passed, 0 failed`.
    - *Milestone Disposition:* Phase 4 and Milestone 10c are Complete & Accepted with no Gate 4d or further M10c implementation gates. M10d (adversarial testing and security audit) remains planned; M10c completion does not claim independent production security certification.
* **Reference Plan:** [`docs/plans/m10/m10c-plan.md`](plans/m10/m10c-plan.md)

---

### Sub-milestone M10d: Adversarial Testing and Security Audit
* **Status:** Technical Work Complete — Environments A, B, C, D & Criterion 9 Complete (`main` @ `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08`); **Ready for Maintainer Acceptance** (pending explicit formal sign-off)
* **Purpose:** Execute a comprehensive adversarial security test harness from inside the confined worker process to rigorously verify all SEC-REQ requirements, remediate confirmed weaknesses, perform strict live cgroup verification on CloudLab, and produce the final security audit report.
* **Completed Work (Distinguishing Container/Mock vs. Actual CloudLab Live Evidence):**
  * **Environment A (Container / Non-Destructive Adversarial Verification — Complete 2026-12-21):** Disposable adversarial worker verification and empirical Python 3.12+ syscall inventory (non-destructive container/permissive evidence, distinct from CloudLab strict live runs).
  * **Environment B (Container / Non-Destructive Remediation — Complete 2026-12-21):** Implemented remediations for `F-01`–`F-11` and Decision 6 (delegated empty-root contract, default-deny Seccomp Stage 1/2 allowlists, nonblocking `turn_timeout`, CloudLab 3-scope harness, `tmpfs_scratch_bytes` wiring + `statvfs` check, terminal output sanitization, CLI/IPC/call_id hardening, private RO `tmpfs` bundle copy with pure-Rust SHA-256/`ctime`, and `HardLinkRejected` $\to$ `PERMISSION_DENIED`) with non-destructive container/mock verification.
  * **Environment C (Actual CloudLab VM Strict Live Verification — Complete 2026-12-22):**
    - *Host & Revision:* `hp098.utah.cloudlab.us`, Ubuntu 24.04.5 LTS, `Linux 6.8.0-149-generic`, systemd `255.4`, branch `m10d-cloudlab-verification`, Git HEAD `4ed786cf1c2e49ef871bea7c23850f3973d7f8d7`.
    - *Build Evidence (CloudLab):* Worker native build passed; worker Python tests **52 passed**; Cargo workspace test build passed; Cargo integration test compilation passed.
    - *Live Batch:* `batch-20261222T144110Z-12827` — **PASS** (**6 passed, 0 failed**, all 6 cleanup outcomes **`CLEAN`**, **0** automatic retries; exit code `0` for all 6 tests):
      1. `adv_e4_direct_launcher_wtermsig_verification` (`delegated`, exit `0`, `CLEAN`)
      2. `adv_e4_live_five_cycle_abnormal_teardown_and_cleanup` (`delegated`, exit `0`, `CLEAN`)
      3. `test_gate4c_host_live_delegated_strict_production_containment_and_stress` (`delegated`, exit `0`, `CLEAN`)
      4. `test_host_live_delegated_subtree_containment_and_cleanup` (`delegated`, exit `0`, `CLEAN`)
      5. `test_gate4c_host_live_systemd_strict_production_containment_and_stress` (`systemd`, exit `0`, `CLEAN`)
      6. `test_host_live_systemd_strict_scope_and_limits_enforcement` (`systemd`, exit `0`, `CLEAN`)
    - *Preserved Prior Live Evidence:* Previous successful `ADV-E1` and `ADV-E3` evidence preserved without rerunning either test.
    - *Evidence Paths:* `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/` and `/users/ai_os/aurora-m10d-logs/env-c-batch-20261222T144110Z/final-diagnostics.txt`.
    - *Final Host State:* Delegated root `cgroup.procs` empty; `cgroup.events` `populated=0`, `frozen=0`; `cpu`, `memory`, `pids` available and enabled; no descendant cgroups; no external sentinel; no active Aurora runner/watchdog/worker scopes; no lock owner or quarantine marker.
    - *Boundary Qualification:* Actual CloudLab live evidence above is separate from container/mock Environment A/B verification. This record makes **no** claim of independent third-party security certification or reproducible-build attestation.
  * **Environment D & Criterion 9 (Complete — 2026-12-22, `main` @ `13a0eaf3054561cd419f12aa9c3861d8eb0a1c08`):** Consolidated audit report at [`docs/audit-m10d.md`](audit-m10d.md) covering architecture, methodology, source-verified Stage 1/2 Seccomp comparison (`F-02`/`TQ-05`), `F-01`–`F-11`, Decision 6, `F-12`, residual risks, fail-closed guarantees, full probe evidence matrix (`ADV-A1`–`ADV-H1` separating Env A/B container/permissive vs. Env C CloudLab strict live), Section 13 criteria review, and final commit validation (`clippy` 0 warnings, `rustfmt --edition 2021 --check` pass, `make -C worker test` `51 passed, 1 skipped`, `bash -n` pass, `git diff --check` pass; `shellcheck` unavailable).
* **Remaining Requirement Before Formal M10d Acceptance:**
  * Explicit maintainer sign-off on [`docs/audit-m10d.md`](audit-m10d.md) acknowledging the documented caveats (Criterion 3 raw `syscall_inventory.json` and Criterion 6 raw Env A/B logs / prior `ADV-E1`/`ADV-E3` batch IDs/log paths not stored in-repo; non-cgroup probes retained as Env A/B container/permissive evidence; `shellcheck` unavailable; 1 expected Python skip under container `PR_GET_NO_NEW_PRIVS == 1`). No third-party certification or reproducible-build attestation is claimed.
* **Reference Plan & Audit Report:** [`docs/plans/m10/m10d-plan.md`](plans/m10/m10d-plan.md), [`docs/audit-m10d.md`](audit-m10d.md)
