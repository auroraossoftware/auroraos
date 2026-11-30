# Aurora OS

**Aurora OS is an experimental, open-source, AI-native desktop operating system built on top of the Linux kernel.**

The goal of Aurora is to make **AI a first-class system service** rather than another application running on top of the operating system.

Instead of every application implementing its own AI features, Aurora provides shared AI capabilities through a secure system service that applications and system components can use when authorized.

---

## Current Status

**Stage:** Active prototype development — **Milestones 1–9 Complete; Milestone 10 in Progress (M10a, M10b, and M10c Phases 1–3 Complete)**

Aurora OS has moved beyond initial architecture sketches into a working vertical-slice prototype in Rust and Python. It should still be treated as **experimental and not production-ready**, with several planned layers still under construction.

### Implemented Today

* **Core System Daemon (`aurora-ai`):** Rust daemon (`crates/aurora-ai`) implementing `WorkerSupervisor`, a default-deny deterministic `PolicyEngine`, `CapabilityRegistry`, `CapabilityDispatcher`, `CallerIdentity`, `CgroupManager`, and a CLI runner.
* **Versioned Internal Worker IPC (`aurora-protocol`):** Language-agnostic `v1` NDJSON protocol (`crates/aurora-protocol`) running over anonymous connected Unix `socketpair` file descriptors (FD 0, [ADR-003](docs/decisions/0003-socketpair-ipc-transport.md)) with 512 KiB per-frame byte limits, proposal flood limits (default 20 proposals/turn), `PR_SET_PDEATHSIG(SIGKILL)`, bounded lazy recovery (3 consecutive failures), non-replay of interrupted turns, and a 4-stage shutdown ladder (`EOF` -> `SIGTERM` -> `SIGKILL` -> `waitpid`).
* **Four Read-Only MVP Capabilities:**
  * `sys.cpu.read` — host CPU metrics via `/proc/stat`
  * `sys.memory.read` — host memory metrics via `/proc/meminfo`
  * `proc.list` — bounded process listing via `/proc/<pid>/comm` and `/proc/<pid>/status`
  * `fs.file.read` — sandboxed file reads via Linux `openat2` (`BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV`), strict pre-normalization path validation, and a 64 KiB size cap
* **OS-Enforced Worker Sandboxing Foundation (`aurora-worker-launcher`, M10c Phases 1–3):**
  * **Phase 1 (Launcher Isolation):** Native Rust launcher (`crates/aurora-worker-launcher`) establishing rootless Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWNS`, `CLONE_NEWPID`), UID/GID mapping to container `1000`, `pivot_root` minimal rootfs with read-only bind mounts and a `128 MiB` `noexec` `/tmp` scratch, private `procfs` (`subset=pid`), 5-set capability purge, `NoNewPrivs`, pre-exec `PR_SET_DUMPABLE(0)`, two-way `pdeath` sync, and `SIGTERM`-forwarding proxy reaping.
  * **Phase 2 (Kernel Security Enforcement):** Version-aware Landlock (ABI v4 baseline with v5/v6/v8 probing) scoping execution to `/usr/bin/python3` and the dynamic linker, MDWE (`PR_SET_MDWE`), and Seccomp-BPF Stage 1 syscall filtering.
  * **Phase 3 (Supervisor & Cgroup v2 Integration):** `WorkerSupervisor` launcher integration, `--sandbox-root` lifecycle, cgroup startup gate (FD 4), binary FD 3 sync frames + `pidfd`/`procfs` identity anchoring, bounded stderr drainage, and `CgroupManager` supporting `systemd >= 253` transient scopes (via `zbus`) and delegated cgroup v2 subtrees, with `Strict` mode as default and explicit `--permissive` opt-out for environments without cgroups.
* **System Audit & Performance Baselines:** Completed end-to-end M8 audit ([`docs/audit-m8.md`](docs/audit-m8.md)) and empirical latency/memory baselines ([`docs/performance-baselines-m8.md`](docs/performance-baselines-m8.md)).

### Remaining / Current Limitations

* **M10c Phase 4 (Next):** Isolated Python bootstrap (`worker/bootstrap.py` under `python3 -I -S -B`), native `aurora_seal` C extension for post-exec `PR_SET_DUMPABLE(0)` re-lock and Seccomp Stage 2 (`execve`/`execveat` seal), and end-to-end sandboxed Python worker verification. Currently, M10c launcher/supervisor integration tests exercise the in-tree `aurora-dummy-probe` harness while `worker/main.py` runs the M5–M9 flow.
* **M10d (Planned):** Adversarial penetration testing from inside the confined worker and the Milestone 10 security audit.
* **Deterministic Worker Stub (No Neural Models Yet):** `worker/main.py` is a deterministic Python stub simulating intent formulation and synthesis; no LLM or neural inference backend is integrated yet.
* **Public Desktop IPC Deferred:** `client/aurora_cli.py` is an M1 skeleton; public D-Bus client APIs and desktop environment integration are deferred.

See [`docs/roadmap.md`](docs/roadmap.md) for the full milestone breakdown and verification history.

---

## Vision

Today's operating systems treat AI largely as an application or an online service.

Aurora explores a different model:

### Traditional OS

```text
Applications
├── AI feature
├── AI feature
└── AI feature
        │
     Internet
```

### Aurora OS

```text
Applications ────────┐
                     │
System Services ─────┤
                     │
Aurora UI ───────────┤
                     ▼
              Aurora AI Service
                     │
                     ▼
              AI Model / Backend
                     │
                     ▼
                   Linux
```

The operating system should provide a **shared, permission-controlled AI layer** that applications can use without each application needing to build its own AI infrastructure.

Aurora aims to make this layer:

* **Modular** — Components can be replaced without redesigning the entire system.
* **Secure** — Applications should only receive the permissions and data they actually need.
* **Private** — Local processing should be preferred whenever practical.
* **Open** — Built primarily from open-source software and open standards.
* **Maintainable** — Avoid unnecessary custom infrastructure when existing Linux components solve the problem well.
* **AI-native** — AI is designed into the operating system architecture rather than added as an afterthought.

---

# Core Principles

## 1. Linux, Not a New Kernel

Aurora is built on top of the Linux kernel.

The project does **not** attempt to replace Linux with a custom kernel.

Linux already provides decades of engineering in:

* Process management
* Memory management
* Filesystems
* Networking
* Hardware support
* Security
* Drivers
* Scheduling

Aurora's purpose is to build a higher-level operating-system experience around these capabilities.

---

## 2. AI as a System Service

AI should not be duplicated inside every application.

Aurora provides a central **Aurora AI Service** (`aurora-ai`) that applications and system components can communicate with through a defined interface, while keeping untrusted AI reasoning isolated behind a strict policy and capability boundary.

This creates a stable boundary between:

```text
Applications
     │
     ▼
Operating-System Services
     │
     ▼
AI Functionality
     │
     ▼
AI Models & Inference Engines
```

The underlying model should be replaceable without requiring applications to change how they use AI.

---

## 3. Security and Privacy First

AI services can potentially access highly sensitive information.

Aurora therefore treats **security and privacy as architectural requirements**, rather than features to add later.

The project aims to:

* Minimize service privileges
* Use explicit, default-deny permissions
* Isolate untrusted worker components at the OS level
* Prefer local processing
* Avoid unnecessary telemetry
* Make external/cloud AI use explicit
* Prevent applications or workers from automatically receiving unrestricted system context

---

## 4. Prefer Existing Infrastructure

Aurora should not reinvent components that Linux already provides well.

Where practical, the project builds on existing technologies for:

* Kernels
* Drivers
* Filesystems
* Package management
* Service management (e.g., `systemd` / cgroups v2)
* Authentication
* Security (Linux namespaces, Landlock, Seccomp-BPF, `openat2`)
* Desktop infrastructure

Aurora-specific engineering focuses on the parts that actually differentiate the project.

---

## 5. Maintainability Over Novelty

Aurora is intended to remain understandable years after its initial development.

A feature should not become part of the operating system simply because it is technically possible.

Every major architectural addition should answer:

> **Why does this belong in the operating system?**

---

# What Aurora Is

Aurora is intended to become a Linux-based desktop platform with:

* A standard Linux foundation
* An Aurora-specific system layer
* A shared AI service
* Secure inter-process communication
* AI-enabled system functionality
* Conventional Linux application support
* Modular AI backends
* Strong privacy and security boundaries

---

# What Aurora Is Not

Aurora is **not** intended to initially be:

* A new operating-system kernel
* A Linux distribution built entirely from scratch
* A replacement for every existing Linux application
* An AI model company
* A collection of unrelated AI applications
* A custom programming language
* A cloud-only operating system

The first versions deliberately remain small.

---

# Architecture

The architecture (see [ADR-001](docs/decisions/0001-core-daemon-and-worker-runtime-architecture.md)–[ADR-004](docs/decisions/0004-worker-os-sandboxing-and-process-isolation.md) and [`docs/architecture/m10b-sandbox-design.md`](docs/architecture/m10b-sandbox-design.md)) separates the trusted core daemon from the untrusted, OS-sandboxed AI worker:

```text
┌──────────────────────────────────────────────────────────┐
│                 User Applications / CLI                  │
│             (Public D-Bus IPC — Deferred)                │
└────────────────────────────┬─────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────┐
│                aurora-ai Core Daemon (Rust)              │
│                                                          │
│  PolicyEngine • CapabilityDispatcher • WorkerSupervisor  │
│  Capability Providers (sys.cpu, sys.memory, proc, fs)    │
└────────────────────────────┬─────────────────────────────┘
                             │ Anonymous socketpair (FD 0)
                             │ + Cgroup v2 / FD 3 Sync
                             ▼
┌──────────────────────────────────────────────────────────┐
│          aurora-worker-launcher (Trusted Sandbox)        │
│                                                          │
│  User/Net/Mount/PID NS • pivot_root • Landlock • Seccomp │
└────────────────────────────┬─────────────────────────────┘
                             │ Isolated PID 1 Worker
                             ▼
┌──────────────────────────────────────────────────────────┐
│               AI Worker Runtime (Python Stub)            │
│                                                          │
│  Deterministic Reasoning Stub (Real LLM Backend Planned) │
└────────────────────────────┬─────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────┐
│                  Linux Userspace & Kernel                │
└──────────────────────────────────────────────────────────┘
```

> **Note:** Public D-Bus application IPC, live neural model backends, and Phase 4 Python bootstrap sealing (`worker/bootstrap.py` / `aurora_seal`) are not yet integrated; see **Current Status** above.

---

# Minimum Viable Product

The first Aurora MVP is intentionally small and focused on proving the core architectural thesis:

> **A Linux desktop service can provide AI capabilities through a shared, default-deny, OS-isolated system boundary.**

## MVP Scope & Progress

* **Implemented in Prototype:**
  * `aurora-ai` core system daemon with deterministic `PolicyEngine` and `CapabilityDispatcher`
  * Versioned private IPC contract (`aurora-protocol`) over anonymous `socketpair`
  * Four read-only capabilities (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`)
  * Deterministic Python worker stub (`worker/main.py`)
  * Native OS sandbox launcher (`aurora-worker-launcher`) and cgroup v2 `CgroupManager` (M10c Phases 1–3)
  * Automated Rust and Python unit, integration, adversarial, and baseline benchmark suites
* **In Progress / Remaining for MVP Completion:**
  * Python isolated bootstrap and Stage 2 `execve` seal (M10c Phase 4)
  * Inside-the-sandbox adversarial testing and Milestone 10 security audit (M10d)
  * Public D-Bus interface and active CLI client integration

## Explicitly Out of Scope for the MVP

* Custom Linux kernel development
* A complete custom desktop environment
* A full application store
* Dozens of AI features
* Training a large AI model
* Replacing existing Linux applications
* Advanced hardware-specific optimization
* Distributed AI infrastructure
* Unnecessary custom package-management infrastructure

---

# Repository Structure

```text
auroraos/
│
├── Cargo.toml                          # Rust workspace manifest
├── Cargo.lock
├── README.md
│
├── crates/
│   ├── aurora-protocol/                # Versioned daemon <-> worker IPC contract (v1)
│   ├── aurora-ai/                      # Core daemon, policy engine, providers, cgroups, supervisor
│   └── aurora-worker-launcher/         # Native OS sandbox launcher + dummy probe harness
│
├── worker/                             # Deterministic Python worker stub and protocol/worker tests
│   ├── main.py
│   ├── protocol.py
│   ├── test_protocol.py
│   ├── test_worker.py
│   └── test_adversarial.py
│
├── client/                             # Minimal M1 CLI test client skeleton (D-Bus deferred)
│   └── aurora_cli.py
│
└── docs/
    ├── roadmap.md                      # Living implementation roadmap & milestone history (M1–M10)
    ├── vertical-slice-prototype-design.md
    ├── internal-worker-protocol.md
    ├── audit-m8.md
    ├── performance-baselines-m8.md
    ├── benchmarks/
    │   └── m8_baseline.json
    ├── architecture/
    │   └── m10b-sandbox-design.md
    ├── architecture-variants/
    │   └── architecture-v1
    ├── security/
    │   ├── worker-threat-model.md
    │   └── worker-sandbox-requirements.md
    ├── plans/
    │   └── m10/
    │       ├── m10a-plan.md
    │       ├── m10b-plan.md
    │       └── m10c-plan.md
    └── decisions/
        ├── README.md
        ├── 0001-core-daemon-and-worker-runtime-architecture.md
        ├── 0002-capability-and-permission-architecture.md
        ├── 0003-socketpair-ipc-transport.md
        └── 0004-worker-os-sandboxing-and-process-isolation.md
```

---

# Documentation

| Document | Purpose |
| :--- | :--- |
| [`docs/roadmap.md`](docs/roadmap.md) | Living implementation roadmap, scope qualifications, and milestone progress |
| [`docs/vertical-slice-prototype-design.md`](docs/vertical-slice-prototype-design.md) | End-to-end vertical slice prototype design |
| [`docs/internal-worker-protocol.md`](docs/internal-worker-protocol.md) | Private daemon ↔ worker IPC protocol specification (v1) |
| [`docs/architecture/m10b-sandbox-design.md`](docs/architecture/m10b-sandbox-design.md) | Option C worker OS sandbox architecture and design specification |
| [`docs/security/worker-threat-model.md`](docs/security/worker-threat-model.md) | AI worker threat model and attack surface analysis |
| [`docs/security/worker-sandbox-requirements.md`](docs/security/worker-sandbox-requirements.md) | Formal worker security and sandbox requirements (`SEC-REQ-01`–`10`) |
| [`docs/audit-m8.md`](docs/audit-m8.md) | Milestone 8 system audit and risk inventory |
| [`docs/performance-baselines-m8.md`](docs/performance-baselines-m8.md) | Milestone 8 latency and memory baseline report |
| [`docs/decisions/README.md`](docs/decisions/README.md) | Architecture Decision Records (ADR-001 through ADR-004) |

Architectural decisions are documented in [`docs/decisions/`](docs/decisions/README.md) when they have meaningful long-term consequences.

---

# Building and Testing

Aurora OS is developed on Linux using standard Rust (`cargo`) and Python 3 tooling:

```bash
# Build all workspace crates (aurora-ai, aurora-protocol, aurora-worker-launcher)
cargo build --workspace

# Inspect aurora-ai CLI options
cargo run -p aurora-ai -- --help

# Run the Python worker test suite
python3 -m unittest discover -s worker

# Run the Rust workspace test suite
cargo test --workspace
```

> **Environment Note:** `aurora-ai` defaults to `Strict` sandbox mode, which requires Linux `systemd >= 253` or a writable delegated cgroup v2 subtree for cgroup containment. In containerized environments without cgroups, pass `--permissive` to `aurora-ai` to opt out of cgroup containment while keeping Phase 1/2 launcher isolation active. Host-dependent live cgroup tests in `supervisor_sandbox_lifecycle_tests` are marked `#[ignore]` by default.

---

# Development Philosophy

Aurora is being developed as a long-term systems-engineering project.

The project therefore follows a few important rules.

## Build in Layers

Do not build the entire operating system at once.

Each layer should have:

* A clear responsibility
* A defined interface

---

## Prove Ideas Before Scaling Them

A small working prototype is more valuable than a large architecture that has never been tested.

---

## Keep Interfaces Stable

Applications should depend on Aurora's public interfaces rather than implementation details.

---

## Minimize Privileged Code

The more privileges a component has, the more carefully it must be designed and isolated.

---

## Make Failures Predictable

AI services can fail, models can become unavailable, and hardware can be insufficient.

Aurora should continue functioning as a normal operating system when AI functionality is unavailable.

> **AI must enhance the operating system, not become a single point of failure for it.**

---

# AI Model Philosophy

Aurora is **not tied to a single AI model**.

The AI service is designed around an abstraction between applications and the underlying inference system.

Conceptually:

```text
Application
     │
     ▼
Aurora AI API
     │
     ▼
AI Provider Interface
     │
     ├── Local Model
     ├── Another Local Model
     └── Optional Cloud Provider
```

This allows Aurora to evolve as models and hardware improve.

A small model may be appropriate for a low-power machine, while a more capable model could be used when sufficient hardware is available.

The operating-system interface should not need to change simply because the underlying model changes.

---

# Privacy Model

Aurora's preferred model is:

```text
Local Processing
       ↓
No External Transmission
       ↓
Maximum Privacy
```

External AI services may eventually be supported, but they should be explicitly controlled.

A user should be able to understand:

* What information is being sent
* Where it is being sent
* Why it is being sent
* Which service is processing it

> **Privacy should be an architectural property rather than a marketing promise.**

---

# Security Model

Aurora uses the security mechanisms provided by Linux wherever practical rather than creating unnecessary custom security infrastructure.

Areas currently implemented or in active development include:

* Rootless Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWNS`, `CLONE_NEWPID`)
* `pivot_root` minimal rootfs isolation and `procfs` `subset=pid`
* Landlock LSM, MDWE (`PR_SET_MDWE`), and Seccomp-BPF syscall filtering
* Cgroup v2 resource containment (`memory.max`, `memory.swap.max`, `cpu.max`, `pids.max`)
* Anonymous `socketpair` IPC and strict descriptor hygiene (`FD_CLOEXEC`, `close_range`)
* Kernel-enforced `openat2` path containment for `fs.file.read`
* Deterministic default-deny capability policy gating (`PolicyEngine`)

Security decisions and threat models are documented in [`docs/security/`](docs/security/worker-threat-model.md) and [`docs/decisions/README.md`](docs/decisions/README.md).

---

# Development Environment

Aurora is developed using free and open-source tooling wherever reasonably possible.

The development workflow supports:

* Linux development environments
* Reproducible builds
* Automated testing
* Git-based version control
* CI where practical
* Virtualized or cloud-based testing when appropriate

> No mandatory paid service should be required to build the core project.

---

# Project Status

Aurora OS is an **experimental project under active development**.

Expect:

* Incomplete features (including M10c Phase 4 Python bootstrap sealing, M10d audit, real LLM inference backends, and public D-Bus IPC)
* Changing APIs
* Architectural experimentation
* Breaking changes
* Evolving documentation

> **The project should not yet be considered production-ready.**

---

# Contributing

Aurora is currently primarily a learning and development project.

Contributions, ideas, architectural criticism, and technical discussion are welcome as the project matures.

Before contributing significant code, please read:

1. [`docs/roadmap.md`](docs/roadmap.md)
2. [`docs/vertical-slice-prototype-design.md`](docs/vertical-slice-prototype-design.md)
3. [`docs/decisions/README.md`](docs/decisions/README.md)

The goal is not simply to add functionality, but to build a coherent operating system that remains understandable and maintainable.

---

# Long-Term Vision

The long-term goal is for Aurora to evolve from a prototype into a genuinely useful **AI-native Linux desktop platform**.

Potential future capabilities include:

* System-wide AI assistance
* Natural-language system interaction
* Context-aware workflows
* Local AI models
* Optional cloud AI providers
* AI-assisted system administration
* Application integration APIs
* Intelligent search
* Automation
* Accessibility features
* Privacy-preserving personal context
* An Aurora application ecosystem

> These are future possibilities, not current commitments.

The architecture should be designed so that successful ideas can be added without turning the operating system into an unmaintainable collection of features.

---

# License

Aurora OS is intended to be open-source.

A dedicated `LICENSE` file has not yet been added to the repository; the final licensing structure will be documented there and may distinguish between original Aurora code and third-party components with their respective licenses.

---

# The Goal

Aurora OS is ultimately an experiment in a simple question:

> ## What would an operating system look like if AI were designed as a fundamental system capability from the beginning?

Aurora aims to explore that question without throwing away the decades of engineering already present in Linux.

---

<div align="center">

**Build on Linux. Keep AI modular. Protect the user. Prefer simplicity. Document the reasoning.**

</div>
