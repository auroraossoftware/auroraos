# Aurora OS

**Aurora OS is an experimental, open-source, AI-native desktop operating system built on top of the Linux kernel.**

The goal of Aurora is to make **AI a first-class system service** rather than another application running on top of the operating system. Instead of every application implementing its own AI features, Aurora provides shared AI capabilities through a secure system service that applications and system components can use when authorized.

---

## Current Status

**Stage:** Experimental vertical-slice prototype under active development — **Milestones 1–9 Complete; Milestone 10 in Progress (M10a, M10b, and M10c Phases 1–3 Complete)**

Aurora OS has moved beyond initial architecture sketches into a working Rust and Python prototype. Expect incomplete features, changing APIs, and breaking changes; the project is **not yet production-ready**.

### Milestone Summary

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **M1–M2** | Workspace skeleton, `v1` IPC contracts (`aurora-protocol`), daemon supervision (`aurora-ai`) | **Complete** |
| **M3–M6** | Default-deny `PolicyEngine`, `CapabilityDispatcher`, and 4 read-only capabilities (`sys.cpu.read`, `sys.memory.read`, `proc.list`, `fs.file.read`) | **Complete** |
| **M7–M8** | Adversarial security tests, M8 system audit, proposal flood limit (`20`/turn), and latency/memory baselines | **Complete** |
| **M9** | Anonymous `socketpair` IPC on FD 0 ([ADR-003](docs/decisions/0003-socketpair-ipc-transport.md)), `PR_SET_PDEATHSIG(SIGKILL)`, bounded lazy recovery, 4-stage shutdown | **Complete** |
| **M10a–M10b** | Worker threat model, `SEC-REQ-01`–`10`, Option C sandbox architecture, and accepted [ADR-004](docs/decisions/0004-worker-os-sandboxing-and-process-isolation.md) | **Complete** |
| **M10c (Phases 1–3)** | `aurora-worker-launcher` (namespaces, `pivot_root`, `subset=pid`, caps purge, MDWE, Landlock, Seccomp Stage 1), FD 3 sync, `CgroupManager` | **Complete** |
| **M10c (Phase 4)** | Isolated Python bootstrap (`worker/bootstrap.py` under `-I -S -B`), `aurora_seal` Stage 2 `execve` seal, sandboxed Python E2E tests | **Remaining** |
| **M10d** | Inside-the-sandbox adversarial penetration testing and Milestone 10 security audit | **Planned** |

### Implemented Today

* **Core System Daemon (`aurora-ai`):** Rust daemon (`crates/aurora-ai`) implementing `WorkerSupervisor`, deterministic default-deny `PolicyEngine`, `CapabilityRegistry`, `CapabilityDispatcher`, `CallerIdentity`, `CgroupManager`, and a CLI runner.
* **Versioned Internal IPC (`aurora-protocol`):** Language-agnostic `v1` NDJSON protocol (`crates/aurora-protocol`) over anonymous `socketpair` file descriptors (FD 0) with 512 KiB per-frame byte limits, proposal flood limits (default 20 proposals/turn), `PR_SET_PDEATHSIG(SIGKILL)`, bounded lazy recovery (3 consecutive failures), non-replay of interrupted turns, and a 4-stage shutdown ladder (`EOF` -> `SIGTERM` -> `SIGKILL` -> `waitpid`).
* **Four Read-Only MVP Capabilities:**
  * `sys.cpu.read` — host CPU metrics via `/proc/stat`
  * `sys.memory.read` — host memory metrics via `/proc/meminfo`
  * `proc.list` — bounded process listing (`1..=50`, default `10`) via `/proc/<pid>/comm` and `/proc/<pid>/status`
  * `fs.file.read` — sandboxed file reads via Linux `openat2` (`BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV`), strict syntactic path validation, and a 64 KiB read cap
* **OS-Enforced Worker Sandbox Foundation (`aurora-worker-launcher`, M10c Phases 1–3):**
  * **Phase 1:** Rootless Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWNS`, `CLONE_NEWPID`), UID/GID mapping to container `1000`, `pivot_root` minimal rootfs with read-only bind mounts and `128 MiB` `noexec` `/tmp` scratch, private `procfs` (`subset=pid`), 5-set capability purge, `NoNewPrivs`, pre-exec `PR_SET_DUMPABLE(0)`, two-way `pdeath` sync, and `SIGTERM`-forwarding proxy reaper.
  * **Phase 2:** Version-aware Landlock (ABI v4 baseline with v5/v6/v8 probing) scoping execution to `/usr/bin/python3` and the dynamic linker, MDWE (`PR_SET_MDWE`), and Seccomp-BPF Stage 1 syscall filtering.
  * **Phase 3:** `WorkerSupervisor` launcher integration, `--sandbox-root` lifecycle, cgroup startup gate (FD 4), binary FD 3 sync frames + `pidfd`/procfs identity anchoring, bounded stderr drainage, and `CgroupManager` supporting `systemd >= 253` transient scopes (via `zbus`) and delegated cgroup v2 subtrees (`Strict` default; `--permissive` opt-out).
* **Prototype Performance Baselines ([`docs/performance-baselines-m8.md`](docs/performance-baselines-m8.md)):** Measured over 24,000 turns on the deterministic stub (excluding neural inference): `0.061 ms` median latency (`noop`), `0.141 ms` (`policy_denial`), `0.209 ms` (`sys.cpu.read`), `0.185 ms` (`sys.memory.read`), `0.171 ms` (`fs.file.read` 128 B), and `1.164 ms` (`proc.list` 10), with daemon `VmRSS` steady at `2.7–2.9 MiB`.

### Remaining & Current Limitations

* **M10c Phase 4 & M10d:** `worker/bootstrap.py` and `aurora_seal` Stage 2 sealing are not yet built, so M10c launcher/supervisor lifecycle tests currently run against the in-tree `aurora-dummy-probe` binary rather than the Python worker.
* **Deterministic Worker Stub (No Neural Models Yet):** `worker/main.py` simulates intent formulation and response synthesis deterministically; no LLM or neural inference runtime is integrated yet.
* **Public Desktop IPC Deferred:** `client/aurora_cli.py` is an M1 skeleton; public D-Bus client APIs and desktop integration are deferred.

See [`docs/roadmap.md`](docs/roadmap.md) for the full milestone breakdown and verification history.

---

## Quickstart, Building & Testing

### Prerequisites

* **OS:** Linux kernel supporting unprivileged user namespaces, `openat2`, Landlock (ABI v4+), MDWE (`PR_SET_MDWE`), Seccomp-BPF, and `procfs` `subset=pid`. Full strict cgroup containment requires `systemd >= 253` or a writable delegated cgroup v2 subtree.
* **Tooling:** Rust toolchain (`cargo`) and Python 3 (`unittest`). No paid services are required.

### Build & Run

```bash
# Build all workspace crates (aurora-ai, aurora-protocol, aurora-worker-launcher, aurora-dummy-probe)
cargo build --workspace

# Inspect aurora-ai CLI options (--request, --caller, --unauthorized, --anonymous, --permissive, etc.)
cargo run -p aurora-ai -- --help

# Exercise the Phase 3 sandboxed launcher + probe harness in permissive mode (for container/dev environments without cgroups)
cargo run -p aurora-ai -- --permissive --test-probe-harness ./target/debug/aurora-dummy-probe --request "check cpu"
```

> **Note:** Running `aurora-ai --request ...` without `--test-probe-harness` currently times out waiting for the FD 5 boot acknowledgement until M10c Phase 4 (`worker/bootstrap.py`) is implemented. End-to-end capability turns against the Python worker stub (`worker/main.py`) are exercised by the M5–M9 integration suites below.

### Run Tests

```bash
# Python worker unit & adversarial framing tests
python3 -m unittest discover -s worker

# End-to-end capability vertical-slice tests (Python worker stub + Rust daemon)
cargo test -p aurora-ai --test m5_end_to_end_flow_tests
cargo test -p aurora-ai --test m6c_file_capability_tests

# Full Rust workspace test suite (host-dependent live cgroup tests are #[ignore] by default)
cargo test --workspace
```

---

## Architecture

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

---

## Repository Structure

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
│   └── aurora-worker-launcher/         # Native OS sandbox launcher + aurora-dummy-probe harness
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

## Documentation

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

---

## Contributing

Aurora is an active learning and systems-engineering project. Contributions, ideas, architectural criticism, and technical discussion are welcome as the project matures.

Before contributing significant code, please read:

1. [`docs/roadmap.md`](docs/roadmap.md)
2. [`docs/vertical-slice-prototype-design.md`](docs/vertical-slice-prototype-design.md)
3. [`docs/decisions/README.md`](docs/decisions/README.md)

The goal is not simply to add functionality, but to build a coherent operating system that remains understandable and maintainable.

---

## Minimum Viable Product

The first Aurora MVP is intentionally small and focused on proving the core architectural thesis:

> **A Linux desktop service can provide AI capabilities through a shared, default-deny, OS-isolated system boundary.**

### Remaining for MVP Completion

* Python isolated bootstrap and Stage 2 `execve` seal (`M10c` Phase 4)
* Inside-the-sandbox adversarial testing and Milestone 10 security audit (`M10d`)
* Public D-Bus interface and active CLI client integration

### Explicitly Out of Scope for the MVP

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

## Vision & Core Principles

Today's operating systems treat AI largely as an application or an online service. Aurora explores a different model where a shared, permission-controlled AI layer sits inside the operating system:

```text
Traditional OS                          Aurora OS
──────────────                          ─────────
Applications                            Applications / System Services / Aurora UI
├── AI feature                                        │
├── AI feature                                        ▼
└── AI feature                                Aurora AI Service (Policy + Sandbox)
        │                                             │
     Internet                                         ▼
                                              AI Model / Backend ──▶ Linux
```

Aurora aims to make this layer **modular**, **secure**, **private** (local-first), **open**, **maintainable**, and **AI-native**.

### 1. Linux, Not a New Kernel

Aurora builds on top of the Linux kernel rather than replacing it, leveraging Linux's process management, memory management, filesystems, networking, hardware support, drivers, security, and scheduling.

### 2. AI as a System Service

AI is provided by a central `aurora-ai` service behind a defined boundary so applications do not duplicate AI infrastructure and underlying models can be swapped without changing application interfaces.

### 3. Security and Privacy First

Aurora treats security and privacy as architectural requirements: minimize privileges, enforce default-deny permissions, isolate untrusted workers at the OS level, prefer local processing, avoid unnecessary telemetry, and make any external AI usage explicit.

### 4. Prefer Existing Infrastructure

Aurora builds on existing Linux infrastructure (kernels, drivers, filesystems, `systemd`/cgroups v2, namespaces, Landlock, Seccomp-BPF, `openat2`, desktop tooling) and focuses engineering only on what differentiates Aurora.

### 5. Maintainability Over Novelty

A feature should not become part of the operating system simply because it is technically possible. Every major architectural addition should answer:

> **Why does this belong in the operating system?**

---

## What Aurora Is & Is Not

* **Aurora is intended to become** a Linux-based desktop platform with a standard Linux foundation, an Aurora-specific system layer, a shared AI service, secure IPC, modular AI backends, and strong privacy and security boundaries.
* **Aurora is not intended to initially be** a new kernel, a from-scratch Linux distribution, a replacement for existing Linux apps, an AI model company, a collection of unrelated AI apps, a custom programming language, or a cloud-only OS.

---

## Development, Model, Privacy & Security Philosophy

### Build in Layers & Make Failures Predictable

Aurora is built incrementally with clear layer boundaries, small working prototypes, stable public interfaces, minimal privileged code, and graceful degradation:

> **AI must enhance the operating system, not become a single point of failure for it.**

### AI Model Abstraction

The AI service separates application APIs from inference providers so local models (small or large depending on hardware) or optional cloud providers can be swapped without changing application contracts.

### Privacy & Security Model

Local processing with zero external transmission is the default. When external AI services are eventually supported, users should be able to see what data is sent, where, why, and to which service.

At the OS level, Aurora relies on Linux security mechanisms—rootless namespaces, `pivot_root`, `procfs` `subset=pid`, Landlock LSM, MDWE, Seccomp-BPF, cgroup v2 limits, anonymous `socketpair` IPC with strict FD hygiene, `openat2` path containment, and deterministic default-deny policy evaluation—documented in [`docs/security/worker-threat-model.md`](docs/security/worker-threat-model.md) and [`docs/decisions/README.md`](docs/decisions/README.md).

---

## Long-Term Vision

Potential future capabilities (not current commitments) include system-wide AI assistance, natural-language system interaction, context-aware workflows, local and optional cloud AI providers, AI-assisted system administration, application integration APIs, intelligent search, automation, accessibility features, privacy-preserving personal context, and an Aurora application ecosystem.

---

## License and Attribution

Aurora OS is licensed under the Apache License, Version 2.0 (`Apache-2.0`). See [LICENSE](LICENSE) for the complete license text and [NOTICE](NOTICE) for project attribution, trademark, and upstream identity notices. Third-party dependencies remain subject to their respective licenses.

* **Official Website:** [https://auroraos-website.pages.dev](https://auroraos-website.pages.dev)
* **Official Source Repository:** [https://github.com/auroraossoftware/auroraos](https://github.com/auroraossoftware/auroraos)

---

## The Goal

Aurora OS is ultimately an experiment in a simple question:

> **What would an operating system look like if AI were designed as a fundamental system capability from the beginning?**

Aurora aims to explore that question without throwing away the decades of engineering already present in Linux.

<div align="center">

**Build on Linux. Keep AI modular. Protect the user. Prefer simplicity. Document the reasoning.**

</div>
