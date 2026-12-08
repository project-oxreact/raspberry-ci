# Raspberry CI (`rci`)

**Self-hosted, glass-box CI/CD with a Dynamic Frontier DAG scheduler, native GPU access across 6 OS/architecture targets, built-in envelope-encrypted secrets, and cryptographic SHA-256 + Ed25519 auditability — in a single static binary.**

No Kubernetes. No Redis. No PostgreSQL. No HashiCorp Vault. No hidden YAML magic.

---

## Why Raspberry CI?

Most CI systems trade away transparency, hardware access, or operational simplicity:

- **No Black Box (Glass-Box Execution):** Every action—including platform plumbing (`sys.checkout`, workspace cloning, cache hydration, vault secret leases, GPU device binding, scheduler frontier decisions, and service teardowns)—is an explicit, inspectable, SHA-256 hash-chained and Ed25519-signed record.
- **Zero-Wait Dynamic Frontier Scheduling:** Pipelines never stall on coarse stage barriers. Inspired by `dynamod`'s parallel startup engine, steps enter the active dispatch frontier the instant their dependency edges (`requires`, `wants`, `after`, `before`, named milestones), readiness probes, and GPU slot requirements are satisfied.
- **Native GPU Access on Trusted Hardware:** Runners use OS-native process supervision (`cgroups v2`, POSIX `setpgid` + APFS `clonefile(2)`, Windows Job Objects + ReFS) with runtime `dlopen` GPU probing—giving builds direct, unvirtualized access to CUDA, ROCm, Vulkan, Metal, DirectX 12, and DirectML without container/VM overhead or hard-linked vendor SDKs.
- **Self-Hosted First (Single Binary + One Data Directory):** `rci-server` embeds **SQLite (WAL mode)**, a **local filesystem Content-Addressable Store (CAS)**, an **internal Ed25519 Root CA**, an **`XChaCha20-Poly1305` encrypted secret vault**, and the **functional operator dashboard (`rci-ui`)**.
- **100% API / CLI / UI Parity:** The web console has zero private endpoints—every view consumes the exact same public REST, SSE, and NDJSON APIs as the `rci` CLI, presented in a dense, utilitarian engineering aesthetic (Dark `#0B0D0F` & Paper Light `#F5F6F7`, keyboard-first navigation).

---

## Architecture Overview

```text
+-------------------------------------------------------------------------+
|                        Operator & Git Surfaces                          |
|   rci-ui (Embedded Web Console)  |  rci CLI  |  Git Forges & Webhooks   |
+------------------------------------+------------------------------------+
                                     | REST / SSE / NDJSON
+------------------------------------v------------------------------------+
|                   rci-server (Single Self-Hosted Binary)                |
|  - Dynamic Frontier & GPU-Slot Scheduler (O(out-degree) relaxation)     |
|  - Immutable Audit Ledger (SQLite WAL append-only triggers + Ed25519)   |
|  - Built-In Encrypted Vault (XChaCha20-Poly1305 per-secret DEK + KEK)   |
|  - Internal Ed25519 Root CA & Runner Broker                             |
|  - Local Filesystem CAS (blobs/sha256/ + atomic staging)                |
+------------------------------------+------------------------------------+
                                     | Enrolled Runners (Ed25519 certs)
+------------------------------------v------------------------------------+
|                 6-Target Trusted Runner Fleet (rci-runner)              |
|  Linux   x86_64 / aarch64  (cgroups v2 / setpgid + CUDA/ROCm/Vulkan)    |
|  macOS   x86_64 / aarch64  (setpgid + APFS clonefile + Metal/MPS)       |
|  Windows x86_64 / aarch64  (Job Objects + ReFS + DX12/CUDA/DirectML)    |
+-------------------------------------------------------------------------+
```

### Core Capabilities

| Pillar | Capabilities |
| :--- | :--- |
| **Dynamic Frontier Scheduler** | Pure TOML (`pipeline.toml`), Kahn cycle detection with exact cycle paths, critical path prioritization, `requires` / `wants` (soft-dep degradation) / `after` / `before` / named milestones (`step:milestone`), service readiness probes (`tcp-port`, `http`, `exec`, `rci-notify`), reverse-dependency service teardown, OTP supervision groups (`one-for-one`, `one-for-all`, `rest-for-one`), and audited pure-TOML dynamic fan-out (`capabilities = ["emit-subgraph"]`). |
| **Zero-Black-Box Auditability** | Per-run SHA-256 hash chain stored in SQLite with `BEFORE UPDATE`/`BEFORE DELETE` abort triggers, Ed25519 signatures on every event and step attestation, direct `argv` execution (no hidden shell wrappers), full environment provenance (`pipeline.toml`, `step.env`, `runner.default`, `sys.gpu.bind`, `vault:name@vN` HMAC commitment), Merkle-framed NDJSON logs, SLSA v1.0 `.intoto.jsonl` bundle export & offline verification, and run-to-run diffing (`rci diff`) including GPU driver drift. |
| **Built-In Encrypted Vault** | Envelope encryption: fresh 256-bit random DEK per secret version encrypted with `XChaCha20-Poly1305` + authenticated AAD (`rci-secret-v1:{scope}:{name}:{version}`), wrapped by a 256-bit KEK (`0600` keyfile or Argon2id `m=64MiB, t=3, p=4`). Rotating the master key re-wraps DEKs without re-encrypting payloads. Step-scoped leases live only in locked runner RAM (`mlock` + `zeroize`) and are scrubbed at the runner edge via Aho-Corasick (raw, Base64, URL-safe Base64, percent-encoded) before logs ever leave the machine. |
| **6-Target GPU Runner** | Runtime `dlopen` GPU telemetry (`libnvidia-ml` / `nvml.dll`, Linux DRM/ROCm sysfs, macOS Metal) so binaries run identically on GPU workstations and headless CPU-only nodes. Exclusive and shared GPU slot leasing with explicit `FRONTIER (WAITING: gpu_slot[api] on os/arch)` trace reporting. |
| **Functional Operator Console** | SolidJS + TypeScript static bundle compiled directly into `rci-server`. Includes Live Frontier DAG + Gantt waterfall, Step X-Ray Drawer, in-browser WebCrypto SHA-256 + Ed25519 Chain Verifier, 6-Target GPU Fleet Matrix with audited Cordon/Drain controls, and Built-In Vault & Run Diff Console. |

---

## Repository Layout

```text
raspberry-ci/
├── Cargo.toml                 # Rust workspace manifest
├── crates/
│   ├── rci-core/              # TOML compiler, Dynamic Frontier scheduler, GPU slot matcher,
│   │                          # SQLite WAL ledger, XChaCha20 vault, local CAS, run diff
│   ├── rci-proto/             # Shared REST/SSE/NDJSON DTOs, Ed25519 Root CA, Merkle logs, webhooks
│   ├── rci-runner/            # 6-target native runner, dlopen GPU probe, edge scrubber, local engine
│   ├── rci-server/            # Single-binary control plane embedding rci-ui, SQLite, CAS, vault
│   └── rci-cli/               # `rci` operator CLI
├── ui/                        # SolidJS + TypeScript functional web dashboard (embedded in rci-server)
└── examples/
    ├── engine-gpu-ci.toml     # Cross-platform 6-target GPU pipeline
    └── local-demo.toml        # Local frontier demo (services, soft deps, milestones, emit-subgraph)
```

---

## Building from Source

### Prerequisites

- **Rust** (stable toolchain with Edition 2024 support, `rustc >= 1.85`)
- **Bun** (or Node.js + npm) to build the embedded `rci-ui` static bundle

### Build Steps

```bash
# 1. Build the embedded operator console (`ui/dist/`)
cd ui
bun install
bun run build
cd ..

# 2. Build all binaries (`rci-server`, `rci-runner`, `rci`)
cargo build --workspace --release

# 3. Run the unit & deterministic simulation test suite
cargo test --workspace
```

The compiled binaries are placed in `target/release/`:
- `target/release/rci-server` — Self-hosted control plane (with embedded web UI)
- `target/release/rci-runner` — Native 6-target GPU runner daemon
- `target/release/rci` — Operator CLI

---

## Quick Start

### Option A: Self-Hosted Server + Embedded Runner + Web Console

```bash
# Initialize data directory (SQLite WAL DB, local CAS, Ed25519 Root CA, vault key, enrollment token)
./target/release/rci-server --data-dir ./.rci-data init

# Start the control plane with an embedded host runner
./target/release/rci-server --data-dir ./.rci-data serve --bind 127.0.0.1:8443 --embedded-runner
```

Open **`http://127.0.0.1:8443`** in your browser to use the operator console (shortcuts: `j`/`k` step selection, `/` search, `f` frontier filter, `l` logs, `a` audit ledger, `c` copy exact `rci` command).

### Option B: Run Pipelines Locally (Zero-Server Continuity)

Developers can execute any `pipeline.toml` locally using the exact same Dynamic Frontier engine, local SQLite WAL audit ledger, and native host runner:

```bash
# Run the local demo pipeline (service readiness, soft wants, milestones, dynamic fan-out, teardown)
./target/release/rci --local run examples/local-demo.toml

# Inspect the local run's DAG, step manifest, Merkle logs, and cryptographic audit chain
./target/release/rci --local frontier <run-id>
./target/release/rci --local inspect <run-id>:compile-and-discover
./target/release/rci --local logs <run-id>:compile-and-discover --structured
./target/release/rci --local audit <run-id>
./target/release/rci --local verify <run-id>
```

### Option C: Enroll Dedicated 6-Target GPU Runners

```bash
# Inspect detected OS/arch, supervision driver, workspace FS, and GPUs
./target/release/rci-runner probe

# Enroll with a one-time token from `rci-server init` or `rci-server token`
./target/release/rci-runner join http://<server>:8443 --token <one-time-token>

# Start the runner daemon
./target/release/rci-runner run
```

---

## Pure TOML Pipeline Example (`pipeline.toml`)

```toml
[pipeline]
name = "engine-gpu-ci"
schema_version = 1

[step.postgres]
kind = "service"
target = { os = "linux", arch = "aarch64" }
exec = ["postgres", "-D", "/var/lib/postgresql/data"]
[step.postgres.readiness]
type = "tcp-port"
port = 5432
interval_ms = 200
timeout_ms = 15000

[step.warm-cache]
kind = "task"
target = { os = "linux", arch = "x86_64" }
exec = ["rci-cache-prefetch", "--lockfile", "Cargo.lock"]

[step.build-linux-x64]
kind = "task"
target = { os = "linux", arch = "x86_64" }
exec = ["cargo", "build", "--release", "--locked"]
[step.build-linux-x64.dependencies]
wants = ["warm-cache"]

[step.vulkan-compute-tests]
kind = "task"
target = { os = "linux", arch = "x86_64" }
exec = ["cargo", "nextest", "run", "--test", "vulkan_compute"]
[step.vulkan-compute-tests.resources]
gpu = 1
gpu_api = "vulkan"
gpu_vram_min = "4GiB"
gpu_exclusive = true
[step.vulkan-compute-tests.secrets]
allow = ["test_dataset_token"]
[step.vulkan-compute-tests.dependencies]
requires = ["build-linux-x64", "postgres"]
```

See [examples/engine-gpu-ci.toml](examples/engine-gpu-ci.toml) and [examples/local-demo.toml](examples/local-demo.toml) for complete examples.

---

## CLI & Public API Parity

Every UI view consumes only the public REST/SSE/NDJSON endpoints:

| Operation | HTTP Endpoint | `rci` CLI Command |
| :--- | :--- | :--- |
| Submit & watch a run | `POST /v1/runs` | `rci run <pipeline.toml> [--local] [--watch]` |
| Inspect DAG & live frontier | `GET /v1/runs/{id}/frontier` (`text/event-stream`) | `rci frontier <run-id> [--watch] [--json]` |
| X-Ray step manifest & GPU binding | `GET /v1/runs/{id}/steps/{step}/manifest` | `rci inspect <run-id>:<step>` |
| Stream Merkle-framed logs | `GET /v1/runs/{id}/steps/{step}/logs` (`application/x-ndjson`) | `rci logs <run-id>:<step> [--structured]` |
| Explain dep / GPU slot wait reasons | `GET /v1/runs/{id}/steps/{step}/trace` | `rci trace <run-id>:<step>` |
| Query immutable audit ledger | `GET /v1/runs/{id}/audit?actor=&type=` | `rci audit <run-id> [--format jsonl]` |
| Export & verify SLSA `.intoto.jsonl` | `GET /v1/runs/{id}/bundle.intoto.jsonl` | `rci verify <run-id> [--bundle file]` |
| Diff two runs (argv, env, GPU driver) | `GET /v1/diff?a={runA}&b={runB}` | `rci diff <runA> <runB>` |
| Manage built-in encrypted secrets | `POST/GET/DELETE /v1/vault/secrets/{name}` | `rci secret set\|list\|rotate\|delete\|audit` |
| Control 6-target GPU fleet | `GET /v1/fleet/runners` + `POST .../cordon\|drain` | `rci fleet list\|cordon\|drain\|uncordon` |
| Git forge webhooks | `POST /v1/webhooks/{github\|gitlab\|forgejo\|git}` | — |
| Online SQLite WAL snapshot backup | `POST /v1/admin/backup` | `rci admin backup` |

---

## Data Directory Layout

A full self-hosted deployment stores all state under a single directory (`--data-dir`):

```text
<data-dir>/
├── rci.db            # Embedded SQLite WAL (runs, DAGs, append-only audit_events, vault_secrets)
├── vault.key         # 256-bit Vault KEK (0600) — or use --passphrase (Argon2id)
├── ledger.key        # Ed25519 audit ledger signing key (0600)
├── ca/               # Internal Ed25519 Root CA for runner certificates
├── cas/
│   ├── blobs/sha256/ # Content-addressed logs, workspace snapshots, .intoto.jsonl bundles
│   └── tmp/          # Atomic staging
└── backups/          # Online SQLite snapshot backups (`rci admin backup`)
```

---

## Elastic AWS Overflow Capacity (Optional)

When jobs queue up and your on-prem runners are busy, `rci-server` can optionally launch temporary **EC2** runners (`linux/x86_64` and `linux/aarch64` Graviton in `eu-north-1`) and terminate them once the queue drains. AWS is strictly overflow: the scheduler always prefers online on-prem runners over elastic ones, and the feature is **off by default**.

### Built-In Cost & Safety Guards
- **On-Demand default (`aws.market = "on-demand"`), optional Spot (`aws.market = "spot"`):** Projects on the Paid plan of the new AWS experience deny `CreateFleet`, Spot, and IAM Roles Anywhere via a managed SCP, so `rci-server` defaults to On-Demand `ec2:RunInstances` across price-ordered 16-vCPU `4xlarge` pools (`c7g.4xlarge` `$0.619/h` -> `c8g.4xlarge` `$0.681/h` on `linux/aarch64`; `c7i.4xlarge` `$0.764/h` -> `c7a.4xlarge` `$0.879/h` on `linux/x86_64`), with hard caps of `max_instances = 2` and `max_vcpus = 32` enforced in code (counting in-flight launches). Spot (`CreateFleet`) is available on unrestricted AWS accounts.
- **Run-level runner affinity:** Steps for the same target within a run automatically pin to one runner (override with `affinity = "<key>"` or opt out with `affinity = "none"`), preventing multi-step tracks from splitting across machines. If a pinned runner is lost, the group restarts from its root steps elsewhere.
- **2-minute scale-up grace period** so brief bursts absorbed by on-prem runners never launch instances (steps waiting on an online pinned runner are not counted as unmet demand).
- **10-minute idle scale-down** (cordon first, re-verify idle, terminate via EC2, remove ephemeral runner from fleet).
- **Anti-leak backstops:** startup reconciliation against `rci:managed=true` tags, 15-minute launch timeout, 6-hour max lifetime, `InstanceInitiatedShutdownBehavior=terminate`, an independent on-instance systemd watchdog if the control plane goes offline, and a `$30`/month AWS Budgets alert.
- **IMDSv2 Spot interruption handling:** when running Spot on an unrestricted account, elastic runners poll `spot/instance-action` and rebalance recommendations; on interruption, the server cordons the runner and restarts the affected group elsewhere.

### Enabling Elastic Overflow
1. **Tailscale:** create an ACL tag (e.g. `tag:rci-elastic`) restricted to reaching your `rci-server` port, and mint a reusable, ephemeral, pre-authorized auth key with that tag.
2. **AWS project (`eu-north-1`):** deploy [deploy/aws/elastic-runners.yaml](deploy/aws/elastic-runners.yaml) passing SHA-256 pinned GitHub Release runner binaries (creates the two launch templates, egress-only security group, least-privilege instance role/profile, empty Secrets Manager secret, control-plane IAM policy, and dedicated `ControlPlaneUser` with no console access and no key in the template; IAM Roles Anywhere remains optional for unrestricted accounts). Apply the companion `$30`/month budget in `deploy/aws/budget.json`.
3. **Secret value & Pi credentials:** store your Tailscale auth key in the stack's Secrets Manager secret, create an out-of-band access key for `ControlPlaneUserName` (`aws iam create-access-key`), and save it to `~/.aws/credentials` (`chmod 600`) on the Pi (or configure IAM Roles Anywhere via `aws_signing_helper` on an unrestricted account).
4. **Build and run `rci-server` with the optional `aws-ec2` feature** (default builds stay lean on a Raspberry Pi):
   ```bash
   cargo build -p rci-server --release --features aws-ec2
   cp deploy/aws/elastic.example.toml /path/to/elastic.toml
   # Edit elastic.toml: set enabled = true, server_url, and launch_template_id outputs
   ./target/release/rci-server --data-dir ./.rci-data serve \
     --bind 0.0.0.0:8443 \
     --elastic-config /path/to/elastic.toml
   ```

See [deploy/aws/README.md](deploy/aws/README.md) for the full setup guide, enrollment token trade-offs, credential options, and Phase 2 baked AMI design.

---

## License

Licensed under the **BSD 3-Clause License**. See [LICENSE](LICENSE) for details.
