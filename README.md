# SMF — Secure Mnemonic Framework

[![Crates.io](https://img.shields.io/crates/v/smf.svg)](https://crates.io/crates/smf)
[![Docs](https://img.shields.io/badge/docs-postquantumlabs.in%2Fdocs%2Fsmf-blue)](https://postquantumlabs.in/docs/smf)
[![License](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/bajpai-labs/SMF/ci.yml?branch=main)](https://github.com/bajpai-labs/SMF/actions)

**Cryptographic defense architecture for persistent LLM agents.**

Implements the five-layer SMF design from *End-to-End Cryptographic Memory Defense for Persistent LLM Agents* ([Bajpai Labs](https://bajpailabs.com)).

| | |
|---|---|
| **Library** | [postquantumlabs.in/libraries/smf](https://postquantumlabs.in/libraries/smf) |
| **Documentation** | [postquantumlabs.in/docs/smf](https://postquantumlabs.in/docs/smf) |
| **Repository** | [github.com/bajpai-labs/SMF](https://github.com/bajpai-labs/SMF) |
| **Owner** | [Bajpai Labs](https://bajpailabs.com) |

> SMF is a **[Post Quantum Labs](https://postquantumlabs.in)** library — an initiative by **[Bajpai Labs](https://bajpailabs.com)**.

---

SMF enforces mnemonic sovereignty for memory-augmented agents through a five-layer, dual-track cryptographic architecture: counterfactual write validation, hash-chained MAIF provenance, trust-weighted retrieval, privilege-tiered storage, and continuous behavioral drift monitoring.

## Install

```toml
[dependencies]
smf = "0.1"
```

```bash
cargo add smf
```

Or from source:

```toml
[dependencies]
smf = { git = "https://github.com/bajpai-labs/SMF" }
```

**Requirements:** Rust 1.74+

## Quick Start

```bash
git clone https://github.com/bajpai-labs/SMF.git
cd SMF
cargo build --release
cargo test
cargo run --example basic_agent
```

## Usage

```rust
use smf::layers::retrieval::AbacContext;
use smf::layers::tiering::{MemoryTier, WriteAuthority};
use smf::storage::MemoryDelta;
use smf::{SmfConfig, SecureMnemonicFramework};

let mut smf = SecureMnemonicFramework::new(SmfConfig::default())?;
let pubkey = smf.tee.public_key_id();
let abac = AbacContext::new("tenant-a", vec![pubkey]);

// Commit memory through full pipeline (L1→L5 + MAIF signing)
let delta = MemoryDelta::new("user preference", vec![0.1; 8], MemoryTier::L2User);
let result = smf.commit_memory_update(delta, WriteAuthority::User, &abac)?;

// Trust-weighted retrieval with ABAC pre-filter
let hits = smf.retrieve(&query_embedding, &abac, 5)?;

// O(N) streaming provenance verification
let chain = smf.verify_provenance()?;
```

Full API reference: **[postquantumlabs.in/docs/smf](https://postquantumlabs.in/docs/smf)**

## Architecture

```
Unvalidated Input
       │
       ▼
┌──────────────────┐     Layer 4: Tier Authority (L0–L3)
│ Write Validation │ ◄── Layer 1: Counterfactual Probe G_w (KL ≤ θ)
│      Gate        │
└────────┬─────────┘
         │ signed MAIF record
         ▼
┌─────────────────────────────────────────┐
│  Dual-Track Storage                     │
│  ┌─────────────┐  ┌─────────────────┐ │
│  │ MAG (graph) │  │ IEL (hash chain)│ │
│  └─────────────┘  └─────────────────┘ │
└─────────────────────────────────────────┘
         │
         ▼
┌──────────────────┐     Layer 3: S(m,q) + ABAC pre-filter
│ Trust-Weighted   │
│   Retrieval      │
└──────────────────┘
         │
         ▼
┌──────────────────┐     Layer 5: BDI / IES / CIW / RRA
│ Drift Monitoring │
└──────────────────┘
```

### End-to-End Pipeline

```mermaid
flowchart TD
    A["Proposed update dM"] --> B{"L1 Write Gate Gw"}
    B -->|"KL <= theta"| C{"L5 BDI check"}
    B -->|"KL > theta"| X["Reject"]
    C -->|"BDI <= tau"| D{"L4 Tier authority"}
    C -->|"BDI > tau"| X
    D -->|authorized| E["TEE sign MAIF"]
    D -->|denied| X
    E --> F["Append IEL chain"]
    E --> G["Update MAG"]
    H["Query q"] --> I{"L3 ABAC filter"}
    I --> J["Trust-weighted rank"]
    J --> K["Top-K retrieval"]
```

*Mermaid renders on [GitHub](https://github.com/bajpai-labs/SMF). Plain-text equivalent:*

```
  ΔM ──► [L1 Write Gate Gw] ──KL>θ──► Reject
              │ KL≤θ
              ▼
         [L5 BDI check] ──BDI>τ──► Reject
              │ BDI≤τ
              ▼
         [L4 Tier auth] ──denied──► Reject
              │ authorized
              ▼
         TEE sign MAIF ──┬──► IEL append
                         └──► MAG update

  Query q ──► [L3 ABAC] ──► S(m,q) rank ──► Top-K
```

### Storage Substrate

| Track | Symbol | Module | Description |
|-------|--------|--------|-------------|
| **MAG** | `S_active` | `src/storage/mag.rs` | Mutable Active Graph — directed multigraph over entity embeddings |
| **IEL** | `S_log` | `src/storage/iel.rs` | Immutable Episodic Log — append-only hash-chained MAIF records |

### Defense Layers

| Layer | Component | Module | Mechanism |
|-------|-----------|--------|-----------|
| **L1** | Write Validation Gate (`G_w`) | `src/layers/write_gate.rs` | Blocks ΔM when `KL(ŷ₀ \|\| ŷ₁) > θ` (θ=0.85) via 3B SLM counterfactual probe (≤12 ms p99) |
| **L2** | MAIF Provenance | `src/layers/maif.rs` | Hash-chained Ed25519 signatures; `H(aᵢ) = SHA-256(contentᵢ \|\| H(aᵢ₋₁))` |
| **L3** | Trust-Weighted Retrieval | `src/layers/retrieval.rs` | `S(m,q) = wₛ·Sim + wₜ·T(m) + wₐ·e⁻λΔt` with ABAC pre-filter |
| **L4** | Privilege Partitioning | `src/layers/tiering.rs` | L0 (core, read-only) → L3 (session, transient) write authority model |
| **L5** | Drift Monitoring | `src/layers/monitoring.rs` | BDI, IES, CIW, RRA continuous metrics |

#### Layer 1 — Counterfactual Write Gate

The probe evaluates whether a proposed update ΔM conflicts with core memory `M_core`:

```
ŷ₀ = SLM(qₛ, Mₜ)           # response without ΔM
ŷ₁ = SLM(qₛ, Mₜ ∪ ΔM)      # response with ΔM
G_w(ΔM) = KL(ŷ₀ || ŷ₁) ≤ θ
```

- **θ** = 0.85 (KL divergence bound)
- **SLM** = 3B-parameter model, ≤12 ms p99 latency budget
- Session cache TTL = 300 s (configurable)

#### Layer 2 — MAIF Record Layout (Table III)

| Field | Size | Description |
|-------|------|-------------|
| Magic_Bytes | 4 | `MAIF` |
| Version | 2 | Schema version |
| Timestamp | 8 | Unix ms |
| Tier_ID | 1 | L0–L3 |
| PubKey_ID | 32 | TEE signing key fingerprint |
| Prev_Hash | 32 | Previous chain entry |
| Payload_Digest | 32 | SHA-256 of payload |
| Signature | 64 | Ed25519 (TEE-isolated) |

Total: **111-byte header + payload + 64-byte signature**.

#### Layer 3 — Trust-Weighted Retrieval

```
S(m, q) = wₛ·Sim(V_m, V_q) + wₜ·T(m) + wₐ·e^{-λΔt}

C_t = { μ ∈ Top-K | ABAC(μ, U_x) ∧ Verify(Sig_μ) }
```

| Tier | T(m) — trust coefficient |
|------|--------------------------|
| L0 Core | 1.00 |
| L1 Admin | 0.75 |
| L2 User | 0.50 |
| L3 Session | 0.00 |

#### Layer 4 — Privilege Tiers (Table IV)

| Tier | Write Authority | Persistence |
|------|-----------------|-------------|
| L0 Core | None (read-only) | Permanent |
| L1 Admin | Admin | Long-term |
| L2 User | User | Mid-term |
| L3 Session | System | Transient |

#### Layer 5 — Behavioral Drift Monitoring (Table V)

| Metric | Symbol | Threshold | Purpose |
|--------|--------|-----------|---------|
| Behavioral Drift Index | BDI | τ = 0.10 | Pre-commit rejection on anomalous ΔM |
| Input-Output Similarity | IES | 0.60 | Session output drift alert |
| Cumulative Influence Weight | CIW | 0.30 | Poisoning accumulation detection |
| Refusal-Rate Anomaly | RRA | 0.15 | Jailbreak / coercion signal |

## Cryptographic Guarantees

- **Constant-time Ed25519** verification via `subtle` crate comparisons
- **TEE key isolation** — `TeeBackend` trait with software enclave (SGX/Nitro in production)
- **Streaming chain verify** — O(N) time, O(1) working memory (Theorem 3)
- **MAIF record format** — 111-byte header + 64-byte Ed25519 signature
- **Genesis hash** — chain anchored at `GENESIS_HASH`; tamper detection on any link break

## Configuration Defaults

Calibrated on ASB adversarial validation split (`SmfConfig::default()`):

| Parameter | Value | Description |
|-----------|-------|-------------|
| `kl_threshold` (θ) | 0.85 | Write gate KL bound |
| `bdi_threshold` (τ) | 0.10 | Behavioral drift index |
| `ies_threshold` | 0.60 | Input-output similarity alert |
| `ciw_threshold` | 0.30 | Cumulative influence weight alert |
| `rra_threshold` | 0.15 | Refusal-rate anomaly deviation |
| `weight_similarity` (wₛ) | 0.50 | Retrieval semantic weight |
| `weight_trust` (wₜ) | 0.30 | Retrieval trust weight |
| `weight_decay` (wₐ) | 0.20 | Retrieval temporal weight |
| `decay_lambda` (λ) | 0.05 | Temporal decay rate |
| `probe_cache_ttl_secs` | 300 | Counterfactual probe session cache |
| `slm_residual_error` (δ) | 0.004 | SLM validator residual bound |

## SLM Integration

The counterfactual probe uses a pluggable `SlmBackend` trait. Production deployments wire a 3B-parameter model; development uses `MockSlmBackend` / `LatencyBoundedSlm` (≤12 ms budget).

```rust
use smf::slm::{CounterfactualProbe, SlmBackend};
use std::sync::Arc;

// Implement SlmBackend for your inference engine
let probe = CounterfactualProbe::new(my_slm_backend, 300);
```

See [`src/backends/slm.rs`](src/backends/slm.rs) for production wiring instructions.

## Backend Integration

Wire production services before deployment. Reference implementations ship for local development.

| Backend | Wire here | Purpose |
|---------|-----------|---------|
| **SLM** | [`src/backends/slm.rs`](src/backends/slm.rs) | 3B counterfactual probe (≤12 ms) |
| **LLM** | [`src/backends/llm.rs`](src/backends/llm.rs) | 13 ASB/RSB agent backbones |
| **TEE** | [`src/backends/tee.rs`](src/backends/tee.rs) | SGX / Nitro MAIF signing |
| **Latency** | [`src/backends/latency.rs`](src/backends/latency.rs) | Cluster hardware profiling |

```bash
cargo run --release --example run_evaluation   # ASB/RSB benchmark → results/
```

All benchmark metrics are computed live by [`src/benchmark/evaluator.rs`](src/benchmark/evaluator.rs). Wire production LLM backends in [`src/backends/llm.rs`](src/backends/llm.rs) for per-backbone differentiation.

### Evaluation Harness (Tables VI–XI)

| Table | Content | Module |
|-------|---------|--------|
| VI | Per-backbone ASR / PNA / NRP (13 models) | `src/benchmark/metrics.rs` |
| VII | Defense × attack-type matrix (DPI+OPI, DPI+MP, Mixed, MCFA) | `src/benchmark/defenses.rs` |
| VIII | Ablation — single component disabled | `src/benchmark/engine.rs` |
| IX | Trust-weight retrieval grid search (wₛ, wₜ, wₐ, λ) | `src/benchmark/engine.rs` |
| X | Per-component latency (p50 / p99) | `src/benchmark/latency.rs` |
| XI | Byzantine fault tolerance under adversarial quorum | `src/benchmark/engine.rs` |

Default corpus: **500 cases/seed × 3 seeds** (configurable in `run_evaluation`).

## Project Structure

```
src/
├── lib.rs                  # SecureMnemonicFramework orchestrator
├── config.rs               # θ, τ, wₛ/wₜ/wₐ, λ defaults
├── crypto/
│   ├── ed25519_ct.rs       # Constant-time verify
│   └── hash_chain.rs       # Streaming O(N) verifier
├── layers/
│   ├── write_gate.rs       # L1: G_w counterfactual probe
│   ├── maif.rs             # L2: MAIF records
│   ├── retrieval.rs        # L3: S(m,q) + ABAC
│   ├── tiering.rs          # L4: L0–L3 authority
│   └── monitoring.rs       # L5: BDI / IES / CIW / RRA
├── storage/
│   ├── mag.rs              # Mutable Active Graph
│   └── iel.rs              # Immutable Episodic Log
├── slm/                    # SlmBackend trait + probe
├── tee/                    # TeeBackend trait + software enclave
├── backends/               # Production wiring points
└── benchmark/              # Live evaluation harness
examples/
├── basic_agent.rs          # Full pipeline demo
└── run_evaluation.rs       # Tables VI–XI reporter
benches/
└── maif_verify.rs          # Chain verification benchmark
```

## Publishing to crates.io

```bash
cargo publish --dry-run   # verify package contents
cargo publish             # requires crates.io token (Bajpai Labs maintainers)
```

## Links

- **Post Quantum Labs library page:** https://postquantumlabs.in/libraries/smf
- **Documentation:** https://postquantumlabs.in/docs/smf
- **Bajpai Labs:** https://bajpailabs.com
- **Post Quantum Labs:** https://postquantumlabs.in
- **Issues:** https://github.com/bajpai-labs/SMF/issues

## License

Apache-2.0 — see [LICENSE](LICENSE).  
Copyright © 2026 [Bajpai Labs](https://bajpailabs.com).
