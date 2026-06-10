# SMF — Secure Mnemonic Framework

Cryptographic defense architecture for persistent LLM agents. Implements the five-layer SMF design from *End-to-End Cryptographic Memory Defense for Persistent LLM Agents* (Bajpai Labs).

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
```

### Storage Substrate

| Track | Symbol | Description |
|-------|--------|-------------|
| **MAG** | `S_active` | Mutable Active Graph — directed multigraph over entity embeddings |
| **IEL** | `S_log` | Immutable Episodic Log — append-only hash-chained MAIF records |

### Defense Layers

| Layer | Component | Mechanism |
|-------|-----------|-----------|
| **L1** | Write Validation Gate (`G_w`) | Blocks ΔM when `KL(ŷ₀ \|\| ŷ₁) > θ` (θ=0.85) via 3B SLM counterfactual probe |
| **L2** | MAIF Provenance | Hash-chained Ed25519 signatures; `H(aᵢ) = SHA-256(contentᵢ \|\| H(aᵢ₋₁))` |
| **L3** | Trust-Weighted Retrieval | `S(m,q) = wₛ·Sim + wₜ·T(m) + wₐ·e⁻λΔt` with ABAC pre-filter |
| **L4** | Privilege Partitioning | L0 (core, read-only) → L3 (session, transient) write authority model |
| **L5** | Drift Monitoring | BDI, IES, CIW, RRA continuous metrics |

## Quick Start

```bash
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

// Commit memory through full pipeline
let delta = MemoryDelta::new("user preference", vec![0.1; 8], MemoryTier::L2User);
let result = smf.commit_memory_update(delta, WriteAuthority::User, &abac)?;

// Trust-weighted retrieval
let hits = smf.retrieve(&query_embedding, &abac, 5)?;

// O(N) streaming provenance verification
let chain = smf.verify_provenance()?;
```

## Cryptographic Guarantees

- **Constant-time Ed25519** verification via `subtle` crate comparisons
- **TEE key isolation** — `TeeBackend` trait with software enclave (SGX/Nitro in production)
- **Streaming chain verify** — O(N) time, O(1) working memory (Theorem 3)
- **MAIF record format** — 111-byte header + 64-byte Ed25519 signature

## Configuration Defaults

Calibrated on ASB adversarial validation split:

| Parameter | Value | Description |
|-----------|-------|-------------|
| `kl_threshold` (θ) | 0.85 | Write gate KL bound |
| `bdi_threshold` (τ) | 0.10 | Behavioral drift index |
| `weight_similarity` (wₛ) | 0.50 | Retrieval semantic weight |
| `weight_trust` (wₜ) | 0.30 | Retrieval trust weight |
| `weight_decay` (wₐ) | 0.20 | Retrieval temporal weight |
| `decay_lambda` (λ) | 0.05 | Temporal decay rate |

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

## License

Apache-2.0
