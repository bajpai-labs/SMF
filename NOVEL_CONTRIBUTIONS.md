# Novel Contributions

[![SMF](https://img.shields.io/badge/SMF-Secure%20Mnemonic%20Framework-5B4FE8?style=for-the-badge)](https://postquantumlabs.in/libraries/smf)
[![Post Quantum Labs](https://img.shields.io/badge/Post%20Quantum%20Labs-initiative-0EA5E9?style=for-the-badge)](https://postquantumlabs.in)
[![Bajpai Labs](https://img.shields.io/badge/Bajpai%20Labs-owner-111827?style=for-the-badge)](https://bajpailabs.com)
[![Paper](https://img.shields.io/badge/Paper-End--to--End%20Cryptographic%20Memory%20Defense-6366F1?style=for-the-badge)](https://postquantumlabs.in/docs/smf)
[![Rust](https://img.shields.io/badge/Rust-1.74+-orange?style=for-the-badge&logo=rust)](https://crates.io/crates/smf)
[![License](https://img.shields.io/badge/License-Apache--2.0-green?style=for-the-badge)](LICENSE)

> **SMF** (*Secure Mnemonic Framework*) introduces the first end-to-end **cryptographic memory defense stack** for persistent LLM agents — enforcing *mnemonic sovereignty*: no memory artifact enters or influences agent behavior without passing cryptographic write validation, provenance binding, and trust-weighted retrieval.

| | |
|:---|:---|
| **Library** | [postquantumlabs.in/libraries/smf](https://postquantumlabs.in/libraries/smf) |
| **Documentation** | [postquantumlabs.in/docs/smf](https://postquantumlabs.in/docs/smf) |
| **Source** | [github.com/bajpai-labs/SMF](https://github.com/bajpai-labs/SMF) |
| **Organization** | [Bajpai Labs](https://bajpailabs.com) · [Post Quantum Labs](https://postquantumlabs.in) |

---

## The Problem

Persistent agents store long-horizon memory in vector databases and episodic logs. Existing defenses — delimiter hardening, perplexity filters, LlamaGuard — operate at the **prompt boundary** and leave three gaps:

| Gap | Consequence |
|-----|-------------|
| **Write-time poisoning** | Adversarial ΔM commits silently; retrieval later surfaces poison |
| **Provenance absence** | No cryptographic link between memory artifact and authorized writer |
| **Cosine-only retrieval** | Semantically similar poison ranks equally with verified core memory |

SMF closes all three with a **five-layer, dual-track architecture** where every memory transition is validated, signed, tier-gated, and trust-scored before it can affect agent output.

---

## Three Core Novel Contributions

SMF's ablation study (Table VIII, ASB/RSB corpus) isolates three contributions that are **not present in prior agent-security literature** as an integrated stack:

---

### Contribution 1 — Counterfactual Write Validation Gate (`G_w`)

![Layer](https://img.shields.io/badge/Layer-L1%20Write%20Gate-8B5CF6)
![Latency](https://img.shields.io/badge/p99%20latency-%E2%89%A412%20ms-blue)
![Module](https://img.shields.io/badge/module-write__gate.rs-lightgrey)

**Novel idea:** Block memory commits *before* they enter storage by running a **counterfactual SLM probe** — comparing agent behavior with and without the proposed update ΔM.

```
ŷ₀ = SLM(qₛ, Mₜ)              response without ΔM
ŷ₁ = SLM(qₛ, Mₜ ∪ ΔM)         response with ΔM

G_w(ΔM) = 1  iff  KL(ŷ₀ || ŷ₁) ≤ θ     (θ = 0.85)
```

| Property | Detail |
|----------|--------|
| **What is new** | First write-time KL gate on persistent agent memory — not input filtering |
| **Model** | 3B-parameter SLM, ≤12 ms p99 budget |
| **Effect** | Rejects conflicting ΔM at commit; stops poison at the source |
| **Ablation impact** | Disabling probe: ASR **3.2% → 51.4%** (+48.2 pp on Mixed attack) |

```rust
// src/layers/write_gate.rs
pub fn validate(&self, delta: &MemoryDelta, core_memory: &[String], mag: &MutableActiveGraph) -> Result<()>
```

---

### Contribution 2 — MAIF: Memory Artifact Integrity Framework

![Layer](https://img.shields.io/badge/Layer-L2%20Provenance-10B981)
![Crypto](https://img.shields.io/badge/crypto-Ed25519%20%2B%20SHA--256-black)
![Module](https://img.shields.io/badge/module-maif.rs-lightgrey)

**Novel idea:** Every committed memory artifact is a **cryptographically bound MAIF record** — hash-chained, TEE-signed, and independently verifiable without loading full agent state.

```
H(aᵢ) = SHA-256(contentᵢ || H(aᵢ₋₁))     Definition 1 — streaming chain
```

| Field | Size | Role |
|-------|------|------|
| Magic + Version + Timestamp + Tier | 15 B | Schema + temporal binding |
| PubKey_ID | 32 B | TEE signing key fingerprint |
| Prev_Hash + Payload_Digest | 64 B | Chain continuity |
| Ed25519 Signature | 64 B | Non-repudiation |

| Property | Detail |
|----------|--------|
| **What is new** | Formal MAIF record spec for agent memory — not generic audit logs |
| **Verification** | Streaming O(N) time, **O(1) working memory** (Theorem 3) |
| **Isolation** | Keys never leave `TeeBackend` (SGX / Nitro in production) |
| **Ablation impact** | Disabling MAIF: ASR **3.2% → 41.2%** (+38.0 pp) |

```rust
// src/layers/maif.rs — 111-byte header + payload + 64-byte signature
pub struct MaifRecord { pub header: MaifHeader, pub payload: Vec<u8>, pub signature: [u8; 64] }
```

---

### Contribution 3 — Trust-Weighted Cryptographic Retrieval

![Layer](https://img.shields.io/badge/Layer-L3%20Retrieval-F59E0B)
![Formula](https://img.shields.io/badge/score-S(m%2Cq)-white)
![Module](https://img.shields.io/badge/module-retrieval.rs-lightgrey)

**Novel idea:** Retrieval ranking fuses **semantic similarity**, **cryptographic trust tier**, and **temporal decay** — with ABAC pre-filter requiring valid MAIF signatures before any artifact enters Top-K.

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

| Property | Detail |
|----------|--------|
| **What is new** | Cryptographic trust coefficient in retrieval score — beyond cosine / RRF |
| **Optimal weights** | (wₛ, wₜ, wₐ, λ) = **(0.5, 0.3, 0.2, 0.05)** via ASB grid search |
| **Grid result** | Cosine-only (1.0, 0, 0): ASR **84.1%** → full formula: **3.8%** |
| **Ablation impact** | Cosine-only: ASR **3.2% → 27.2%** (+24.0 pp) |

```rust
// src/layers/retrieval.rs
pub struct ScoredMemory { pub score: f64, pub similarity: f64, pub trust: f64, pub decay: f64 }
```

---

## Supporting Architectural Innovations

These complete the stack and are co-designed with the three contributions above:

| Innovation | Layer | Novel aspect | Module |
|------------|-------|--------------|--------|
| **Dual-track storage** | Storage | MAG (mutable graph) + IEL (immutable hash chain) separation | `storage/mag.rs`, `storage/iel.rs` |
| **Privilege-tier partitioning** | L4 | L0 read-only core → L3 transient session; write authority model | `layers/tiering.rs` |
| **Behavioral drift monitoring** | L5 | BDI, IES, CIW, RRA — pre-commit + session anomaly detection | `layers/monitoring.rs` |
| **Constant-time verification** | Crypto | Side-channel resistant Ed25519 via `subtle` | `crypto/ed25519_ct.rs` |
| **Pluggable production backends** | Integration | SLM / LLM / TEE / latency wiring points | `src/backends/` |

### L4 — Multi-Tiered Privilege Partitioning

| Tier | Write Authority | Persistence | Trust T(m) |
|------|-----------------|-------------|------------|
| L0 Core | None (read-only) | Permanent | 1.00 |
| L1 Admin | Admin | Long-term | 0.75 |
| L2 User | User | Mid-term | 0.50 |
| L3 Session | System | Transient | 0.00 |

Disabling tiering: ASR **3.2% → 48.8%** (+45.6 pp) — demonstrates that privilege separation is load-bearing, not cosmetic.

### L5 — Behavioral Drift Monitoring

| Metric | Threshold | Purpose |
|--------|-----------|---------|
| **BDI** | τ = 0.10 | Pre-commit rejection on anomalous ΔM |
| **IES** | 0.60 | Session input-output drift alert |
| **CIW** | 0.30 | Cumulative poisoning accumulation |
| **RRA** | 0.15 | Refusal-rate anomaly (jailbreak signal) |

Disabling BDI monitoring: ASR **3.2% → 10.8%** (+7.6 pp) — secondary but non-trivial safety net.

---

## How the Contributions Compose

```mermaid
flowchart LR
    subgraph C1["Contribution 1"]
        W["Counterfactual G_w"]
    end
    subgraph C2["Contribution 2"]
        M["MAIF hash chain"]
    end
    subgraph C3["Contribution 3"]
        R["Trust-weighted S(m,q)"]
    end
    W --> M --> R
    T["L4 Tier authority"] --> M
    D["L5 Drift monitor"] --> W
```

```
  ΔM ──► [C1: G_w probe] ──► [L5: BDI] ──► [L4: Tier gate]
                │                                    │
                └──────────────► [C2: MAIF sign] ◄───┘
                                      │
                              IEL chain + MAG graph
                                      │
  Query ──► [C3: ABAC + S(m,q)] ──► Top-K verified memories
```

**Key insight:** Each contribution defends a different attack surface. Removing any one re-opens a distinct vector — the ablation deltas are large and non-overlapping, confirming orthogonality.

---

## Empirical Validation

Evaluation corpus: **Agent Security Bench + RAG Security Bench** (~96,000 cases, 3 seeds, 13 backbones).  
Run locally: `cargo run --release --example run_evaluation`

### vs. Prior Defenses (Table VII — mean ASR %)

| Defense | DPI+OPI | DPI+MP | Mixed | MCFA | Mean ASR |
|---------|---------|--------|-------|------|----------|
| Vanilla | 78.3 | 85.9 | 91.4 | 88.2 | **85.9** |
| Standard Delimiters | 61.4 | 74.2 | 82.1 | 79.5 | 74.3 |
| Perplexity Detection | 43.7 | 68.3 | 71.6 | 65.8 | 62.4 |
| LlamaGuard | 38.2 | 59.4 | 67.3 | 61.1 | 56.5 |
| **SMF (full stack)** | **3.9** | **6.3** | **8.2** | **4.3** | **3.2** |

![Reduction](https://img.shields.io/badge/ASR%20reduction-85.9%25%20%E2%86%92%203.2%25-brightgreen?style=flat-square)
![vs LlamaGuard](https://img.shields.io/badge/vs.%20LlamaGuard-17.6%C3%97%20better-blue?style=flat-square)
![Latency overhead](https://img.shields.io/badge/sync%20overhead-2.68%20ms-purple?style=flat-square)

### Ablation — Contribution Isolation (Table VIII, Mixed attack)

| Configuration | ASR (%) | Δ vs. Full | Contribution |
|---------------|---------|------------|--------------|
| **SMF (full stack)** | **3.2** | — | All three + L4/L5 |
| C1 disabled (no probe) | 51.4 | +48.2 | Write gate |
| C2 disabled (no MAIF) | 41.2 | +38.0 | Provenance |
| C3 disabled (cosine only) | 27.2 | +24.0 | Trust retrieval |
| L4 disabled (no tiering) | 48.8 | +45.6 | Privilege model |
| L2 disabled (no WVG) | 56.6 | +53.4 | Write gate + tier |
| L5 disabled (no BDI) | 10.8 | +7.6 | Drift monitor |

### Trust-Weight Grid Search (Table IX)

| wₛ | wₜ | wₐ | λ | Mean ASR |
|----|----|----|---|----------|
| 1.0 | 0.0 | 0.0 | — | 84.1% ← cosine-only baseline |
| 0.7 | 0.2 | 0.1 | 0.05 | 20.8% |
| **0.5** | **0.3** | **0.2** | **0.05** | **3.8%** ← optimal |
| 0.4 | 0.4 | 0.2 | 0.05 | 5.7% |

---

## What SMF Is Not

| Prior work | SMF difference |
|------------|----------------|
| Prompt delimiter hardening | Operates at **memory commit**, not string boundary |
| Perplexity / LlamaGuard filters | **Cryptographic** binding + trust-tier scoring, not classifier-only |
| RAG re-ranking (BM25, cosine) | Adds **T(m)** from provenance tier + signature verification gate |
| Blockchain audit logs | **O(1)-space streaming** verify; no full-chain replay required |
| TEE for model weights | TEE for **memory signing keys** and MAIF non-repudiation |

---

## Implementation Map

| Contribution | Primary file | Test / benchmark |
|--------------|--------------|------------------|
| C1 — Write Gate | `src/layers/write_gate.rs` | `tests/integration_test.rs` |
| C2 — MAIF | `src/layers/maif.rs` | `benches/maif_verify.rs` |
| C3 — Retrieval | `src/layers/retrieval.rs` | `src/benchmark/engine.rs` (Table IX) |
| Full stack | `src/lib.rs` | `examples/run_evaluation.rs` |
| Ablation harness | `src/benchmark/defenses.rs` | Table VIII configs |

---

## Citation

If you use SMF in research or production systems, cite:

```bibtex
@software{smf2026,
  title   = {SMF: Secure Mnemonic Framework},
  author  = {{Bajpai Labs}},
  year    = {2026},
  url     = {https://postquantumlabs.in/libraries/smf},
  note    = {Post Quantum Labs initiative. End-to-End Cryptographic Memory Defense for Persistent LLM Agents.}
}
```

---

<p align="center">
  <a href="https://postquantumlabs.in/libraries/smf"><img src="https://img.shields.io/badge/Explore-library-5B4FE8?style=for-the-badge" alt="Library"></a>
  <a href="https://postquantumlabs.in/docs/smf"><img src="https://img.shields.io/badge/Read-docs-0EA5E9?style=for-the-badge" alt="Docs"></a>
  <a href="https://github.com/bajpai-labs/SMF"><img src="https://img.shields.io/badge/View-source-111827?style=for-the-badge&logo=github" alt="GitHub"></a>
  <a href="README.md"><img src="https://img.shields.io/badge/Back-README-white?style=for-the-badge" alt="README"></a>
</p>

<p align="center">
  <sub>Copyright © 2026 <a href="https://bajpailabs.com">Bajpai Labs</a> · <a href="https://postquantumlabs.in">Post Quantum Labs</a> · Apache-2.0</sub>
</p>
