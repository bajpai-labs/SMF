//! Production backend integration points.
//!
//! # Wiring Guide
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │  src/backends/slm.rs    → 3B SLM for counterfactual probe  │
//! │  src/backends/llm.rs    → 13 LLM backbones (ASB tasks)       │
//! │  src/backends/tee.rs    → SGX / Nitro signing enclave       │
//! │  src/backends/latency.rs→ cluster hardware profile           │
//! └─────────────────────────────────────────────────────────────┘
//! ```
//!
//! Default builds use [`reference`] implementations sufficient to reproduce
//! the ASB/RSB benchmark. Swap in production types before deployment.

pub mod latency;
pub mod llm;
pub mod reference;
pub mod slm;
pub mod tee;

pub use latency::LatencyBackend;
pub use llm::LlmBackend;
pub use reference::ReferenceSuite;
pub use slm::ProbeSlmBackend;
pub use tee::SigningBackend;
