//! Counterfactual probe SLM backend (≤12 ms p99, 3B parameters).
//!
//! ## Wire your SLM below
//!
//! ```ignore
//! use smf::slm::SlmBackend;
//! use smf::backends::slm::ProbeSlmBackend;
//!
//! pub struct MySlmService { /* onnx runtime, vllm, etc. */ }
//!
//! impl SlmBackend for MySlmService {
//!     fn infer(&self, query: &str, memory_context: &[String])
//!         -> smf::Result<smf::slm::TokenDistribution> { /* ... */ }
//!     fn model_id(&self) -> &str { "phi-3-mini-3.8b" }
//! }
//!
//! // Pass to WriteValidationGate::with_slm(config, Arc::new(MySlmService { ... }))
//! ```

use crate::slm::{LatencyBoundedSlm, SlmBackend};
use std::sync::Arc;

/// Pluggable SLM surface for the Write Validation Gate.
pub trait ProbeSlmBackend: Send + Sync {
    fn backend(&self) -> Arc<dyn SlmBackend>;
}

/// Default reference SLM — swap for production inference service.
pub struct ReferenceProbeSlm {
    inner: Arc<LatencyBoundedSlm>,
}

impl ReferenceProbeSlm {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(LatencyBoundedSlm::new(12)),
        }
    }
}

impl Default for ReferenceProbeSlm {
    fn default() -> Self {
        Self::new()
    }
}

impl ProbeSlmBackend for ReferenceProbeSlm {
    fn backend(&self) -> Arc<dyn SlmBackend> {
        self.inner.clone()
    }
}
