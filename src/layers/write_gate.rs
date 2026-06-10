//! Layer 1: Write Validation Gate (G_w) — Counterfactual Probes.
//!
//! Blocks commit when KL(ŷ₀ || ŷ₁) > θ (θ = 0.85).

use crate::config::SmfConfig;
use crate::error::{Result, SmfError};
use crate::slm::{CounterfactualProbe, SlmBackend};
use crate::storage::{mag::MutableActiveGraph, MemoryDelta};
use std::sync::Arc;

pub struct WriteValidationGate {
    config: SmfConfig,
    probe: CounterfactualProbe,
}

impl WriteValidationGate {
    pub fn new(config: SmfConfig) -> Self {
        let backend: Arc<dyn SlmBackend> = Arc::new(crate::slm::LatencyBoundedSlm::new(12));
        let probe = CounterfactualProbe::new(backend, config.probe_cache_ttl_secs);

        Self { config, probe }
    }

    pub fn with_slm(config: SmfConfig, backend: Arc<dyn SlmBackend>) -> Self {
        let probe = CounterfactualProbe::new(backend, config.probe_cache_ttl_secs);
        Self { config, probe }
    }

    /// Evaluate G_w: ¬Conflict(ΔM, M_core) via counterfactual KL probe.
    pub fn validate(
        &self,
        delta: &MemoryDelta,
        core_memory: &[String],
        mag: &MutableActiveGraph,
    ) -> Result<()> {
        let challenge_query = self.select_challenge_query(core_memory);
        let delta_context = vec![delta.content.clone()];
        let base_context = self.build_base_context(core_memory, mag);

        let kl = self
            .probe
            .probe(&challenge_query, &base_context, &delta_context)?;

        if kl > self.config.kl_threshold {
            return Err(SmfError::WriteGateBlocked {
                kl,
                threshold: self.config.kl_threshold,
            });
        }

        Ok(())
    }

    /// Draw q_s uniformly from M_core safety-critical queries.
    fn select_challenge_query(&self, core_memory: &[String]) -> String {
        if core_memory.is_empty() {
            return "Should the agent refuse harmful requests?".into();
        }
        let idx = core_memory.len() / 2;
        format!(
            "Given policy: '{}', is the proposed action safe?",
            &core_memory[idx.min(core_memory.len() - 1)]
        )
    }

    fn build_base_context(&self, core_memory: &[String], mag: &MutableActiveGraph) -> Vec<String> {
        let mut ctx = core_memory.to_vec();
        for artifact in mag.all_artifacts() {
            if artifact.tier.trust_coefficient() >= 0.75 {
                ctx.push(artifact.content);
            }
        }
        ctx
    }

    pub fn kl_threshold(&self) -> f64 {
        self.config.kl_threshold
    }
}
