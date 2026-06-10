use serde::{Deserialize, Serialize};

/// SMF configuration with calibrated defaults from the ASB adversarial validation split.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmfConfig {
    /// Write Validation Gate KL divergence threshold (θ).
    pub kl_threshold: f64,

    /// BDI drift monitoring threshold (τ).
    pub bdi_threshold: f64,

    /// IES (input-output similarity) alert threshold.
    pub ies_threshold: f64,

    /// CIW (cumulative influence weight) alert threshold.
    pub ciw_threshold: f64,

    /// RRA (refusal-rate anomaly) deviation threshold (fraction).
    pub rra_threshold: f64,

    /// Trust-weighted retrieval: semantic similarity weight (w_s).
    pub weight_similarity: f64,

    /// Trust-weighted retrieval: cryptographic trust weight (w_t).
    pub weight_trust: f64,

    /// Trust-weighted retrieval: temporal decay weight (w_d).
    pub weight_decay: f64,

    /// Temporal decay rate (λ).
    pub decay_lambda: f64,

    /// Counterfactual probe cache TTL in seconds.
    pub probe_cache_ttl_secs: u64,

    /// SLM validator residual error bound (δ).
    pub slm_residual_error: f64,
}

impl Default for SmfConfig {
    fn default() -> Self {
        Self {
            kl_threshold: 0.85,
            bdi_threshold: 0.1,
            ies_threshold: 0.6,
            ciw_threshold: 0.3,
            rra_threshold: 0.15,
            // Optimal grid search: (0.5, 0.3, 0.2, 0.05)
            weight_similarity: 0.5,
            weight_trust: 0.3,
            weight_decay: 0.2,
            decay_lambda: 0.05,
            probe_cache_ttl_secs: 300,
            slm_residual_error: 0.004,
        }
    }
}

impl SmfConfig {
    pub fn validate_weights(&self) -> bool {
        let sum = self.weight_similarity + self.weight_trust + self.weight_decay;
        (sum - 1.0).abs() < 1e-6
    }
}
