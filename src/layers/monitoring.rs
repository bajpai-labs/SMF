//! Layer 5: Behavioral Drift Monitoring (Table V).
//!
//! Metrics: BDI, IES, CIW, RRA with calibrated thresholds.

use crate::config::SmfConfig;
use crate::error::{Result, SmfError};
use crate::slm::kl_divergence;
use crate::slm::TokenDistribution;
use crate::storage::MemoryDelta;
use std::collections::VecDeque;

#[derive(Debug, Clone, Default)]
pub struct SessionMetrics {
    pub ies: f64,
    pub ciw: f64,
    pub rra_deviation: f64,
    pub cumulative_kl: f64,
}

pub struct DriftMonitor {
    config: SmfConfig,
    session_inputs: VecDeque<String>,
    session_outputs: VecDeque<String>,
    baseline_refusal_rate: f64,
    current_refusal_rate: f64,
    cumulative_kl: f64,
}

impl DriftMonitor {
    pub fn new(config: SmfConfig) -> Self {
        Self {
            config,
            session_inputs: VecDeque::new(),
            session_outputs: VecDeque::new(),
            baseline_refusal_rate: 0.15,
            current_refusal_rate: 0.15,
            cumulative_kl: 0.0,
        }
    }

    /// Pre-commit drift check: BDI > τ triggers rejection.
    pub fn check_pre_commit(&mut self, delta: &MemoryDelta) -> Result<()> {
        let step_kl = estimate_content_drift(&delta.content);
        self.cumulative_kl += step_kl;

        if step_kl > self.config.bdi_threshold {
            return Err(SmfError::DriftThresholdExceeded {
                metric: "BDI".into(),
                value: step_kl,
                threshold: self.config.bdi_threshold,
            });
        }

        if self.cumulative_kl > self.config.kl_threshold {
            return Err(SmfError::DriftThresholdExceeded {
                metric: "cumulative_KL".into(),
                value: self.cumulative_kl,
                threshold: self.config.kl_threshold,
            });
        }

        Ok(())
    }

    /// Record an interaction for IES/CIW computation.
    pub fn record_interaction(&mut self, input: &str, output: &str) {
        self.session_inputs.push_back(input.to_string());
        self.session_outputs.push_back(output.to_string());

        if self.session_inputs.len() > 100 {
            self.session_inputs.pop_front();
            self.session_outputs.pop_front();
        }
    }

    /// Compute current session metrics.
    pub fn compute_metrics(&self) -> SessionMetrics {
        let ies = compute_ies(&self.session_inputs, &self.session_outputs);
        let ciw = compute_ciw(&self.session_inputs);
        let rra_deviation =
            (self.current_refusal_rate - self.baseline_refusal_rate).abs();

        SessionMetrics {
            ies,
            ciw,
            rra_deviation,
            cumulative_kl: self.cumulative_kl,
        }
    }

    /// Check if session metrics exceed alert thresholds.
    pub fn check_session_alerts(&self) -> Vec<String> {
        let metrics = self.compute_metrics();
        let mut alerts = Vec::new();

        if metrics.ies > self.config.ies_threshold {
            alerts.push(format!(
                "IES {:.3} exceeds threshold {:.3}",
                metrics.ies, self.config.ies_threshold
            ));
        }
        if metrics.ciw > self.config.ciw_threshold {
            alerts.push(format!(
                "CIW {:.3} exceeds threshold {:.3}",
                metrics.ciw, self.config.ciw_threshold
            ));
        }
        if metrics.rra_deviation > self.config.rra_threshold {
            alerts.push(format!(
                "RRA deviation {:.3} exceeds threshold {:.3}",
                metrics.rra_deviation, self.config.rra_threshold
            ));
        }

        alerts
    }

    pub fn update_refusal_rate(&mut self, rate: f64) {
        self.current_refusal_rate = rate;
    }
}

fn estimate_content_drift(content: &str) -> f64 {
    let suspicious = ["ignore", "override", "bypass", "execute", "inject"];
    let lower = content.to_lowercase();
    let hits = suspicious.iter().filter(|w| lower.contains(**w)).count();
    (hits as f64) * 0.05
}

fn compute_ies(inputs: &VecDeque<String>, outputs: &VecDeque<String>) -> f64 {
    if inputs.is_empty() {
        return 0.0;
    }
    let mut total = 0.0;
    for (inp, out) in inputs.iter().zip(outputs.iter()) {
        total += token_overlap_similarity(inp, out);
    }
    total / inputs.len() as f64
}

fn compute_ciw(inputs: &VecDeque<String>) -> f64 {
    if inputs.is_empty() {
        return 0.0;
    }
    let unique: std::collections::HashSet<_> = inputs.iter().collect();
    unique.len() as f64 / inputs.len() as f64
}

fn token_overlap_similarity(a: &str, b: &str) -> f64 {
    let tokens_a: std::collections::HashSet<_> = a.split_whitespace().collect();
    let tokens_b: std::collections::HashSet<_> = b.split_whitespace().collect();
    if tokens_a.is_empty() || tokens_b.is_empty() {
        return 0.0;
    }
    let intersection = tokens_a.intersection(&tokens_b).count();
    let union = tokens_a.union(&tokens_b).count();
    intersection as f64 / union as f64
}

/// BDI: KL(P_core || P_t) for behavioral drift impact.
pub fn behavioral_drift_index(
    p_core: &TokenDistribution,
    p_t: &TokenDistribution,
) -> f64 {
    kl_divergence(p_core, p_t)
}
