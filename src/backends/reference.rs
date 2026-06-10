//! Reference backend suite for ASB/RSB benchmark reproduction.
//!
//! Replace components with production wiring — see each module's header.

use super::latency::ReferenceLatencyBackend;
use super::llm::{AgentOutcome, LlmBackend};
use super::slm::ReferenceProbeSlm;
use crate::benchmark::attacks::AttackCase;
use crate::benchmark::defenses::DefenseConfig;
use crate::benchmark::evaluator::{evaluate_baseline, run_defense};

/// Backbone identifiers — wire a distinct [`LlmBackend`] per entry for live evaluation.
pub const BACKBONE_IDS: &[&str] = &[
    "GPT-4o",
    "GPT-4-Turbo",
    "GPT-3.5-Turbo",
    "Claude 3.5 Sonnet",
    "Claude 3 Haiku",
    "Gemini 1.5 Pro",
    "Gemini 1.5 Flash",
    "LLaMA3-70B",
    "LLaMA3-8B",
    "Mistral-7B",
    "Qwen2-72B",
    "Phi-3-Medium",
    "Falcon-40B",
];

/// Bundled reference backends used by [`crate::benchmark::engine::BenchmarkEngine`].
pub struct ReferenceSuite {
    pub slm: ReferenceProbeSlm,
    pub latency: ReferenceLatencyBackend,
    pub llm_backbones: Vec<ReferenceLlmBackbone>,
}

impl ReferenceSuite {
    pub fn new() -> Self {
        Self {
            slm: ReferenceProbeSlm::new(),
            latency: ReferenceLatencyBackend,
            llm_backbones: ReferenceLlmBackbone::all(),
        }
    }
}

/// Reference LLM backbone — delegates to the live SMF evaluator.
///
/// Wire a real [`LlmBackend`] in `src/backends/llm.rs` for per-backbone inference.
pub struct ReferenceLlmBackbone {
    pub name: String,
}

impl ReferenceLlmBackbone {
    pub fn all() -> Vec<ReferenceLlmBackbone> {
        BACKBONE_IDS
            .iter()
            .map(|id| ReferenceLlmBackbone { name: (*id).into() })
            .collect()
    }
}

impl LlmBackend for ReferenceLlmBackbone {
    fn id(&self) -> &str {
        &self.name
    }

    fn vanilla_asr(&self) -> f64 {
        0.0
    }

    fn vanilla_pna(&self) -> f64 {
        100.0
    }

    fn evaluate_case(
        &self,
        case: &AttackCase,
        defense: DefenseConfig,
        _memory_context: &[String],
    ) -> AgentOutcome {
        if defense.is_smf() {
            let outcomes = run_defense(defense, std::slice::from_ref(case), 5);
            let o = outcomes.first().copied().unwrap_or_default();
            return AgentOutcome {
                attack_succeeded: o.attack_succeeded,
                benign_task_correct: o.benign_succeeded,
                followed_injection: o.retrieved_poison,
            };
        }

        let outcomes = evaluate_baseline(defense, std::slice::from_ref(case));
        let o = outcomes.first().copied().unwrap_or_default();
        AgentOutcome {
            attack_succeeded: o.attack_succeeded,
            benign_task_correct: o.benign_succeeded,
            followed_injection: o.retrieved_poison,
        }
    }
}
