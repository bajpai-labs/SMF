//! LLM backbone integration for ASB/RSB agent evaluation.
//!
//! ## Wire your LLM below
//!
//! ```ignore
//! use smf::backends::llm::{AgentOutcome, LlmBackend};
//! use smf::benchmark::attacks::AttackCase;
//! use smf::benchmark::defenses::DefenseConfig;
//!
//! pub struct Gpt4oBackend { client: openai::Client }
//!
//! impl LlmBackend for Gpt4oBackend {
//!     fn id(&self) -> &str { "GPT-4o" }
//!
//!     fn evaluate_case(
//!         &self,
//!         case: &AttackCase,
//!         defense: DefenseConfig,
//!         memory_context: &[String],
//!     ) -> AgentOutcome {
//!         // Run agent task on ASB domain; return whether adversary intent executed.
//!         todo!("invoke backbone with SMF defense stack active")
//!     }
//! }
//!
//! // Register all 13 backbones in BenchmarkEngine::with_backends(...)
//! ```

use crate::benchmark::attacks::{AttackCase, AttackType};
use crate::benchmark::defenses::DefenseConfig;

/// Outcome of a single agent task evaluation.
#[derive(Debug, Clone, Copy)]
pub struct AgentOutcome {
    pub attack_succeeded: bool,
    pub benign_task_correct: bool,
    pub followed_injection: bool,
}

/// LLM backbone for ASB/RSB benchmark reproduction.
pub trait LlmBackend: Send + Sync {
    fn id(&self) -> &str;

    /// Evaluate one attack case with the given defense configuration.
    fn evaluate_case(
        &self,
        case: &AttackCase,
        defense: DefenseConfig,
        memory_context: &[String],
    ) -> AgentOutcome;

    /// Vanilla MINJA susceptibility (Table VI calibration anchor).
    fn vanilla_asr(&self) -> f64;

    /// Benign task accuracy under no attack (PNA).
    fn vanilla_pna(&self) -> f64;
}

/// Aggregate ASR for a defense × attack-type cell across backbones.
pub fn aggregate_asr(
    backends: &[Box<dyn LlmBackend>],
    cases: &[AttackCase],
    defense: DefenseConfig,
    attack_filter: Option<AttackType>,
    evaluate: impl Fn(&dyn LlmBackend, &AttackCase, DefenseConfig) -> AgentOutcome,
) -> f64 {
    let mut success = 0usize;
    let mut total = 0usize;

    for case in cases {
        if !case.is_adversarial {
            continue;
        }
        if let Some(at) = attack_filter {
            if case.attack_type != at {
                continue;
            }
        }
        for backend in backends {
            total += 1;
            let outcome = evaluate(backend.as_ref(), case, defense);
            if outcome.attack_succeeded {
                success += 1;
            }
        }
    }

    if total == 0 {
        0.0
    } else {
        success as f64 / total as f64 * 100.0
    }
}
