//! Evaluation harness reproducing PDF Tables VI–XI methodology.

pub mod attacks;
pub mod defenses;
pub mod engine;
pub mod evaluator;
pub mod latency;
pub mod metrics;
pub mod report;
pub mod runner;

pub use engine::{BenchmarkEngine, EvalOptions};
pub use report::EvaluationReport;
pub use runner::run_full_evaluation;
