//! Evaluation runner — delegates to [`BenchmarkEngine`].

use super::engine::{BenchmarkEngine, EvalOptions};
use super::report::EvaluationReport;

pub fn run_full_evaluation(opts: EvalOptions) -> EvaluationReport {
    BenchmarkEngine::with_reference_backends().run(opts)
}
