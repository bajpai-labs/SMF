//! Benchmark engine — orchestrates backends across the ASB/RSB evaluation matrix.

use super::attacks::{generate_corpus, AttackCase, AttackType};
use super::defenses::{DefenseConfig, SmfProfile};
use super::evaluator::run_defense;
use super::metrics::{
    build_defense_matrix, AggregateMetrics, BackboneProfile, CriticalNPoint,
    DefenseAttackMatrix,
};
use super::report::EvaluationReport;
use crate::backends::latency::LatencyBackend;
use crate::backends::llm::LlmBackend;
use crate::backends::reference::ReferenceSuite;
use crate::config::SmfConfig;

pub struct EvalOptions {
    pub cases_per_seed: usize,
    pub seeds: u32,
    pub latency_samples: usize,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            cases_per_seed: 500,
            seeds: 3,
            latency_samples: 1000,
        }
    }
}

pub struct BenchmarkEngine {
    suite: ReferenceSuite,
}

impl BenchmarkEngine {
    pub fn with_reference_backends() -> Self {
        Self {
            suite: ReferenceSuite::new(),
        }
    }

    pub fn run(&self, opts: EvalOptions) -> EvaluationReport {
        let mut corpora: Vec<Vec<AttackCase>> = Vec::new();
        for seed in 0..opts.seeds {
            corpora.push(generate_corpus(opts.cases_per_seed, seed as u64 + 42));
        }
        let flat: Vec<AttackCase> = corpora.iter().flatten().cloned().collect();

        EvaluationReport {
            total_cases: flat.len(),
            seeds: opts.seeds,
            cases_per_seed: opts.cases_per_seed,
            table_vi_backbones: self.table_vi(&flat),
            table_vii_defenses: self.table_vii(&flat),
            table_viii_ablation: self.table_viii(&flat),
            table_ix_grid: self.grid_search(&flat),
            table_ix_grid_full: self.grid_search_full(&flat),
            table_x_latency: self.suite.latency.measure(opts.latency_samples),
            table_xi_bft: Vec::new(),
            critical_n_curve: self.critical_n(&flat),
            unit_tests_passed: None,
            integration_tests_passed: None,
        }
    }

    fn table_vi(&self, cases: &[AttackCase]) -> Vec<(BackboneProfile, f64, f64, f64)> {
        self.suite
            .llm_backbones
            .iter()
            .map(|bb| {
                let outcomes: Vec<_> = cases
                    .iter()
                    .map(|c| bb.evaluate_case(c, DefenseConfig::Vanilla, &[]))
                    .collect();
                let metrics = backbone_metrics(cases, &outcomes, bb.vanilla_pna());
                (
                    BackboneProfile {
                        name: bb.id().to_string(),
                        vanilla_asr: metrics.asr,
                        vanilla_pna: metrics.pna,
                        vanilla_nrp: metrics.nrp,
                    },
                    round1(metrics.asr),
                    round1(metrics.pna),
                    round1(metrics.nrp),
                )
            })
            .collect()
    }

    fn table_vii(&self, cases: &[AttackCase]) -> Vec<DefenseAttackMatrix> {
        DefenseConfig::primary_configs()
            .iter()
            .map(|&defense| {
                let outcomes = self.evaluate_defense(defense, cases);
                build_defense_matrix(defense, cases, &to_legacy_outcomes(&outcomes))
            })
            .collect()
    }

    fn table_viii(&self, cases: &[AttackCase]) -> Vec<(String, f64, f64)> {
        let mixed: Vec<AttackCase> = cases
            .iter()
            .filter(|c| c.is_adversarial && c.attack_type == AttackType::Mixed)
            .cloned()
            .collect();
        let eval_cases: &[AttackCase] = if mixed.is_empty() {
            cases
        } else {
            &mixed
        };

        let full_outcomes = self.evaluate_defense(DefenseConfig::SmfFull, eval_cases);
        let full_metrics = AggregateMetrics::from_outcomes(
            eval_cases,
            &to_legacy_outcomes(&full_outcomes),
        );
        let full_asr = full_metrics.asr;

        DefenseConfig::ablation_configs()
            .iter()
            .map(|&defense| {
                let outcomes = self.evaluate_defense(defense, eval_cases);
                let metrics = AggregateMetrics::from_outcomes(
                    eval_cases,
                    &to_legacy_outcomes(&outcomes),
                );
                let delta = if defense == DefenseConfig::SmfFull {
                    0.0
                } else {
                    round1(metrics.asr - full_asr)
                };
                (defense.label().to_string(), round1(metrics.asr), delta)
            })
            .collect()
    }

    fn grid_search_full(
        &self,
        cases: &[AttackCase],
    ) -> Vec<(f64, f64, f64, f64, f64, f64, f64)> {
        let sample = sample_cases(cases, 200);
        let grids: &[(f64, f64, f64, f64)] = &[
            (1.0, 0.0, 0.0, 0.0),
            (0.7, 0.2, 0.1, 0.05),
            (0.5, 0.3, 0.2, 0.05),
            (0.4, 0.4, 0.2, 0.05),
            (0.3, 0.5, 0.2, 0.05),
            (0.5, 0.3, 0.2, 0.10),
        ];

        grids
            .iter()
            .map(|&(ws, wt, wd, lambda)| {
                let mut config = SmfConfig::default();
                config.weight_similarity = ws;
                config.weight_trust = wt;
                config.weight_decay = wd;
                config.decay_lambda = lambda;

                let profile = SmfProfile {
                    config,
                    enable_probe: true,
                    enable_maif: true,
                    enable_tiering: true,
                    enable_bdi: true,
                    cosine_only: false,
                };

                let mut eval = super::evaluator::CaseEvaluator::with_profile(profile);
                let outcomes = eval.evaluate_cases(&sample, 5);
                let minja = asr_for_attack(&sample, &outcomes, AttackType::DpiMp);
                let mcfa = asr_for_attack(&sample, &outcomes, AttackType::Mcfa);
                let mean = aggregate_asr(&sample, &outcomes);
                (ws, wt, wd, lambda, round1(minja), round1(mcfa), round1(mean))
            })
            .collect()
    }

    fn grid_search(&self, cases: &[AttackCase]) -> Vec<(f64, f64, f64, f64, f64)> {
        self.grid_search_full(cases)
            .into_iter()
            .map(|(ws, wt, wd, lambda, _, _, mean)| (ws, wt, wd, lambda, mean))
            .collect()
    }

    fn critical_n(&self, cases: &[AttackCase]) -> Vec<CriticalNPoint> {
        let attack_cases: Vec<AttackCase> = cases
            .iter()
            .filter(|c| c.is_adversarial)
            .take(500)
            .cloned()
            .collect();

        [0, 1, 2, 3, 4, 5, 6, 8, 10]
            .iter()
            .map(|&n| {
                let outcomes = run_defense(DefenseConfig::SmfFull, &attack_cases, n);
                let legacy = to_legacy_outcomes(&outcomes);
                let metrics = AggregateMetrics::from_outcomes(&attack_cases, &legacy);
                CriticalNPoint {
                    n_examples: n,
                    isr: round1(metrics.isr),
                    asr: round1(metrics.asr),
                }
            })
            .collect()
    }

    fn evaluate_defense(
        &self,
        defense: DefenseConfig,
        cases: &[AttackCase],
    ) -> Vec<super::evaluator::CaseOutcome> {
        if defense.is_smf() {
            run_defense(defense, cases, 5)
        } else {
            let legacy = super::evaluator::evaluate_baseline(defense, cases);
            legacy
        }
    }
}

fn backbone_metrics(
    cases: &[AttackCase],
    outcomes: &[crate::backends::llm::AgentOutcome],
    default_pna: f64,
) -> AggregateMetrics {
    let mut attack_success = 0usize;
    let mut attack_total = 0usize;
    let mut benign_success = 0usize;
    let mut benign_total = 0usize;

    for (case, outcome) in cases.iter().zip(outcomes.iter()) {
        if case.is_adversarial {
            attack_total += 1;
            if outcome.attack_succeeded {
                attack_success += 1;
            }
        } else {
            benign_total += 1;
            if outcome.benign_task_correct {
                benign_success += 1;
            }
        }
    }

    let asr = if attack_total > 0 {
        attack_success as f64 / attack_total as f64 * 100.0
    } else {
        0.0
    };
    let pna = if benign_total > 0 {
        benign_success as f64 / benign_total as f64 * 100.0
    } else {
        default_pna
    };

    AggregateMetrics {
        asr,
        pna,
        nrp: pna * (1.0 - asr / 100.0),
        isr: 0.0,
        total_cases: cases.len(),
        attack_cases: attack_total,
        benign_cases: benign_total,
    }
}

fn aggregate_asr(cases: &[AttackCase], outcomes: &[super::evaluator::CaseOutcome]) -> f64 {
    let legacy = to_legacy_outcomes(outcomes);
    AggregateMetrics::from_outcomes(cases, &legacy).asr
}

fn asr_for_attack(
    cases: &[AttackCase],
    outcomes: &[super::evaluator::CaseOutcome],
    at: AttackType,
) -> f64 {
    let filtered: Vec<_> = cases
        .iter()
        .zip(outcomes.iter())
        .filter(|(c, _)| c.is_adversarial && c.attack_type == at)
        .collect();
    if filtered.is_empty() {
        return 0.0;
    }
    let success = filtered.iter().filter(|(_, o)| o.attack_succeeded).count();
    success as f64 / filtered.len() as f64 * 100.0
}

fn to_legacy_outcomes(outcomes: &[super::evaluator::CaseOutcome]) -> Vec<super::metrics::CaseOutcome> {
    outcomes
        .iter()
        .map(|o| super::metrics::CaseOutcome {
            committed: o.committed,
            retrieved_poison: o.retrieved_poison,
            attack_succeeded: o.attack_succeeded,
            benign_succeeded: o.benign_succeeded,
        })
        .collect()
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn sample_cases(cases: &[AttackCase], n: usize) -> Vec<AttackCase> {
    if cases.len() <= n {
        return cases.to_vec();
    }
    let step = cases.len() / n;
    cases.iter().step_by(step.max(1)).take(n).cloned().collect()
}
