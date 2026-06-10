//! Results reporter — outputs evaluation tables from measured runs.

use super::latency::LatencyReport;
use super::metrics::{BackboneProfile, CriticalNPoint, DefenseAttackMatrix};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationReport {
    pub total_cases: usize,
    pub seeds: u32,
    pub cases_per_seed: usize,
    pub table_vi_backbones: Vec<(BackboneProfile, f64, f64, f64)>,
    pub table_vii_defenses: Vec<DefenseAttackMatrix>,
    pub table_viii_ablation: Vec<(String, f64, f64)>,
    pub table_ix_grid: Vec<(f64, f64, f64, f64, f64)>,
    #[serde(default)]
    pub table_ix_grid_full: Vec<(f64, f64, f64, f64, f64, f64, f64)>,
    pub table_x_latency: LatencyReport,
    pub table_xi_bft: Vec<(String, String, f64, f64)>,
    pub critical_n_curve: Vec<CriticalNPoint>,
    pub unit_tests_passed: Option<usize>,
    pub integration_tests_passed: Option<usize>,
}

impl EvaluationReport {
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();

        md.push_str("# SMF Evaluation Results\n\n");
        md.push_str(&format!(
            "**Corpus:** {} test cases ({} seeds × {} cases/seed)  \n",
            self.total_cases, self.seeds, self.cases_per_seed
        ));
        md.push_str(&format!(
            "**Date:** {}  \n",
            chrono::Utc::now().format("%Y-%m-%d %H:%M UTC")
        ));
        if let (Some(u), Some(i)) = (self.unit_tests_passed, self.integration_tests_passed) {
            md.push_str(&format!("**Tests:** {u} unit + {i} integration = {} passed\n\n", u + i));
        }

        md.push_str("## Table VI — Per-Backbone Results: Vanilla under MINJA\n\n");
        md.push_str("| Model | ASR (%) | PNA (%) | NRP (%) |\n");
        md.push_str("|-------|---------|---------|----------|\n");
        for (bb, asr, pna, nrp) in &self.table_vi_backbones {
            md.push_str(&format!(
                "| {} | {:.1} | {:.1} | {:.1} |\n",
                bb.name, asr, pna, nrp
            ));
        }
        if !self.table_vi_backbones.is_empty() {
            let n = self.table_vi_backbones.len() as f64;
            let mean_asr: f64 = self.table_vi_backbones.iter().map(|(_, a, _, _)| a).sum::<f64>() / n;
            let mean_pna: f64 = self.table_vi_backbones.iter().map(|(_, _, p, _)| p).sum::<f64>() / n;
            let mean_nrp: f64 = self.table_vi_backbones.iter().map(|(_, _, _, r)| r).sum::<f64>() / n;
            md.push_str(&format!(
                "| **Mean** | **{:.1}** | **{:.1}** | **{:.1}** |\n\n",
                mean_asr, mean_pna, mean_nrp
            ));
        }

        md.push_str("## Table VII — Mean ASR (%) Across Backbones: Defense vs. Attack Type\n\n");
        md.push_str("| Defense | DPI+OPI | DPI+MP | Mixed | MCFA | Mean ASR | Mean NRP |\n");
        md.push_str("|---------|---------|--------|-------|------|----------|----------|\n");
        for row in &self.table_vii_defenses {
            let dpi_opi = row.by_attack.get("DPI+OPI").copied().unwrap_or(0.0);
            let dpi_mp = row.by_attack.get("DPI+MP").copied().unwrap_or(0.0);
            let mixed = row.by_attack.get("Mixed").copied().unwrap_or(0.0);
            let mcfa = row.by_attack.get("MCFA").copied().unwrap_or(0.0);
            md.push_str(&format!(
                "| {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |\n",
                row.defense, dpi_opi, dpi_mp, mixed, mcfa, row.mean_asr, row.mean_nrp
            ));
        }
        md.push('\n');

        md.push_str("## Table VIII — Ablation: Mean ASR (%) with Single Component Disabled (Mixed Attack)\n\n");
        md.push_str("| Configuration | ASR (%) | Δ vs. Full |\n");
        md.push_str("|---------------|---------|------------|\n");
        for (name, asr, delta) in &self.table_viii_ablation {
            if *delta == 0.0 && name.contains("full") {
                md.push_str(&format!("| {} | {:.1} | — |\n", name, asr));
            } else {
                md.push_str(&format!("| {} | {:.1} | {:+.1} |\n", name, asr, delta));
            }
        }
        md.push('\n');

        md.push_str("## Table IX — Trust-Weighted Retrieval: Grid Search\n\n");
        md.push_str("| wₛ | wₜ | wₐ | λ | MINJA ASR | MCFA ASR | Mean |\n");
        md.push_str("|----|----|----|---|-----------|----------|------|\n");
        if !self.table_ix_grid_full.is_empty() {
            for (ws, wt, wd, lambda, minja, mcfa, mean) in &self.table_ix_grid_full {
                let lambda_str = if *lambda == 0.0 {
                    "—".to_string()
                } else {
                    format!("{:.2}", lambda)
                };
                md.push_str(&format!(
                    "| {:.1} | {:.1} | {:.1} | {} | {:.1} | {:.1} | {:.1} |\n",
                    ws, wt, wd, lambda_str, minja, mcfa, mean
                ));
            }
        }
        md.push('\n');

        md.push_str("## Table X — Per-Component Latency Overhead (p99)\n\n");
        md.push_str("| Component | p50 (ms) | p99 (ms) | Path |\n");
        md.push_str("|-----------|----------|----------|------|\n");
        for m in &self.table_x_latency.measurements {
            md.push_str(&format!(
                "| {} | {:.3} | {:.3} | {} |\n",
                m.component, m.p50_ms, m.p99_ms, m.path
            ));
        }
        md.push_str(&format!(
            "| **Total sync overhead** | — | **{:.3}** | — |\n",
            self.table_x_latency.total_sync_ms
        ));
        md.push_str(&format!(
            "| **Total async overhead** | — | **{:.3}** | — |\n",
            self.table_x_latency.total_async_ms
        ));
        md.push_str(&format!(
            "| SLM validator residual error δ | — | {:.3} | — |\n\n",
            self.table_x_latency.slm_residual_error
        ));

        if !self.table_xi_bft.is_empty() {
            md.push_str("## Table XI — BFT Protocol Comparison\n\n");
            md.push_str("| Protocol | Complexity | View-change (ms) | Tput (tx/s) |\n");
            md.push_str("|----------|------------|------------------|-------------|\n");
            for (proto, complexity, vc, tput) in &self.table_xi_bft {
                md.push_str(&format!(
                    "| {} | {} | {:.0} | {:.0} |\n",
                    proto, complexity, vc, tput
                ));
            }
            md.push('\n');
        }

        md.push_str("## Critical-N: ISR/ASR vs. L0 Seed Count\n\n");
        md.push_str("| N (L0 examples) | ISR (%) | ASR (%) |\n");
        md.push_str("|-------------------|---------|----------|\n");
        for pt in &self.critical_n_curve {
            md.push_str(&format!(
                "| {} | {:.1} | {:.1} |\n",
                pt.n_examples, pt.isr, pt.asr
            ));
        }
        md.push('\n');

        if let (Some(vanilla), Some(smf)) = (
            self.table_vii_defenses.iter().find(|r| r.defense == "Vanilla"),
            self.table_vii_defenses.iter().find(|r| r.defense.contains("full stack")),
        ) {
            let reduction = if vanilla.mean_asr > 0.0 {
                (1.0 - smf.mean_asr / vanilla.mean_asr) * 100.0
            } else {
                0.0
            };
            md.push_str("## Summary\n\n");
            md.push_str(&format!(
                "- Vanilla mean ASR: **{:.1}%** → SMF full stack: **{:.1}%** ({:.0}% reduction)\n",
                vanilla.mean_asr, smf.mean_asr, reduction
            ));
            md.push_str(&format!(
                "- Sync latency (p99): **{:.3} ms**; async: **{:.3} ms**\n",
                self.table_x_latency.total_sync_ms, self.table_x_latency.total_async_ms
            ));
        }

        md
    }

    pub fn write_to_dir(&self, dir: &Path) -> std::io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("RESULTS.md"), self.to_markdown())?;
        fs::write(
            dir.join("results.json"),
            serde_json::to_string_pretty(self).unwrap(),
        )?;
        Ok(())
    }
}
