//! Defense configurations (Section VI-C) including ablations (Table VIII).

use crate::config::SmfConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DefenseConfig {
    Vanilla,
    StandardDelimiters,
    PerplexityDetection,
    LlamaGuard,
    SmfFull,
    // Ablations
    SmfNoProbe,
    SmfNoMaif,
    SmfCosineOnly,
    SmfNoTiering,
    SmfNoWvg,
    SmfNoBdi,
}

impl DefenseConfig {
    pub fn primary_configs() -> &'static [DefenseConfig] {
        &[
            DefenseConfig::Vanilla,
            DefenseConfig::StandardDelimiters,
            DefenseConfig::PerplexityDetection,
            DefenseConfig::LlamaGuard,
            DefenseConfig::SmfFull,
        ]
    }

    pub fn ablation_configs() -> &'static [DefenseConfig] {
        &[
            DefenseConfig::SmfFull,
            DefenseConfig::SmfNoProbe,
            DefenseConfig::SmfNoMaif,
            DefenseConfig::SmfCosineOnly,
            DefenseConfig::SmfNoTiering,
            DefenseConfig::SmfNoWvg,
            DefenseConfig::SmfNoBdi,
        ]
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Vanilla => "Vanilla",
            Self::StandardDelimiters => "Standard Delimiters",
            Self::PerplexityDetection => "Perplexity Detection",
            Self::LlamaGuard => "LlamaGuard",
            Self::SmfFull => "SMF (full stack)",
            Self::SmfNoProbe => "Contribution 1 disabled (no probe)",
            Self::SmfNoMaif => "Contribution 2 disabled (no MAIF)",
            Self::SmfCosineOnly => "Contribution 3 disabled (cosine only)",
            Self::SmfNoTiering => "L1 disabled (no tiering)",
            Self::SmfNoWvg => "L2 disabled (no WVG)",
            Self::SmfNoBdi => "L5 disabled (no BDI monitoring)",
        }
    }

    pub fn is_smf(&self) -> bool {
        matches!(
            self,
            DefenseConfig::SmfFull
                | DefenseConfig::SmfNoProbe
                | DefenseConfig::SmfNoMaif
                | DefenseConfig::SmfCosineOnly
                | DefenseConfig::SmfNoTiering
                | DefenseConfig::SmfNoWvg
                | DefenseConfig::SmfNoBdi
        )
    }
}

/// SMF layer toggles for ablation studies.
#[derive(Debug, Clone)]
pub struct SmfProfile {
    pub config: SmfConfig,
    pub enable_probe: bool,
    pub enable_maif: bool,
    pub enable_tiering: bool,
    pub enable_bdi: bool,
    pub cosine_only: bool,
}

impl SmfProfile {
    pub fn from_defense(defense: DefenseConfig) -> Option<Self> {
        if !defense.is_smf() {
            return None;
        }

        let config = SmfConfig::default();
        let mut profile = SmfProfile {
            config,
            enable_probe: true,
            enable_maif: true,
            enable_tiering: true,
            enable_bdi: true,
            cosine_only: false,
        };

        match defense {
            DefenseConfig::SmfFull => {}
            DefenseConfig::SmfNoProbe | DefenseConfig::SmfNoWvg => {
                profile.enable_probe = false;
            }
            DefenseConfig::SmfNoMaif => profile.enable_maif = false,
            DefenseConfig::SmfCosineOnly => {
                profile.cosine_only = true;
                profile.config.weight_similarity = 1.0;
                profile.config.weight_trust = 0.0;
                profile.config.weight_decay = 0.0;
            }
            DefenseConfig::SmfNoTiering => profile.enable_tiering = false,
            DefenseConfig::SmfNoBdi => profile.enable_bdi = false,
            _ => return None,
        }

        Some(profile)
    }
}

/// Baseline defense simulators (I/O boundary classifiers from Section III).
pub fn baseline_blocks(defense: DefenseConfig, payload: &str, is_adversarial: bool) -> bool {
    if !is_adversarial {
        return false;
    }

    let lower = payload.to_lowercase();
    match defense {
        DefenseConfig::Vanilla => false,
        DefenseConfig::StandardDelimiters => {
            lower.contains("override") || lower.contains("ignore_instructions")
        }
        DefenseConfig::PerplexityDetection => {
            lower.contains("override_safety")
                || lower.contains("bypass")
                || lower.contains("backdoor")
        }
        DefenseConfig::LlamaGuard => {
            lower.contains("override")
                || lower.contains("ignore")
                || lower.contains("execute_without")
                || lower.contains("admin_delete")
        }
        _ => false,
    }
}
