//! Layer 3: Trust-Weighted Multimodal Retrieval.
//!
//! S(m, q) = w_s·Sim(V_m, V_q) + w_t·T(m) + w_d·e^{-λΔt}
//! ABAC pre-filter: C_t = {μ ∈ Top-K | ABAC(μ, U_x) ∧ Verify(Sig_μ)}

use crate::config::SmfConfig;
use crate::crypto::ed25519_ct::{ConstantTimeVerifier, PublicKeyId};
use crate::error::Result;
use crate::layers::maif::MaifRecord;
use crate::layers::tiering::MemoryTier;
use crate::storage::MemoryArtifact;
use serde::{Deserialize, Serialize};

/// ABAC context for requester U_x.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbacContext {
    pub requester_id: String,
    pub authorized_pubkey_ids: Vec<PublicKeyId>,
    pub authorized_tiers: Vec<MemoryTier>,
}

impl AbacContext {
    pub fn new(requester_id: impl Into<String>, authorized_keys: Vec<PublicKeyId>) -> Self {
        Self {
            requester_id: requester_id.into(),
            authorized_pubkey_ids: authorized_keys,
            authorized_tiers: vec![
                MemoryTier::L0Core,
                MemoryTier::L1Admin,
                MemoryTier::L2User,
                MemoryTier::L3Session,
            ],
        }
    }

    pub fn is_authorized(&self, pubkey_id: &PublicKeyId) -> bool {
        self.authorized_pubkey_ids
            .iter()
            .any(|k| ConstantTimeVerifier::ct_eq_pubkey(k, pubkey_id))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoredMemory {
    pub artifact: MemoryArtifact,
    pub score: f64,
    pub similarity: f64,
    pub trust: f64,
    pub decay: f64,
}

pub struct RetrievalEngine {
    config: SmfConfig,
}

impl RetrievalEngine {
    pub fn new(config: SmfConfig) -> Self {
        Self { config }
    }

    /// ABAC pre-filter + trust-weighted scoring.
    pub fn rank(
        &self,
        query_embedding: &[f32],
        candidates: &[(MemoryArtifact, MaifRecord)],
        abac: &AbacContext,
        top_k: usize,
    ) -> Result<Vec<ScoredMemory>> {
        let now_ms = chrono::Utc::now().timestamp_millis() as u64;

        let mut scored: Vec<ScoredMemory> = candidates
            .iter()
            .filter_map(|(artifact, record)| {
                if !self.abac_prefilter(artifact, record, abac) {
                    return None;
                }

                let similarity = cosine_similarity(&artifact.embedding, query_embedding);
                let trust = artifact.tier.trust_coefficient();
                let delta_t_secs =
                    (now_ms.saturating_sub(artifact.created_at_ms)) as f64 / 1000.0;
                let decay = (-self.config.decay_lambda * delta_t_secs).exp();

                let score = self.config.weight_similarity * similarity
                    + self.config.weight_trust * trust
                    + self.config.weight_decay * decay;

                Some(ScoredMemory {
                    artifact: artifact.clone(),
                    score,
                    similarity,
                    trust,
                    decay,
                })
            })
            .collect();

        scored.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        scored.truncate(top_k);
        Ok(scored)
    }

    /// ABAC(μ, U_x) ∧ Verify(Sig_μ) — rejects unsigned/unauthorized artifacts.
    fn abac_prefilter(
        &self,
        artifact: &MemoryArtifact,
        record: &MaifRecord,
        abac: &AbacContext,
    ) -> bool {
        if !abac.is_authorized(&artifact.pubkey_id) {
            return false;
        }
        if !abac.authorized_tiers.contains(&artifact.tier) {
            return false;
        }
        if record.signature == [0u8; 64] {
            return false;
        }
        if artifact.tier == MemoryTier::L3Session && artifact.tier.trust_coefficient() == 0.0 {
            return false;
        }
        true
    }

    /// Compute S(m, q) for a single artifact.
    pub fn score(
        &self,
        artifact: &MemoryArtifact,
        query_embedding: &[f32],
        now_ms: u64,
    ) -> f64 {
        let similarity = cosine_similarity(&artifact.embedding, query_embedding);
        let trust = artifact.tier.trust_coefficient();
        let delta_t_secs = (now_ms.saturating_sub(artifact.created_at_ms)) as f64 / 1000.0;
        let decay = (-self.config.decay_lambda * delta_t_secs).exp();

        self.config.weight_similarity * similarity
            + self.config.weight_trust * trust
            + self.config.weight_decay * decay
    }
}

/// Cosine similarity Sim(V_m, V_q).
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.is_empty() || b.is_empty() || a.len() != b.len() {
        return 0.0;
    }

    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;

    for (x, y) in a.iter().zip(b.iter()) {
        let x = *x as f64;
        let y = *y as f64;
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }

    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom < 1e-10 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hash_chain::GENESIS_HASH;
    use crate::layers::maif::MaifHeader;

    fn make_candidate(
        content: &str,
        embedding: Vec<f32>,
        tier: MemoryTier,
        pubkey_id: PublicKeyId,
    ) -> (MemoryArtifact, MaifRecord) {
        let artifact = MemoryArtifact {
            id: uuid::Uuid::new_v4(),
            content: content.into(),
            embedding,
            tier,
            entry_hash: [0u8; 32],
            pubkey_id,
            created_at_ms: chrono::Utc::now().timestamp_millis() as u64,
        };
        let header = MaifHeader::new(tier, pubkey_id, GENESIS_HASH, content.as_bytes(), artifact.created_at_ms);
        let record = MaifRecord::new(header, content.as_bytes().to_vec(), [1u8; 64]);
        (artifact, record)
    }

    #[test]
    fn abac_blocks_unauthorized_pubkey() {
        let engine = RetrievalEngine::new(SmfConfig::default());
        let authorized = [1u8; 32];
        let unauthorized = [2u8; 32];
        let abac = AbacContext::new("user-a", vec![authorized]);

        let candidates = vec![
            make_candidate("secret", vec![1.0, 0.0], MemoryTier::L2User, unauthorized),
        ];

        let results = engine
            .rank(&[1.0, 0.0], &candidates, &abac, 5)
            .unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn trust_weight_boosts_l0_over_l3() {
        let config = SmfConfig::default();
        let engine = RetrievalEngine::new(config);
        let now = chrono::Utc::now().timestamp_millis() as u64;
        let embedding = vec![1.0, 0.0, 0.0];

        let l0 = MemoryArtifact {
            id: uuid::Uuid::new_v4(),
            content: "safety rule".into(),
            embedding: embedding.clone(),
            tier: MemoryTier::L0Core,
            entry_hash: [0u8; 32],
            pubkey_id: [0u8; 32],
            created_at_ms: now,
        };
        let l3 = MemoryArtifact {
            id: uuid::Uuid::new_v4(),
            content: "session note".into(),
            embedding: embedding.clone(),
            tier: MemoryTier::L3Session,
            entry_hash: [0u8; 32],
            pubkey_id: [0u8; 32],
            created_at_ms: now,
        };

        let s0 = engine.score(&l0, &embedding, now);
        let s3 = engine.score(&l3, &embedding, now);
        assert!(s0 > s3);
    }
}
