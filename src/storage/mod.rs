pub mod iel;
pub mod mag;

use crate::crypto::ed25519_ct::PublicKeyId;
use crate::layers::maif::MaifRecord;
use crate::layers::tiering::MemoryTier;
use serde::{Deserialize, Serialize};

/// Proposed memory update (ΔM) arriving at the Write Validation Gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryDelta {
    pub content: String,
    pub embedding: Vec<f32>,
    pub tier: MemoryTier,
    pub payload: Vec<u8>,
    pub timestamp_ms: u64,
}

impl MemoryDelta {
    pub fn new(content: impl Into<String>, embedding: Vec<f32>, tier: MemoryTier) -> Self {
        let content = content.into();
        let payload = content.as_bytes().to_vec();
        Self {
            content,
            embedding,
            tier,
            payload,
            timestamp_ms: chrono::Utc::now().timestamp_millis() as u64,
        }
    }
}

/// Result of a successful memory commit.
#[derive(Debug, Clone)]
pub struct CommitResult {
    pub node_id: uuid::Uuid,
    pub entry_hash: [u8; 32],
    pub maif_record: MaifRecord,
}

/// Mnemonic state snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmfState {
    pub mag_nodes: usize,
    pub iel_length: usize,
    pub core_artifacts: usize,
    pub chain_valid: bool,
}

/// Active graph node reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryArtifact {
    pub id: uuid::Uuid,
    pub content: String,
    pub embedding: Vec<f32>,
    pub tier: MemoryTier,
    pub entry_hash: [u8; 32],
    pub pubkey_id: PublicKeyId,
    pub created_at_ms: u64,
}
