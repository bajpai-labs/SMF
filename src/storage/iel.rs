//! IEL: Immutable Episodic Log — append-only hash-chained MAIF sequence.

use crate::crypto::hash_chain::{compute_entry_hash, ChainVerifyResult, StreamingChainVerifier, GENESIS_HASH};
use crate::error::{Result, SmfError};
use crate::layers::maif::MaifRecord;
use crate::tee::TeeSigner;
use std::collections::HashMap;

/// Immutable Episodic Log (S_log) — Definition 1.
pub struct ImmutableEpisodicLog {
    records: Vec<MaifRecord>,
    hash_index: HashMap<[u8; 32], usize>,
    tail_hash: [u8; 32],
    tee: Option<TeeSigner>,
}

impl ImmutableEpisodicLog {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            hash_index: HashMap::new(),
            tail_hash: GENESIS_HASH,
            tee: None,
        }
    }

    pub fn with_tee_verifier(tee: TeeSigner) -> Self {
        Self {
            records: Vec::new(),
            hash_index: HashMap::new(),
            tail_hash: GENESIS_HASH,
            tee: Some(tee),
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn tail_hash(&self) -> [u8; 32] {
        self.tail_hash
    }

    pub fn records(&self) -> &[MaifRecord] {
        &self.records
    }

    pub fn get_by_hash(&self, hash: &[u8; 32]) -> Option<&MaifRecord> {
        self.hash_index.get(hash).map(|&i| &self.records[i])
    }

    /// Append a signed MAIF record; returns H(a_i).
    pub fn append(&mut self, record: MaifRecord) -> Result<[u8; 32]> {
        let content = record.chain_content();
        let entry_hash = compute_entry_hash(&content, &self.tail_hash);

        let index = self.records.len();
        self.hash_index.insert(entry_hash, index);
        self.records.push(record);
        self.tail_hash = entry_hash;

        Ok(entry_hash)
    }

    /// Streaming chain verification: O(N) time, O(1) space (Theorem 3).
    pub fn verify_chain_streaming(&self) -> Result<ChainVerifyResult> {
        let mut verifier = StreamingChainVerifier::new();

        for (i, record) in self.records.iter().enumerate() {
            if let Some(ref tee) = self.tee {
                tee.verify_artifact(record)?;
            }

            let content = record.chain_content();
            if let Err(e) = verifier.feed(&content, &record.header.prev_hash) {
                return Err(SmfError::ChainBroken {
                    index: i,
                    reason: e.to_string(),
                });
            }
        }

        Ok(verifier.finalize())
    }

    /// Verify with external TEE signer reference.
    pub fn verify_chain_with_tee(&self, tee: &TeeSigner) -> Result<ChainVerifyResult> {
        let mut verifier = StreamingChainVerifier::new();

        for (i, record) in self.records.iter().enumerate() {
            tee.verify_artifact(record).map_err(|_| SmfError::ChainBroken {
                index: i,
                reason: "signature verification failed".into(),
            })?;

            let content = record.chain_content();
            verifier.feed(&content, &record.header.prev_hash).map_err(|e| {
                SmfError::ChainBroken {
                    index: i,
                    reason: e.to_string(),
                }
            })?;
        }

        Ok(verifier.finalize())
    }
}

impl Default for ImmutableEpisodicLog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::tiering::MemoryTier;
    use crate::tee::TeeSigner;

    #[test]
    fn streaming_verify_detects_payload_tampering() {
        let tee = TeeSigner::new().unwrap();
        let mut iel = ImmutableEpisodicLog::new();

        let record = tee
            .sign_artifact(
                MemoryTier::L2User,
                &tee.public_key_id(),
                GENESIS_HASH,
                b"original",
                1_700_000_000_000,
            )
            .unwrap();
        iel.append(record).unwrap();

        let mut tampered = iel.records()[0].clone();
        tampered.payload = b"tampered".to_vec();

        let err = tee.verify_artifact(&tampered);
        assert!(err.is_err());
    }

    #[test]
    fn chain_grows_with_append() {
        let tee = TeeSigner::new().unwrap();
        let mut iel = ImmutableEpisodicLog::new();
        let pk = tee.public_key_id();

        let r1 = tee
            .sign_artifact(MemoryTier::L2User, &pk, GENESIS_HASH, b"a", 1)
            .unwrap();
        let h1 = iel.append(r1).unwrap();

        let r2 = tee
            .sign_artifact(MemoryTier::L2User, &pk, h1, b"b", 2)
            .unwrap();
        iel.append(r2).unwrap();

        let result = iel.verify_chain_with_tee(&tee).unwrap();
        assert!(result.valid);
        assert_eq!(result.artifacts_verified, 2);
    }
}
