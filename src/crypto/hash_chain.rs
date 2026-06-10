//! Hash chain: H(a_i) = SHA-256(content_i || H(a_{i-1}))
//!
//! Streaming verification: O(N) time, O(1) working memory.

use crate::crypto::ed25519_ct::ConstantTimeVerifier;
use crate::error::{Result, SmfError};
use sha2::{Digest, Sha256};

pub const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Compute H(content || prev_hash) per SMF Definition 1.
pub fn compute_entry_hash(content: &[u8], prev_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(content);
    hasher.update(prev_hash);
    hasher.finalize().into()
}

/// Compute payload digest (Merkle root placeholder: SHA-256 of payload).
pub fn compute_payload_digest(payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    hasher.finalize().into()
}

#[derive(Debug, Clone)]
pub struct ChainVerifyResult {
    pub valid: bool,
    pub artifacts_verified: usize,
    pub final_hash: [u8; 32],
}

/// O(1) space streaming chain verifier (Theorem 3).
pub struct StreamingChainVerifier {
    running_hash: [u8; 32],
    count: usize,
    valid: bool,
    break_index: Option<usize>,
    break_reason: Option<String>,
}

impl StreamingChainVerifier {
    pub fn new() -> Self {
        Self {
            running_hash: GENESIS_HASH,
            count: 0,
            valid: true,
            break_index: None,
            break_reason: None,
        }
    }

    /// Process one artifact: verify prev_hash linkage and advance chain.
    pub fn feed(&mut self, content: &[u8], claimed_prev_hash: &[u8; 32]) -> Result<()> {
        if !self.valid {
            return Ok(());
        }

        let index = self.count;

        if !ConstantTimeVerifier::ct_eq_hash(claimed_prev_hash, &self.running_hash) {
            self.valid = false;
            self.break_index = Some(index);
            self.break_reason = Some(format!(
                "prev_hash mismatch at index {index}: chain broken"
            ));
            return Err(SmfError::ChainBroken {
                index,
                reason: self.break_reason.clone().unwrap(),
            });
        }

        self.running_hash = compute_entry_hash(content, &self.running_hash);
        self.count += 1;
        Ok(())
    }

    pub fn finalize(self) -> ChainVerifyResult {
        ChainVerifyResult {
            valid: self.valid,
            artifacts_verified: self.count,
            final_hash: self.running_hash,
        }
    }

    pub fn current_hash(&self) -> [u8; 32] {
        self.running_hash
    }

    pub fn count(&self) -> usize {
        self.count
    }
}

impl Default for StreamingChainVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_links_correctly() {
        let c0 = b"artifact-0";
        let h0 = compute_entry_hash(c0, &GENESIS_HASH);

        let c1 = b"artifact-1";
        let h1 = compute_entry_hash(c1, &h0);

        let mut verifier = StreamingChainVerifier::new();
        verifier.feed(c0, &GENESIS_HASH).unwrap();
        verifier.feed(c1, &h0).unwrap();

        let result = verifier.finalize();
        assert!(result.valid);
        assert_eq!(result.artifacts_verified, 2);
        assert_eq!(result.final_hash, h1);
    }

    #[test]
    fn tampered_chain_detected() {
        let c0 = b"artifact-0";
        let _h0 = compute_entry_hash(c0, &GENESIS_HASH);
        let bad_prev = [99u8; 32];

        let mut verifier = StreamingChainVerifier::new();
        verifier.feed(c0, &GENESIS_HASH).unwrap();
        let err = verifier.feed(b"tampered", &bad_prev);
        assert!(err.is_err());
        assert!(!verifier.finalize().valid);
    }
}
