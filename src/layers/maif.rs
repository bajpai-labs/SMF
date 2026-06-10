//! MAIF (Memory Artifact Integrity Framework) record structure.
//!
//! Table III header layout:
//! Magic_Bytes(4) | Version(2) | Timestamp(8) | Tier_ID(1) |
//! PubKey_ID(32) | Prev_Hash(32) | Payload_Digest(32) | Signature(64)

use crate::crypto::ed25519_ct::{ConstantTimeVerifier, PublicKeyId};
use crate::crypto::hash_chain::compute_payload_digest;
use crate::error::{Result, SmfError};
use crate::layers::tiering::MemoryTier;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

pub const MAIF_MAGIC: [u8; 4] = *b"MAIF";
pub const MAIF_VERSION: u16 = 1;
pub const MAIF_HEADER_SIZE: usize = 111;
pub const MAIF_SIGNATURE_SIZE: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaifHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub timestamp_ms: u64,
    pub tier_id: u8,
    pub pubkey_id: PublicKeyId,
    pub prev_hash: [u8; 32],
    pub payload_digest: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct MaifRecord {
    pub header: MaifHeader,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
}

impl MaifHeader {
    pub fn new(
        tier: MemoryTier,
        pubkey_id: PublicKeyId,
        prev_hash: [u8; 32],
        payload: &[u8],
        timestamp_ms: u64,
    ) -> Self {
        Self {
            magic: MAIF_MAGIC,
            version: MAIF_VERSION,
            timestamp_ms,
            tier_id: tier as u8,
            pubkey_id,
            prev_hash,
            payload_digest: compute_payload_digest(payload),
        }
    }

    /// Serialize header bytes for signing (excludes signature field).
    pub fn to_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(MAIF_HEADER_SIZE);
        buf.extend_from_slice(&self.magic);
        buf.extend_from_slice(&self.version.to_be_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        buf.push(self.tier_id);
        buf.extend_from_slice(&self.pubkey_id);
        buf.extend_from_slice(&self.prev_hash);
        buf.extend_from_slice(&self.payload_digest);
        buf
    }

    pub fn tier(&self) -> Result<MemoryTier> {
        MemoryTier::from_u8(self.tier_id)
    }

    pub fn validate_magic(&self) -> Result<()> {
        if self.magic != MAIF_MAGIC {
            return Err(SmfError::MaifInvalid {
                reason: "invalid magic bytes".into(),
            });
        }
        if self.version != MAIF_VERSION {
            return Err(SmfError::MaifInvalid {
                reason: format!("unsupported version {}", self.version),
            });
        }
        Ok(())
    }
}

impl MaifRecord {
    pub fn new(header: MaifHeader, payload: Vec<u8>, signature: [u8; 64]) -> Self {
        Self {
            header,
            payload,
            signature,
        }
    }

    /// Message covered by Ed25519 signature: header signing bytes || payload.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut msg = self.header.to_signing_bytes();
        msg.extend_from_slice(&self.payload);
        msg
    }

    /// Verify Ed25519 signature over header + payload.
    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> Result<()> {
        self.header.validate_magic()?;
        let digest = compute_payload_digest(&self.payload);
        if !ConstantTimeVerifier::ct_eq_hash(&digest, &self.header.payload_digest) {
            return Err(SmfError::MaifInvalid {
                reason: "payload digest mismatch".into(),
            });
        }
        ConstantTimeVerifier::verify_or_err(
            verifying_key,
            &self.signed_message(),
            &self.signature,
        )
    }

    /// Content bytes for hash chain: serialized record body (header fields + payload).
    pub fn chain_content(&self) -> Vec<u8> {
        self.signed_message()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_ct::ConstantTimeKeyPair;
    use crate::crypto::hash_chain::GENESIS_HASH;

    #[test]
    fn maif_header_serializes_correct_size() {
        let header = MaifHeader::new(
            MemoryTier::L2User,
            [0u8; 32],
            GENESIS_HASH,
            b"test payload",
            1_700_000_000_000,
        );
        assert_eq!(header.to_signing_bytes().len(), MAIF_HEADER_SIZE);
    }

    #[test]
    fn maif_sign_verify_roundtrip() {
        let kp = ConstantTimeKeyPair::generate();
        let payload = b"memory artifact content".to_vec();
        let header = MaifHeader::new(
            MemoryTier::L1Admin,
            kp.pubkey_id(),
            GENESIS_HASH,
            &payload,
            chrono::Utc::now().timestamp_millis() as u64,
        );
        let sig = kp.sign(&{
            let mut msg = header.to_signing_bytes();
            msg.extend_from_slice(&payload);
            msg
        });
        let record = MaifRecord::new(header, payload, sig);
        record.verify_signature(kp.verifying_key()).unwrap();
    }
}
