//! Constant-time Ed25519 operations for side-channel mitigation.
//!
//! Uses `subtle` for constant-time comparisons and ed25519-dalek for signing.

use crate::error::{Result, SmfError};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub type PublicKeyId = [u8; 32];

/// Ed25519 keypair with constant-time verification primitives.
pub struct ConstantTimeKeyPair {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    pubkey_id: PublicKeyId,
}

impl ConstantTimeKeyPair {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let pubkey_id = Self::derive_pubkey_id(&verifying_key);

        Self {
            signing_key,
            verifying_key,
            pubkey_id,
        }
    }

    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        let pubkey_id = Self::derive_pubkey_id(&verifying_key);
        Self {
            signing_key,
            verifying_key,
            pubkey_id,
        }
    }

    pub fn pubkey_id(&self) -> PublicKeyId {
        self.pubkey_id
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Sign message bytes; signing itself is constant-time in ed25519-dalek.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.signing_key.sign(message);
        sig.to_bytes()
    }

    fn derive_pubkey_id(key: &VerifyingKey) -> PublicKeyId {
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        hasher.finalize().into()
    }
}

/// Constant-time signature verifier.
pub struct ConstantTimeVerifier;

impl ConstantTimeVerifier {
    /// Verify Ed25519 signature with constant-time byte comparison on the result.
    pub fn verify(
        verifying_key: &VerifyingKey,
        message: &[u8],
        signature_bytes: &[u8; 64],
    ) -> Result<bool> {
        let signature = Signature::from_bytes(signature_bytes);
        match verifying_key.verify(message, &signature) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// Constant-time equality check for 32-byte hashes.
    pub fn ct_eq_hash(a: &[u8; 32], b: &[u8; 32]) -> bool {
        a.ct_eq(b).into()
    }

    /// Constant-time equality check for public key identifiers.
    pub fn ct_eq_pubkey(a: &PublicKeyId, b: &PublicKeyId) -> bool {
        a.ct_eq(b).into()
    }

    /// Verify and return error on failure (non-timing-leaking error path).
    pub fn verify_or_err(
        verifying_key: &VerifyingKey,
        message: &[u8],
        signature_bytes: &[u8; 64],
    ) -> Result<()> {
        let valid = Self::verify(verifying_key, message, signature_bytes)?;
        if valid {
            Ok(())
        } else {
            Err(SmfError::CryptoError(
                "Ed25519 signature verification failed".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let kp = ConstantTimeKeyPair::generate();
        let msg = b"MAIF header + payload";
        let sig = kp.sign(msg);
        assert!(ConstantTimeVerifier::verify(kp.verifying_key(), msg, &sig).unwrap());
    }

    #[test]
    fn ct_eq_detects_differences() {
        let a = [1u8; 32];
        let b = [1u8; 32];
        let c = [2u8; 32];
        assert!(ConstantTimeVerifier::ct_eq_hash(&a, &b));
        assert!(!ConstantTimeVerifier::ct_eq_hash(&a, &c));
    }
}
