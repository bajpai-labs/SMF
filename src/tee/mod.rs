//! TEE/Enclave interface for signing key isolation.
//!
//! Production: Intel SGX / AWS Nitro Enclave.
//! Development: software enclave simulating hardware-isolated signing.

use crate::crypto::ed25519_ct::{ConstantTimeKeyPair, PublicKeyId};
use crate::error::{Result, SmfError};
use crate::layers::maif::{MaifHeader, MaifRecord};
use crate::layers::tiering::MemoryTier;
use ed25519_dalek::VerifyingKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Signing request submitted to the TEE boundary.
#[derive(Debug, Clone)]
pub struct TeeSignRequest {
    pub tier: MemoryTier,
    pub pubkey_id: PublicKeyId,
    pub prev_hash: [u8; 32],
    pub payload: Vec<u8>,
    pub timestamp_ms: u64,
}

/// Trait for hardware TEE backends (SGX, Nitro, etc.).
pub trait TeeBackend: Send + Sync {
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]>;
    fn public_key(&self) -> VerifyingKey;
    fn public_key_id(&self) -> PublicKeyId;
    fn enclave_id(&self) -> &str;
}

/// Software enclave simulating TEE key isolation.
pub struct SoftwareEnclave {
    keypair: ConstantTimeKeyPair,
    enclave_id: String,
    write_cycle: Mutex<u64>,
    hd_rotation_interval: u64,
}

impl SoftwareEnclave {
    pub fn new() -> Self {
        Self {
            keypair: ConstantTimeKeyPair::generate(),
            enclave_id: format!("sw-enclave-{}", uuid::Uuid::new_v4()),
            write_cycle: Mutex::new(0),
            hd_rotation_interval: 1000,
        }
    }

    pub fn with_hd_rotation(interval: u64) -> Self {
        let mut e = Self::new();
        e.hd_rotation_interval = interval;
        e
    }

    fn maybe_rotate(&self) {
        let mut cycle = self.write_cycle.lock().unwrap();
        *cycle += 1;
        if *cycle % self.hd_rotation_interval == 0 {
            tracing::info!(
                enclave_id = %self.enclave_id,
                cycle = *cycle,
                "HD key rotation triggered (simulated)"
            );
        }
    }
}

impl Default for SoftwareEnclave {
    fn default() -> Self {
        Self::new()
    }
}

impl TeeBackend for SoftwareEnclave {
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        self.maybe_rotate();
        Ok(self.keypair.sign(message))
    }

    fn public_key(&self) -> VerifyingKey {
        *self.keypair.verifying_key()
    }

    fn public_key_id(&self) -> PublicKeyId {
        self.keypair.pubkey_id()
    }

    fn enclave_id(&self) -> &str {
        &self.enclave_id
    }
}

/// TEE-isolated signer: private keys never leave enclave boundary.
pub struct TeeSigner {
    backend: Arc<dyn TeeBackend>,
    /// Registry of known verifying keys by PubKey_ID for verification.
    key_registry: Mutex<HashMap<PublicKeyId, VerifyingKey>>,
}

impl TeeSigner {
    pub fn new() -> Result<Self> {
        let enclave = SoftwareEnclave::new();
        let pubkey_id = enclave.public_key_id();
        let verifying_key = enclave.public_key();

        let mut registry = HashMap::new();
        registry.insert(pubkey_id, verifying_key);

        Ok(Self {
            backend: Arc::new(enclave),
            key_registry: Mutex::new(registry),
        })
    }

    pub fn with_backend(backend: Arc<dyn TeeBackend>) -> Self {
        let pubkey_id = backend.public_key_id();
        let verifying_key = backend.public_key();
        let mut registry = HashMap::new();
        registry.insert(pubkey_id, verifying_key);

        Self {
            backend,
            key_registry: Mutex::new(registry),
        }
    }

    pub fn public_key_id(&self) -> PublicKeyId {
        self.backend.public_key_id()
    }

    pub fn enclave_id(&self) -> String {
        self.backend.enclave_id().to_string()
    }

    /// Register an additional authorized verifying key (e.g., admin tier).
    pub fn register_key(&self, pubkey_id: PublicKeyId, key: VerifyingKey) {
        self.key_registry.lock().unwrap().insert(pubkey_id, key);
    }

    pub fn get_verifying_key(&self, pubkey_id: &PublicKeyId) -> Option<VerifyingKey> {
        self.key_registry.lock().unwrap().get(pubkey_id).copied()
    }

    /// Sign and encapsulate a memory artifact as a MAIF record.
    pub fn sign_artifact(
        &self,
        tier: MemoryTier,
        pubkey_id: &PublicKeyId,
        prev_hash: [u8; 32],
        payload: &[u8],
        timestamp_ms: u64,
    ) -> Result<MaifRecord> {
        let header = MaifHeader::new(tier, *pubkey_id, prev_hash, payload, timestamp_ms);
        let mut message = header.to_signing_bytes();
        message.extend_from_slice(payload);

        let signature = self
            .backend
            .sign(&message)
            .map_err(|e| SmfError::TeeError(e.to_string()))?;

        Ok(MaifRecord::new(header, payload.to_vec(), signature))
    }

    /// Verify a MAIF record signature using the key registry.
    pub fn verify_artifact(&self, record: &MaifRecord) -> Result<()> {
        let key = self
            .get_verifying_key(&record.header.pubkey_id)
            .ok_or_else(|| SmfError::MaifInvalid {
                reason: "unknown PubKey_ID".into(),
            })?;
        record.verify_signature(&key)
    }
}

impl Default for TeeSigner {
    fn default() -> Self {
        Self::new().expect("TEE signer initialization")
    }
}
