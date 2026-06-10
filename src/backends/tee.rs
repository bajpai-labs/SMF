//! TEE signing backend for MAIF provenance.
//!
//! ## Wire your enclave below
//!
//! ```ignore
//! use smf::backends::tee::SigningBackend;
//! use smf::tee::TeeBackend;
//!
//! pub struct NitroEnclave { /* AWS Nitro attestation */ }
//!
//! impl TeeBackend for NitroEnclave {
//!     fn sign(&self, message: &[u8]) -> smf::Result<[u8; 64]> { /* ... */ }
//!     fn public_key(&self) -> ed25519_dalek::VerifyingKey { /* ... */ }
//!     fn public_key_id(&self) -> [u8; 32] { /* ... */ }
//!     fn enclave_id(&self) -> &str { "nitro-enclave-prod" }
//! }
//!
//! let signer = smf::tee::TeeSigner::with_backend(Arc::new(NitroEnclave::init()?));
//! ```

use crate::tee::{SoftwareEnclave, TeeSigner};
use std::sync::Arc;

/// Signing surface for MAIF record creation.
pub trait SigningBackend: Send + Sync {
    fn signer(&self) -> TeeSigner;
}

pub struct ReferenceSigningBackend {
    signer: TeeSigner,
}

impl ReferenceSigningBackend {
    pub fn new() -> crate::error::Result<Self> {
        Ok(Self {
            signer: TeeSigner::with_backend(Arc::new(SoftwareEnclave::new())),
        })
    }
}

impl SigningBackend for ReferenceSigningBackend {
    fn signer(&self) -> TeeSigner {
        // Clone via re-init; production wiring should hold Arc<TeeSigner>
        TeeSigner::with_backend(Arc::new(SoftwareEnclave::new()))
    }
}
