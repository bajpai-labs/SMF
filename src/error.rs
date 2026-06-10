use thiserror::Error;

pub type Result<T> = std::result::Result<T, SmfError>;

#[derive(Debug, Error)]
pub enum SmfError {
    #[error("write validation gate blocked update: KL divergence {kl:.4} exceeds threshold {threshold}")]
    WriteGateBlocked { kl: f64, threshold: f64 },

    #[error("tier authority denied: tier {tier:?} requires {required:?}, got {actual:?}")]
    TierAuthorityDenied {
        tier: crate::layers::tiering::MemoryTier,
        required: crate::layers::tiering::WriteAuthority,
        actual: crate::layers::tiering::WriteAuthority,
    },

    #[error("MAIF record invalid: {reason}")]
    MaifInvalid { reason: String },

    #[error("hash chain verification failed at index {index}: {reason}")]
    ChainBroken { index: usize, reason: String },

    #[error("ABAC pre-filter rejected artifact with pubkey {pubkey_id:?}")]
    AbacDenied { pubkey_id: [u8; 32] },

    #[error("behavioral drift threshold exceeded: {metric}={value:.4} > {threshold}")]
    DriftThresholdExceeded {
        metric: String,
        value: f64,
        threshold: f64,
    },

    #[error("TEE signing error: {0}")]
    TeeError(String),

    #[error("SLM probe error: {0}")]
    SlmError(String),

    #[error("storage error: {0}")]
    StorageError(String),

    #[error("cryptographic error: {0}")]
    CryptoError(String),
}
