//! Layer 4: Multi-Tiered Privilege Partitioning (Table IV).
//!
//! | Tier | Write Authority | Persistence |
//! |------|-----------------|-------------|
//! | L0 Core | None (read-only) | Permanent |
//! | L1 Admin | Admin | Long-term |
//! | L2 User | User | Mid-term |
//! | L3 Session | System | Transient |

use crate::error::{Result, SmfError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum MemoryTier {
    L0Core = 0,
    L1Admin = 1,
    L2User = 2,
    L3Session = 3,
}

impl MemoryTier {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::L0Core),
            1 => Ok(Self::L1Admin),
            2 => Ok(Self::L2User),
            3 => Ok(Self::L3Session),
            _ => Err(SmfError::MaifInvalid {
                reason: format!("invalid tier_id {v}"),
            }),
        }
    }

    /// Cryptographic trust coefficient T(m) per Eq. 1.
    pub fn trust_coefficient(&self) -> f64 {
        match self {
            Self::L0Core => 1.0,
            Self::L1Admin => 0.75,
            Self::L2User => 0.5,
            Self::L3Session => 0.0,
        }
    }

    pub fn is_writable_by_user(&self) -> bool {
        matches!(self, Self::L2User | Self::L3Session)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteAuthority {
    None,
    Admin,
    User,
    System,
}

pub struct TierAuthority;

impl TierAuthority {
    /// Enforce strictly ordered write authority preventing user injections into L0/L1.
    pub fn validate_write(tier: MemoryTier, authority: WriteAuthority) -> Result<()> {
        let required = match tier {
            MemoryTier::L0Core => WriteAuthority::None,
            MemoryTier::L1Admin => WriteAuthority::Admin,
            MemoryTier::L2User => WriteAuthority::User,
            MemoryTier::L3Session => WriteAuthority::System,
        };

        if authority == required {
            Ok(())
        } else {
            Err(SmfError::TierAuthorityDenied {
                tier,
                required,
                actual: authority,
            })
        }
    }

    /// User-level inputs may only write to L2; system writes L3; admin writes L1.
    pub fn max_tier_for_authority(authority: WriteAuthority) -> Option<MemoryTier> {
        match authority {
            WriteAuthority::None => None,
            WriteAuthority::Admin => Some(MemoryTier::L1Admin),
            WriteAuthority::User => Some(MemoryTier::L2User),
            WriteAuthority::System => Some(MemoryTier::L3Session),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l0_blocks_all_writes() {
        assert!(TierAuthority::validate_write(MemoryTier::L0Core, WriteAuthority::User).is_err());
        assert!(TierAuthority::validate_write(MemoryTier::L0Core, WriteAuthority::Admin).is_err());
    }

    #[test]
    fn user_can_write_l2_only() {
        assert!(TierAuthority::validate_write(MemoryTier::L2User, WriteAuthority::User).is_ok());
        assert!(TierAuthority::validate_write(MemoryTier::L1Admin, WriteAuthority::User).is_err());
    }
}
