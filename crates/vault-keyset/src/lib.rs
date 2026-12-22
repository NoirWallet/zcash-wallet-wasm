//! `KEYSET_SETUP` for the FROST Secure Vault: group `ak` → FVK → address → UFVK.
//!
//! Kept apart from the wallet tier because every device needs it, including a phone that has no
//! database, no network client and no transaction builder.

pub mod keyset;
mod zip2005;

pub use keyset::{
    fingerprint_from_fvk, fingerprint_from_ufvk, fvk_from_ufvk, ufvk_matches_ak, KeysetDerivation, KeysetError, QuantumRecoveryMaterial, VaultKeyset,
};
pub use zip2005::QuantumSpendingKey;
