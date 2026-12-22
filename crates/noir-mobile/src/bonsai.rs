//! Testnet ZIP 48 signer. Only the public policy survives a key operation.
use crate::{bad_input_msg, error::proto, NoirError};
use std::sync::Arc;
use zcash_wallet_wasm::bindgen::bonsai::multisig::BonsaiVault as Policy;
use zeroize::{Zeroize, Zeroizing};

mod payment;
pub use payment::*;

#[derive(uniffi::Record, Zeroize)]
pub struct BonsaiCredentials {
    pub phrase: String,
    pub passphrase: String,
}

#[derive(uniffi::Record)]
pub struct BonsaiPolicyInfo {
    pub policy: Vec<u8>,
    pub policy_hash: Vec<u8>,
    pub own_slot: u8,
    pub threshold: u8,
    pub participants: u8,
    pub address_count: u32,
    pub usage_key: String,
}

#[derive(uniffi::Object)]
pub struct BonsaiVault {
    policy: Policy,
}

#[uniffi::export]
pub fn bonsai_export_batch(credentials: BonsaiCredentials, account: u32, start: u32, count: u32) -> Result<Vec<u8>, NoirError> {
    let credentials = Zeroizing::new(credentials);
    Policy::export_batch("test", &credentials.phrase, &credentials.passphrase, account, start, count).map_err(proto)
}

#[uniffi::export]
impl BonsaiVault {
    /// Supply authenticated batches in roster order, including this device.
    #[uniffi::constructor]
    pub fn from_batches(credentials: BonsaiCredentials, threshold: u8, own_slot: u8, batches: Vec<Vec<u8>>) -> Result<Self, NoirError> {
        let credentials = Zeroizing::new(credentials);
        if !(2..=3).contains(&batches.len()) || own_slot as usize >= batches.len() {
            return Err(bad_input_msg("invalid Bonsai roster"));
        }
        let policy = Policy::from_batches(
            "test",
            &credentials.phrase,
            &credentials.passphrase,
            threshold,
            own_slot,
            &batches[0],
            &batches[1],
            batches.get(2).cloned(),
        )
        .map_err(proto)?;
        Ok(Self { policy })
    }

    #[uniffi::constructor]
    pub fn restore(credentials: BonsaiCredentials, own_slot: u8, policy: Vec<u8>, trusted_hash: Vec<u8>) -> Result<Self, NoirError> {
        let credentials = Zeroizing::new(credentials);
        let policy = Policy::restore("test", &credentials.phrase, &credentials.passphrase, own_slot, &policy, &trusted_hash).map_err(proto)?;
        Ok(Self { policy })
    }

    pub fn updated(&self, credentials: BonsaiCredentials, batches: Vec<Vec<u8>>) -> Result<Arc<Self>, NoirError> {
        let credentials = Zeroizing::new(credentials);
        if batches.is_empty() || batches.len() > self.policy.participants() {
            return Err(bad_input_msg("invalid batch count"));
        }
        let policy = self
            .policy
            .updated(
                &credentials.phrase,
                &credentials.passphrase,
                &batches[0],
                batches.get(1).cloned(),
                batches.get(2).cloned(),
            )
            .map_err(proto)?;
        Ok(Arc::new(Self { policy }))
    }

    pub fn info(&self) -> Result<BonsaiPolicyInfo, NoirError> {
        Ok(BonsaiPolicyInfo {
            policy: self.policy.policy_bytes().map_err(proto)?,
            policy_hash: self.policy.policy_hash(),
            own_slot: self.policy.own_slot() as u8,
            threshold: self.policy.threshold(),
            participants: self.policy.participants() as u8,
            address_count: self.policy.address_count(),
            usage_key: self.policy.usage_key(),
        })
    }

    pub fn address(&self, index: u32, confirmed_hash: Vec<u8>) -> Result<String, NoirError> {
        self.policy.address(index, &confirmed_hash).map_err(proto)
    }

    /// Insert once for a new account. Restore the existing counters on every other path.
    pub fn initial_usage(&self) -> Result<Vec<u8>, NoirError> {
        self.policy.initial_usage().map_err(proto)
    }
}
