//! A durable compare-and-swap must succeed before any signing key is used.
use super::{BonsaiVault, BonsaiVaultProposal, Error, PqProfile, failed, invalid};
use crate::bindgen::bonsai::multisig::{SeedFingerprint, read};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wasm_bindgen::prelude::wasm_bindgen;

pub(super) fn limit(profile: PqProfile) -> u32 {
    match profile {
        PqProfile::Regular => 1 << 21,
        PqProfile::HighVolume => 1 << 28,
    }
}

#[derive(Serialize, Deserialize)]
struct Usage {
    version: u8,
    key: [u8; 32],
    counts: BTreeMap<u32, u32>,
}

impl BonsaiVault {
    fn usage_id(&self) -> [u8; 32] {
        // The first local key survives batch extensions and roster reordering.
        use sha2::{Digest, Sha256};
        let local = &self.policy.batches()[self.policy.own_cosigner()];
        Sha256::digest(local.keys()[0]).into()
    }
}

#[wasm_bindgen]
impl BonsaiVault {
    pub fn usage_key(&self) -> String {
        hex::encode(self.usage_id())
    }

    /// Insert once for a fresh account. Never overwrite an existing record or reset on restore.
    pub fn initial_usage(&self) -> Result<Vec<u8>, Error> {
        postcard::to_allocvec(&Usage {
            version: 1,
            key: self.usage_id(),
            counts: BTreeMap::new(),
        })
        .map_err(failed)
    }
}

impl BonsaiVaultProposal {
    fn reserve(&self, mut stored: &[u8]) -> Result<(Vec<u32>, Vec<u8>), Error> {
        let local = &self.vault.policy.batches()[self.vault.policy.own_cosigner()];
        let max = limit(local.profile());
        let mut state: Usage = read(&mut stored)?;
        if !stored.is_empty()
            || state.version != 1
            || state.key != self.vault.usage_id()
            || state.counts.iter().any(|(&index, &count)| index >= 1 << 31 || count == 0 || count > max)
        {
            return Err(invalid());
        }
        let mut reservations = Vec::with_capacity(self.indices.len());
        for index in &self.indices {
            let count = state.counts.entry(index.index()).or_default();
            if *count >= max {
                return Err(Error::Generic("Bonsai signing limit reached".into()));
            }
            *count += 1;
            reservations.push(*count);
        }
        Ok((reservations, postcard::to_allocvec(&state).map_err(failed)?))
    }

    /// The store atomically replaces the exact previous bytes under the supplied key.
    /// Returning true acknowledges durable storage, including across restarts.
    pub async fn sign_pczt_with_store(
        self,
        phrase: &str,
        passphrase: &str,
        request: &[u8],
        approved_fee: u64,
        stored: &[u8],
        persist: impl AsyncFnOnce(&str, &[u8], &[u8]) -> bool,
    ) -> Result<Vec<u8>, Error> {
        self.check_request(request)?;
        if approved_fee != self.fee() {
            return Err(Error::BonsaiQuoteChanged);
        }
        let (reservations, next) = self.reserve(stored)?;
        let local = &self.vault.policy.batches()[self.vault.policy.own_cosigner()];
        let seed = super::mnemonic_seed(phrase, passphrase)?;
        if SeedFingerprint::from_seed(seed.expose_secret()) != Some(local.seed_fingerprint()) {
            return Err(invalid());
        }
        drop(seed);
        if !persist(&self.vault.usage_key(), stored, &next).await {
            return Err(Error::Generic("Bonsai signing counters could not be committed".into()));
        }
        self.sign_pczt(phrase, passphrase, request, approved_fee, &reservations)
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl BonsaiVaultProposal {
    /// persist(key, expected, replacement) must resolve to true after atomic durable commit.
    #[wasm_bindgen(js_name = sign_pczt_with_store)]
    pub async fn sign_with_checkpoint(
        self,
        phrase: &str,
        passphrase: &str,
        request: &[u8],
        approved_fee: u64,
        stored: &[u8],
        persist: js_sys::Function,
    ) -> Result<Vec<u8>, Error> {
        use js_sys::{Promise, Uint8Array};
        use wasm_bindgen::JsValue;
        use wasm_bindgen_futures::JsFuture;
        self.sign_pczt_with_store(phrase, passphrase, request, approved_fee, stored, async |key, previous, next| {
            let Ok(result) = persist.call3(&JsValue::UNDEFINED, &key.into(), &Uint8Array::from(previous), &Uint8Array::from(next)) else {
                return false;
            };
            JsFuture::from(Promise::resolve(&result)).await.ok().and_then(|v| v.as_bool()) == Some(true)
        })
        .await
    }
}
