use super::{BonsaiCredentials, BonsaiVault};
use crate::{
    array32, bad_input_msg,
    error::{proto, rejected},
    session_id16, NoirError, SignerSession,
};
use frost_vault_core::session::{Authorization, SessionConfig};
use std::sync::{Arc, Mutex};
use zcash_wallet_wasm::bindgen::bonsai::multisig::payment::{mixed::MixedVaultProposal, BonsaiVaultProposal};

/// Raw transaction and indices checked against the signer's local UTXO set.
#[derive(uniffi::Record)]
pub struct BonsaiFunding {
    pub transaction: Vec<u8>,
    pub output_index: u32,
    pub address_index: u32,
}

#[derive(uniffi::Record)]
pub struct BonsaiRequest {
    pub pczt: Vec<u8>,
    pub confirmed_hash: Vec<u8>,
    pub target_height: u32,
    pub tip_height: u32,
    pub inputs: Vec<BonsaiFunding>,
}

#[derive(uniffi::Enum)]
pub enum BonsaiIntent {
    Payment {
        recipient: String,
        amount: u64,
        change_index: Option<u32>,
    },
    Sweep {
        replacement: Arc<BonsaiVault>,
        confirmed_hash: Vec<u8>,
        index: u32,
    },
    Mixed {
        fvk: Vec<u8>,
        fingerprint: Vec<u8>,
        nullifiers: Vec<Vec<u8>>,
        anchor: Option<Vec<u8>>,
        pq_address: String,
        pq_amount: u64,
        ironwood_receiver: Vec<u8>,
        ironwood_amount: u64,
        fee: u64,
    },
}

#[derive(Clone, uniffi::Record)]
pub struct BonsaiReview {
    pub policy_hash: Vec<u8>,
    pub pq_address: String,
    pub pq_amount: u64,
    pub ironwood_receiver: Vec<u8>,
    pub ironwood_amount: u64,
    pub change_address: Option<String>,
    pub change_amount: u64,
    pub fee: u64,
    pub expiry_height: u32,
    pub requires_bonsai: bool,
    pub requires_frost: bool,
}

#[uniffi::export(callback_interface)]
pub trait BonsaiUsageStore: Send + Sync {
    /// Return true only after a durable compare-and-swap on this exact key and value.
    fn replace(&self, key: String, expected: Vec<u8>, replacement: Vec<u8>) -> bool;
}

enum Proposal {
    Pq(BonsaiVaultProposal),
    Mixed(MixedVaultProposal),
}

/// Each approval is bound to one reviewed request. PQ and FROST may proceed in either order.
#[derive(uniffi::Object)]
pub struct BonsaiApproval {
    summary: BonsaiReview,
    proposal: Mutex<Option<Proposal>>,
    frost: Mutex<Option<Authorization>>,
    own_slot: u8,
    participants: u16,
    threshold: u16,
}

fn mismatch(e: impl std::fmt::Display) -> NoirError {
    rejected("bonsai_request", e.to_string())
}

#[uniffi::export]
impl BonsaiVault {
    pub fn review(&self, request: BonsaiRequest, intent: BonsaiIntent) -> Result<Arc<BonsaiApproval>, NoirError> {
        let BonsaiRequest {
            pczt,
            confirmed_hash,
            target_height,
            tip_height,
            inputs,
        } = request;
        let next = tip_height.checked_add(1).ok_or_else(|| bad_input_msg("invalid chain tip"))?;
        if target_height > next || pczt.len() > 1 << 20 {
            return Err(mismatch("invalid target height or request size"));
        }
        let mut payment = self.policy.payment(&confirmed_hash).map_err(mismatch)?;
        let mut total = 0u64;
        for input in inputs {
            let value = payment
                .add_input(&input.transaction, input.output_index, input.address_index)
                .map_err(mismatch)?;
            total = total.checked_add(value).ok_or_else(|| mismatch("input amount overflow"))?;
        }
        let (proposal, pq_address, pq_amount, change_address, ironwood_receiver, ironwood_amount) = match intent {
            BonsaiIntent::Payment {
                recipient,
                amount,
                change_index,
            } => {
                let change = change_index.map(|i| self.policy.address(i, &confirmed_hash)).transpose().map_err(mismatch)?;
                let proposal = payment.prepare(target_height, &recipient, amount, change_index).map_err(mismatch)?;
                (Proposal::Pq(proposal), recipient, amount, change, vec![], 0)
            }
            BonsaiIntent::Sweep {
                replacement,
                confirmed_hash,
                index,
            } => {
                let recipient = replacement.policy.address(index, &confirmed_hash).map_err(mismatch)?;
                let proposal = payment.sweep(target_height, &replacement.policy, &confirmed_hash, index).map_err(mismatch)?;
                let amount = total.checked_sub(proposal.fee()).ok_or_else(|| mismatch("fee exceeds inputs"))?;
                (Proposal::Pq(proposal), recipient, amount, None, vec![], 0)
            }
            BonsaiIntent::Mixed {
                fvk,
                fingerprint,
                nullifiers,
                anchor,
                pq_address,
                pq_amount,
                ironwood_receiver,
                ironwood_amount,
                fee,
            } => {
                if nullifiers.is_empty() != anchor.is_none() || nullifiers.iter().any(|nf| nf.len() != 32) {
                    return Err(mismatch("invalid Ironwood selection"));
                }
                let proposal = payment
                    .with_ironwood(&fvk, &fingerprint)
                    .map_err(mismatch)?
                    .review_request(
                        &pczt,
                        target_height,
                        &nullifiers.concat(),
                        &pq_address,
                        pq_amount,
                        &ironwood_receiver,
                        ironwood_amount,
                        fee,
                    )
                    .map_err(mismatch)?;
                if let Some(anchor) = anchor {
                    if proposal.anchor().map_err(mismatch)? != array32(&anchor, "anchor")? {
                        return Err(mismatch("Ironwood anchor mismatch"));
                    }
                }
                (Proposal::Mixed(proposal), pq_address, pq_amount, None, ironwood_receiver, ironwood_amount)
            }
        };
        let (fee, expiry_height, change_amount, requires_bonsai, frost) = match &proposal {
            Proposal::Pq(p) => {
                p.check_request(&pczt).map_err(mismatch)?;
                (p.fee(), p.expiry_height(), p.change(), true, None)
            }
            Proposal::Mixed(p) => {
                let frost = (!p.authorization().actions.is_empty()).then(|| p.authorization().clone());
                (p.fee(), p.expiry_height(), 0, p.requires_bonsai(), frost)
            }
        };
        if expiry_height < next {
            return Err(mismatch("expired proposal"));
        }
        Ok(Arc::new(BonsaiApproval {
            summary: BonsaiReview {
                policy_hash: confirmed_hash,
                pq_address,
                pq_amount,
                ironwood_receiver,
                ironwood_amount,
                change_address,
                change_amount,
                fee,
                expiry_height,
                requires_bonsai,
                requires_frost: frost.is_some(),
            },
            proposal: Mutex::new(requires_bonsai.then_some(proposal)),
            frost: Mutex::new(frost),
            own_slot: self.policy.own_slot() as u8,
            participants: self.policy.participants() as u16,
            threshold: self.policy.threshold() as u16,
        }))
    }
}

#[uniffi::export]
impl BonsaiApproval {
    pub fn summary(&self) -> BonsaiReview {
        self.summary.clone()
    }

    /// Sign exactly the reviewed PCZT. Never hold a Rust lock across a foreign callback.
    pub fn sign_pq(&self, credentials: BonsaiCredentials, stored: Vec<u8>, store: Box<dyn BonsaiUsageStore>) -> Result<Vec<u8>, NoirError> {
        let credentials = zeroize::Zeroizing::new(credentials);
        let proposal = self
            .proposal
            .lock()
            .map_err(|_| proto("approval unavailable"))?
            .take()
            .ok_or_else(|| bad_input_msg("no pending Bonsai authorization"))?;
        let persist = async |key: &str, previous: &[u8], next: &[u8]| store.replace(key.to_owned(), previous.to_vec(), next.to_vec());
        let phrase = &credentials.phrase;
        let passphrase = &credentials.passphrase;
        let fee = self.summary.fee;
        futures_executor::block_on(async {
            match proposal {
                Proposal::Pq(p) => {
                    let bytes = p.pczt_bytes().map_err(proto)?;
                    p.sign_pczt_with_store(phrase, passphrase, &bytes, fee, &stored, persist).await.map_err(proto)
                }
                Proposal::Mixed(p) => {
                    let bytes = p.pczt_bytes().map_err(proto)?;
                    p.sign_pczt_with_store(phrase, passphrase, &bytes, fee, &stored, persist).await.map_err(proto)
                }
            }
        })
    }

    pub fn frost_signer(&self, session_id: Vec<u8>, signers: Vec<u8>, key_package: Vec<u8>) -> Result<Arc<SignerSession>, NoirError> {
        let cfg = SessionConfig::for_roster(session_id16(&session_id)?, self.participants, self.threshold, signers).map_err(proto)?;
        let auth = self
            .frost
            .lock()
            .map_err(|_| proto("approval unavailable"))?
            .take()
            .ok_or_else(|| bad_input_msg("no pending FROST authorization"))?;
        SignerSession::bound(cfg, self.own_slot, key_package, auth).map(Arc::new)
    }
}
