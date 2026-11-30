//! The phone's review of an Ironwood transaction: amounts, recipients, memos and the fee.
//!
//! Principle: do not trust a digest or hash the extension supplies; parse and recompute locally; refuse to sign when
//! the data needed for verification is missing.
//! Used together with `pczt_check` (shape, sighash, `rk`): `pczt_review` first so the user can see it, then
//! `pczt_verify_signing_request`, and only then approval.
//!
//! The PCZT must carry amounts for spends and outputs, recipient addresses, `rseed`, `rcv` and `alpha`, and every
//! output must be decryptable with this wallet's ivk or ovk (the extension has to build the transaction with this
//! wallet's ovk); otherwise it is refused.

use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope};
use pczt::roles::verifier::{OrchardError, Verifier};
use pczt::Pczt;
use pczt_signer_core::gate::{self, PcztShape};
use pczt_signer_core::material;
use pczt_signer_core::sighash;
use zcash_address::unified::{Address as UnifiedAddress, Container, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::Parameters;

use crate::error::rejected;
use crate::keyset::VaultNetwork;
use crate::NoirError;

/// Memo state.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum MemoState {
    /// No memo.
    Empty,
    /// UTF-8 text.
    Text { text: String },
    /// Not text (binary or a reserved type); the 512 bytes are passed through unchanged.
    Binary { bytes: Vec<u8> },
}

/// One verified output.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ReviewedOutput {
    pub action_index: u32,
    /// The raw 43-byte Orchard address.
    pub recipient: Vec<u8>,
    /// The unified address, carrying an Orchard receiver only.
    pub address: String,
    pub amount_zat: u64,
    /// The recipient is this wallet: change, or a payment to itself.
    pub is_change: bool,
    pub memo: MemoState,
}

/// A real spend that this device has to sign.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ReviewedSpend {
    pub action_index: u32,
    pub amount_zat: u64,
    pub nullifier: Vec<u8>,
    /// `rk = ak + alpha*G`, already verified.
    pub rk: Vec<u8>,
    /// The `alpha` from the PCZT.
    pub alpha: Vec<u8>,
}

/// The review result.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PcztReview {
    /// The locally recomputed sighash.
    pub sighash: Vec<u8>,
    pub tx_version: u32,
    pub consensus_branch_id: u32,
    pub expiry_height: u32,
    pub spends: Vec<ReviewedSpend>,
    /// Outputs with a non-zero value; zero-valued fillers are not shown.
    pub outputs: Vec<ReviewedOutput>,
    pub total_spent_zat: u64,
    pub total_to_others_zat: u64,
    pub total_change_zat: u64,
    pub fee_zat: u64,
}

pub(crate) fn parse_memo(memo: &[u8; 512]) -> MemoState {
    // ZIP-302: `0xF6` with all-zero padding means no memo; `0x00..=0xF4` is UTF-8 text; anything else is reserved or
    // binary.
    if memo[0] == 0xF6 && memo[1..].iter().all(|b| *b == 0) {
        return MemoState::Empty;
    }
    if memo[0] <= 0xF4 {
        let end = memo.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
        if end == 0 {
            return MemoState::Empty;
        }
        if let Ok(t) = core::str::from_utf8(&memo[..end]) {
            return MemoState::Text { text: t.to_string() };
        }
    }
    MemoState::Binary { bytes: memo.to_vec() }
}

fn ua_for(raw: &[u8; 43], network: VaultNetwork) -> Result<String, NoirError> {
    let ua = UnifiedAddress::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(*raw))])
        .map_err(|e| rejected("address_encode", format!("{e:?}")))?;
    Ok(ua.encode(&crate::keyset::consensus_network(network).network_type()))
}

/// Review every output. Any failure returns `PcztRejected` and the caller must stop.
#[uniffi::export]
pub fn pczt_review(pczt_bytes: Vec<u8>, fvk: Vec<u8>, network: VaultNetwork) -> Result<PcztReview, NoirError> {
    let fvk_arr: [u8; 96] = fvk.try_into().map_err(|_| NoirError::InvalidInput { message: "fvk must be 96 bytes".into() })?;
    let fvk = FullViewingKey::from_bytes(&fvk_arr).ok_or(NoirError::InvalidInput { message: "invalid fvk".into() })?;
    let pczt = Pczt::parse(&pczt_bytes).map_err(|e| rejected("parse", format!("{e:?}")))?;

    // ---- Scope gate (shape, version, pools) and network ----
    gate::check(&PcztShape::of(&pczt)).map_err(|r| crate::pczt_check::refusal_error(&r))?;
    let g = pczt.global();
    let expected_coin = match network {
        VaultNetwork::Mainnet => 133,
        VaultNetwork::Testnet => 1,
    };
    if *g.coin_type() != expected_coin {
        return Err(rejected("wrong_network", format!("coin type {} != {}", g.coin_type(), expected_coin)));
    }
    let (tx_version, branch, expiry) = (*g.tx_version(), *g.consensus_branch_id(), *g.expiry_height());
    let declared_sum = *pczt.ironwood().value_sum();

    // ---- Locally recomputed sighash ----
    let digest = sighash::shielded_sighash(pczt.clone()).map_err(|e| rejected("sighash_uncomputable", e.to_string()))?;

    // The PCZT's own alphas, in action order, for display. Agreement with the coordinator's alphas is
    // `pczt_verify_signing_request`'s job.
    let pczt_alphas = material::extract_alphas(&pczt).map_err(|e| rejected("missing_alpha", e.to_string()))?;

    let ivks = [PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External)), PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal))];
    let ovks = [fvk.to_ovk(Scope::External), fvk.to_ovk(Scope::Internal)];

    let mut spends = Vec::new();
    let mut outputs = Vec::new();
    let (mut total_in, mut total_out, mut to_others, mut change) = (0u64, 0u64, 0u64, 0u64);

    let verified = Verifier::new(pczt.clone()).with_ironwood::<NoirError, _>(|bundle| {
        let bv = *bundle.bundle_version();
        for (i, action) in bundle.actions().iter().enumerate() {
            let idx = i as u32;
            let spend = action.spend();
            let output = action.output();
            let bad = |code: &str, m: String| OrchardError::Custom(rejected(code, format!("action {i}: {m}")));

            if spend.dummy_sk().is_some() {
                return Err(bad("dummy_sk_present", "PCZT must not carry dummy_sk".into()));
            }
            action.verify_cv_net().map_err(|e| bad("cv_net", format!("{e:?}")))?;

            let spend_value = spend.value().ok_or_else(|| bad("missing_spend_value", "spend value withheld".into()))?.inner();
            let out_value = output.value().ok_or_else(|| bad("missing_output_value", "output value withheld".into()))?.inner();
            let addr = output.recipient().ok_or_else(|| bad("missing_recipient", "output recipient withheld".into()))?;
            let recipient_raw = addr.to_raw_address_bytes();

            output.verify_note_commitment(spend).map_err(|e| bad("note_commitment", format!("{e:?}")))?;

            // A zero-valued spend that the IO Finalizer already signed is a filler; everything else must belong to this
            // wallet.
            let is_dummy_spend = spend_value == 0 && spend.spend_auth_sig().is_some();
            if !is_dummy_spend {
                spend.verify_nullifier(Some(&fvk)).map_err(|e| bad("spend_not_ours", format!("{e:?}")))?;
                spend.verify_rk(Some(&fvk)).map_err(|e| bad("rk", format!("{e:?}")))?;
                if spend.spend_auth_sig().is_some() {
                    return Err(bad("spend_already_signed", "real spend already carries a signature".into()));
                }
                let alpha = pczt_alphas.get(i).ok_or_else(|| bad("missing_alpha", "alpha withheld".into()))?;
                total_in = total_in.checked_add(spend_value).ok_or_else(|| bad("overflow", "input overflow".into()))?;
                spends.push(ReviewedSpend {
                    action_index: idx,
                    amount_zat: spend_value,
                    nullifier: spend.nullifier().to_bytes().to_vec(),
                    rk: <[u8; 32]>::from(spend.rk()).to_vec(),
                    alpha: alpha.to_vec(),
                });
            }
            total_out = total_out.checked_add(out_value).ok_or_else(|| bad("overflow", "output overflow".into()))?;

            if out_value == 0 {
                continue;
            }
            let is_ours = fvk.scope_for_address(&addr).is_some();
            let address = ua_for(&recipient_raw, network).map_err(OrchardError::Custom)?;
            if let Some(user) = output.user_address() {
                let (_, _, parsed) = UnifiedAddress::decode(user).map_err(|e| bad("user_address", format!("cannot parse: {e:?}")))?;
                let has = parsed.items().iter().any(|r| matches!(r, Receiver::Orchard(b) if *b == recipient_raw));
                if !has {
                    return Err(bad("user_address_mismatch", "user_address does not contain recipient".into()));
                }
            }

            // The memo must decrypt for verification: try ivk, then ovk, and check that the recovered note matches what was
            // claimed.
            let mut memo = None;
            for ivk in &ivks {
                if let Ok(Some((note, a, m))) = action.decrypt_output_with_ivk(ivk, bv) {
                    if a == addr && note.value().inner() == out_value {
                        memo = Some(m);
                        break;
                    }
                }
            }
            if memo.is_none() {
                for ovk in &ovks {
                    if let Ok(Some((note, a, m))) = action.recover_output_with_ovk(ovk, bv) {
                        if a == addr && note.value().inner() == out_value {
                            memo = Some(m);
                            break;
                        }
                    }
                }
            }
            let memo = memo.ok_or_else(|| bad("memo_unverifiable", "cannot decrypt output with this wallet's ivk/ovk, memo is unverifiable".into()))?;

            if is_ours {
                change = change.saturating_add(out_value);
            } else {
                to_others = to_others.saturating_add(out_value);
            }
            outputs.push(ReviewedOutput { action_index: idx, recipient: recipient_raw.to_vec(), address, amount_zat: out_value, is_change: is_ours, memo: parse_memo(&memo) });
        }
        Ok(())
    });
    match verified {
        Ok(_) => {}
        Err(OrchardError::Custom(e)) => return Err(e),
        Err(e) => return Err(rejected("ironwood_parse", format!("{e:?}"))),
    }

    if spends.is_empty() {
        return Err(rejected("no_spend", "no spend of this wallet to sign"));
    }
    if total_in < total_out {
        return Err(rejected("negative_fee", "outputs exceed inputs"));
    }
    let fee = total_in - total_out;
    // The declared value sum must equal the net computed from the individual items, so a tampered fee cannot be shown.
    if declared_sum != (fee, false) && !(fee == 0 && declared_sum.0 == 0) {
        return Err(rejected("value_sum_mismatch", format!("declared {declared_sum:?}, computed fee {fee}")));
    }

    Ok(PcztReview {
        sighash: digest.to_vec(),
        tx_version,
        consensus_branch_id: branch,
        expiry_height: expiry,
        spends,
        outputs,
        total_spent_zat: total_in,
        total_to_others_zat: to_others,
        total_change_zat: change,
        fee_zat: fee,
    })
}
