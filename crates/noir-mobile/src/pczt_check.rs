//! The signer's own checks on a PCZT before signing.
//!
//! Today this covers **transaction shape, the sighash, and each action's `rk`**. The output review (amounts,
//! recipients, memos) lives in `pczt_review`; passing these checks must not be shown to the user as "the amount was
//! verified".

use pczt::Pczt;
use pczt_signer_core::gate::{self, PcztShape, Refusal};
use pczt_signer_core::material::{self, MaterialError};
use pczt_signer_core::sighash::{self, SighashError};

use crate::error::{bad_input, rejected};
use crate::{array32, NoirError};

/// Public information about one action.
#[derive(uniffi::Record)]
pub struct ActionInfo {
    pub index: u32,
    pub rk: Vec<u8>,
}

/// A summary of the transaction once it passed, for the UI to show.
#[derive(uniffi::Record)]
pub struct PcztRequestSummary {
    /// The sighash the phone recomputed from the PCZT.
    pub sighash: Vec<u8>,
    pub actions: Vec<ActionInfo>,
}

fn parse(bytes: &[u8]) -> Result<Pczt, NoirError> {
    Pczt::parse(bytes).map_err(|e| bad_input(format!("{e:?}")))
}

pub(crate) fn refusal_error(r: &Refusal) -> NoirError {
    rejected(refusal_code(r), r.to_string())
}

fn refusal_code(r: &Refusal) -> &'static str {
    match r {
        Refusal::TxVersion(_) => "unsupported_tx_version",
        Refusal::Branch(_) => "unsupported_branch",
        Refusal::NoSpends => "no_spend",
        Refusal::OrchardActions(_) => "unsupported_orchard",
        Refusal::Sapling { .. } => "unsupported_sapling",
        Refusal::TransparentInputs(_) => "unsupported_transparent_input",
        Refusal::TransparentOutputs(_) => "unsupported_transparent_output",
    }
}

fn material_error(e: MaterialError) -> NoirError {
    let code = match e {
        MaterialError::RkMismatch { .. } => "rk_mismatch",
        MaterialError::AlphaCount { .. } => "alpha_count",
        MaterialError::MissingRk { .. } => "missing_rk",
        MaterialError::Unreadable => "unreadable",
        MaterialError::ForeignSpend { .. } => "foreign_spend",
        MaterialError::UnsignedFiller { .. } => "unsigned_filler",
        MaterialError::NoRealSpends => "no_real_spend",
        // The spend already carries our signature: either a replay, or this share was already collected.
        MaterialError::AlreadySigned { .. } => "already_signed",
    };
    rejected(code, e.to_string())
}

/// The gate: V6 only, Ironwood only, no transparent, Sapling or Orchard part. Failing it means refusing to sign.
#[uniffi::export]
pub fn pczt_check(pczt_bytes: Vec<u8>) -> Result<(), NoirError> {
    let pczt = parse(&pczt_bytes)?;
    gate::check(&PcztShape::of(&pczt)).map_err(|r| rejected(refusal_code(&r), r.to_string()))
}

/// The phone recomputes the sighash from the PCZT and never uses a value the coordinator supplied.
#[uniffi::export]
pub fn pczt_sighash(pczt_bytes: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let pczt = parse(&pczt_bytes)?;
    gate::check(&PcztShape::of(&pczt)).map_err(|r| rejected(refusal_code(&r), r.to_string()))?;
    let digest = sighash::shielded_sighash(pczt).map_err(|_| rejected("sighash_uncomputable", "cannot compute a shielded sighash"))?;
    Ok(digest.to_vec())
}

/// The full check on a signing request: the gate, then the sighash, then `rk == ak + alpha*G` for every action this
/// group has to sign (filler actions are exempt by rule). Any failure returns `PcztRejected` and the caller must
/// refuse; only after this may it call `approve`.
#[uniffi::export]
pub fn pczt_verify_signing_request(
    pczt_bytes: Vec<u8>,
    group_verifying_key: Vec<u8>,
    claimed_sighash: Vec<u8>,
    alphas: Vec<Vec<u8>>,
) -> Result<PcztRequestSummary, NoirError> {
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    let claimed = array32(&claimed_sighash, "sighash")?;
    let alphas: Vec<[u8; 32]> = alphas.iter().map(|a| array32(a, "alpha")).collect::<Result<_, _>>()?;

    let pczt = parse(&pczt_bytes)?;
    gate::check(&PcztShape::of(&pczt)).map_err(|r| rejected(refusal_code(&r), r.to_string()))?;

    let recomputed = sighash::verify_shielded_sighash(pczt.clone(), &claimed).map_err(|e| match e {
        SighashError::Mismatch { .. } => rejected("sighash_mismatch", e.to_string()),
        SighashError::Uncomputable => rejected("sighash_uncomputable", e.to_string()),
    })?;

    // Only actions whose `rk` really is `ak + alpha*G` are signed by this group; anything else must be a filler that
    // is zero-valued and already signed, or the request is refused. The phone derives this set from the PCZT itself
    // and does not trust the coordinator. `alphas` covers only that set, in bundle order (and so do the nonces,
    // commitments and shares); signatures are written back by original action index.
    let set = material::select_signing_set(&pczt, &ak).map_err(material_error)?;
    if alphas.len() != set.real.len() {
        return Err(material_error(MaterialError::AlphaCount { actions: set.real.len(), alphas: alphas.len() }));
    }
    for (m, alpha) in set.real.iter().zip(alphas.iter()) {
        // Re-check `rk` against the coordinator's alpha: a swapped, duplicated or reordered alpha surfaces here as
        // `rk_mismatch`.
        let supplied = material::SpendMaterial { action_index: m.action_index, alpha: *alpha, rk: m.rk };
        supplied.verify_rk(&ak).map_err(material_error)?;
    }
    Ok(PcztRequestSummary {
        sighash: recomputed.to_vec(),
        actions: set.real.iter().map(|m| ActionInfo { index: m.action_index, rk: m.rk.to_vec() }).collect(),
    })
}
