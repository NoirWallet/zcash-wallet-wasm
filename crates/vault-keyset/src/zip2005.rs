//! ZIP 2005, Orchard Key Components with use_qsk enabled for a FROST group.

use ff::{FromUniformBytes, PrimeField};
use orchard::keys::FullViewingKey;
use pasta_curves::pallas;
use subtle::ConstantTimeEq;
use zcash_spec::PrfExpand;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::KeysetError;

/// Retain this secret alongside the authenticated viewing key on each device.
/// It is deliberately excluded from the public keyset and its debug output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct QuantumSpendingKey([u8; 32]);

impl QuantumSpendingKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// The pinned zcash_spec exposes ORCHARD_NK but lacks the two ZIP 2005 domains.
fn expand(key: &[u8; 32], domain: u8, context: &[u8]) -> Zeroizing<[u8; 64]> {
    let hash = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(b"Zcash_ExpandSeed")
        .to_state()
        .update(key)
        .update(&[domain])
        .update(context)
        .finalize();
    Zeroizing::new(*hash.as_array())
}

fn viewing_key(ak: &[u8; 32], nk: &[u8; 32], qsk: &[u8; 32]) -> Result<FullViewingKey, KeysetError> {
    let mut bytes = Zeroizing::new([0u8; 96]);
    bytes[..32].copy_from_slice(ak);
    bytes[32..64].copy_from_slice(nk);
    let qk = Zeroizing::new(blake3::derive_key("Zcash ZIP 2005 qk-derivation v1", qsk));
    let rivk = pallas::Scalar::from_uniform_bytes(&expand(&qk, 0x0d, &bytes[..64]));
    bytes[64..].copy_from_slice(&rivk.to_repr());
    FullViewingKey::from_bytes(&bytes).ok_or(KeysetError::InvalidFullViewingKey)
}

pub(crate) fn derive(ak: &[u8; 32], sk: &[u8; 32]) -> Result<(FullViewingKey, QuantumSpendingKey), KeysetError> {
    let nk = pallas::Base::from_uniform_bytes(&Zeroizing::new(PrfExpand::ORCHARD_NK.with(sk)));
    let mut qsk = QuantumSpendingKey([0; 32]);
    qsk.0.copy_from_slice(&expand(sk, 0x0c, &[])[..32]);
    Ok((viewing_key(ak, &nk.to_repr(), qsk.as_bytes())?, qsk))
}

pub(crate) fn restore(ak: &[u8; 32], expected: &[u8; 96], qsk: &[u8; 32]) -> Result<FullViewingKey, KeysetError> {
    let nk = expected[32..64].try_into().expect("32-byte nk");
    let key = viewing_key(ak, nk, qsk)?;
    if !bool::from(key.to_bytes().ct_eq(expected)) {
        return Err(KeysetError::RecoveryMismatch);
    }
    Ok(key)
}
