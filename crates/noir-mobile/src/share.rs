//! Storage record for a Key Share, plus the "session in progress" marker.
//!
//! The record itself is plaintext, with an integrity check and an ownership binding. **Encryption is the host's
//! job**: Swift must protect it before it goes into the Keychain.

use frost_vault_core::custody::{self, ShareIdentity};
use frost_vault_core::threshold::{Identifier, KeyPackage, PublicKeyPackage};
use reddsa::frost::redpallas::frost::keys::{SigningShare, VerifyingShare};
use zeroize::Zeroize;

use crate::error::proto;
use crate::{array32, session_id16, NoirError};

/// A recovered share record.
#[derive(uniffi::Record)]
pub struct ShareBackupInfo {
    pub slot: u8,
    pub device_id: Vec<u8>,
    pub vault_id: Vec<u8>,
    pub group_verifying_key: Vec<u8>,
    /// The Key Share itself. Hand it only to `SignerSession`.
    pub key_package: Vec<u8>,
}

/// Seal a Key Share together with its ownership (group key, slot, device, vault). A group key that disagrees with
/// the KeyPackage is refused.
#[uniffi::export]
pub fn share_backup_encode(
    key_package: Vec<u8>,
    slot: u8,
    device_id: Vec<u8>,
    vault_id: Vec<u8>,
    group_verifying_key: Vec<u8>,
) -> Result<Vec<u8>, NoirError> {
    let kp = KeyPackage::deserialize(&key_package).map_err(proto)?;
    let group = array32(&group_verifying_key, "group_verifying_key")?;
    let actual = kp.verifying_key().serialize().map_err(proto)?;
    if actual.as_slice() != group {
        return Err(NoirError::InvalidInput { message: "key package belongs to another group".into() });
    }
    let backup = custody::ShareBackup::new(&kp, ShareIdentity { slot, device_id, vault_id }).map_err(proto)?;
    backup.to_bytes().map_err(proto)
}

/// Read and verify a record. The group key and slot come from the caller rather than from the record, so a share
/// belonging to another vault cannot be restored by accident.
#[uniffi::export]
pub fn share_backup_decode(bytes: Vec<u8>, group_verifying_key: Vec<u8>, expected_slot: u8) -> Result<ShareBackupInfo, NoirError> {
    let group = array32(&group_verifying_key, "group_verifying_key")?;
    let backup = custody::ShareBackup::from_bytes(&bytes, &group, expected_slot).map_err(proto)?;
    let key_package = backup.key_package().map_err(proto)?.serialize().map_err(proto)?;
    Ok(ShareBackupInfo {
        slot: backup.identity().slot,
        device_id: backup.identity().device_id.clone(),
        vault_id: backup.identity().vault_id.clone(),
        group_verifying_key: backup.group_verifying_key().to_vec(),
        key_package,
    })
}

/// The marker persisted as soon as a session starts.
#[uniffi::export]
pub fn session_marker_created(session_id: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    Ok(custody::marker_bytes(session_id16(&session_id)?, custody::SessionProgress::Created))
}

/// Advance the marker once the commitments went out. From then on the nonce may exist outside this device, so the
/// session must not be resumed.
#[uniffi::export]
pub fn session_marker_committed(session_id: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    Ok(custody::marker_bytes(session_id16(&session_id)?, custody::SessionProgress::Committed))
}

/// Advance the marker once a share has been produced.
#[uniffi::export]
pub fn session_marker_consumed(session_id: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    Ok(custody::marker_bytes(session_id16(&session_id)?, custody::SessionProgress::Consumed))
}

/// Marker progress: "created" / "committed" / "consumed".
#[uniffi::export]
pub fn session_marker_progress(marker: Vec<u8>) -> Result<String, NoirError> {
    let (_, progress) = custody::parse_marker(&marker).map_err(proto)?;
    Ok(match progress {
        custody::SessionProgress::Created => "created",
        custody::SessionProgress::Committed => "committed",
        custody::SessionProgress::Consumed => "consumed",
    }
    .to_string())
}

/// What to do with a leftover marker: "clean" (none), "discardable" (safe to drop), "burned" (the nonce may have
/// leaked, so the session is lost).
#[uniffi::export]
pub fn session_marker_recover(marker: Option<Vec<u8>>) -> Result<String, NoirError> {
    Ok(match custody::recover_from_marker(marker.as_deref()).map_err(proto)? {
        custody::Recovery::Clean => "clean",
        custody::Recovery::Discardable { .. } => "discardable",
        custody::Recovery::Burned { .. } => "burned",
    }
    .to_string())
}

/// The session id the marker refers to; empty when nothing is left over.
#[uniffi::export]
pub fn session_marker_session_id(marker: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, NoirError> {
    Ok(custody::recover_from_marker(marker.as_deref()).map_err(proto)?.session_id().map(|id| id.to_vec()))
}

/// A share rebuilt from its signing scalar.
#[derive(uniffi::Record)]
pub struct ShareScalarRestored {
    /// Which slot this share belongs to, found by looking up the public verifying share.
    pub slot: u8,
    /// Threshold M (the `min_signers` in `PublicKeyPackage`).
    pub threshold: u16,
    /// Total participants N.
    pub participants: u16,
    /// A KeyPackage ready for `SignerSession` and `share_backup_encode`.
    pub key_package: Vec<u8>,
    pub group_verifying_key: Vec<u8>,
}

/// Extract the signing scalar from a KeyPackage: 32 bytes, the canonical encoding of a Pallas scalar. **This is
/// the whole secret of the share**; the caller must clear it after use.
#[uniffi::export]
pub fn share_scalar_extract(key_package: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let kp = KeyPackage::deserialize(&key_package).map_err(proto)?;
    Ok(kp.signing_share().serialize())
}

/// Rebuild a KeyPackage from the signing scalar and the public `PublicKeyPackage`.
///
/// The slot, threshold and group key come from the `PublicKeyPackage` rather than from the caller: the verifying
/// share for this scalar must appear in it exactly, or the scalar does not belong to this vault and is refused. A
/// scalar that is not canonical (>= the group order) is refused as well.
#[uniffi::export]
pub fn share_scalar_restore(scalar: Vec<u8>, public_key_package: Vec<u8>) -> Result<ShareScalarRestored, NoirError> {
    let mut scalar = scalar;
    let result = restore_from_scalar(&scalar, &public_key_package);
    scalar.zeroize();
    result
}

fn restore_from_scalar(scalar: &[u8], public_key_package: &[u8]) -> Result<ShareScalarRestored, NoirError> {
    let pkp = PublicKeyPackage::deserialize(public_key_package).map_err(proto)?;
    let threshold = pkp
        .min_signers()
        .ok_or_else(|| NoirError::InvalidInput { message: "public key package carries no threshold".into() })?;
    let signing_share = SigningShare::deserialize(scalar).map_err(proto)?;
    let verifying_share = VerifyingShare::from(signing_share.clone());

    let slot = (0..pkp.max_signers())
        .find(|slot| {
            Identifier::try_from(slot + 1).ok().and_then(|id| pkp.verifying_shares().get(&id)).is_some_and(|v| *v == verifying_share)
        })
        .ok_or_else(|| NoirError::InvalidInput { message: "this share does not belong to this vault".into() })?;
    let slot = u8::try_from(slot).map_err(|_| NoirError::InvalidInput { message: "slot out of range".into() })?;

    let identifier = Identifier::try_from(slot as u16 + 1).map_err(proto)?;
    let group = *pkp.verifying_key();
    let kp = KeyPackage::new(identifier, signing_share, verifying_share, group, threshold);
    Ok(ShareScalarRestored {
        slot,
        threshold,
        participants: pkp.max_signers(),
        key_package: kp.serialize().map_err(proto)?,
        group_verifying_key: group.serialize().map_err(proto)?,
    })
}

/// Domain-separation prefix for proof of possession: the signed content is prefix || caller's message, so a
/// signature from this key cannot be reused elsewhere.
const SHARE_PROOF_DOMAIN: &[u8] = b"noir/share-proof/v1";

/// The verifying value of this device's share: V = s*G, a 32-byte compressed point over the RedPallas SpendAuth
/// base point.
///
/// It is public: it is the verifying share for this slot in the `PublicKeyPackage`, computable from the scalar alone,
/// so the extension can use it to find the slot in its own key package.
#[uniffi::export]
pub fn share_scalar_verifying_share(scalar: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let mut scalar = scalar;
    let result = verifying_share_of(&scalar);
    scalar.zeroize();
    result
}

fn verifying_share_of(scalar: &[u8]) -> Result<Vec<u8>, NoirError> {
    use reddsa::orchard::SpendAuth;
    use reddsa::{SigningKey, VerificationKey};
    let mut bytes: [u8; 32] = scalar.try_into().map_err(|_| NoirError::InvalidInput { message: "share scalar must be 32 bytes".into() })?;
    let key = SigningKey::<SpendAuth>::try_from(bytes).map_err(|_| NoirError::InvalidInput { message: "share scalar is not canonical".into() });
    bytes.zeroize();
    let encoded: [u8; 32] = VerificationKey::from(&key?).into();
    Ok(encoded.to_vec())
}

/// Sign `message` with the share's scalar to prove possession of the share. The signature is 64 bytes (R || s) and
/// verifies against `share_scalar_verifying_share`.
///
/// This is an ordinary RedPallas (SpendAuth) signature, not a FROST round; the domain prefix is prepended to what is
/// signed. It is randomised, so signing the same message twice gives different bytes.
#[uniffi::export]
pub fn share_scalar_prove(scalar: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    use reddsa::orchard::SpendAuth;
    use reddsa::SigningKey;
    let mut scalar = scalar;
    let bytes: Result<[u8; 32], _> = scalar.as_slice().try_into();
    scalar.zeroize();
    let mut bytes = bytes.map_err(|_| NoirError::InvalidInput { message: "share scalar must be 32 bytes".into() })?;
    let key = SigningKey::<SpendAuth>::try_from(bytes).map_err(|_| NoirError::InvalidInput { message: "share scalar is not canonical".into() });
    bytes.zeroize();
    let key = key?;
    let signature = key.sign(rand_core::OsRng, &[SHARE_PROOF_DOMAIN, &message].concat());
    let encoded: [u8; 64] = signature.into();
    Ok(encoded.to_vec())
}

/// Verify a `share_scalar_prove` signature. A verifying value that is not a curve point, a malformed signature, or a
/// mismatch all return false.
#[uniffi::export]
pub fn share_proof_verify(verifying_share: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    use reddsa::orchard::SpendAuth;
    use reddsa::{Signature, VerificationKey};
    let (Ok(vk), Ok(sig)) = (<[u8; 32]>::try_from(verifying_share.as_slice()), <[u8; 64]>::try_from(signature.as_slice())) else { return false };
    let Ok(key) = VerificationKey::<SpendAuth>::try_from(vk) else { return false };
    key.verify(&[SHARE_PROOF_DOMAIN, &message].concat(), &Signature::<SpendAuth>::from(sig)).is_ok()
}
