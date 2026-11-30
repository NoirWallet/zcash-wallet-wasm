//! DKG rounds for this device as one participant, plus the sealed envelopes exchanged between participants
//! (Noise KK).
//!
//! Each round's secret state belongs in this device's keychain and nowhere else; broadcasts and sealed packages may
//! travel through any relay.

use frost_vault_core::seal;
use frost_vault_core::threshold::{self, PublicKeyPackage};
use rand_core::OsRng;
use std::collections::BTreeMap;

use crate::error::proto;
use crate::{from_map, to_map, NoirError, SlotBytes};

/// Round 1 output.
#[derive(uniffi::Record)]
pub struct DkgRound1Output {
    /// Secret state this device needs in round 2. Never leaves the device.
    pub secret: Vec<u8>,
    /// Broadcast to every other participant; carries this ceremony's static X25519 public key.
    pub broadcast: Vec<u8>,
}

/// Round 2 output.
#[derive(uniffi::Record)]
pub struct DkgRound2Output {
    pub secret: Vec<u8>,
    /// Packages sealed to each peer, keyed by recipient slot.
    pub outgoing: Vec<SlotBytes>,
    /// Every participant's static public key, this device included, derived from the round-1 broadcasts and keyed by
    /// slot.
    pub statics: Vec<SlotBytes>,
}

/// Round 3 output.
#[derive(uniffi::Record)]
pub struct DkgFinalOutput {
    /// This device's Key Share (KeyPackage). Secure storage only.
    pub key_package: Vec<u8>,
    pub public_key_package: Vec<u8>,
    /// The group verifying key `ak`, 32 bytes.
    pub group_verifying_key: Vec<u8>,
    /// This ceremony's static X25519 secret, used to seal later KEYSET_SETUP messages. It cannot spend.
    pub static_secret: Vec<u8>,
    pub static_public: Vec<u8>,
    /// Every participant's static public key, this device included, keyed by slot.
    pub statics: Vec<SlotBytes>,
}

fn check_slot(participants: u16, slot: u8) -> Result<(), NoirError> {
    if slot as u16 >= participants {
        return Err(NoirError::InvalidInput { message: "slot is outside the roster".into() });
    }
    threshold::slot_identifier(slot).map_err(proto)?;
    Ok(())
}

fn without_self(all: BTreeMap<u8, Vec<u8>>, me: u8) -> BTreeMap<u8, Vec<u8>> {
    all.into_iter().filter(|(slot, _)| *slot != me).collect()
}

/// Round 1. Only 2-of-2, 2-of-3 and 3-of-3 are supported.
/// `session_id` (16 bytes) identifies this ceremony: both the round-1 secret and its broadcast are bound to it,
/// rounds 2 and 3 refuse broadcasts naming a different ceremony, and one secret must never serve two ceremonies.
#[uniffi::export]
pub fn dkg_part1(session_id: Vec<u8>, participants: u16, threshold: u16, slot: u8) -> Result<DkgRound1Output, NoirError> {
    check_slot(participants, slot)?;
    let session_id = crate::session_id16(&session_id)?;
    let out = threshold::dkg_part1(session_id, participants, threshold, slot, &mut OsRng).map_err(proto)?;
    Ok(DkgRound1Output { secret: out.secret, broadcast: out.broadcast })
}

/// Round 2. `broadcasts` holds every participant's round-1 broadcast (this device's included), keyed by slot.
#[uniffi::export]
pub fn dkg_part2(participants: u16, slot: u8, secret: Vec<u8>, broadcasts: Vec<SlotBytes>) -> Result<DkgRound2Output, NoirError> {
    check_slot(participants, slot)?;
    let peers = without_self(to_map(&broadcasts)?, slot);
    let out = threshold::dkg_part2(&secret, &peers).map_err(proto)?;
    Ok(DkgRound2Output { secret: out.secret, outgoing: from_map(&out.outgoing), statics: from_map(&out.statics) })
}

/// Round 3. `incoming` holds the round-2 packages addressed to this device.
#[uniffi::export]
pub fn dkg_part3(
    participants: u16,
    slot: u8,
    secret: Vec<u8>,
    broadcasts: Vec<SlotBytes>,
    incoming: Vec<SlotBytes>,
) -> Result<DkgFinalOutput, NoirError> {
    check_slot(participants, slot)?;
    let peers = without_self(to_map(&broadcasts)?, slot);
    let out = threshold::dkg_part3(&secret, &peers, &to_map(&incoming)?).map_err(proto)?;
    let package = PublicKeyPackage::deserialize(&out.public_key_package).map_err(proto)?;
    let ak = package.verifying_key().serialize().map_err(proto)?;
    Ok(DkgFinalOutput {
        key_package: out.key_package,
        public_key_package: out.public_key_package,
        group_verifying_key: ak,
        static_secret: out.static_secret,
        static_public: out.static_public,
        statics: from_map(&out.statics),
    })
}

/// Extract a device's static public key (32 bytes) from its round-1 broadcast. Parsing is left to the shared
/// crate's `static_public_of_broadcast`; this layer never looks inside the broadcast format.
#[uniffi::export]
pub fn dkg_broadcast_static_public(broadcast: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    threshold::static_public_of_broadcast(&broadcast).map_err(proto)
}

/// The prologue for a participant set: binds every participant's slot and static public key. Devices that were
/// shown different rosters cannot open each other's messages.
#[uniffi::export]
pub fn sealed_prologue(statics: Vec<SlotBytes>) -> Result<Vec<u8>, NoirError> {
    if statics.is_empty() {
        return Err(NoirError::InvalidInput { message: "prologue needs at least one participant".into() });
    }
    let pairs: Vec<(u8, Vec<u8>)> = to_map(&statics)?.into_iter().collect();
    Ok(seal::ceremony_prologue(&pairs))
}

/// Seal for `recipient_public`: only the holder can read it, in one message with no round trip. Used by
/// KEYSET_SETUP to distribute `qsk`.
#[uniffi::export]
pub fn sealed_seal(sender_secret: Vec<u8>, recipient_public: Vec<u8>, prologue: Vec<u8>, plaintext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    seal::seal(&sender_secret, &recipient_public, &prologue, &plaintext).map_err(proto)
}

/// Open a message from `sender_public`. A wrong sender, recipient, ceremony or byte string all fail.
#[uniffi::export]
pub fn sealed_open(recipient_secret: Vec<u8>, sender_public: Vec<u8>, prologue: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    seal::open(&recipient_secret, &sender_public, &prologue, &ciphertext).map_err(proto)
}
