//! Envelope and batch-message codecs. The format is defined by `frost-vault-core`: a fixed 29-byte header.

use frost_vault_core::custody;
use frost_vault_core::protocol::{self, Envelope, MsgType, COORDINATOR_SLOT};
use rand_core::OsRng;

use crate::error::bad_input;
use crate::{from_map, session_id16, to_map, NoirError, SlotBytes};

/// A decoded envelope.
#[derive(uniffi::Record, Clone)]
pub struct EnvelopeInfo {
    pub msg_type: u8,
    pub round: u8,
    pub sender: u8,
    pub recipient: u8,
    pub sequence: u32,
    pub session_id: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Decode one envelope strictly: unknown types, wrong lengths and trailing bytes are all refused.
#[uniffi::export]
pub fn envelope_decode(bytes: Vec<u8>) -> Result<EnvelopeInfo, NoirError> {
    let env = Envelope::decode(&bytes).map_err(bad_input)?;
    Ok(EnvelopeInfo {
        msg_type: env.msg_type.to_byte(),
        round: env.round,
        sender: env.sender,
        recipient: env.recipient,
        sequence: env.sequence,
        session_id: env.session_id.to_vec(),
        payload: env.payload,
    })
}

/// Build an envelope. `msg_type` must be a type that exists in the protocol table.
#[uniffi::export]
pub fn envelope_build(
    msg_type: u8,
    round: u8,
    sender: u8,
    recipient: u8,
    sequence: u32,
    session_id: Vec<u8>,
    payload: Vec<u8>,
) -> Result<Vec<u8>, NoirError> {
    let msg_type = MsgType::from_byte(msg_type).ok_or_else(|| NoirError::InvalidInput { message: "unknown msg_type".into() })?;
    let env = Envelope::new(msg_type, round, sender, recipient, sequence, session_id16(&session_id)?, payload).map_err(bad_input)?;
    Ok(env.encode())
}

/// The slot reserved for the coordinator (0xFE).
#[uniffi::export]
pub fn coordinator_slot() -> u8 {
    COORDINATOR_SLOT
}

/// A message type's wire number, by name. Types with a defined payload: dkgR1, dkgR1Bundle, dkgR2Batch,
/// dkgR2Inbox, signInit, signCommitments, signPayload, signShare.
/// The rest (pairInvite, rosterLock, keysetSetup and others) have no payload format on our side yet, so they are
/// refused here rather than becoming a de-facto agreement.
#[uniffi::export]
pub fn msg_type_code(name: String) -> Result<u8, NoirError> {
    let t = match name.as_str() {
        "dkgR1" => MsgType::DkgR1,
        "dkgR1Bundle" => MsgType::DkgR1Bundle,
        "dkgR2Batch" => MsgType::DkgR2Batch,
        "dkgR2Inbox" => MsgType::DkgR2Inbox,
        "signInit" => MsgType::SignInit,
        "signCommitments" => MsgType::SignCommitments,
        "signPayload" => MsgType::SignPayload,
        "signShare" => MsgType::SignShare,
        "signReject" => MsgType::SignReject,
        "signResult" => MsgType::SignResult,
        other => return Err(NoirError::InvalidInput { message: format!("{other} is unknown or has no defined payload yet") }),
    };
    Ok(t.to_byte())
}

/// Pack messages keyed by slot into a single envelope payload.
#[uniffi::export]
pub fn batch_pack(items: Vec<SlotBytes>) -> Result<Vec<u8>, NoirError> {
    protocol::pack_batch(&to_map(&items)?).map_err(bad_input)
}

/// The strict inverse of `batch_pack`.
#[uniffi::export]
pub fn batch_unpack(bytes: Vec<u8>) -> Result<Vec<SlotBytes>, NoirError> {
    Ok(from_map(&protocol::unpack_batch(&bytes).map_err(bad_input)?))
}

/// A fresh 16-byte session id from system entropy. Do not use a counter or a timestamp: a repeated id makes a
/// stale session marker look current.
#[uniffi::export]
pub fn new_session_id() -> Vec<u8> {
    custody::new_session_id(&mut OsRng).to_vec()
}
