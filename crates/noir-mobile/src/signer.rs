//! A signing session, signer side. Holds the Key Share and the nonces; a nonce is destroyed once used and never
//! reused.
//!
//! Flow: `init` (take SIGN_INIT, answer SIGN_COMMITMENTS) -> `payload` (take SIGN_PAYLOAD, get the material to
//! verify) -> the caller verifies with `pczt_verify_signing_request` and asks the user -> `approve` -> `share`
//! (answer SIGN_SHARE).

use frost_vault_core::protocol::{decode_sign_result, Envelope, RejectCode};
use frost_vault_core::session::SignerSession as CoreSession;
use frost_vault_core::state::NonceState;
use frost_vault_core::threshold::{self, KeyPackage};
use rand_core::OsRng;
use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::error::{bad_input, proto};
use crate::{session_id16, NoirError};

/// The material from SIGN_PAYLOAD that has to be verified.
#[derive(uniffi::Record)]
pub struct SignPayloadMaterial {
    /// The sighash the coordinator claims, 32 bytes. It must equal what the phone recomputes from the PCZT.
    pub sighash: Vec<u8>,
    /// Per-action alphas, 32 bytes each.
    pub alphas: Vec<Vec<u8>>,
}

/// Nonce state: 0 created, 1 committed, 2 consumed, 3 destroyed.
#[derive(uniffi::Object)]
pub struct SignerSession {
    inner: Mutex<Inner>,
}

struct Inner {
    session: CoreSession,
    key_package: KeyPackage,
}

#[uniffi::export]
impl SignerSession {
    /// `my_slot` is this device's slot in the roster (from 0); `participants` is the roster size.
    #[uniffi::constructor]
    pub fn new(session_id: Vec<u8>, my_slot: u8, participants: u16, key_package: Vec<u8>) -> Result<Self, NoirError> {
        let session_id = session_id16(&session_id)?;
        let mut identifiers = BTreeMap::new();
        for slot in 0..participants {
            identifiers.insert(slot as u8, threshold::slot_identifier(slot as u8).map_err(proto)?);
        }
        let key_package = KeyPackage::deserialize(&key_package).map_err(proto)?;
        Ok(Self { inner: Mutex::new(Inner { session: CoreSession::new(session_id, my_slot, identifiers), key_package }) })
    }

    /// Take SIGN_INIT, return the SIGN_COMMITMENTS envelope to send back.
    pub fn init(&self, envelope: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let env = Envelope::decode(&envelope).map_err(bad_input)?;
        let mut guard = self.inner.lock().map_err(|_| poisoned())?;
        let Inner { session, key_package } = &mut *guard;
        let out = session.on_init(&env, key_package, &mut OsRng).map_err(proto)?;
        Ok(out.encode())
    }

    /// Take SIGN_PAYLOAD. The returned material must be verified (see `pczt_verify_signing_request`) before
    /// `approve`.
    pub fn payload(&self, envelope: Vec<u8>) -> Result<SignPayloadMaterial, NoirError> {
        let env = Envelope::decode(&envelope).map_err(bad_input)?;
        let material = self.inner.lock().map_err(|_| poisoned())?.session.on_payload(&env).map_err(proto)?;
        Ok(SignPayloadMaterial { sighash: material.sighash.to_vec(), alphas: material.alphas.iter().map(|a| a.to_vec()).collect() })
    }

    /// Record that the user approved. Only after this can a signature share be produced.
    pub fn approve(&self) -> Result<(), NoirError> {
        self.inner.lock().map_err(|_| poisoned())?.session.approve().map_err(proto)
    }

    /// Produce the SIGN_SHARE envelope and destroy the nonce.
    pub fn share(&self) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.inner.lock().map_err(|_| poisoned())?;
        let Inner { session, key_package } = &mut *guard;
        Ok(session.share(key_package).map_err(proto)?.encode())
    }

    /// End the session without a signature share: returns a `SIGN_REJECT` envelope (encoded by the shared crate; the
    /// round and sequence come from the session). `code`: 1 user declined, 2 local verification failed, 3 payload did
    /// not parse, 4 session expired. Leave `note` empty; do not put transaction content in it. Refusing after a share
    /// has been produced is not allowed.
    pub fn reject(&self, code: u8, note: String) -> Result<Vec<u8>, NoirError> {
        let code = RejectCode::from_byte(code).ok_or_else(|| crate::bad_input_msg("unknown reject code"))?;
        let mut guard = self.inner.lock().map_err(|_| poisoned())?;
        Ok(guard.session.reject(code, &note).map_err(proto)?.encode())
    }

    /// Current stage name, for logging.
    pub fn phase(&self) -> Result<String, NoirError> {
        Ok(format!("{:?}", self.inner.lock().map_err(|_| poisoned())?.session.phase()))
    }

    /// Per-action nonce state: 0 created, 1 committed, 2 consumed, 3 destroyed.
    pub fn nonce_states(&self) -> Result<Vec<u8>, NoirError> {
        let guard = self.inner.lock().map_err(|_| poisoned())?;
        Ok(guard
            .session
            .nonce_states()
            .iter()
            .map(|s| match s {
                NonceState::Created => 0,
                NonceState::Committed => 1,
                NonceState::Consumed => 2,
                NonceState::Destroyed => 3,
            })
            .collect())
    }
}

fn poisoned() -> NoirError {
    NoirError::Protocol { message: "signer session state is poisoned".into() }
}

/// A parsed `SIGN_RESULT` from the extension.
#[derive(uniffi::Record)]
pub struct SignResultInfo {
    /// The inner envelope's sender slot. The caller must check that it is the coordinator.
    pub sender: u8,
    /// The inner envelope's sequence. The caller enforces strict increase per sender.
    pub sequence: u32,
    /// The inner envelope's session id, 16 bytes. The caller must check that it is this signing session.
    pub session_id: Vec<u8>,
    /// 0 aggregated and broadcast, 1 aggregation or broadcast failed.
    pub status: u8,
    /// Transaction id, 32 bytes; present only when `status == 0`.
    pub txid: Option<Vec<u8>>,
    /// Human-readable note.
    pub note: String,
}

/// Parse a `SIGN_RESULT` envelope using the shared crate's decoder, which checks the round and payload shape. The
/// sender, session and sequence are not checked here; those belong to the caller's session state.
#[uniffi::export]
pub fn sign_result_decode(envelope: Vec<u8>) -> Result<SignResultInfo, NoirError> {
    let (env, status, txid, note) = decode_sign_result(&envelope).map_err(proto)?;
    Ok(SignResultInfo {
        sender: env.sender,
        sequence: env.sequence,
        session_id: env.session_id.to_vec(),
        status: status.to_byte(),
        txid: txid.map(|t| t.to_vec()),
        note,
    })
}
