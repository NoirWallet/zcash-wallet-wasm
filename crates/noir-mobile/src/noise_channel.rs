//! The transport's end-to-end encrypted channel: `Noise_XX_25519_ChaChaPoly_BLAKE2s`.
//!
//! XX exchanges static keys over three handshake messages, which suits first-time pairing where neither side knows
//! the other yet. Once the handshake completes:
//! - both sides agree on `handshake_hash`, used for the SAS comparison code and for binding the device identity;
//! - `remote_static` is the peer's X25519 static public key;
//! - later messages use separate send and receive keys with an implicit counter, so loss, replay or reordering all
//!   fail to decrypt.
//!
//! A Noise static key authenticates **this channel only**, not the device identity: that binding is a P-256 signature
//! over `handshake_hash`, made by Swift after the handshake.
//! One Noise message carries at most 65535 bytes; splitting into frames is the layer above (`KGFrameCodec`).

use rand_core::{OsRng, RngCore};
use snow::{Builder, HandshakeState, TransportState};
use std::sync::Mutex;

use crate::error::bad_input_msg;
use crate::NoirError;

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const MAX_NOISE_MESSAGE: usize = 65535;

#[derive(uniffi::Object)]
pub struct VaultTransfer(Mutex<frost_vault_core::transfer::Transfer>);

#[uniffi::export]
impl VaultTransfer {
    #[uniffi::constructor]
    pub fn new(peer: Vec<u8>, session: Vec<u8>, kind: u8, outgoing: Option<Vec<u8>>) -> Result<Self, NoirError> {
        let transfer = frost_vault_core::transfer::Transfer::new(&peer, &session, kind, outgoing).map_err(bad_input_msg)?;
        Ok(Self(Mutex::new(transfer)))
    }

    pub fn next_index(&self) -> Result<u32, NoirError> {
        Ok(self.0.lock().map_err(|_| bad_input_msg("transfer unavailable"))?.next_index())
    }

    pub fn send(&self, channel: &NoiseChannel, index: u32) -> Result<Vec<u8>, NoirError> {
        let state = self.0.lock().map_err(|_| bad_input_msg("transfer unavailable"))?;
        state.authenticate(&channel.remote_static()?).map_err(bad_input_msg)?;
        channel.encrypt(state.frame(index).map_err(bad_input_msg)?)
    }

    pub fn receive(&self, channel: &NoiseChannel, ciphertext: Vec<u8>) -> Result<Option<Vec<u8>>, NoirError> {
        let mut state = self.0.lock().map_err(|_| bad_input_msg("transfer unavailable"))?;
        state.authenticate(&channel.remote_static()?).map_err(bad_input_msg)?;
        state.receive(&channel.decrypt(ciphertext)?).map_err(bad_input_msg)
    }
}

/// An X25519 static key pair.
#[derive(uniffi::Record)]
pub struct NoiseStaticKeypair {
    /// The private key: keychain only, never a log.
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
}

/// Generate a transport static key pair.
#[uniffi::export]
pub fn noise_generate_static() -> Result<NoiseStaticKeypair, NoirError> {
    let keypair = builder()?.generate_keypair().map_err(|e| proto_msg(e.to_string()))?;
    Ok(NoiseStaticKeypair { secret: keypair.private, public: keypair.public })
}

fn builder<'a>() -> Result<Builder<'a>, NoirError> {
    let params = PATTERN.parse().map_err(|_| proto_msg("bad noise pattern".into()))?;
    Ok(Builder::new(params))
}

fn proto_msg(message: String) -> NoirError {
    NoirError::Protocol { message }
}

enum Stage {
    Handshake(Box<HandshakeState>),
    Transport(Box<TransportState>),
    /// The handshake failed or was abandoned; the channel cannot be used again.
    Dead,
}

struct Inner {
    stage: Stage,
    remote_static: Option<Vec<u8>>,
    hash: Option<Vec<u8>>,
}

/// One Noise channel. Alternate `write_handshake` / `read_handshake` during the handshake, then `encrypt` /
/// `decrypt`.
#[derive(uniffi::Object)]
pub struct NoiseChannel {
    inner: Mutex<Inner>,
}

impl NoiseChannel {
    /// Test only: pin the handshake ephemeral so the whole handshake becomes a pure function of its inputs, for
    /// byte-for-byte comparison against the extension's fixed vectors.
    #[cfg(test)]
    pub(crate) fn with_fixed_ephemeral(initiator: bool, static_secret: &[u8], ephemeral: &[u8], prologue: &[u8]) -> Result<Self, NoirError> {
        let builder = builder()?.local_private_key(static_secret).prologue(prologue).fixed_ephemeral_key_for_testing_only(ephemeral);
        let state = if initiator { builder.build_initiator() } else { builder.build_responder() }.map_err(|e| proto_msg(e.to_string()))?;
        Ok(Self { inner: Mutex::new(Inner { stage: Stage::Handshake(Box::new(state)), remote_static: None, hash: None }) })
    }
}

#[uniffi::export]
impl NoiseChannel {
    /// `initiator` starts the handshake; the side that connects initiates, the peripheral responds. `prologue` must
    /// match on both sides and should identify the session or purpose, so a handshake cannot be reused elsewhere.
    #[uniffi::constructor]
    pub fn new(initiator: bool, static_secret: Vec<u8>, prologue: Vec<u8>) -> Result<Self, NoirError> {
        if static_secret.len() != 32 {
            return Err(bad_input_msg("static secret must be 32 bytes"));
        }
        let builder = builder()?.local_private_key(&static_secret).prologue(&prologue);
        let state = if initiator { builder.build_initiator() } else { builder.build_responder() }.map_err(|e| proto_msg(e.to_string()))?;
        Ok(Self { inner: Mutex::new(Inner { stage: Stage::Handshake(Box::new(state)), remote_static: None, hash: None }) })
    }

    /// Write the next handshake message when it is this side's turn. `payload` may be empty; the second and third
    /// messages can carry one.
    pub fn write_handshake(&self, payload: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Handshake(hs) = &mut guard.stage else { return Err(bad_input_msg("handshake is not in progress")) };
        if !hs.is_my_turn() {
            return Err(bad_input_msg("not this side's turn to write"));
        }
        let mut out = vec![0u8; MAX_NOISE_MESSAGE];
        let n = match hs.write_message(&payload, &mut out) {
            Ok(n) => n,
            Err(e) => {
                guard.stage = Stage::Dead;
                return Err(proto_msg(e.to_string()));
            }
        };
        out.truncate(n);
        Self::finish_if_done(&mut guard)?;
        Ok(out)
    }

    /// Read the peer's handshake message and return the payload it carried. Any failed check poisons the channel.
    pub fn read_handshake(&self, message: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Handshake(hs) = &mut guard.stage else { return Err(bad_input_msg("handshake is not in progress")) };
        if hs.is_my_turn() {
            return Err(bad_input_msg("not this side's turn to read"));
        }
        let mut out = vec![0u8; MAX_NOISE_MESSAGE];
        let n = match hs.read_message(&message, &mut out) {
            Ok(n) => n,
            Err(e) => {
                guard.stage = Stage::Dead;
                return Err(proto_msg(e.to_string()));
            }
        };
        out.truncate(n);
        Self::finish_if_done(&mut guard)?;
        Ok(out)
    }

    /// Whether the handshake completed, i.e. encrypted messages can be exchanged.
    pub fn is_established(&self) -> Result<bool, NoirError> {
        Ok(matches!(self.lock()?.stage, Stage::Transport(_)))
    }

    /// After the handshake: the peer's X25519 static public key.
    pub fn remote_static(&self) -> Result<Vec<u8>, NoirError> {
        self.lock()?.remote_static.clone().ok_or_else(|| bad_input_msg("handshake is not finished"))
    }

    /// After the handshake: the 32-byte handshake hash, identical on both sides, used for SAS and identity binding.
    pub fn handshake_hash(&self) -> Result<Vec<u8>, NoirError> {
        self.lock()?.hash.clone().ok_or_else(|| bad_input_msg("handshake is not finished"))
    }

    /// Encrypt one application message (at most 65519 bytes of plaintext).
    pub fn encrypt(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Transport(t) = &mut guard.stage else { return Err(bad_input_msg("channel is not established")) };
        let mut out = vec![0u8; plaintext.len() + 16];
        if out.len() > MAX_NOISE_MESSAGE {
            return Err(bad_input_msg("message is too long for one noise message"));
        }
        let n = t.write_message(&plaintext, &mut out).map_err(|e| proto_msg(e.to_string()))?;
        out.truncate(n);
        Ok(out)
    }

    /// Decrypt one application message. It must arrive in order, exactly once; anything else fails, and a failure does
    /// not advance the counter.
    pub fn decrypt(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Transport(t) = &mut guard.stage else { return Err(bad_input_msg("channel is not established")) };
        let mut out = vec![0u8; ciphertext.len()];
        let n = t.read_message(&ciphertext, &mut out).map_err(|e| proto_msg(e.to_string()))?;
        out.truncate(n);
        Ok(out)
    }

    /// Abandon the channel and clear its keys.
    pub fn close(&self) -> Result<(), NoirError> {
        let mut guard = self.lock()?;
        guard.stage = Stage::Dead;
        Ok(())
    }
}

impl NoiseChannel {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, NoirError> {
        self.inner.lock().map_err(|_| proto_msg("channel state is unavailable".into()))
    }

    /// Once the last handshake message is handled, record the peer key and handshake hash and switch to transport mode.
    fn finish_if_done(inner: &mut Inner) -> Result<(), NoirError> {
        let done = matches!(&inner.stage, Stage::Handshake(hs) if hs.is_handshake_finished());
        if !done {
            return Ok(());
        }
        let Stage::Handshake(hs) = std::mem::replace(&mut inner.stage, Stage::Dead) else { return Ok(()) };
        inner.remote_static = hs.get_remote_static().map(|k| k.to_vec());
        inner.hash = Some(hs.get_handshake_hash().to_vec());
        inner.stage = Stage::Transport(Box::new(hs.into_transport_mode().map_err(|e| proto_msg(e.to_string()))?));
        Ok(())
    }
}

/// Fresh random bytes from system entropy, for callers that need some (a salt, say).
#[uniffi::export]
pub fn random_bytes(len: u32) -> Result<Vec<u8>, NoirError> {
    if len == 0 || len > 1024 {
        return Err(bad_input_msg("length must be 1..=1024"));
    }
    let mut out = vec![0u8; len as usize];
    OsRng.fill_bytes(&mut out);
    Ok(out)
}
