//! Rust core of the NoirWallet mobile signer, exposed to Swift and Kotlin through UniFFI.
//!
//! This library wraps the protocol implementations shared with the extension:
//! - `frost-vault-core`: envelope, DKG rounds (round 2 sealed with Noise), signing session state, share backup,
//!   session markers
//! - `vault-keyset`: `ak + qsk` -> FVK / address / fingerprint
//! - `pczt-signer-core`: transaction gate, sighash recomputation, `rk` checks
//! - `zcash-wallet-wasm`: ZIP 48 policy and PCZT v3 transaction review and signing
//!
//! Convention: everything crossing the FFI boundary is bytes. Participants are identified by **slot (from 0)**;
//! the FROST identifier is slot + 1 and is derived inside the crate.
//! The phone is only ever a Signer, never a Coordinator, so there is no aggregation or broadcast interface.

mod backup;
mod bonsai;
mod ceremony;
mod display;
mod dkg_session;
mod envelope;
mod error;
mod keyset;
mod noise_channel;
mod password;
mod pczt_check;
mod pczt_review;
mod qr_ur;
mod recovery_handshake;
mod share;
mod signer;
mod zeroizing_alloc;

pub use backup::*;
pub use bonsai::*;
pub use ceremony::*;
pub use display::*;
pub use dkg_session::*;
pub use envelope::*;
pub use error::NoirError;
pub(crate) use error::bad_input_msg;
pub use keyset::*;
pub use noise_channel::*;
pub use password::*;
pub use pczt_check::*;
pub use pczt_review::*;
pub use qr_ur::*;
pub use recovery_handshake::*;
pub use share::*;
pub use signer::*;

uniffi::setup_scaffolding!();

/// Zero the Rust-side heap on free. See `zeroizing_alloc` for what that does and does not cover.
#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroizingAlloc<std::alloc::System> = zeroizing_alloc::ZeroizingAlloc(std::alloc::System);

/// Core library version.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Panics on purpose. Compiled only with the `panic-harness` feature, which is never part of a
/// shipped build; the host links a build with that feature and expects a Swift error, not an exit.
#[cfg(feature = "panic-harness")]
#[uniffi::export]
pub fn panic_harness() {
    panic!("panic harness: requested by the host");
}

/// Bytes addressed by participant slot: DKG broadcasts, round-2 packages, static keys.
#[derive(uniffi::Record, Clone)]
pub struct SlotBytes {
    pub slot: u8,
    pub data: Vec<u8>,
}

pub(crate) fn to_map(items: &[SlotBytes]) -> Result<std::collections::BTreeMap<u8, Vec<u8>>, NoirError> {
    let mut map = std::collections::BTreeMap::new();
    for item in items {
        if map.insert(item.slot, item.data.clone()).is_some() {
            return Err(NoirError::InvalidInput { message: format!("slot {} appears twice", item.slot) });
        }
    }
    Ok(map)
}

pub(crate) fn from_map(map: &std::collections::BTreeMap<u8, Vec<u8>>) -> Vec<SlotBytes> {
    map.iter().map(|(slot, data)| SlotBytes { slot: *slot, data: data.clone() }).collect()
}

pub(crate) fn array32(bytes: &[u8], what: &str) -> Result<[u8; 32], NoirError> {
    bytes.try_into().map_err(|_| NoirError::InvalidInput { message: format!("{what} must be 32 bytes") })
}

pub(crate) fn session_id16(bytes: &[u8]) -> Result<[u8; 16], NoirError> {
    bytes.try_into().map_err(|_| NoirError::InvalidInput { message: "session_id must be 16 bytes".into() })
}

#[cfg(test)]
mod tests;
