//! Legacy and ZIP 2005 keysets. Each device derives independently and compares fingerprints.

use vault_keyset::VaultKeyset;
use zcash_protocol::consensus::Network;

use crate::error::proto;
use crate::{array32, NoirError};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

#[derive(uniffi::Enum, Clone, Copy)]
pub enum VaultNetwork {
    Mainnet,
    Testnet,
}

/// Derived material. Every device must arrive at byte-identical values.
#[derive(uniffi::Record)]
pub struct VaultKeysetInfo {
    /// The 96-byte Orchard FVK: `ak || nk || rivk`.
    pub fvk: Vec<u8>,
    /// `uview1...`, Orchard only.
    pub ufvk: String,
    /// `u1...`, carrying an Orchard receiver only.
    pub address: String,
    /// The raw 43-byte Orchard address.
    pub raw_address: Vec<u8>,
    /// `SHA256("noir-frost-vault/keyset-fingerprint/v1" || network (0 mainnet / 1 other) || fvk)`, for people to
    /// compare across devices.
    pub fingerprint: Vec<u8>,
    pub diversifier_index: u32,
}

pub(crate) fn consensus_network(n: VaultNetwork) -> Network {
    match n {
        VaultNetwork::Mainnet => Network::MainNetwork,
        VaultNetwork::Testnet => Network::TestNetwork,
    }
}

/// Derive the keyset from `ak` and `qsk`.
#[uniffi::export]
pub fn keyset_derive(group_verifying_key: Vec<u8>, qsk: Vec<u8>, network_kind: VaultNetwork, diversifier_index: u32) -> Result<VaultKeysetInfo, NoirError> {
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    let qsk = array32(&qsk, "qsk")?;
    let k = VaultKeyset::derive(&ak, &qsk, consensus_network(network_kind), diversifier_index).map_err(proto)?;
    Ok(public_keyset(k))
}

fn public_keyset(k: VaultKeyset) -> VaultKeysetInfo {
    VaultKeysetInfo {
        fvk: k.fvk.to_vec(),
        ufvk: k.ufvk,
        address: k.address,
        raw_address: k.raw_address.to_vec(),
        fingerprint: k.fingerprint.to_vec(),
        diversifier_index: k.diversifier_index,
    }
}

/// Keep qsk private when sending the public keyset to another device.
#[derive(uniffi::Record)]
pub struct Zip2005KeysetInfo {
    pub keyset: VaultKeysetInfo,
    pub qsk: Vec<u8>,
}

/// Generate once per group and distribute over the authenticated sealed channel.
#[uniffi::export]
pub fn keyset_generate_zip2005_sk() -> Vec<u8> {
    let mut sk = vec![0; 32];
    OsRng.fill_bytes(&mut sk);
    sk
}

#[uniffi::export]
pub fn keyset_derive_zip2005(
    group_verifying_key: Vec<u8>,
    sk: Vec<u8>,
    network_kind: VaultNetwork,
    diversifier_index: u32,
) -> Result<Zip2005KeysetInfo, NoirError> {
    let sk = Zeroizing::new(sk);
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    let sk = sk.as_slice().try_into().map_err(|_| crate::bad_input_msg("sk must be 32 bytes"))?;
    let (k, qsk) = VaultKeyset::derive_zip2005(&ak, sk, consensus_network(network_kind), diversifier_index).map_err(proto)?;
    Ok(Zip2005KeysetInfo {
        keyset: public_keyset(k),
        qsk: qsk.as_bytes().to_vec(),
    })
}

/// Check the backed-up qsk against the authenticated group key and FVK.
#[uniffi::export]
pub fn keyset_restore_zip2005(
    group_verifying_key: Vec<u8>,
    fvk: Vec<u8>,
    qsk: Vec<u8>,
    network_kind: VaultNetwork,
    diversifier_index: u32,
) -> Result<VaultKeysetInfo, NoirError> {
    let qsk = Zeroizing::new(qsk);
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    let qsk = qsk.as_slice().try_into().map_err(|_| crate::bad_input_msg("qsk must be 32 bytes"))?;
    let k = VaultKeyset::restore_zip2005(&ak, &fvk96(&fvk)?, qsk, consensus_network(network_kind), diversifier_index).map_err(proto)?;
    Ok(public_keyset(k))
}

/// Generate a fresh `qsk`. Generate it on one device only, then distribute it sealed to the others.
#[uniffi::export]
pub fn keyset_generate_qsk() -> Vec<u8> {
    let mut bytes = [0u8; 32];
    loop {
        OsRng.fill_bytes(&mut bytes);
        if orchard::keys::SpendingKey::from_bytes(bytes).into_option().is_some() {
            return bytes.to_vec();
        }
    }
}

/// Whether the address carries an Orchard receiver and nothing else. This must always hold; if it does not, do not
/// show the address.
#[uniffi::export]
pub fn keyset_address_is_shielded_only(address: String) -> bool {
    use zcash_address::unified::{Address as UnifiedAddress, Encoding};
    match UnifiedAddress::decode(&address) {
        Ok((_, _, ua)) => {
            ua.has_receiver_of_type(zcash_protocol::PoolType::ORCHARD)
                && !ua.has_receiver_of_type(zcash_protocol::PoolType::TRANSPARENT)
                && !ua.has_receiver_of_type(zcash_protocol::PoolType::SAPLING)
        }
        Err(_) => false,
    }
}

/// Derive the keyset from an FVK, for a device that kept the FVK but not `qsk`. The resulting ufvk, address and
/// fingerprint must match byte for byte what `keyset_derive` gives for the same wallet.
/// The FVK must be a valid Orchard viewing key. Whether its `ak` belongs to a given group is the caller's check
/// (see `keyset_ufvk_matches_ak`).
#[uniffi::export]
pub fn keyset_from_fvk(fvk: Vec<u8>, network_kind: VaultNetwork, diversifier_index: u32) -> Result<VaultKeysetInfo, NoirError> {
    use orchard::keys::{FullViewingKey, Scope};
    use zcash_address::unified::{Address as UnifiedAddress, Encoding, Fvk, Receiver, Revision, Ufvk, Uitem};
    use zcash_protocol::consensus::Parameters;

    let bytes = fvk96(&fvk)?;
    let key = FullViewingKey::from_bytes(&bytes).ok_or_else(|| NoirError::InvalidInput { message: "invalid fvk".into() })?;
    let network = consensus_network(network_kind);
    let raw_address = key.address_at(diversifier_index, Scope::External).to_raw_address_bytes();
    // The same construction as `VaultKeyset::derive`: the R0 form carrying an Orchard receiver only.
    let ua = UnifiedAddress::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(raw_address))]).map_err(proto)?;
    let ufvk = Ufvk::try_from_items(Revision::R0, vec![Uitem::Data(Fvk::Orchard(bytes))]).map_err(proto)?;
    Ok(VaultKeysetInfo {
        fvk: bytes.to_vec(),
        ufvk: ufvk.encode(&network.network_type()),
        address: ua.encode(&network.network_type()),
        raw_address: raw_address.to_vec(),
        fingerprint: vault_keyset::fingerprint_from_fvk(&bytes, network).to_vec(),
        diversifier_index,
    })
}

/// The 96-byte Orchard FVK inside a UFVK.
#[uniffi::export]
pub fn keyset_fvk_from_ufvk(ufvk: String) -> Result<Vec<u8>, NoirError> {
    Ok(vault_keyset::fvk_from_ufvk(&ufvk).map_err(proto)?.to_vec())
}

/// Fingerprint: `SHA-256(domain || network || fvk)`. **Use this function; do not reimplement it** -- a single byte
/// difference in the domain or the network tag and the two ends never agree.
#[uniffi::export]
pub fn keyset_fingerprint_from_fvk(fvk: Vec<u8>, network_kind: VaultNetwork) -> Result<Vec<u8>, NoirError> {
    Ok(vault_keyset::fingerprint_from_fvk(&fvk96(&fvk)?, consensus_network(network_kind)).to_vec())
}

/// As above, taking a UFVK string.
#[uniffi::export]
pub fn keyset_fingerprint_from_ufvk(ufvk: String, network_kind: VaultNetwork) -> Result<Vec<u8>, NoirError> {
    Ok(vault_keyset::fingerprint_from_ufvk(&ufvk, consensus_network(network_kind)).map_err(proto)?.to_vec())
}

/// Whether the UFVK's `ak` equals this group key. **Only `ak` is compared**, so this cannot catch a correct `ak`
/// paired with a fake `nk`/`rivk`; that is why recovery must still have the user compare the fingerprint.
#[uniffi::export]
pub fn keyset_ufvk_matches_ak(ufvk: String, group_verifying_key: Vec<u8>) -> Result<bool, NoirError> {
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    vault_keyset::ufvk_matches_ak(&ufvk, &ak).map_err(proto)
}

fn fvk96(bytes: &[u8]) -> Result<[u8; 96], NoirError> {
    bytes.try_into().map_err(|_| NoirError::InvalidInput { message: "fvk must be 96 bytes".into() })
}
