//! Encrypted backup: **one device's** Key Share record plus `qsk` and public metadata, sealed with a strong
//! password into a single file.
//!
//! Design points (requirement doc 16.1):
//! - one file holds one device's single share, so it structurally cannot contain enough shares to reach the
//!   threshold;
//! - the vault id and slot are bound in: written in the clear in the header (not secret, so the UI can say which
//!   vault a file belongs to) and used as AEAD associated data, so editing the header breaks decryption;
//! - the password is stretched with Argon2id and then used with XChaCha20-Poly1305. Salt and nonce are fresh every
//!   time;
//! - a wrong password and an altered file are indistinguishable, and both return `AuthenticationFailed`.
//!
//! Limit: the backup is only as strong as the password. Swift's `String` cannot be cleared, so the password stays in
//! memory until it is collected.
//!
//! File format (little-endian):
//! `"NOIRBAK1"(8) || version(1) || kdf(1)=1 (Argon2id) || m_kib(4) || t(4) || lanes(1) || salt(16) ||
//! nonce(24) || vault_id_len(1) || vault_id || slot(1) || ciphertext (with a 16-byte authentication tag)`
//! Version 1 carries the legacy share, optional secret and host metadata. Version 2 binds a ZIP 2005
//! share, mandatory qsk, FVK, public key package and network-specific fingerprint.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use zcash_protocol::consensus::Network;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{message}")]
    InvalidInput { message: String },
    #[error("{message}")]
    Protocol { message: String },
    #[error("backup authentication failed")]
    AuthenticationFailed,
}

fn proto(error: impl std::fmt::Display) -> Error {
    Error::Protocol { message: error.to_string() }
}

const MAGIC: &[u8; 8] = b"NOIRBAK1";
const LEGACY: u8 = 1;
const ZIP2005: u8 = 2;
const KDF_ARGON2ID: u8 = 1;

/// Production parameters: 64 MiB, 3 passes, single-threaded. Roughly a fraction of a second on a phone.
const PROD_M_KIB: u32 = 64 * 1024;
const PROD_T: u32 = 3;
const PROD_LANES: u8 = 1;

/// Upper bounds accepted when opening a file, so a hostile file cannot exhaust memory with huge parameters.
const MAX_M_KIB: u32 = 256 * 1024;
const MAX_T: u32 = 10;
const MAX_LANES: u8 = 4;

/// Minimum password length in characters.
pub const MIN_PASSWORD_CHARS: usize = 12;

const MAX_PAYLOAD: usize = 1 << 20;
const MAX_VAULT_ID: usize = 64;

/// Header information readable without decrypting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupHeader {
    pub vault_id: Vec<u8>,
    pub slot: u8,
}

/// Decrypted contents.
#[derive(Clone)]
pub struct BackupContents {
    pub vault_id: Vec<u8>,
    pub slot: u8,
    /// The Key Share record, in ShareBackup format.
    pub share_record: Vec<u8>,
    /// `qsk`; empty when the backup came from a device that did not keep one.
    pub qsk: Vec<u8>,
    /// Public metadata, serialized by the host and opaque to this library.
    pub public_info: Vec<u8>,
}

struct Parsed {
    version: u8,
    m_kib: u32,
    t: u32,
    lanes: u8,
    salt: [u8; 16],
    nonce: [u8; 24],
    header: BackupHeader,
    /// Header length, which is also the AAD length.
    header_len: usize,
}

fn invalid(msg: &str) -> Error {
    Error::InvalidInput { message: msg.into() }
}

fn derive_key(password: &str, salt: &[u8; 16], m_kib: u32, t: u32, lanes: u8) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(m_kib, t, lanes as u32, Some(32)).map_err(|_| invalid("invalid kdf parameters"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| invalid("key derivation failed"))?;
    Ok(key)
}

fn put_block(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn take_block<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], Error> {
    let end = pos
        .checked_add(4)
        .filter(|e| *e <= buf.len())
        .ok_or_else(|| invalid("malformed backup payload"))?;
    let len = u32::from_le_bytes(buf[*pos..end].try_into().unwrap()) as usize;
    *pos = end;
    let end = pos
        .checked_add(len)
        .filter(|e| *e <= buf.len())
        .ok_or_else(|| invalid("malformed backup payload"))?;
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

fn parse_header(bytes: &[u8]) -> Result<Parsed, Error> {
    let mut pos = 0usize;
    let mut take = |n: usize| -> Result<&[u8], Error> {
        let end = pos.checked_add(n).filter(|e| *e <= bytes.len()).ok_or_else(|| invalid("not a backup file"))?;
        let s = &bytes[pos..end];
        pos = end;
        Ok(s)
    };
    if take(8)? != MAGIC {
        return Err(invalid("not a backup file"));
    }
    let version = take(1)?[0];
    if !matches!(version, LEGACY | ZIP2005) {
        return Err(invalid("unsupported backup version"));
    }
    if take(1)?[0] != KDF_ARGON2ID {
        return Err(invalid("unsupported kdf"));
    }
    let m_kib = u32::from_le_bytes(take(4)?.try_into().unwrap());
    let t = u32::from_le_bytes(take(4)?.try_into().unwrap());
    let lanes = take(1)?[0];
    if lanes == 0 || lanes > MAX_LANES || t == 0 || t > MAX_T || m_kib > MAX_M_KIB || m_kib < 8 * lanes as u32 {
        return Err(invalid("kdf parameters out of range"));
    }
    let salt: [u8; 16] = take(16)?.try_into().unwrap();
    let nonce: [u8; 24] = take(24)?.try_into().unwrap();
    let id_len = take(1)?[0] as usize;
    if id_len == 0 || id_len > MAX_VAULT_ID {
        return Err(invalid("bad vault id length"));
    }
    let vault_id = take(id_len)?.to_vec();
    let slot = take(1)?[0];
    Ok(Parsed {
        version,
        m_kib,
        t,
        lanes,
        salt,
        nonce,
        header: BackupHeader { vault_id, slot },
        header_len: pos,
    })
}

fn seal_with(vault_id: &[u8], slot: u8, share_record: &[u8], qsk: &[u8], public_info: &[u8], password: &str, params: (u32, u32, u8)) -> Result<Vec<u8>, Error> {
    // Empty means this device kept no qsk (it was restored from a mnemonic); otherwise exactly 32 bytes.
    if !qsk.is_empty() && qsk.len() != 32 {
        return Err(invalid("qsk must be empty or 32 bytes"));
    }
    if share_record.is_empty() || public_info.is_empty() {
        return Err(invalid("share record and public info are required"));
    }
    seal_blocks(LEGACY, vault_id, slot, &[share_record, qsk, public_info], password, params)
}

fn seal_blocks(version: u8, vault_id: &[u8], slot: u8, blocks: &[&[u8]], password: &str, (m_kib, t, lanes): (u32, u32, u8)) -> Result<Vec<u8>, Error> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(invalid("password is too short"));
    }
    if vault_id.is_empty() || vault_id.len() > MAX_VAULT_ID {
        return Err(invalid("bad vault id length"));
    }
    let size = blocks
        .iter()
        .try_fold(0usize, |n, b| n.checked_add(4)?.checked_add(b.len()))
        .filter(|n| *n <= MAX_PAYLOAD)
        .ok_or_else(|| invalid("backup payload too large"))?;

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::new();
    header.extend_from_slice(MAGIC);
    header.push(version);
    header.push(KDF_ARGON2ID);
    header.extend_from_slice(&m_kib.to_le_bytes());
    header.extend_from_slice(&t.to_le_bytes());
    header.push(lanes);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.push(vault_id.len() as u8);
    header.extend_from_slice(vault_id);
    header.push(slot);

    let mut plaintext = Zeroizing::new(Vec::with_capacity(size));
    for block in blocks {
        put_block(&mut plaintext, block);
    }

    let key = derive_key(password, &salt, m_kib, t, lanes)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &header })
        .map_err(|_| invalid("encryption failed"))?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// Produce one device's encrypted backup. `password` needs at least 12 characters.
pub fn backup_seal(vault_id: Vec<u8>, slot: u8, share_record: Vec<u8>, qsk: Vec<u8>, public_info: Vec<u8>, password: String) -> Result<Vec<u8>, Error> {
    let mut password = password;
    let out = seal_with(&vault_id, slot, &share_record, &qsk, &public_info, &password, (PROD_M_KIB, PROD_T, PROD_LANES));
    password.zeroize();
    out
}

/// The header, readable without the password: it tells the UI which vault and which device slot a file belongs to.
/// The header is unauthenticated at this point and is for display only.
pub fn backup_peek(bytes: Vec<u8>) -> Result<BackupHeader, Error> {
    Ok(parse_header(&bytes)?.header)
}

/// Decrypt a backup. A wrong password or an altered file both return `AuthenticationFailed`.
pub fn backup_open(bytes: Vec<u8>, password: String) -> Result<BackupContents, Error> {
    let mut password = password;
    let result = open_inner(&bytes, &password);
    password.zeroize();
    result
}

fn open_blocks(bytes: &[u8], password: &str, version: u8) -> Result<(BackupHeader, Zeroizing<Vec<u8>>), Error> {
    let p = parse_header(bytes)?;
    if p.version != version {
        return Err(invalid("unexpected backup version"));
    }
    let (aad, ciphertext) = bytes.split_at(p.header_len);
    if ciphertext.len() > MAX_PAYLOAD + 16 {
        return Err(invalid("backup payload too large"));
    }
    let key = derive_key(password, &p.salt, p.m_kib, p.t, p.lanes)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(&p.nonce), Payload { msg: ciphertext, aad })
            .map_err(|_| Error::AuthenticationFailed)?,
    );
    Ok((p.header, plaintext))
}

fn open_inner(bytes: &[u8], password: &str) -> Result<BackupContents, Error> {
    let (header, plaintext) = open_blocks(bytes, password, LEGACY)?;
    let mut pos = 0usize;
    let share_record = take_block(&plaintext, &mut pos)?.to_vec();
    let qsk = take_block(&plaintext, &mut pos)?.to_vec();
    let public_info = take_block(&plaintext, &mut pos)?.to_vec();
    if pos != plaintext.len() || (!qsk.is_empty() && qsk.len() != 32) {
        return Err(invalid("malformed backup payload"));
    }
    Ok(BackupContents {
        vault_id: header.vault_id,
        slot: header.slot,
        share_record,
        qsk,
        public_info,
    })
}

/// Obtain these values from the confirmed vault or another device, never from the file being opened.
#[derive(Clone)]
pub struct Zip2005BackupTarget {
    pub vault_id: Vec<u8>,
    pub slot: u8,
    pub network: Network,
    pub fingerprint: Vec<u8>,
}

/// One device's secrets and the public package needed to verify the share.
#[derive(Zeroize)]
pub struct Zip2005BackupContents {
    pub share_record: Vec<u8>,
    pub qsk: Vec<u8>,
    pub fvk: Vec<u8>,
    pub public_key_package: Vec<u8>,
}

impl Zip2005BackupContents {
    fn validate(&self, target: &Zip2005BackupTarget) -> Result<(), Error> {
        use frost_vault_core::{custody::ShareBackup, threshold};
        use reddsa::frost::redpallas::frost::keys::VerifyingShare;

        let fvk: &[u8; 96] = self.fvk.as_slice().try_into().map_err(|_| invalid("fvk must be 96 bytes"))?;
        let qsk = self.qsk.as_slice().try_into().map_err(|_| invalid("qsk must be 32 bytes"))?;
        let network = target.network;
        if vault_keyset::fingerprint_from_fvk(fvk, network) != target.fingerprint.as_slice() {
            return Err(invalid("vault fingerprint mismatch"));
        }
        let group = fvk[..32].try_into().expect("32-byte ak");
        vault_keyset::VaultKeyset::restore_zip2005(group, fvk, qsk, network, 0).map_err(proto)?;
        let share = ShareBackup::from_bytes(&self.share_record, group, target.slot).map_err(proto)?;
        let kp = share.key_package().map_err(proto)?;
        let public = threshold::PublicKeyPackage::deserialize(&self.public_key_package).map_err(proto)?;
        let id = threshold::slot_identifier(target.slot).map_err(proto)?;
        if share.identity().vault_id != target.vault_id
            || *kp.identifier() != id
            || !share.matches_group(&public)
            || !threshold::SUPPORTED_MODES.contains(&(public.max_signers(), *kp.min_signers()))
            || public.min_signers() != Some(*kp.min_signers())
            || public.verifying_shares().get(&id) != Some(kp.verifying_share())
            || VerifyingShare::from(kp.signing_share().clone()) != *kp.verifying_share()
        {
            return Err(invalid("share does not match the vault and slot"));
        }
        Ok(())
    }
}

fn seal_zip2005(target: &Zip2005BackupTarget, contents: &Zip2005BackupContents, password: &str, params: (u32, u32, u8)) -> Result<Vec<u8>, Error> {
    contents.validate(target)?;
    let blocks: &[&[u8]] = &[
        &contents.share_record,
        &contents.qsk,
        &contents.fvk,
        &contents.public_key_package,
        &target.fingerprint,
    ];
    seal_blocks(ZIP2005, &target.vault_id, target.slot, blocks, password, params)
}

pub fn backup_seal_zip2005(target: Zip2005BackupTarget, contents: Zip2005BackupContents, password: String) -> Result<Vec<u8>, Error> {
    let contents = Zeroizing::new(contents);
    let password = Zeroizing::new(password);
    seal_zip2005(&target, &contents, &password, (PROD_M_KIB, PROD_T, PROD_LANES))
}

pub fn backup_open_zip2005(bytes: Vec<u8>, password: String, target: Zip2005BackupTarget) -> Result<Zip2005BackupContents, Error> {
    let (header, plaintext) = open_blocks(&bytes, &Zeroizing::new(password), ZIP2005)?;
    if header.vault_id != target.vault_id || header.slot != target.slot {
        return Err(invalid("backup belongs to a different vault or slot"));
    }
    let mut pos = 0;
    let share_record = take_block(&plaintext, &mut pos)?;
    let qsk = take_block(&plaintext, &mut pos)?;
    let fvk = take_block(&plaintext, &mut pos)?;
    let public_key_package = take_block(&plaintext, &mut pos)?;
    if take_block(&plaintext, &mut pos)? != target.fingerprint || pos != plaintext.len() {
        return Err(invalid("invalid ZIP 2005 backup or vault fingerprint"));
    }
    let mut contents = Zip2005BackupContents {
        share_record: share_record.to_vec(),
        qsk: qsk.to_vec(),
        fvk: fvk.to_vec(),
        public_key_package: public_key_package.to_vec(),
    };
    if let Err(error) = contents.validate(&target) {
        contents.zeroize();
        return Err(error);
    }
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters for tests; production parameters are too slow in a debug build.
    const FAST: (u32, u32, u8) = (64, 1, 1);
    const PASSWORD: &str = "correct horse battery";

    fn sample() -> Vec<u8> {
        seal_with(b"vault-0001", 2, &[7u8; 300], &[9u8; 32], b"{\"public\":true}", PASSWORD, FAST).unwrap()
    }

    #[test]
    fn zip2005_backup_rejects_downgrade_and_mismatched_material() {
        let dkg = frost_vault_core::threshold::run_dkg(2, 2, &mut OsRng).unwrap();
        let group = dkg.group_verifying_key().unwrap().to_vec();
        let network = Network::TestNetwork;
        let (setup, qsk) = vault_keyset::VaultKeyset::derive_zip2005(&group.as_slice().try_into().unwrap(), &[42; 32], network, 0).unwrap();
        let target = Zip2005BackupTarget {
            vault_id: vec![1; 16],
            slot: 0,
            network,
            fingerprint: setup.fingerprint.to_vec(),
        };
        let record = |i: usize| {
            use frost_vault_core::custody::{ShareBackup, ShareIdentity};
            let identity = ShareIdentity {
                slot: 0,
                device_id: vec![2; 8],
                vault_id: target.vault_id.clone(),
            };
            ShareBackup::new(&dkg.key_packages[&dkg.identifiers[i]], identity).unwrap().to_bytes().unwrap()
        };
        let mut contents = Zip2005BackupContents {
            share_record: record(0),
            qsk: qsk.as_bytes().to_vec(),
            fvk: setup.fvk.to_vec(),
            public_key_package: dkg.pubkeys.serialize().unwrap(),
        };
        let file = seal_zip2005(&target, &contents, PASSWORD, FAST).unwrap();
        assert!(backup_open_zip2005(sample(), PASSWORD.into(), target.clone()).is_err());
        assert!(backup_open_zip2005(file.clone(), "incorrect password".into(), target.clone()).is_err());
        let mut other = target.clone();
        other.fingerprint[0] ^= 1;
        assert!(backup_open_zip2005(file.clone(), PASSWORD.into(), other).is_err());
        let mut wrong_network = target.clone();
        wrong_network.network = Network::MainNetwork;
        assert!(backup_open_zip2005(file.clone(), PASSWORD.into(), wrong_network).is_err());
        let mut downgraded = file;
        downgraded[8] = LEGACY;
        assert!(matches!(backup_open(downgraded, PASSWORD.into()), Err(Error::AuthenticationFailed)));

        contents.share_record = record(1);
        assert!(seal_zip2005(&target, &contents, PASSWORD, FAST).is_err());
        contents.share_record = record(0);
        contents.qsk.clear();
        assert!(seal_zip2005(&target, &contents, PASSWORD, FAST).is_err());
    }

    #[test]
    fn round_trips_and_binds_vault_and_slot() {
        let file = sample();
        assert_eq!(
            backup_peek(file.clone()).unwrap(),
            BackupHeader {
                vault_id: b"vault-0001".to_vec(),
                slot: 2
            }
        );
        let c = backup_open(file, PASSWORD.into()).unwrap();
        assert_eq!((c.vault_id.as_slice(), c.slot), (b"vault-0001".as_slice(), 2));
        assert_eq!(c.share_record, vec![7u8; 300]);
        assert_eq!(c.qsk, vec![9u8; 32]);
        assert_eq!(c.public_info, b"{\"public\":true}");
    }

    #[test]
    fn secrets_are_not_visible_in_the_file() {
        let file = sample();
        assert!(!file.windows(32).any(|w| w == [9u8; 32]), "qsk must not appear in the clear");
        assert!(!file.windows(64).any(|w| w == [7u8; 64]), "the share must not appear in the clear");
    }

    #[test]
    fn wrong_password_and_any_tampering_fail_the_same_way() {
        let file = sample();
        let fail = |bytes: Vec<u8>, pw: &str| matches!(backup_open(bytes, pw.into()), Err(Error::AuthenticationFailed));
        assert!(fail(file.clone(), "correct horse batterY"));
        assert!(fail(file.clone(), "completely different"));
        // Edit the vault id / slot in the header: the AAD no longer matches.
        let header = parse_header(&file).unwrap();
        let id_pos = header.header_len - 1 - header.header.vault_id.len();
        let mut bad = file.clone();
        bad[id_pos] ^= 1;
        assert!(fail(bad, PASSWORD));
        let mut bad = file.clone();
        bad[header.header_len - 1] ^= 1; // slot
        assert!(fail(bad, PASSWORD));
        // Edit the ciphertext, then the tag.
        let mut bad = file.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(fail(bad, PASSWORD));
        let mut bad = file.clone();
        bad[header.header_len] ^= 1;
        assert!(fail(bad, PASSWORD));
        // Edit the salt, then the nonce.
        let mut bad = file.clone();
        bad[8 + 1 + 1 + 4 + 4 + 1] ^= 1;
        assert!(fail(bad, PASSWORD));
    }

    #[test]
    fn malformed_files_are_errors_not_crashes() {
        let file = sample();
        assert!(backup_peek(vec![]).is_err());
        assert!(backup_peek(b"NOTABACKUPFILE".to_vec()).is_err());
        assert!(backup_open(file[..20].to_vec(), PASSWORD.into()).is_err());
        assert!(backup_open(file[..file.len() - 1].to_vec(), PASSWORD.into()).is_err());
        let mut unknown = file.clone();
        unknown[8] = 0xff;
        assert!(backup_open(unknown, PASSWORD.into()).is_err(), "an unknown version is refused");
        // A hostile file with huge KDF parameters must be refused before deriving anything.
        let mut huge = file.clone();
        huge[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(backup_open(huge, PASSWORD.into()), Err(Error::InvalidInput { .. })));
    }

    #[test]
    fn sealing_is_randomized_and_validates_inputs() {
        assert_ne!(sample(), sample(), "salt and nonce are fresh every time");
        let ok = |pw: &str, qsk: &[u8], id: &[u8], share: &[u8]| seal_with(id, 0, share, qsk, b"x", pw, FAST).is_ok();
        assert!(ok(PASSWORD, &[1u8; 32], b"v", b"s"));
        assert!(!ok("short", &[1u8; 32], b"v", b"s"), "password too short");
        assert!(!ok(PASSWORD, &[1u8; 31], b"v", b"s"), "qsk length");
        assert!(
            ok(PASSWORD, &[], b"v", b"s"),
            "a device without qsk (restored from a mnemonic) can still back up"
        );
        assert!(!ok(PASSWORD, &[1u8; 32], b"", b"s"), "empty vault id");
        assert!(!ok(PASSWORD, &[1u8; 32], &[b'a'; 65], b"s"), "vault id too long");
        assert!(!ok(PASSWORD, &[1u8; 32], b"v", b""), "no share");
        assert!(matches!(
            backup_seal(b"v".to_vec(), 0, b"s".to_vec(), vec![1; 32], b"x".to_vec(), "short".into()),
            Err(Error::InvalidInput { .. })
        ));
    }
}
