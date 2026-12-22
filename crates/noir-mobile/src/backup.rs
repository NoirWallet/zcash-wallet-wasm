//! UniFFI bindings for the shared device backup format.
use crate::{NoirError, VaultNetwork};
use zeroize::Zeroize;

pub use vault_backup::MIN_PASSWORD_CHARS;

impl From<vault_backup::Error> for NoirError {
    fn from(error: vault_backup::Error) -> Self {
        match error {
            vault_backup::Error::InvalidInput { message } => Self::InvalidInput { message },
            vault_backup::Error::Protocol { message } => Self::Protocol { message },
            vault_backup::Error::AuthenticationFailed => Self::AuthenticationFailed,
        }
    }
}

/// Header information readable without decrypting.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct BackupHeader {
    pub vault_id: Vec<u8>,
    pub slot: u8,
}

/// Decrypted contents.
#[derive(uniffi::Record, Clone)]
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

/// Produce one device's encrypted backup. `password` needs at least 12 characters.
#[uniffi::export]
pub fn backup_seal(vault_id: Vec<u8>, slot: u8, share_record: Vec<u8>, qsk: Vec<u8>, public_info: Vec<u8>, password: String) -> Result<Vec<u8>, NoirError> {
    Ok(vault_backup::backup_seal(vault_id, slot, share_record, qsk, public_info, password)?)
}

#[uniffi::export]
pub fn backup_peek(bytes: Vec<u8>) -> Result<BackupHeader, NoirError> {
    let vault_backup::BackupHeader { vault_id, slot } = vault_backup::backup_peek(bytes)?;
    Ok(BackupHeader { vault_id, slot })
}

#[uniffi::export]
pub fn backup_open(bytes: Vec<u8>, password: String) -> Result<BackupContents, NoirError> {
    let vault_backup::BackupContents {
        vault_id,
        slot,
        share_record,
        qsk,
        public_info,
    } = vault_backup::backup_open(bytes, password)?;
    Ok(BackupContents {
        vault_id,
        slot,
        share_record,
        qsk,
        public_info,
    })
}

/// Obtain these values from the confirmed vault or another device, never from the file being opened.
#[derive(uniffi::Record, Clone)]
pub struct Zip2005BackupTarget {
    pub vault_id: Vec<u8>,
    pub slot: u8,
    pub network: VaultNetwork,
    pub fingerprint: Vec<u8>,
}

/// One device's secrets and the public package needed to verify the share.
#[derive(uniffi::Record, Zeroize)]
pub struct Zip2005BackupContents {
    pub share_record: Vec<u8>,
    pub qsk: Vec<u8>,
    pub fvk: Vec<u8>,
    pub public_key_package: Vec<u8>,
}

impl From<Zip2005BackupTarget> for vault_backup::Zip2005BackupTarget {
    fn from(target: Zip2005BackupTarget) -> Self {
        Self {
            vault_id: target.vault_id,
            slot: target.slot,
            network: crate::keyset::consensus_network(target.network),
            fingerprint: target.fingerprint,
        }
    }
}

#[uniffi::export]
pub fn backup_seal_zip2005(target: Zip2005BackupTarget, contents: Zip2005BackupContents, password: String) -> Result<Vec<u8>, NoirError> {
    let Zip2005BackupContents {
        share_record,
        qsk,
        fvk,
        public_key_package,
    } = contents;
    let contents = vault_backup::Zip2005BackupContents {
        share_record,
        qsk,
        fvk,
        public_key_package,
    };
    Ok(vault_backup::backup_seal_zip2005(target.into(), contents, password)?)
}

#[uniffi::export]
pub fn backup_open_zip2005(bytes: Vec<u8>, password: String, target: Zip2005BackupTarget) -> Result<Zip2005BackupContents, NoirError> {
    let vault_backup::Zip2005BackupContents {
        share_record,
        qsk,
        fvk,
        public_key_package,
    } = vault_backup::backup_open_zip2005(bytes, password, target.into())?;
    Ok(Zip2005BackupContents {
        share_record,
        qsk,
        fvk,
        public_key_package,
    })
}
