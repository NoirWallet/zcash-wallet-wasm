use super::*;
use frost_vault_core::threshold::PublicKeyPackage;
use vault_backup::{Zip2005BackupContents, Zip2005BackupTarget};
use zeroize::Zeroizing;

/// A device's independently confirmed recovery target.
#[wasm_bindgen]
pub struct DeviceBackup(Zip2005BackupTarget);

#[wasm_bindgen]
impl DeviceBackup {
    #[wasm_bindgen(constructor)]
    pub fn new(vault_id: &[u8], slot: u8, mainnet: bool, fingerprint: &[u8]) -> DeviceBackup {
        Self(Zip2005BackupTarget {
            vault_id: vault_id.to_vec(),
            slot,
            network: keyset::network(mainnet),
            fingerprint: fingerprint.to_vec(),
        })
    }

    pub fn seal(&self, share_record: Vec<u8>, qsk: Vec<u8>, fvk: Vec<u8>, public_key_package: Vec<u8>, password: String) -> Result<Vec<u8>, JsError> {
        let contents = Zip2005BackupContents {
            share_record,
            qsk,
            fvk,
            public_key_package,
        };
        vault_backup::backup_seal_zip2005(self.0.clone(), contents, password).map_err(err)
    }

    /// Returns [shareRecord, qsk, fvk, publicKeyPackage]. Keep the first two on this device only.
    pub fn open(&self, bytes: Vec<u8>, password: String, participants: u16, threshold: u16) -> Result<js_sys::Array, JsError> {
        let data = Zeroizing::new(vault_backup::backup_open_zip2005(bytes, password, self.0.clone()).map_err(err)?);
        let group = PublicKeyPackage::deserialize(&data.public_key_package).map_err(err)?;
        if group.max_signers() != participants || group.min_signers() != Some(threshold) {
            return Err(JsError::new("backup does not match the paired group"));
        }
        let result = js_sys::Array::new();
        for part in [&data.share_record, &data.qsk, &data.fvk, &data.public_key_package] {
            result.push(&to_js_bytes(part));
        }
        Ok(result)
    }
}
