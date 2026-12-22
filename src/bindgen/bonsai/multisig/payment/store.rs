use super::{BonsaiVaultProposal, Error, Network, invalid, review};
use crate::bindgen::wallet::AccountId;
use sha2::{Digest, Sha256};
use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{SentTransaction, SentTransactionOutput, WalletRead, WalletWrite},
    wallet::Recipient,
};
use zcash_client_memory::MemoryWalletDb;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{PoolType, value::Zatoshis};

pub(crate) struct VaultSpend {
    tx: Transaction,
    recipient: ZcashAddress,
    value: Zatoshis,
    fee: Zatoshis,
    receipt: serde_json::Value,
}

impl BonsaiVaultProposal {
    pub(crate) fn extract_spend(self, first: &[u8], second: &[u8], third: Option<Vec<u8>>) -> Result<VaultSpend, Error> {
        let payment = self.pczt.pq_transparent().outputs().first().ok_or_else(invalid)?;
        let recipient = ZcashAddress::try_from_encoded(&review::address(payment)?)?;
        let value = Zatoshis::from_u64(u64::from(payment.txout().value()))?;
        let fee = Zatoshis::from_u64(self.fee())?;
        let policy = self.vault.hash;
        let raw = self.finalize_pczt(first, second, third)?;
        let mut reader = raw.as_slice();
        let tx = Transaction::read_and_validate_v7(&mut reader).map_err(|_| invalid())?;
        if !reader.is_empty() {
            return Err(invalid());
        }
        let receipt = serde_json::json!({
            "txId": tx.txid().to_string(),
            "network": "testnet",
            "policyHash": hex::encode(policy),
            "rawTxSha256": hex::encode(Sha256::digest(&raw)),
            "rawTxLen": raw.len(),
            "expiryHeight": u32::from(tx.expiry_height()),
        });
        Ok(VaultSpend {
            tx,
            recipient,
            value,
            fee,
            receipt,
        })
    }
}

impl VaultSpend {
    pub(crate) fn store(self, db: &mut MemoryWalletDb<Network>, account: AccountId, height: u32) -> Result<serde_json::Value, Error> {
        let target = height.checked_add(1).ok_or_else(invalid)?;
        if self.tx.expiry_height() < target.into() || db.get_account(account)?.is_none() {
            return Err(Error::BonsaiQuoteChanged);
        }
        let bundle = self.tx.transparent_bundle().ok_or_else(invalid)?;
        let inputs = bundle.pq_inputs().iter().map(|input| input.prevout().clone()).collect();
        db.ensure_pq_inputs_available(&inputs, target.into())
            .map_err(crate::bindgen::wallet::bonsai_input_error)?;
        let outputs = [SentTransactionOutput::from_parts(
            0,
            Recipient::External {
                recipient_address: self.recipient,
                output_pool: PoolType::TRANSPARENT,
            },
            self.value,
            None,
        )];
        db.store_transactions_to_be_sent(&[SentTransaction::new(
            &self.tx,
            time::OffsetDateTime::now_utc(),
            target.into(),
            account,
            &outputs,
            self.fee,
            &[],
        )])?;
        Ok(self.receipt)
    }
}
