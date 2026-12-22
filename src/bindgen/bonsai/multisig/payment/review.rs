use super::{BonsaiVaultProposal, Error, Network, invalid};
use crate::bindgen::{
    bonsai::read_utxos::BonsaiUtxo,
    value::{BindingValue, to_value},
};
use serde::Serialize;
use std::collections::BTreeMap;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;
use zcash_address::unified::{PqP2shReceiver, PqScheme, Revision};
use zcash_keys::address::UnifiedAddress;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    txid: String,
    output_index: u32,
    address_index: u32,
    value_zats: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Review {
    network: &'static str,
    policy_hash: String,
    threshold: u8,
    participants: usize,
    own_slot: usize,
    inputs: Vec<Input>,
    recipient: String,
    amount_zats: String,
    change_address: Option<String>,
    change_index: Option<u32>,
    change_zats: String,
    fee_zats: String,
    expiry_height: u32,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl BonsaiVaultProposal {
    /// Review only a request that matches this device's independently rebuilt proposal.
    pub fn review(&self, request: &[u8]) -> Result<BindingValue, Error> {
        self.check_request(request)?;
        let bundle = self.pczt.pq_transparent();
        let inputs = bundle
            .inputs()
            .iter()
            .zip(&self.indices)
            .map(|(input, index)| Input {
                txid: input.prevout_txid().to_string(),
                output_index: input.prevout_index(),
                address_index: index.index(),
                value_zats: u64::from(input.coin().value()).to_string(),
            })
            .collect();
        let payment = bundle.outputs().first().ok_or_else(invalid)?;
        Ok(to_value(&Review {
            network: "test",
            policy_hash: hex::encode(self.vault.hash),
            threshold: self.vault.threshold(),
            participants: self.vault.participants(),
            own_slot: self.vault.policy.own_cosigner(),
            inputs,
            recipient: address(payment)?,
            amount_zats: u64::from(payment.txout().value()).to_string(),
            change_address: bundle.outputs().get(1).map(address).transpose()?,
            change_index: self.change_index,
            change_zats: self.change().to_string(),
            fee_zats: self.fee().to_string(),
            expiry_height: self.pczt.global().expiry_height(),
        })?)
    }
}

pub(super) fn address(output: &zakura_bonsai_primitives::transaction::pq::pczt::Output) -> Result<String, Error> {
    let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, *output.txout().commitment());
    UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None)
        .encode_revision(&Network::TestNetwork, Revision::R2)
        .map_err(super::failed)
}

impl BonsaiVaultProposal {
    pub fn expiry_height(&self) -> u32 {
        self.pczt.global().expiry_height()
    }

    pub fn check_request(&self, request: &[u8]) -> Result<(), Error> {
        if self.pczt_bytes()? != request {
            return Err(Error::BonsaiQuoteChanged);
        }
        Ok(())
    }

    pub(crate) fn sources(&self, request: &[u8]) -> Result<BTreeMap<u32, String>, Error> {
        self.check_request(request)?;
        let mut sources = BTreeMap::new();
        for index in &self.indices {
            if let std::collections::btree_map::Entry::Vacant(entry) = sources.entry(index.index()) {
                entry.insert(self.vault.address(index.index(), &self.vault.hash)?);
            }
        }
        Ok(sources)
    }

    pub(crate) fn check_spendable(&self, height: u32, available: &BTreeMap<u32, Vec<BonsaiUtxo>>) -> Result<(), Error> {
        let target = height.checked_add(1).ok_or_else(invalid)?;
        let expiry = self.pczt.global().expiry_height();
        if target > expiry || expiry - target > super::NU8_DEFAULT_TX_EXPIRY_DELTA {
            return Err(Error::BonsaiQuoteChanged);
        }
        for (input, index) in self.pczt.pq_transparent().inputs().iter().zip(&self.indices) {
            let coins = available.get(&index.index()).ok_or(Error::BonsaiQuoteChanged)?;
            if !coins.iter().any(|coin| {
                coin.outpoint.hash() == input.prevout_txid().as_ref()
                    && coin.output_index == input.prevout_index()
                    && u64::from(coin.value) == u64::from(input.coin().value())
            }) {
                return Err(Error::BonsaiQuoteChanged);
            }
        }
        Ok(())
    }
}
