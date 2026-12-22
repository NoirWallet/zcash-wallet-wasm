//! Offline testnet vault payments. Every signer verifies the same unsigned PCZT.

use super::super::read_utxos::parse_receiver;
use super::{
    BonsaiVault, Error, Network, NetworkUpgrade, ParameterSet, Parameters, PqKeyIndex, PqProfile, TEST_NETWORK, bonsai, failed, keys, mnemonic_seed, origin,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{collections::BTreeMap, convert::Infallible};
use wasm_bindgen::prelude::wasm_bindgen;
use zakura_bonsai_pczt::v3::Pczt;
use zakura_bonsai_primitives::transaction::{
    Transaction,
    builder::{BuildConfig, Builder, BundlePadding, NU8_DEFAULT_TX_EXPIRY_DELTA},
    fees::zip317::{FeeRule, GRACE_ACTIONS, P2PKH_STANDARD_OUTPUT_SIZE},
    pq::pq_input_size,
};
use zakura_bonsai_protocol::{
    consensus::{BlockHeight, BranchId},
    value::Zatoshis,
};
use zakura_bonsai_transparent::bundle::OutPoint;

const MAX_RELAY_BYTES: usize = 320_000;

// ZIP 317 revision 3 counts 5T + P per 800 bytes. This builder has no legacy inputs.
fn pq_fee_rule(target: u32) -> FeeRule {
    let marginal = zcash_primitives::transaction::fees::zip317::marginal_fee(&Network::TestNetwork, target.into());
    FeeRule::non_standard(
        Zatoshis::from_u64(u64::from(marginal)).expect("valid marginal fee"),
        GRACE_ACTIONS,
        800,
        P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .expect("nonzero standard sizes")
}

fn invalid() -> Error {
    Error::Generic("Invalid Bonsai vault payment".into())
}

fn rejected(e: impl std::fmt::Debug) -> Error {
    Error::Generic(format!("Bonsai vault transaction: {e:?}"))
}

#[wasm_bindgen]
pub struct BonsaiVaultPayment {
    vault: BonsaiVault,
    inputs: Vec<(Transaction, u32, PqKeyIndex)>,
}

#[wasm_bindgen]
pub struct BonsaiVaultProposal {
    vault: BonsaiVault,
    indices: Vec<PqKeyIndex>,
    change_index: Option<u32>,
    pczt: Pczt,
    #[cfg(feature = "frost-vault")]
    ironwood_field: Option<Vec<u8>>,
}

#[wasm_bindgen]
impl BonsaiVault {
    pub fn payment(&self, confirmed_backup_hash: &[u8]) -> Result<BonsaiVaultPayment, Error> {
        if self.hash != confirmed_backup_hash {
            return Err(invalid());
        }
        Ok(BonsaiVaultPayment {
            vault: BonsaiVault {
                policy: self.policy.clone(),
                hash: self.hash,
            },
            inputs: Vec::new(),
        })
    }
}

#[wasm_bindgen]
impl BonsaiVaultPayment {
    /// The caller verifies chain inclusion, confirmations and unspent status independently.
    /// output_index is the transaction-wide index, including preceding legacy outputs.
    pub fn add_input(&mut self, mut funding: &[u8], output_index: u32, address_index: u32) -> Result<u64, Error> {
        let script = self.vault.script(address_index)?;
        // All indices in the policy have the same threshold and script length.
        if self.inputs.len() >= MAX_RELAY_BYTES / pq_input_size(script.script_sig_len()) {
            return Err(invalid());
        }
        let tx = Transaction::read(&mut funding, BranchId::Nu8).map_err(failed)?;
        if !funding.is_empty()
            || tx.is_coinbase()
            || tx.consensus_branch_id() != BranchId::Nu8
            || self.inputs.iter().any(|(other, n, _)| *n == output_index && other.txid() == tx.txid())
        {
            return Err(invalid());
        }
        tx.check_v7_transaction_rules().map_err(rejected)?;
        let coin = spent_output(&tx, output_index)?;
        if coin.parameters() != ParameterSet::Bonsai || *coin.commitment() != script.commitment() {
            return Err(invalid());
        }
        let value = u64::from(coin.value());
        self.inputs.push((tx, output_index, PqKeyIndex::new(address_index).ok_or_else(invalid)?));
        Ok(value)
    }

    /// Supply the locally approved destination and value. Change must belong to this policy.
    pub fn prepare(self, target_height: u32, recipient: &str, amount: u64, change_index: Option<u32>) -> Result<BonsaiVaultProposal, Error> {
        self.build(target_height, recipient, Some(amount), change_index)
    }

    /// Transfer every selected input to a confirmed replacement policy without change.
    pub fn sweep(self, target_height: u32, replacement: &BonsaiVault, confirmed_hash: &[u8], index: u32) -> Result<BonsaiVaultProposal, Error> {
        let target = replacement.commitment(index)?;
        if replacement.hash == self.vault.hash
            || self
                .inputs
                .iter()
                .any(|(_, _, source)| self.vault.commitment(source.index()).is_ok_and(|old| old == target))
        {
            return Err(invalid());
        }
        let recipient = replacement.address(index, confirmed_hash)?;
        self.build(target_height, &recipient, None, None)
    }
}

impl BonsaiVaultPayment {
    fn build(self, target_height: u32, recipient: &str, amount: Option<u64>, change_index: Option<u32>) -> Result<BonsaiVaultProposal, Error> {
        let target = BlockHeight::from_u32(target_height);
        if self.inputs.is_empty()
            || amount == Some(0)
            || target_height == 0
            || !TEST_NETWORK.is_nu_active(NetworkUpgrade::Nu8, target)
            || BranchId::for_height(&TEST_NETWORK, target) != BranchId::Nu8
        {
            return Err(invalid());
        }
        let expiry = target_height.checked_add(NU8_DEFAULT_TX_EXPIRY_DELTA).ok_or_else(invalid)?;
        let recipient = parse_receiver(Network::TestNetwork, recipient)?.receiver;
        let mut builder = Builder::new(
            TEST_NETWORK,
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
        .with_expiry_height(expiry.into());
        let mut total = Zatoshis::ZERO;
        let mut funding = Vec::new();
        let mut indices = Vec::new();
        for (tx, output_index, index) in self.inputs {
            let coin = spent_output(&tx, output_index)?;
            total = (total + coin.value()).ok_or_else(invalid)?;
            builder
                .add_transparent_pq_threshold_input::<Infallible>(&self.vault.script(index.index())?, OutPoint::new(*tx.txid().as_ref(), output_index), coin)
                .map_err(rejected)?;
            funding.push(tx);
            indices.push(index);
        }
        let rule = pq_fee_rule(target_height);
        let amount = match amount {
            Some(value) => Zatoshis::from_u64(value).map_err(rejected)?,
            None => {
                // PQ input size dominates one output. Recheck the final fee below.
                let fee = builder.get_fee(&rule).map_err(rejected)?;
                (total - fee).filter(|value| u64::from(*value) >= 57).ok_or_else(invalid)?
            }
        };
        builder
            .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, recipient.commitment(), amount)
            .map_err(rejected)?;
        let fee = builder.get_fee(&rule).map_err(rejected)?;
        let change = (total - amount).and_then(|rest| rest - fee).ok_or_else(invalid)?;
        match change_index {
            Some(i) if u64::from(change) >= 57 => {
                builder
                    .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &self.vault.script(i)?.commitment(), change)
                    .map_err(rejected)?;
            }
            None if change == Zatoshis::ZERO => (),
            _ => return Err(invalid()),
        }
        let parts = builder.build_for_pczt(UnwrapErr(SysRng), &rule).map_err(rejected)?.pczt_parts;
        let pczt = Pczt::from_parts(parts, target).map_err(rejected)?;
        pczt.check_value_balance().map_err(rejected)?;
        pczt.verify_spent_coins(&funding).map_err(rejected)?;
        Ok(BonsaiVaultProposal {
            vault: self.vault,
            indices,
            change_index,
            pczt,
            #[cfg(feature = "frost-vault")]
            ironwood_field: None,
        })
    }
}

fn spent_output(tx: &Transaction, index: u32) -> Result<zakura_bonsai_primitives::transaction::v7::PqTxOut, Error> {
    let offset = tx.transparent_bundle().map_or(0, |b| b.vout.len());
    let pq_index = (index as usize).checked_sub(offset).ok_or_else(invalid)?;
    tx.pq_parts().and_then(|pq| pq.outputs().get(pq_index)).copied().ok_or_else(invalid)
}

#[wasm_bindgen]
impl BonsaiVaultProposal {
    pub fn fee(&self) -> u64 {
        self.pczt.global().fee()
    }

    pub fn change(&self) -> u64 {
        self.pczt
            .pq_transparent()
            .outputs()
            .get(1)
            .map_or(0, |output| u64::from(output.txout().value()))
    }

    /// Unsigned request with every ZIP 48 origin in public-key order.
    pub fn pczt_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.encode()?.bytes)
    }

    /// Each one-based usage number must be reserved durably for its key before calling.
    /// The host counts signatures across retries, copies and recovery of the seed.
    pub fn sign(mut self, phrase: &str, passphrase: &str, request: &[u8], approved_fee: u64, reserved_uses: &[u32]) -> Result<Vec<u8>, Error> {
        self.authorize(phrase, passphrase, request, approved_fee, reserved_uses)?;
        Ok(self
            .pczt
            .pq_transparent()
            .inputs()
            .iter()
            .flat_map(|input| input.partial_signatures().values().flatten().copied())
            .collect())
    }

    /// Return one signed PCZT copy. The same durable usage reservations as sign are required.
    pub fn sign_pczt(mut self, phrase: &str, passphrase: &str, request: &[u8], approved_fee: u64, reserved_uses: &[u32]) -> Result<Vec<u8>, Error> {
        self.authorize(phrase, passphrase, request, approved_fee, reserved_uses)?;
        Ok(self.encode()?.bytes)
    }

    /// Accept one complete PCZT copy per signing device in any order.
    pub fn finalize_pczt(self, first: &[u8], second: &[u8], third: Option<Vec<u8>>) -> Result<Vec<u8>, Error> {
        let (slots, signatures) = self.replies(first, second, third.as_deref())?;
        self.finalize(&slots, &signatures)
    }
}

impl BonsaiVaultProposal {
    fn replies(&self, first: &[u8], second: &[u8], third: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if self.vault.threshold() != 2 + u8::from(third.is_some()) {
            return Err(invalid());
        }
        let unsigned = self.encode()?;
        let mut slots = Vec::new();
        let mut signatures = Vec::new();
        for reply in [Some(first), Some(second), third].into_iter().flatten() {
            slots.push(self.read_reply(&unsigned, reply, &mut signatures)?);
        }
        Ok((slots, signatures))
    }
}

#[cfg(feature = "frost-vault")]
pub mod mixed;
mod review;
mod store;
mod usage;

struct EncodedProposal {
    bytes: Vec<u8>,
    signature_offsets: Vec<usize>,
}

impl BonsaiVaultProposal {
    // The pinned PCZT codec predates ZIP 374's variable-length key paths.
    fn encode(&self) -> Result<EncodedProposal, Error> {
        #[cfg(feature = "frost-vault")]
        if let Some(field) = &self.ironwood_field {
            let mut encoded = self.prefix(false)?;
            encoded.bytes.extend(field);
            return Ok(encoded);
        }
        let mut encoded = self.prefix(true)?;
        encoded.bytes.push(0);
        Ok(encoded)
    }

    fn prefix(&self, include_origins: bool) -> Result<EncodedProposal, Error> {
        let bundle = self.pczt.pq_transparent();
        let mut signature_offsets = Vec::with_capacity(self.indices.len());
        let mut bytes = b"PCZT\x03\0\0\0".to_vec();
        bytes.extend(postcard::to_allocvec(self.pczt.global()).map_err(failed)?);
        if bundle.inputs().is_empty() && bundle.outputs().is_empty() {
            return Err(invalid());
        }
        bytes.extend([1, 0, 0]); // Transparent bundle, empty legacy inputs and outputs.
        bytes.extend(postcard::to_allocvec(&bundle.inputs().len()).map_err(failed)?);
        for (input, &index) in bundle.inputs().iter().zip(&self.indices) {
            let coin = input.coin();
            bytes.extend(
                postcard::to_allocvec(&(
                    input.prevout_txid().as_ref(),
                    input.prevout_index(),
                    input.sequence(),
                    input.required_time_lock_time(),
                    input.required_height_lock_time(),
                    0u8,
                    u64::from(coin.value()),
                    coin.format(),
                    coin.scheme(),
                    coin.commitment(),
                    input.body(),
                ))
                .map_err(failed)?,
            );
            signature_offsets.push(bytes.len());
            bytes.push(input.partial_signatures().len() as u8);
            for (public_key, signature) in input.partial_signatures() {
                bytes.extend_from_slice(public_key);
                bytes.extend_from_slice(signature);
            }
            let mut origins = BTreeMap::new();
            if include_origins {
                for batch in self.vault.policy.batches() {
                    origins.insert(batch.key(index).ok_or_else(invalid)?, origin(batch, index));
                }
            }
            bytes.push(origins.len() as u8);
            for (key, origin) in origins {
                bytes.extend_from_slice(key);
                bytes.extend(postcard::to_allocvec(&origin).map_err(failed)?);
            }
            bytes.push(0); // No proprietary fields.
        }
        bytes.push(bundle.outputs().len() as u8);
        for output in bundle.outputs() {
            let coin = output.txout();
            bytes.extend(postcard::to_allocvec(&(u64::from(coin.value()), coin.format(), coin.scheme(), coin.commitment())).map_err(failed)?);
            bytes.extend([0; 4]); // No body, key origins, user address or proprietary fields.
        }
        bytes.extend([0; 2]); // No Sapling or Orchard bundles.
        Ok(EncodedProposal { bytes, signature_offsets })
    }

    // A reply can only replace each empty signature map with one fixed-width entry.
    // The local encoding determines all offsets, so no length from the peer is trusted.
    fn read_reply(&self, unsigned: &EncodedProposal, mut reply: &[u8], signatures: &mut Vec<u8>) -> Result<u8, Error> {
        let mut cursor = 0;
        let mut device = None;
        for (&offset, &index) in unsigned.signature_offsets.iter().zip(&self.indices) {
            let entry = reply
                .strip_prefix(&unsigned.bytes[cursor..offset])
                .and_then(|b| b.strip_prefix(&[1]))
                .ok_or_else(invalid)?;
            let (key, rest) = entry.split_at_checked(bonsai::PUBLIC_KEY_BYTES).ok_or_else(invalid)?;
            let (signature, tail) = rest.split_at_checked(bonsai::SIGNATURE_BYTES).ok_or_else(invalid)?;
            let slot = self
                .vault
                .policy
                .batches()
                .iter()
                .position(|batch| batch.key(index).is_some_and(|expected| expected == key))
                .ok_or_else(invalid)?;
            if device.replace(slot).is_some_and(|previous| previous != slot) {
                return Err(invalid());
            }
            signatures.extend_from_slice(signature);
            reply = tail;
            cursor = offset + 1;
        }
        if reply != &unsigned.bytes[cursor..] {
            return Err(invalid());
        }
        device.map(|slot| slot as u8).ok_or_else(invalid)
    }

    fn authorize(&mut self, phrase: &str, passphrase: &str, request: &[u8], approved_fee: u64, reserved_uses: &[u32]) -> Result<(), Error> {
        self.check_request(request)?;
        if approved_fee != self.fee() || reserved_uses.len() != self.indices.len() {
            return Err(invalid());
        }
        let local = &self.vault.policy.batches()[self.vault.policy.own_cosigner()];
        let limit = usage::limit(local.profile());
        let mut previous = BTreeMap::new();
        for (&index, &usage) in self.indices.iter().zip(reserved_uses) {
            if usage == 0 || usage > limit || previous.insert(index.index(), usage).is_some_and(|old| usage <= old) {
                return Err(invalid());
            }
        }
        let seed = mnemonic_seed(phrase, passphrase)?;
        self.pczt
            .sign_bonsai(|req| {
                let n = req.pq_input();
                let index = self.indices[n];
                if req.public_key() != local.key(index).ok_or_else(invalid)? {
                    return Ok::<_, Error>(None);
                }
                let key = keys::derive(&seed, local.account(), local.profile(), index)?;
                if key.public_key() != req.public_key() {
                    return Err(invalid());
                }
                let sig = key.sign(req.digest(), req.signing_context()).map_err(rejected)?;
                Ok(Some(sig))
            })
            .map_err(|_| invalid())?;
        if self.pczt.pq_transparent().inputs().iter().any(|i| i.partial_signatures().len() != 1) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[wasm_bindgen]
impl BonsaiVaultProposal {
    /// Concatenate each device's reply in slot order. Verify all inputs before extracting.
    pub fn finalize(self, slots: &[u8], replies: &[u8]) -> Result<Vec<u8>, Error> {
        let stride = self.indices.len() * bonsai::SIGNATURE_BYTES;
        let required = if self.indices.is_empty() { 0 } else { usize::from(self.vault.threshold()) };
        if slots.len() != required
            || replies.len() != slots.len() * stride
            || slots
                .iter()
                .enumerate()
                .any(|(i, &s)| s as usize >= self.vault.participants() || slots[..i].contains(&s))
        {
            return Err(invalid());
        }
        let mut pczt = self.pczt;
        pczt.sign_bonsai(|req| {
            let n = req.pq_input();
            for (position, &slot) in slots.iter().enumerate() {
                let batch = &self.vault.policy.batches()[slot as usize];
                if req.public_key() == batch.key(self.indices[n]).ok_or_else(invalid)? {
                    let start = position * stride + n * bonsai::SIGNATURE_BYTES;
                    return Ok::<_, Error>(Some(replies[start..start + bonsai::SIGNATURE_BYTES].to_vec()));
                }
            }
            Ok(None)
        })
        .map_err(|_| invalid())?;
        let tx = pczt.finalize().map_err(rejected)?.extract().map_err(rejected)?;
        tx.check_v7_transaction_rules().map_err(rejected)?;
        let mut raw = Vec::new();
        tx.write(&mut raw).map_err(failed)?;
        if raw.len() > MAX_RELAY_BYTES {
            return Err(invalid());
        }
        Ok(raw)
    }
}
