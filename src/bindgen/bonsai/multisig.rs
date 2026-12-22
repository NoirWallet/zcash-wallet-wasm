//! ZIP 48 revision 1 signing policies for testnet Bonsai vaults.

use super::{Error, Network, NetworkUpgrade, ParameterSet, Parameters, PqKeyIndex, SeedPqSigner, TEST_NETWORK, mnemonic_seed};
use bonsai_zip32::{AccountId, fingerprint::SeedFingerprint};
use secrecy::SecretVec;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_bindgen::prelude::wasm_bindgen;
use zakura_bonsai_transparent::pq::{bonsai, output::SIGNING_CONTEXT, threshold::Threshold};
use zakura_pq_keys::{PQ_THRESHOLD_SCRIPT_TYPE, PqKeyBatch, PqProfile, PqPublicKey, PqThresholdPolicy};
use zcash_address::unified::{PqP2shReceiver, PqScheme, Revision};
use zcash_keys::address::UnifiedAddress;

mod keys;
pub mod payment;
use keys::signer;

const BATCH: &[u8; 8] = b"Z48B\x01\0\0\0";
const POLICY: &[u8; 8] = b"Z48P\x01\0\0\0";
const TESTNET_BONSAI: [u8; 3] = [1, 0, 1];

fn invalid() -> Error {
    Error::Generic("Invalid Bonsai vault policy or key batch".into())
}

fn failed(e: impl std::fmt::Display) -> Error {
    Error::Generic(e.to_string())
}

// ZIP 374 uses minimal unsigned LEB128. Keep the path fixed-size and check the
// list prefix explicitly so an untrusted length never controls an allocation.
#[derive(Serialize, Deserialize)]
struct Origin {
    fingerprint: [u8; 32],
    zip: u32,
    path_len: u8,
    path: [u32; 5],
    scheme: u8,
    mode: u8,
}

fn read<T: DeserializeOwned + Serialize>(input: &mut &[u8]) -> Result<T, Error> {
    let (value, tail) = postcard::take_from_bytes::<T>(input).map_err(|_| invalid())?;
    if postcard::to_allocvec(&value).map_err(failed)? != input[..input.len() - tail.len()] {
        return Err(invalid());
    }
    *input = tail;
    Ok(value)
}

fn origin(batch: &PqKeyBatch, index: PqKeyIndex) -> Origin {
    Origin {
        fingerprint: batch.seed_fingerprint().to_bytes(),
        zip: 48,
        path_len: 5,
        path: keys::path(batch.account(), index),
        scheme: 1,
        mode: batch.profile().code(),
    }
}

fn append_list(out: &mut Vec<u8>, batch: &PqKeyBatch) -> Result<(), Error> {
    out.extend(postcard::to_allocvec(&(Some(origin(batch, batch.start())), batch.count() as u32)).map_err(failed)?);
    for key in batch.keys() {
        out.extend_from_slice(key);
    }
    Ok(())
}

fn read_list(input: &mut &[u8], start: u32) -> Result<PqKeyBatch, Error> {
    let (origin, count): (Option<Origin>, u32) = read(input)?;
    let origin = origin.ok_or_else(invalid)?;
    let [1, account, PQ_THRESHOLD_SCRIPT_TYPE, 0, index] = origin.path else {
        return Err(invalid());
    };
    if origin.zip != 48
        || origin.path_len != 5
        || origin.scheme != 1
        || index != start
        || count == 0
        || start.checked_add(count).is_none_or(|end| end > 1 << 31)
    {
        return Err(invalid());
    }
    let width = std::mem::size_of::<PqPublicKey>();
    let length = (count as usize).checked_mul(width).ok_or_else(invalid)?;
    let (bytes, tail) = input.split_at_checked(length).ok_or_else(invalid)?;
    *input = tail;
    PqKeyBatch::new(
        SeedFingerprint::from_bytes(origin.fingerprint),
        AccountId::try_from(account).map_err(|_| invalid())?,
        PQ_THRESHOLD_SCRIPT_TYPE,
        PqProfile::from_code(origin.mode).ok_or_else(invalid)?,
        PqKeyIndex::new(start).ok_or_else(invalid)?,
        bytes.chunks_exact(width).map(|key| key.try_into().expect("fixed public key width")).collect(),
    )
    .map_err(failed)
}

fn payload<'a>(bytes: &'a [u8], header: &[u8; 8]) -> Result<&'a [u8], Error> {
    bytes.strip_prefix(header).and_then(|b| b.strip_prefix(&TESTNET_BONSAI)).ok_or_else(invalid)
}

fn decode_batch(bytes: &[u8]) -> Result<PqKeyBatch, Error> {
    let mut bytes = payload(bytes, BATCH)?;
    let start = read(&mut bytes)?;
    let batch = read_list(&mut bytes, start)?;
    if !bytes.is_empty() {
        return Err(invalid());
    }
    Ok(batch)
}

fn encode_batch(batch: &PqKeyBatch) -> Result<Vec<u8>, Error> {
    let mut encoded = BATCH.to_vec();
    encoded.extend(TESTNET_BONSAI);
    encoded.extend(postcard::to_allocvec(&batch.start().index()).map_err(failed)?);
    append_list(&mut encoded, batch)?;
    Ok(encoded)
}

fn append_batch(batches: &mut [PqKeyBatch], next: PqKeyBatch) -> Result<(), Error> {
    let held = batches
        .iter_mut()
        .find(|batch| batch.seed_fingerprint() == next.seed_fingerprint() && batch.account() == next.account() && batch.profile() == next.profile())
        .ok_or_else(invalid)?;
    let start = next.start().index() as usize;
    let overlap = held.keys().get(start..).ok_or_else(invalid)?;
    let shared = overlap.len().min(next.count());
    if overlap[..shared] != next.keys()[..shared] {
        return Err(invalid());
    }
    if shared == next.count() {
        return Ok(());
    }
    if shared == 0 {
        return held.extend(&next).map_err(failed);
    }
    let tail = PqKeyBatch::new(
        next.seed_fingerprint(),
        next.account(),
        next.script_type(),
        next.profile(),
        PqKeyIndex::new(held.indices().end).ok_or_else(invalid)?,
        next.keys()[shared..].to_vec(),
    )
    .map_err(failed)?;
    held.extend(&tail).map_err(failed)
}

fn validate_roster(required: u8, count: usize) -> Result<(), Error> {
    if !matches!((required, count), (2, 2) | (2, 3) | (3, 3)) {
        return Err(invalid());
    }
    Ok(())
}

fn decode_policy(bytes: &[u8]) -> Result<(u8, Vec<PqKeyBatch>), Error> {
    let mut bytes = payload(bytes, POLICY)?;
    let (required, count): (u8, u32) = read(&mut bytes)?;
    validate_roster(required, count as usize)?;
    let batches = (0..count).map(|_| read_list(&mut bytes, 0)).collect::<Result<_, _>>()?;
    if !bytes.is_empty() {
        return Err(invalid());
    }
    Ok((required, batches))
}

fn encode_policy(policy: &PqThresholdPolicy) -> Result<Vec<u8>, Error> {
    let mut encoded = POLICY.to_vec();
    encoded.extend(TESTNET_BONSAI);
    encoded.push(policy.threshold());
    encoded.push(policy.batches().len() as u8);
    for batch in policy.batches() {
        append_list(&mut encoded, batch)?;
    }
    Ok(encoded)
}

fn policy_hash(encoded: &[u8]) -> [u8; 32] {
    blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"ZcashZIP48Policy")
        .hash(encoded)
        .as_bytes()
        .try_into()
        .expect("32-byte policy hash")
}

fn testnet(network: &str) -> Result<(), Error> {
    match network.parse::<Network>()? {
        Network::TestNetwork => Ok(()),
        Network::MainNetwork => Err(Error::Generic("Bonsai threshold derivation is testnet-only".into())),
    }
}

/// Public ZIP 48 policy. Private key material is never retained by this object.
#[wasm_bindgen]
pub struct BonsaiVault {
    policy: PqThresholdPolicy,
    hash: [u8; 32],
}

impl BonsaiVault {
    fn accept(seed: &SecretVec<u8>, required: u8, own: usize, batches: Vec<PqKeyBatch>) -> Result<Self, Error> {
        validate_roster(required, batches.len())?;
        // Two accounts under the same seed cannot represent independent vault devices.
        for (i, batch) in batches.iter().enumerate() {
            if batches[..i].iter().any(|other| other.seed_fingerprint() == batch.seed_fingerprint()) {
                return Err(invalid());
            }
        }
        let mut signer = signer(seed)?;
        let policy = PqThresholdPolicy::accept(required, batches, own, &mut signer).map_err(failed)?;
        // The library checks only the common prefix. Check the local tail before storing it too.
        let local = &policy.batches()[own];
        let end = policy.defined_indices().end;
        if end < local.count() as u32 {
            let start = PqKeyIndex::new(end).ok_or_else(invalid)?;
            let tail = PqKeyBatch::export(&mut signer, local.account(), local.profile(), start, local.count() - end as usize).map_err(failed)?;
            if tail.keys() != &local.keys()[end as usize..] {
                return Err(invalid());
            }
        }
        let hash = policy_hash(&encode_policy(&policy)?);
        let vault = Self { policy, hash };
        for index in vault.policy.defined_indices() {
            vault.script(index)?.commitment();
        }
        Ok(vault)
    }

    fn keys(&self, index: u32) -> Result<Vec<PqPublicKey>, Error> {
        self.policy.keys_at(PqKeyIndex::new(index).ok_or_else(invalid)?).ok_or_else(invalid)
    }

    fn script(&self, index: u32) -> Result<Threshold, Error> {
        Threshold::sorted(
            ParameterSet::Bonsai,
            self.policy.threshold().into(),
            self.keys(index)?.iter().map(|k| k.as_slice()),
        )
        .map_err(failed)
    }
}

#[wasm_bindgen]
impl BonsaiVault {
    /// Export a regular-profile Z48B for an account dedicated to this policy.
    pub fn export_batch(network: &str, phrase: &str, passphrase: &str, account: u32, start: u32, count: u32) -> Result<Vec<u8>, Error> {
        testnet(network)?;
        if count == 0 || count as usize > SeedPqSigner::MAX_KEYGEN_BATCH.get() {
            return Err(invalid());
        }
        let account = AccountId::try_from(account).map_err(|_| invalid())?;
        let start = PqKeyIndex::new(start).ok_or_else(invalid)?;
        let seed = mnemonic_seed(phrase, passphrase)?;
        let batch = PqKeyBatch::export(&mut signer(&seed)?, account, PqProfile::Regular, start, count as usize).map_err(failed)?;
        encode_batch(&batch)
    }

    /// Supply independently authenticated batches in the agreed device order.
    #[allow(clippy::too_many_arguments)]
    pub fn from_batches(
        network: &str,
        phrase: &str,
        passphrase: &str,
        required: u8,
        own_slot: u8,
        first: &[u8],
        second: &[u8],
        third: Option<Vec<u8>>,
    ) -> Result<BonsaiVault, Error> {
        testnet(network)?;
        let mut batches = vec![decode_batch(first)?, decode_batch(second)?];
        if let Some(batch) = third {
            batches.push(decode_batch(&batch)?);
        }
        Self::accept(&mnemonic_seed(phrase, passphrase)?, required, own_slot.into(), batches)
    }

    /// Apply independently authenticated batches together, preserving the prior backup.
    pub fn updated(&self, phrase: &str, passphrase: &str, first: &[u8], second: Option<Vec<u8>>, third: Option<Vec<u8>>) -> Result<BonsaiVault, Error> {
        let mut batches = self.policy.batches().to_vec();
        for bytes in [Some(first), second.as_deref(), third.as_deref()].into_iter().flatten() {
            append_batch(&mut batches, decode_batch(bytes)?)?;
        }
        Self::accept(&mnemonic_seed(phrase, passphrase)?, self.threshold(), self.policy.own_cosigner(), batches)
    }

    /// expected_hash must come from an independently confirmed record, not the backup being read.
    pub fn restore(network: &str, phrase: &str, passphrase: &str, own_slot: u8, encoded: &[u8], expected_hash: &[u8]) -> Result<BonsaiVault, Error> {
        testnet(network)?;
        let (required, batches) = decode_policy(encoded)?;
        if policy_hash(encoded) != expected_hash {
            return Err(invalid());
        }
        Self::accept(&mnemonic_seed(phrase, passphrase)?, required, own_slot.into(), batches)
    }

    pub fn policy_bytes(&self) -> Result<Vec<u8>, Error> {
        encode_policy(&self.policy)
    }

    pub fn policy_hash(&self) -> Vec<u8> {
        self.hash.to_vec()
    }

    pub fn threshold(&self) -> u8 {
        self.policy.threshold()
    }

    pub fn own_slot(&self) -> usize {
        self.policy.own_cosigner()
    }

    pub fn participants(&self) -> usize {
        self.policy.batches().len()
    }

    pub fn address_count(&self) -> u32 {
        self.policy.defined_indices().end
    }

    /// For scanning the full policy, including indices not yet issued.
    pub fn commitment(&self, index: u32) -> Result<Vec<u8>, Error> {
        Ok(self.script(index)?.commitment().to_vec())
    }

    /// Encoded scriptSig size, excluding the transaction's length prefix.
    pub fn script_sig_len(&self, index: u32) -> Result<usize, Error> {
        Ok(self.script(index)?.script_sig_len())
    }

    /// Verify and assemble one input for an independently checked transaction digest.
    /// Signatures are concatenated in the order of the zero-based policy slots.
    pub fn assemble_input(&self, index: u32, digest: &[u8], slots: &[u8], signatures: &[u8]) -> Result<Vec<u8>, Error> {
        let bad_signature = || Error::Generic("Invalid Bonsai vault input signatures".into());
        if digest.len() != 32 || slots.len() != usize::from(self.threshold()) || signatures.len() != slots.len() * bonsai::SIGNATURE_BYTES {
            return Err(bad_signature());
        }
        let keys = self.keys(index)?;
        let mut verified = std::collections::BTreeMap::new();
        for (&slot, signature) in slots.iter().zip(signatures.chunks_exact(bonsai::SIGNATURE_BYTES)) {
            let key = keys.get(usize::from(slot)).ok_or_else(bad_signature)?.as_slice();
            if verified.insert(key, signature).is_some() {
                return Err(bad_signature());
            }
            bonsai::verify(key, digest, SIGNING_CONTEXT, signature).map_err(|_| bad_signature())?;
        }
        self.script(index)?
            .script_sig(|key| verified.get(key).copied())
            .map(|code| code.0)
            .map_err(failed)
    }

    /// The host confirms the quorum and backup and persists the issued index before display.
    pub fn address(&self, index: u32, confirmed_backup_hash: &[u8]) -> Result<String, Error> {
        if self.hash != confirmed_backup_hash {
            return Err(invalid());
        }
        let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, self.script(index)?.commitment());
        UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None)
            .encode_revision(&Network::TestNetwork, Revision::R2)
            .map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::read_utxos::parse_receiver;
    use super::*;
    use zakura_bonsai_script::interpreter::CallbackTransactionSignatureChecker;
    use zakura_bonsai_transparent::pq::output::PqOutput;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const DIGEST: [u8; 32] = [42; 32];

    fn batch(device: &str, count: u32) -> Vec<u8> {
        BonsaiVault::export_batch("test", PHRASE, device, 0, 0, count).unwrap()
    }

    fn signature(device: &str) -> Vec<u8> {
        keys::derive(&mnemonic_seed(PHRASE, device).unwrap(), AccountId::ZERO, PqProfile::Regular, PqKeyIndex::ZERO)
            .unwrap()
            .sign(&DIGEST, SIGNING_CONTEXT)
            .unwrap()
    }

    #[test]
    fn every_quorum_spends_the_advertised_receiver_and_rejects_misbound_signatures() {
        let [a, b, c] = ["a", "b", "c"].map(|device| batch(device, 1));
        let signatures = ["a", "b", "c"].map(signature);
        let checker = CallbackTransactionSignatureChecker {
            sighash: &|_, _| Some(DIGEST),
            lock_time: 0,
            is_final: false,
        };
        for (required, third, groups) in [
            (2, None, vec![vec![1, 0]]),
            (2, Some(c.clone()), vec![vec![0, 1], vec![2, 0], vec![1, 2]]),
            (3, Some(c), vec![vec![2, 1, 0]]),
        ] {
            let vault = BonsaiVault::from_batches("test", PHRASE, "a", required, 0, &a, &b, third).unwrap();
            let address = vault.address(0, &vault.policy_hash()).unwrap();
            let receiver = parse_receiver(Network::TestNetwork, &address).unwrap().receiver;
            let output = PqOutput::new(ParameterSet::Bonsai, *receiver.commitment());
            for slots in groups {
                let sigs = slots.iter().map(|&i| signatures[i as usize].as_slice()).collect::<Vec<_>>().concat();
                let script = vault.assemble_input(0, &DIGEST, &slots, &sigs).unwrap();
                assert_eq!(script.len(), vault.script_sig_len(0).unwrap());
                if required == 2 {
                    // ZIP 48, "Size and fees".
                    assert_eq!(script.len(), if vault.participants() == 2 { 15_718 } else { 15_761 });
                }
                assert!(output.verify_spend(&script, &checker).unwrap());
            }
            if required == 2 && vault.participants() == 3 {
                let pair = signatures[..2].concat();
                assert!(vault.assemble_input(0, &DIGEST, &[0], &signatures[0]).is_err());
                assert!(vault.assemble_input(0, &DIGEST, &[0, 0], &signatures[0].repeat(2)).is_err());
                assert!(vault.assemble_input(0, &DIGEST, &[1, 0], &pair).is_err());
                assert!(vault.assemble_input(0, &[0; 32], &[0, 1], &pair).is_err());
            }
        }
    }

    #[test]
    fn restore_checks_order_local_keys_and_the_confirmed_backup() {
        let (a, b) = (batch("a", 2), batch("b", 1));
        // An early testnet implementation omitted the external branch while
        // disclosing a five-element origin. Never silently reinterpret its backup.
        let seed = mnemonic_seed(PHRASE, "a").unwrap();
        let mut legacy = SeedPqSigner::new(&seed, &TEST_NETWORK, TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap()).unwrap();
        let old = PqKeyBatch::export(&mut legacy, AccountId::ZERO, PqProfile::Regular, PqKeyIndex::ZERO, 1).unwrap();
        let old_policy = PqThresholdPolicy::accept(2, vec![old, decode_batch(&b).unwrap()], 0, &mut legacy).unwrap();
        let encoded = encode_policy(&old_policy).unwrap();
        assert!(BonsaiVault::restore("test", PHRASE, "a", 0, &encoded, &policy_hash(&encoded)).is_err());
        let setup = |first: &[u8], second: &[u8], own| BonsaiVault::from_batches("test", PHRASE, "a", 2, own, first, second, None);
        let vault = setup(&a, &b, 0).unwrap();
        let backup = vault.policy_bytes().unwrap();
        let hash = vault.policy_hash();
        let address = vault.address(0, &hash).unwrap();
        let restored = BonsaiVault::restore("test", PHRASE, "b", 1, &backup, &hash).unwrap();
        assert_eq!(restored.address(0, &hash).unwrap(), address);
        assert_eq!(restored.address_count(), 1);
        assert!(restored.address(1, &hash).is_err());
        let reordered = setup(&b, &a, 1).unwrap();
        assert_eq!(reordered.address(0, &reordered.policy_hash()).unwrap(), address);
        assert!(reordered.address(0, &hash).is_err());
        assert!(BonsaiVault::restore("test", PHRASE, "a", 0, &reordered.policy_bytes().unwrap(), &hash).is_err());
        assert!(BonsaiVault::restore("test", PHRASE, "wrong", 0, &backup, &hash).is_err());
        assert!(BonsaiVault::restore("main", PHRASE, "a", 0, &backup, &hash).is_err());
        let mut bad = a.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(setup(&bad, &b, 0).is_err());
        let mut copied = b.clone();
        let width = bonsai::PUBLIC_KEY_BYTES;
        let offset = b.len() - width;
        copied[offset..].copy_from_slice(&a[a.len() - width..]);
        assert!(setup(&a, &copied, 0).is_err());
    }

    #[test]
    fn batch_updates_are_atomic_and_preserve_issued_addresses() {
        let a = batch("a", 1);
        let b = batch("b", 1);
        let vault = BonsaiVault::from_batches("test", PHRASE, "a", 2, 0, &a, &b, None).unwrap();
        let old_hash = vault.policy_hash();
        let issued = vault.address(0, &old_hash).unwrap();
        let next_a = BonsaiVault::export_batch("test", PHRASE, "a", 0, 1, 1).unwrap();
        let both_b = batch("b", 2);
        let gap = BonsaiVault::export_batch("test", PHRASE, "b", 0, 2, 1).unwrap();
        let mut replaced = b.clone();
        *replaced.last_mut().unwrap() ^= 1;
        for bad in [gap, replaced] {
            assert!(vault.updated(PHRASE, "a", &next_a, Some(bad), None).is_err());
            assert_eq!(vault.policy_hash(), old_hash);
        }
        let updated = vault.updated(PHRASE, "a", &next_a, Some(both_b.clone()), Some(next_a.clone())).unwrap();
        let new_hash = updated.policy_hash();
        assert_eq!(updated.address(0, &new_hash).unwrap(), issued);
        assert!(updated.address(1, &old_hash).is_err());
        let other = BonsaiVault::from_batches("test", PHRASE, "b", 2, 1, &batch("a", 2), &both_b, None).unwrap();
        assert_eq!(updated.address(1, &new_hash).unwrap(), other.address(1, &new_hash).unwrap());
    }

    #[tokio::test]
    async fn two_devices_review_and_authorize_every_input_of_one_v7_payment() {
        use zakura_bonsai_primitives::transaction::{
            Authorized, Transaction, TransactionData,
            v7::{PqParts, PqTxIn, PqTxOut, V7Fields},
        };
        use zakura_bonsai_protocol::{consensus::BranchId, value::Zatoshis};
        use zakura_bonsai_transparent::{address::Script, bundle::OutPoint};

        let [a, b, c] = ["a", "b", "c"].map(|device| batch(device, 2));
        let alice = BonsaiVault::from_batches("test", PHRASE, "a", 2, 0, &a, &b, Some(c)).unwrap();
        let hash = alice.policy_hash();
        let carol = BonsaiVault::restore("test", PHRASE, "c", 2, &alice.policy_bytes().unwrap(), &hash).unwrap();
        let recipient = super::super::address_for_key(Network::TestNetwork, &[19; 40]).unwrap();
        let coins: Vec<_> = (0..2)
            .map(|i| PqTxOut::new(Zatoshis::const_from_u64(1_000_000), ParameterSet::Bonsai, alice.script(i).unwrap().commitment()))
            .collect();
        let funding = TransactionData::<Authorized>::from_parts_v7_with_pq(
            BranchId::Nu8,
            0,
            4_726_210.into(),
            None,
            None,
            None,
            None,
            V7Fields::default(),
            Some(PqParts::from_parts(
                vec![PqTxIn::from_parts(OutPoint::new([9; 32], 0), Script::default(), u32::MAX)],
                coins.clone(),
            )),
        )
        .unwrap()
        .freeze()
        .unwrap();
        let mut raw = Vec::new();
        funding.write(&mut raw).unwrap();
        #[cfg(feature = "frost-vault")]
        payment::mixed::exercise(&alice, &carol, &raw, &recipient).await;
        let build = |vault: &BonsaiVault, amount| {
            let mut payment = vault.payment(&hash).unwrap();
            payment.add_input(&raw, 0, 0).unwrap();
            payment.add_input(&raw, 1, 1).unwrap();
            payment.prepare(4_726_201, &recipient, amount, Some(1)).unwrap()
        };
        let mut payment = alice.payment(&hash).unwrap();
        assert!(payment.add_input(&raw, 0, 1).is_err());
        payment.add_input(&raw, 0, 0).unwrap();
        assert!(payment.add_input(&raw, 0, 0).is_err());
        let replacement = BonsaiVault::from_batches("test", PHRASE, "d", 2, 0, &batch("d", 1), &batch("e", 1), None).unwrap();
        assert!(payment.sweep(4_726_201, &replacement, &hash, 0).is_err());
        let mut sweep = alice.payment(&hash).unwrap();
        sweep.add_input(&raw, 0, 0).unwrap();
        sweep.add_input(&raw, 1, 1).unwrap();
        let migrated = sweep.sweep(4_726_201, &replacement, &replacement.policy_hash(), 0).unwrap();
        assert_eq!(migrated.change(), 0);
        let proposal = build(&alice, 1_500_000);
        let request = proposal.pczt_bytes().unwrap();
        let fee = proposal.fee();
        #[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
        {
            let review = proposal.review(&request).unwrap();
            let migration = migrated.review(&migrated.pczt_bytes().unwrap()).unwrap();
            assert_eq!(migration["recipient"], replacement.address(0, &replacement.policy_hash()).unwrap());
            assert_eq!(migration["amountZats"], "1960000");
            assert_eq!(migration["feeZats"], "40000");
            assert_eq!(review["recipient"], recipient);
            assert_eq!(review["amountZats"], "1500000");
            assert_eq!(review["changeAddress"], alice.address(1, &hash).unwrap());
            assert_eq!(review["changeZats"], "460000");
            assert_eq!(review["feeZats"], "40000");
            assert!(build(&carol, 1_500_001).review(&request).is_err());
        }
        check_vault_inputs(&proposal, &request, funding.txid().as_ref());
        // Two ZIP 48 2-of-3 inputs of 15,806 bytes cost 40 logical actions.
        assert_eq!(fee, 40_000);
        assert_eq!(fee + proposal.change(), 500_000);
        assert!(build(&carol, 1_500_001).sign(PHRASE, "c", &request, fee, &[1, 1]).is_err());
        assert!(build(&alice, 1_500_000).sign(PHRASE, "a", &request, fee + 1, &[1, 1]).is_err());
        assert!(build(&alice, 1_500_000).sign(PHRASE, "a", &request, fee, &[1, (1 << 21) + 1]).is_err());
        let first = proposal.sign(PHRASE, "a", &request, fee, &[1, 1]).unwrap();
        let third = build(&carol, 1_500_000).sign(PHRASE, "c", &request, fee, &[1, 1]).unwrap();
        let mut replies = [third, first].concat();
        replies[..2 * bonsai::SIGNATURE_BYTES].rotate_left(bonsai::SIGNATURE_BYTES);
        assert!(build(&alice, 1_500_000).finalize(&[2, 0], &replies).is_err());
        replies[..2 * bonsai::SIGNATURE_BYTES].rotate_left(bonsai::SIGNATURE_BYTES);
        let signed = build(&alice, 1_500_000).finalize(&[2, 0], &replies).unwrap();
        let alice_copy = {
            let stored = alice.initial_usage().unwrap();
            let db = rusqlite::Connection::open_in_memory().unwrap();
            db.execute("CREATE TABLE usage (id TEXT PRIMARY KEY, data BLOB NOT NULL)", []).unwrap();
            db.execute("INSERT INTO usage VALUES (?, ?)", rusqlite::params![alice.usage_key(), stored])
                .unwrap();
            let persist = async |key: &str, previous: &[u8], next: &[u8]| {
                db.execute("UPDATE usage SET data = ? WHERE id = ? AND data = ?", rusqlite::params![next, key, previous])
                    .unwrap()
                    == 1
            };
            let sign = async |state: &[u8]| build(&alice, 1_500_000).sign_pczt_with_store(PHRASE, "a", &request, fee, state, persist).await;
            assert!(sign(&carol.initial_usage().unwrap()).await.is_err());
            let copy = sign(&stored).await.unwrap();
            assert!(sign(&stored).await.is_err());
            copy
        };
        let carol_copy = build(&carol, 1_500_000).sign_pczt(PHRASE, "c", &request, fee, &[2, 2]).unwrap();
        let combine = |a: &[u8], b: &[u8]| build(&alice, 1_500_000).finalize_pczt(a, b, None);
        // Independently signed and serialized by zakura-pczt 0.2.0-rc.9 with zakura-pq-keys 0.2.0-rc.11.
        use sha2::{Digest, Sha256};
        assert_eq!(
            hex::encode(Sha256::digest(&alice_copy)),
            "7f87e65ab1519b42171c93e236775c1128db49f502e7368583aef1745c04b456"
        );
        assert_eq!(combine(&carol_copy, &alice_copy).unwrap(), signed);
        assert!(combine(&alice_copy, &alice_copy).is_err());
        assert!(combine(&alice_copy, &carol_copy[..carol_copy.len() - 1]).is_err());
        let mut modified = carol_copy.clone();
        *modified.last_mut().unwrap() ^= 1;
        assert!(combine(&alice_copy, &modified).is_err());
        let tx = Transaction::read(signed.as_slice(), BranchId::Nu8).unwrap();
        let verifier = tx.prepare_pq_inputs(&[], &coins).unwrap();
        verifier.verify(0).unwrap();
        verifier.verify(1).unwrap();
        let outputs = tx.pq_parts().unwrap().outputs();
        assert_eq!(outputs.len(), 2);
        assert_eq!(
            outputs[0].commitment(),
            parse_receiver(Network::TestNetwork, &recipient).unwrap().receiver.commitment()
        );
        assert_eq!(u64::from(outputs[0].value()), 1_500_000);
        assert_eq!(outputs[1].commitment(), coins[1].commitment());
        assert_eq!(u64::from(outputs[1].value()), 500_000 - fee);

        use zcash_client_backend::data_api::{Account, AccountBirthday, AccountPurpose, WalletRead, WalletWrite, chain::ChainState};
        use zcash_client_memory::MemoryWalletDb;
        use zcash_keys::keys::UnifiedSpendingKey;
        use zcash_primitives::block::BlockHash;
        let network = Network::TestNetwork;
        let mut db = MemoryWalletDb::new(network, crate::PRUNING_DEPTH);
        let birthday = AccountBirthday::from_parts(ChainState::empty(4_726_000.into(), BlockHash([0; 32])), None);
        let viewing = UnifiedSpendingKey::from_seed(&network, &[23; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let account = db
            .import_account_ufvk("vault", &viewing, &birthday, AccountPurpose::Spending { derivation: None }, None)
            .unwrap()
            .id();
        let extract = || build(&alice, 1_500_000).extract_spend(&alice_copy, &carol_copy, None).unwrap();
        let receipt = extract().store(&mut db, account, 4_726_200).unwrap();
        assert_eq!(receipt["rawTxSha256"], hex::encode(Sha256::digest(&signed)));
        let mut encoded = Vec::new();
        db.encode(&mut encoded).unwrap();
        let mut db = MemoryWalletDb::decode_new(&encoded[..], network, crate::PRUNING_DEPTH).unwrap();
        let id = zcash_primitives::transaction::TxId::from_bytes(*tx.txid().as_ref());
        assert_eq!(receipt["txId"], id.to_string());
        let mut stored = Vec::new();
        db.get_transaction(id).unwrap().unwrap().write(&mut stored).unwrap();
        assert_eq!(stored, signed);
        assert!(matches!(extract().store(&mut db, account, 4_726_200), Err(Error::BonsaiQuoteChanged)));
    }

    fn check_vault_inputs(proposal: &payment::BonsaiVaultProposal, request: &[u8], txid: &[u8; 32]) {
        use super::super::read_utxos::validate_replies;
        use zcash_client_backend::proto::service::{GetAddressUtxosReply, PqOutputData};
        let mut spendable = std::collections::BTreeMap::new();
        let tip = 4_726_200;
        for (index, address) in proposal.sources(request).unwrap() {
            let receiver = parse_receiver(Network::TestNetwork, &address).unwrap();
            let reply = GetAddressUtxosReply {
                address,
                txid: txid.to_vec(),
                index: index as i32,
                height: u64::from(tip - 10),
                value_zat: 1_000_000,
                pq: Some(PqOutputData {
                    format: 0,
                    scheme: 1,
                    commitment: receiver.receiver.commitment().to_vec(),
                }),
                ..Default::default()
            };
            spendable.insert(index, validate_replies(&receiver, tip, vec![reply]).unwrap());
        }
        proposal.check_spendable(tip, &spendable).unwrap();
        assert!(proposal.check_spendable(tip + 1000, &spendable).is_err());
        spendable.remove(&1);
        assert!(proposal.check_spendable(tip, &spendable).is_err());
    }

    #[test]
    fn signing_batches_require_canonical_encoding_and_full_origins() {
        let valid = batch("a", 1);
        // Public key independently derived via zip32 0.2 SecretKey one level at a time
        // at 48'/1'/0'/133273'/0'/0' with the final tag [1,0].
        assert_eq!(
            hex::encode(&valid),
            concat!(
                "5a343842010000000100010001bd6f3f55be12cd2e371c2c90fd0fdf52158a16e7f77c0debdbbdbc3a1c00fefa",
                "300501009991080000010001f795a33040ab2c61ac3871d23fed2cbcce1b9333546cb4dc319ef5e485768a9364aa663602dd8de1"
            )
        );
        let mut nonminimal = valid.clone();
        nonminimal.splice(11..12, [0x80, 0]);
        assert!(decode_batch(&nonminimal).is_err());
        let mut no_origin = valid[..12].to_vec();
        no_origin.extend([0, 1]);
        no_origin.extend(&valid[valid.len() - bonsai::PUBLIC_KEY_BYTES..]);
        assert!(decode_batch(&no_origin).is_err());
        let mut other_network = valid.clone();
        other_network[8] = 0;
        assert!(decode_batch(&other_network).is_err());
        assert!(decode_batch(&valid[..valid.len() - 1]).is_err());
        assert!(decode_batch(&[valid.as_slice(), &[0]].concat()).is_err());
    }
}
