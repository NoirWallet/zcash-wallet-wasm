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

fn append_list(out: &mut Vec<u8>, batch: &PqKeyBatch) -> Result<(), Error> {
    let origin = Origin {
        fingerprint: batch.seed_fingerprint().to_bytes(),
        zip: 48,
        path_len: 5,
        path: [1, batch.account().into(), PQ_THRESHOLD_SCRIPT_TYPE, 0, batch.start().index()],
        scheme: 1,
        mode: batch.profile().code(),
    };
    out.extend(postcard::to_allocvec(&(Some(origin), batch.count() as u32)).map_err(failed)?);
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

fn signer(seed: &SecretVec<u8>) -> Result<SeedPqSigner<'_>, Error> {
    // Offline derivation only. Chain readiness is checked by the wallet when spending.
    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).ok_or(Error::BonsaiActivationUnknown)?;
    SeedPqSigner::new(seed, &TEST_NETWORK, height).map_err(failed)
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
    use super::super::{NetworkType, read_utxos::parse_receiver};
    use super::*;
    use zakura_bonsai_script::interpreter::CallbackTransactionSignatureChecker;
    use zakura_bonsai_transparent::pq::output::PqOutput;
    use zakura_pq_keys::{PqThresholdKeyOrigin, derive_threshold_key_material};

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const DIGEST: [u8; 32] = [42; 32];

    fn batch(device: &str, count: u32) -> Vec<u8> {
        BonsaiVault::export_batch("test", PHRASE, device, 0, 0, count).unwrap()
    }

    fn signature(device: &str) -> Vec<u8> {
        let origin = PqThresholdKeyOrigin {
            network: NetworkType::Test,
            account: AccountId::ZERO,
            profile: PqProfile::Regular,
            index: PqKeyIndex::ZERO,
        };
        let material = derive_threshold_key_material(&mnemonic_seed(PHRASE, device).unwrap(), &origin).unwrap();
        bonsai::SigningKey::from_seed(bonsai::KeyMode::Regular, material.expose_secret())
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

    #[test]
    fn signing_batches_require_canonical_encoding_and_full_origins() {
        let valid = batch("a", 1);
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
